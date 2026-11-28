#include "services/restore_protocol.hpp"
#include "services/restore_job.hpp"
#include "services/restore_executable_trust.hpp"
#include "platform/linux_process_memory.hpp"
#include <QScopeGuard>
#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QFile>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QProcess>
#include <QTemporaryDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QEvent>
#include <chrono>
#include <QProcessEnvironment>
#include <QDir>
#include "storage/vault_operation_guard.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <cstddef>
#include <sodium.h>
#include <thread>
#include <algorithm>

using namespace passwall::services;
namespace wire = passwall::services::restore_protocol;
namespace {
bool observeSecure = false, secureWiped = true;
int secureLive = 0;
std::array<std::pair<void*, std::size_t>, 64> secureAllocations{};
}
extern "C" void* __real_sodium_malloc(std::size_t);
extern "C" void* __wrap_sodium_malloc(std::size_t size) {
    void* data = __real_sodium_malloc(size);
    if (data && observeSecure) for (auto& entry : secureAllocations) if (!entry.first) {
        entry = {data, size}; ++secureLive; break;
    }
    return data;
}
extern "C" void __real_sodium_free(void*);
extern "C" void __wrap_sodium_free(void* data) {
    for (auto& entry : secureAllocations) if (entry.first == data && data) {
        for (std::size_t i = 0; i < entry.second; ++i)
            if (static_cast<unsigned char*>(data)[i]) secureWiped = false;
        entry = {}; --secureLive; break;
    }
    __real_sodium_free(data);
}
namespace {
struct Pair {
    int fds[2]{-1, -1};
    Pair() { if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds)) throw std::runtime_error("socketpair"); }
    ~Pair() { for (int fd : fds) if (fd >= 0) ::close(fd); }
};
TEST(RestoreProtocolTest, WorkerHelloRequiresKernelCredentialsFromExpectedPidAndUid) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Retry);
    const char hello = wire::workerHello;
    ASSERT_EQ(::send(p.fds[1], &hello, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Accepted);
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], false));
    ASSERT_EQ(::send(p.fds[1], &hello, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Rejected);
}
TEST(RestoreProtocolTest, WorkerHelloRejectsDifferentPidAndUid) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const char hello = wire::workerHello;
    ASSERT_EQ(::send(p.fds[1], &hello, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid() == 1 ? 2 : 1, ::getuid()), wire::HelloReceive::Rejected);
    ASSERT_EQ(::send(p.fds[1], &hello, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), uid_t(::getuid() ^ 1u)), wire::HelloReceive::Rejected);
}
TEST(RestoreProtocolTest, WorkerHelloRejectsWrongMarkerAndReportsEof) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const char wrong = wire::reservationMarker;
    ASSERT_EQ(::send(p.fds[1], &wrong, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Rejected);
    ASSERT_EQ(::shutdown(p.fds[1], SHUT_WR), 0);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Closed);
}
TEST(RestoreProtocolTest, WorkerHelloRejectsUnexpectedRightsAndClosesEvenTruncatedRights) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const auto fdCount = [] { return QDir("/proc/self/fd").entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size(); };
    const auto before = fdCount();
    for (const int count : {1, 8}) {
        char hello = wire::workerHello;
        iovec data{&hello, 1};
        alignas(cmsghdr) char control[CMSG_SPACE(8 * sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &data; message.msg_iovlen = 1;
        message.msg_control = control; message.msg_controllen = CMSG_SPACE(count * sizeof(int));
        auto* c = CMSG_FIRSTHDR(&message);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(count * sizeof(int));
        for (int i = 0; i < count; ++i)
            std::memcpy(CMSG_DATA(c) + i * sizeof(int), &p.fds[1], sizeof(int));
        ASSERT_EQ(::sendmsg(p.fds[1], &message, MSG_NOSIGNAL), 1);
        EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::getuid()), wire::HelloReceive::Rejected);
        EXPECT_EQ(fdCount(), before);
    }
}
TEST(RestoreProtocolTest, ReservationTransferPreservesOpenFileDescriptionAndCloexec) {
    Pair p; QTemporaryDir directory; ASSERT_TRUE(directory.isValid());
    const auto pathA = QFile::encodeName(directory.filePath("a"));
    const auto pathB = QFile::encodeName(directory.filePath("b"));
    struct Fds {
        std::array<int, 2> values{-1, -1};
        ~Fds() { for (int fd : values) if (fd >= 0) ::close(fd); }
    } original, received, contenders;
    for (int i = 0; i < 2; ++i) {
        const auto& path = i == 0 ? pathA : pathB;
        const int low = ::open(path.constData(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        ASSERT_GE(low, 0);
        original.values[i] = ::fcntl(low, F_DUPFD_CLOEXEC, 64);
        ::close(low);
        ASSERT_GE(original.values[i], 64);
        ASSERT_EQ(::flock(original.values[i], LOCK_EX | LOCK_NB), 0);
        contenders.values[i] = ::open(path.constData(), O_RDWR | O_CLOEXEC);
        ASSERT_GE(contenders.values[i], 0);
    }
    ASSERT_EQ(wire::sendReservations(p.fds[0], original.values), wire::ReservationSend::Sent);
    // Metadata must still be readable after the single ancillary marker.
    ASSERT_TRUE(wire::send(p.fds[0], wire::Begin, {{"v", wire::version}}));
    ASSERT_TRUE(wire::receiveReservations(p.fds[1], received.values));
    for (int i = 0; i < 2; ++i) {
        EXPECT_GE(received.values[i], 64);
        EXPECT_EQ(::fcntl(received.values[i], F_GETFD), FD_CLOEXEC);
        struct stat originalStat{}, receivedStat{};
        ASSERT_EQ(::fstat(original.values[i], &originalStat), 0);
        ASSERT_EQ(::fstat(received.values[i], &receivedStat), 0);
        EXPECT_EQ(originalStat.st_dev, receivedStat.st_dev);
        EXPECT_EQ(originalStat.st_ino, receivedStat.st_ino);
        ::close(original.values[i]); original.values[i] = -1;
        EXPECT_EQ(::flock(contenders.values[i], LOCK_EX | LOCK_NB), -1);
        EXPECT_EQ(errno, EWOULDBLOCK);
    }
    wire::Type type; quint32 size; QJsonObject begin;
    ASSERT_TRUE(wire::readHeader(p.fds[1], type, size)); EXPECT_EQ(type, wire::Begin);
    ASSERT_TRUE(wire::readObject(p.fds[1], size, begin)); EXPECT_EQ(begin["v"], QJsonValue(wire::version));
    for (int i = 0; i < 2; ++i) {
        ::close(received.values[i]); received.values[i] = -1;
        EXPECT_EQ(::flock(contenders.values[i], LOCK_EX | LOCK_NB), 0);
    }
}
TEST(RestoreProtocolTest, ReservationTransferRejectsWrongMarkerMissingOrExcessDescriptorsWithoutLeaks) {
    for (const auto [marker, count] : std::array<std::pair<char, int>, 4>{{{'X', 2}, {'R', 0}, {'R', 1}, {'R', 8}}}) {
        Pair p; QFile file("/dev/null"); ASSERT_TRUE(file.open(QIODevice::ReadOnly));
        const auto before = QDir("/proc/self/fd").entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size();
        char byte = marker; iovec data{&byte, 1};
        alignas(cmsghdr) char control[CMSG_SPACE(8 * sizeof(int))]{};
        msghdr message{}; message.msg_iov = &data; message.msg_iovlen = 1;
        if (count) {
            message.msg_control = control; message.msg_controllen = CMSG_SPACE(count * sizeof(int));
            auto* c = CMSG_FIRSTHDR(&message);
            c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(count * sizeof(int));
            for (int i = 0; i < count; ++i) {
                const int fd = file.handle(); std::memcpy(CMSG_DATA(c) + i * sizeof(int), &fd, sizeof(fd));
            }
        }
        ASSERT_EQ(::sendmsg(p.fds[0], &message, MSG_NOSIGNAL), 1);
        std::array<int, 2> received;
        EXPECT_FALSE(wire::receiveReservations(p.fds[1], received));
        EXPECT_EQ(received, (std::array<int, 2>{-1, -1}));
        EXPECT_EQ(QDir("/proc/self/fd").entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size(), before);
    }
}
TEST(RestoreProtocolTest, ReservationTransferRetriesBackpressureWithoutDuplicatingDescriptors) {
    Pair p;
    struct Fds {
        std::array<int, 2> values{-1, -1};
        ~Fds() { for (int fd : values) if (fd >= 0) ::close(fd); }
    } original, received;
    QFile file("/dev/null"); ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    for (auto& fd : original.values) { fd = ::fcntl(file.handle(), F_DUPFD_CLOEXEC, 64); ASSERT_GE(fd, 64); }
    int capacity = 4096;
    ASSERT_EQ(::setsockopt(p.fds[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)), 0);
    std::array<char, 4096> filler{};
    std::size_t written = 0;
    for (;;) {
        const auto n = ::send(p.fds[0], filler.data(), filler.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { ASSERT_EQ(errno, EAGAIN); break; }
        ASSERT_GT(n, 0); written += n;
        ASSERT_LT(written, 1024u * 1024u);
    }
    ASSERT_EQ(wire::sendReservations(p.fds[0], original.values), wire::ReservationSend::Retry);
    while (written) {
        const auto n = ::recv(p.fds[1], filler.data(), std::min(written, filler.size()), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        ASSERT_GT(n, 0); written -= n;
    }
    ASSERT_EQ(wire::sendReservations(p.fds[0], original.values), wire::ReservationSend::Sent);
    ASSERT_TRUE(wire::receiveReservations(p.fds[1], received.values));
    char extra = 0;
    EXPECT_EQ(::recv(p.fds[1], &extra, 1, MSG_DONTWAIT), -1);
    EXPECT_EQ(errno, EAGAIN);
}
TEST(RestoreProtocolTest, ReservationTransferRejectsEofAndInvalidSenderDescriptors) {
    Pair p;
    EXPECT_EQ(wire::sendReservations(p.fds[0], {-1, -1}), wire::ReservationSend::Failed);
    EXPECT_EQ(wire::sendReservations(p.fds[0], {64, 64}), wire::ReservationSend::Failed);
    ASSERT_EQ(::shutdown(p.fds[0], SHUT_WR), 0);
    std::array<int, 2> received;
    EXPECT_FALSE(wire::receiveReservations(p.fds[1], received));
    EXPECT_EQ(received, (std::array<int, 2>{-1, -1}));
}
TEST(RestoreProtocolTest, MetadataRoundTrip) {
    Pair p;
    ASSERT_TRUE(wire::send(p.fds[0], wire::Probe, {{"n", 3}}));
    wire::Type type; quint32 size; QJsonObject object;
    ASSERT_TRUE(wire::readHeader(p.fds[1], type, size)); EXPECT_EQ(type, wire::Probe);
    ASSERT_TRUE(wire::readObject(p.fds[1], size, object)); EXPECT_EQ(object["n"].toInt(), 3);
}
TEST(RestoreProtocolTest, FragmentedHeaderAndPayload) {
    Pair p;
    std::thread sender([&] {
        struct End { int fd; ~End() { ::shutdown(fd, SHUT_WR); } } end{p.fds[0]};
        const QByteArray data("{\"n\":2}"); const auto header = wire::header(wire::Permit, data.size());
        for (char c : header) if (!wire::transfer(p.fds[0], &c, 1, true)) return;
        for (char c : data) if (!wire::transfer(p.fds[0], &c, 1, true)) return;
    });
    wire::Type type; quint32 size; QJsonObject object;
    const bool head = wire::readHeader(p.fds[1], type, size);
    const bool body = head && wire::readObject(p.fds[1], size, object);
    sender.join(); ASSERT_TRUE(body); EXPECT_EQ(type, wire::Permit); EXPECT_EQ(object["n"].toInt(), 2);
}
TEST(RestoreProtocolTest, TruncatedHeaderRejected) {
    Pair p; char byte = 1; ASSERT_TRUE(wire::transfer(p.fds[0], &byte, 1, true));
    ASSERT_EQ(::shutdown(p.fds[0], SHUT_WR), 0);
    wire::Type type; quint32 size; EXPECT_FALSE(wire::readHeader(p.fds[1], type, size));
}
TEST(RestoreProtocolTest, TruncatedPayloadRejected) {
    Pair p; auto prefix = wire::header(wire::Result, 12);
    ASSERT_TRUE(wire::transfer(p.fds[0], prefix.data(), prefix.size(), true));
    ASSERT_EQ(::shutdown(p.fds[0], SHUT_WR), 0);
    wire::Type type; quint32 size; QJsonObject object;
    ASSERT_TRUE(wire::readHeader(p.fds[1], type, size)); EXPECT_FALSE(wire::readObject(p.fds[1], size, object));
}
TEST(RestoreProtocolTest, OversizedMetadataRejectedBeforeAllocation) {
    Pair p; auto prefix = wire::header(wire::Begin, wire::metadataLimit + 1);
    ASSERT_TRUE(wire::transfer(p.fds[0], prefix.data(), prefix.size(), true));
    wire::Type type; quint32 size; EXPECT_FALSE(wire::readHeader(p.fds[1], type, size));
}
TEST(RestoreProtocolTest, PasswordLimitExactAndOneOver) {
    Pair p;
    for (quint32 n : {wire::passwordLimit, wire::passwordLimit + 1}) {
        auto prefix = wire::header(wire::Password, n);
        ASSERT_TRUE(wire::transfer(p.fds[0], prefix.data(), prefix.size(), true));
        wire::Type type; quint32 size;
        EXPECT_EQ(wire::readHeader(p.fds[1], type, size), n == wire::passwordLimit);
    }
}
TEST(RestoreProtocolTest, InvalidTypeRejected) {
    Pair p; auto prefix = wire::header(wire::Type(255), 0);
    ASSERT_TRUE(wire::transfer(p.fds[0], prefix.data(), prefix.size(), true));
    wire::Type type; quint32 size; EXPECT_FALSE(wire::readHeader(p.fds[1], type, size));
}
TEST(RestoreProtocolTest, EmptyAndInvalidJsonRejected) {
    Pair p; QJsonObject object;
    EXPECT_FALSE(wire::readObject(p.fds[1], 0, object));
    char byte = '!'; ASSERT_TRUE(wire::transfer(p.fds[0], &byte, 1, true));
    EXPECT_FALSE(wire::readObject(p.fds[1], 1, object));
}
TEST(RestoreProtocolTest, ResultPreservesDurabilityAndRecoveryStates) {
    for (int i = 0; i <= int(ReplacementOutcome::Replaced); ++i) {
        ReplacementResult source; source.outcome = ReplacementOutcome(i);
        source.operationId = "test-operation"; source.recoveryArtifact = "/fictitious/recovery.db";
        source.finalization.state = ReplacementFinalizationState::SafeResolutionUnconfirmed;
        source.diagnostic = "durability diagnostic";
        source.finalization.diagnostic = "recovery diagnostic";
        ReplacementResult result;
        ASSERT_TRUE(wire::decode(wire::encode(source), result)); EXPECT_EQ(result.outcome, source.outcome);
        EXPECT_EQ(result.finalization.state, source.finalization.state);
        EXPECT_EQ(result.diagnostic, source.diagnostic);
        EXPECT_EQ(result.finalization.diagnostic, source.finalization.diagnostic);
        EXPECT_EQ(result.recoveryArtifact, source.recoveryArtifact);
    }
}
TEST(RestoreProtocolTest, ObsoletePrecautionFieldsRejected) {
    ReplacementResult result;
    auto record = wire::encode(result);
    record["precaution"] = 0;
    record["precautionDiagnostic"] = QString{};
    EXPECT_FALSE(wire::decode(record, result));
}
TEST(RestoreProtocolTest, InvalidResultEnumRejected) {
    ReplacementResult result; auto record = wire::encode(result); record["outcome"] = 8;
    EXPECT_FALSE(wire::decode(record, result)); record["outcome"] = 0.5;
    EXPECT_FALSE(wire::decode(record, result));
}
TEST(RestoreProtocolTest, ContradictoryResultCannotClaimCancellationOrSuccess) {
    ReplacementResult r; r.outcome = ReplacementOutcome::Replaced;
    EXPECT_FALSE(wire::consistent(r, int(ReplacementCheckpoint::BeforeWork)));
    EXPECT_FALSE(wire::consistent(r, int(ReplacementCheckpoint::AfterDirectorySync)));
    r.finalization.state = ReplacementFinalizationState::Resolved;
    EXPECT_TRUE(wire::consistent(r, int(ReplacementCheckpoint::AfterDirectorySync)));
    r.sourceAuthenticationFailed = true;
    EXPECT_FALSE(wire::consistent(r, int(ReplacementCheckpoint::AfterDirectorySync)));
    r.sourceAuthenticationFailed = false; r.outcome = ReplacementOutcome::CancelledBeforeEngagement;
    EXPECT_FALSE(wire::consistent(r, int(ReplacementCheckpoint::AfterExchange)));
}
TEST(RestoreProtocolTest, SessionAndOperationAreBothRequired) {
    EXPECT_TRUE(wire::bound({{"operation", "a"}, {"session", "b"}}, "a", "b"));
    EXPECT_FALSE(wire::bound({{"operation", "a"}, {"session", "old"}}, "a", "b"));
    EXPECT_FALSE(wire::bound({{"operation", "other"}, {"session", "b"}}, "a", "b"));
}
TEST(RestoreProtocolTest, TruncatedPasswordUsesSecureBufferAndWipesOnScopeExit) {
    ASSERT_GE(sodium_init(), 0); Pair p;
    char fake[3] = {'x', 'y', 'z'}; ASSERT_TRUE(wire::transfer(p.fds[0], fake, sizeof(fake), true));
    ASSERT_EQ(::shutdown(p.fds[0], SHUT_WR), 0);
    observeSecure = true; secureWiped = true;
    {
        passwall::core::SecureBuffer owned(32);
        EXPECT_FALSE(wire::transfer(p.fds[1], owned.data(), owned.size(), false));
        EXPECT_EQ(secureLive, 1);
    }
    observeSecure = false; EXPECT_EQ(secureLive, 0); EXPECT_TRUE(secureWiped);
}
TEST(RestoreExecutableTrustTest, Accepts0755AndRejects0775)
{
    using namespace passwall::services::restore_executable_trust;
    QTemporaryDir directory; ASSERT_TRUE(directory.isValid());
    const auto path = directory.filePath("fictitious-executable");
    QFile file(path); ASSERT_TRUE(file.open(QIODevice::WriteOnly)); ASSERT_EQ(file.write("x"), 1); file.close();
    ASSERT_EQ(::chmod(QFile::encodeName(path).constData(), 0755), 0);
    EXPECT_EQ(executable(path), Failure::None);
    ASSERT_EQ(::chmod(QFile::encodeName(path).constData(), 0775), 0);
    EXPECT_EQ(executable(path), Failure::WritableByOthers);
}
TEST(RestoreExecutableTrustTest, ProcessIdentityRejectsAnotherInode)
{
    using namespace passwall::services::restore_executable_trust;
    const auto current = QFileInfo(QStringLiteral("/proc/self/exe")).symLinkTarget();
    ASSERT_FALSE(current.isEmpty()); EXPECT_EQ(processExecutable(::getpid(), current), Failure::None);
    QTemporaryDir directory; ASSERT_TRUE(directory.isValid());
    const auto path = directory.filePath("replacement-inode");
    QFile file(path); ASSERT_TRUE(file.open(QIODevice::WriteOnly)); ASSERT_EQ(file.write("x"), 1); file.close();
    ASSERT_EQ(::chmod(QFile::encodeName(path).constData(), 0755), 0);
    EXPECT_EQ(processExecutable(::getpid(), path), Failure::IdentityMismatch);
}
TEST(RestoreJobTest, RejectedStartDestroysOwnedSenderBufferWithoutMutatingAnotherBuffer) {
    ASSERT_GE(sodium_init(), 0);
    passwall::core::SecureBuffer caller(16); caller.data()[0] = 7;
    observeSecure = true; secureWiped = true;
    {
        RestoreJob job("not-an-absolute-worker"); passwall::core::SecureBuffer sender(32);
        sender.data()[0] = 42;
        EXPECT_FALSE(job.start({}, "/fictitious/source.db", std::move(sender)));
        EXPECT_TRUE(sender.empty());
    }
    observeSecure = false; EXPECT_EQ(secureLive, 0); EXPECT_TRUE(secureWiped); EXPECT_TRUE(caller.data()[0] == 7);
}
TEST(RestoreWorkerTest, DirectInvocationRefused) {
    QProcess child; child.start(RESTORE_REAL_WORKER, {});
    ASSERT_TRUE(child.waitForFinished(3000)); EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
    EXPECT_EQ(child.exitCode(), 64); EXPECT_TRUE(child.readAllStandardOutput().isEmpty());
}
TEST(RestoreWorkerTest, ObsoleteProtocolInvocationRefused) {
    for (const auto* protocol : {"--restore-v1", "--restore-v2"}) {
        QProcess child; child.start(RESTORE_REAL_WORKER, {QString::fromLatin1(protocol), "64", "65", "66"});
        ASSERT_TRUE(child.waitForFinished(3000)); EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
        EXPECT_EQ(child.exitCode(), 64); EXPECT_TRUE(child.readAllStandardOutput().isEmpty());
    }
}
TEST(RestoreWorkerTest, RealWorkerRefusesUntrustedExecutableParentBeforeReadingSecret) {
    Pair p;
    const int socket = ::fcntl(p.fds[1], F_DUPFD_CLOEXEC, 64);
    ASSERT_GE(socket, 64);
    QProcess child; child.setChildProcessModifier([=] { if (::fcntl(socket, F_SETFD, 0)) ::_exit(127); });
    child.start(RESTORE_REAL_WORKER, {"--restore-v3", QString::number(socket)});
    ASSERT_TRUE(child.waitForFinished(3000)); EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
    EXPECT_EQ(child.exitCode(), 77); EXPECT_TRUE(child.readAllStandardOutput().isEmpty());
    ::close(socket);
}
// The actual child, not a simulated credential record, must send the hello.
// A bounded wait avoids hanging the test on a broken executable or handshake.
bool receiveTestWorkerHello(Pair& p, QProcess& child) {
    pollfd wait{p.fds[0], POLLIN, 0};
    const auto pid = pid_t(child.processId());
    return ::poll(&wait, 1, 3000) == 1
        && wire::receiveWorkerHello(p.fds[0], pid, ::geteuid()) == wire::HelloReceive::Accepted
        && restore_executable_trust::processExecutable(pid, QString::fromUtf8(RESTORE_TEST_WORKER))
            == restore_executable_trust::Failure::None;
}
bool receiveTestWorkerProtection(Pair& p, QProcess& child) {
    pollfd wait{p.fds[0], POLLIN, 0};
    return ::poll(&wait, 1, 3000) == 1
        && wire::receiveWorkerHello(p.fds[0], pid_t(child.processId()), ::geteuid(), wire::workerProtected)
            == wire::HelloReceive::Accepted
        && wire::enableHelloCredentials(p.fds[0], false);
}
TEST(RestoreWorkerTest, TrustedTestParentCannotSendReservationBeforeMutualAdmission) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const int socket = ::fcntl(p.fds[1], F_DUPFD_CLOEXEC, 64);
    ASSERT_GE(socket, 64);
    QProcess child; child.setChildProcessModifier([=] { if (::fcntl(socket, F_SETFD, 0)) ::_exit(127); });
    child.start(RESTORE_TEST_WORKER, {"--restore-v3", QString::number(socket)});
    const bool started = child.waitForStarted(3000);
    ::close(socket);
    ASSERT_TRUE(started);
    ASSERT_TRUE(receiveTestWorkerHello(p, child));
    char output = 0;
    EXPECT_EQ(::recv(p.fds[0], &output, 1, MSG_DONTWAIT), -1);
    EXPECT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    // An early reservation marker is NOT a valid admission acknowledgement.
    const char marker = wire::reservationMarker;
    ASSERT_EQ(::send(p.fds[0], &marker, 1, MSG_NOSIGNAL), 1);
    ASSERT_TRUE(child.waitForFinished(3000));
    EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
    EXPECT_EQ(child.exitCode(), 77);
    ASSERT_EQ(::shutdown(p.fds[1], SHUT_WR), 0);
    EXPECT_EQ(::recv(p.fds[0], &output, 1, MSG_DONTWAIT), 0);
}
TEST(RestoreWorkerTest, TrustedTestParentWithoutReservationRightsIsRefusedBeforeGrant) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const int socket = ::fcntl(p.fds[1], F_DUPFD_CLOEXEC, 64);
    ASSERT_GE(socket, 64);
    QProcess child; child.setChildProcessModifier([=] { if (::fcntl(socket, F_SETFD, 0)) ::_exit(127); });
    child.start(RESTORE_TEST_WORKER, {"--restore-v3", QString::number(socket)});
    const bool started = child.waitForStarted(3000);
    ::close(socket);
    ASSERT_TRUE(started);
    ASSERT_TRUE(receiveTestWorkerHello(p, child));
    const char admission = wire::parentAdmission;
    ASSERT_EQ(::send(p.fds[0], &admission, 1, MSG_NOSIGNAL), 1);
    ASSERT_TRUE(receiveTestWorkerProtection(p, child));
    char marker = wire::reservationMarker;
    ASSERT_EQ(::send(p.fds[0], &marker, 1, MSG_NOSIGNAL), 1);
    ASSERT_TRUE(child.waitForFinished(3000)); EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
    EXPECT_EQ(child.exitCode(), 65);
    ASSERT_EQ(::shutdown(p.fds[1], SHUT_WR), 0);
    char output = 0;
    EXPECT_EQ(::recv(p.fds[0], &output, 1, MSG_DONTWAIT), 0); // No Probe/Ready/secret request.
}
// Restrict only a disposable child. The production helper has no injection
// interface. The actual kernel must refuse the selected syscall.
void expectProcessProtectionRefusal(bool denyCoreLimit) {
    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0) {
        sock_filter program[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                static_cast<unsigned>(denyCoreLimit ? SYS_prlimit64 : SYS_prctl), 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#ifdef SYS_setrlimit
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                static_cast<unsigned>(denyCoreLimit ? SYS_setrlimit : SYS_prctl), 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        sock_fprog filter{static_cast<unsigned short>(sizeof(program) / sizeof(program[0])), program};
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0
            || ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) != 0) ::_exit(77);
        ::_exit(passwall::platform::protectProcessMemory() ? 1 : 0);
    }
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    ASSERT_EQ(waited, child); ASSERT_TRUE(WIFEXITED(status));
    if (WEXITSTATUS(status) == 77) GTEST_SKIP() << "Kernel did not allow the isolated seccomp fault injection";
    EXPECT_EQ(WEXITSTATUS(status), 0);
}
TEST(RestoreWorkerTest, ProcessProtectionFailsClosedOnKernelDumpabilityRefusal) {
    expectProcessProtectionRefusal(false);
}
TEST(RestoreWorkerTest, ProcessProtectionFailsClosedOnKernelCoreLimitRefusal) {
    expectProcessProtectionRefusal(true);
}
TEST(RestoreProtocolTest, ProtectionConfirmationRequiresCorrectMarkerAndCredentials) {
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const char hello = wire::workerHello, protectedMarker = wire::workerProtected;
    ASSERT_EQ(::send(p.fds[1], &hello, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::geteuid(), protectedMarker), wire::HelloReceive::Rejected);
    ASSERT_EQ(::send(p.fds[1], &protectedMarker, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid() == 1 ? 2 : 1, ::geteuid(), protectedMarker), wire::HelloReceive::Rejected);
    ASSERT_EQ(::send(p.fds[1], &protectedMarker, 1, MSG_NOSIGNAL), 1);
    EXPECT_EQ(wire::receiveWorkerHello(p.fds[0], ::getpid(), ::geteuid(), protectedMarker), wire::HelloReceive::Accepted);
}
TEST(RestoreWorkerTest, ProtectedWorkerDeniesInspectionAfterIdentityAdmission) {
    if (::geteuid() == 0) GTEST_SKIP() << "Requires an ordinary unprivileged user";
    Pair p;
    ASSERT_TRUE(wire::enableHelloCredentials(p.fds[0], true));
    const int socket = ::fcntl(p.fds[1], F_DUPFD_CLOEXEC, 64);
    ASSERT_GE(socket, 64);
    QProcess child; child.setChildProcessModifier([=] { if (::fcntl(socket, F_SETFD, 0)) ::_exit(127); });
    child.start(RESTORE_TEST_WORKER, {"--restore-v3", QString::number(socket)});
    const bool started = child.waitForStarted(3000);
    ::close(socket);
    ASSERT_TRUE(started);
    ASSERT_TRUE(receiveTestWorkerHello(p, child));
    const auto pid = pid_t(child.processId());
    const auto memory = QByteArray("/proc/") + QByteArray::number(pid) + "/mem";
    // Opening only, no reading. The environment may independently forbid
    // inspection before admission (e.g. Yama); the final denial still matters.
    const int before = ::open(memory.constData(), O_RDONLY | O_CLOEXEC);
    if (before >= 0) ::close(before);
    const char admission = wire::parentAdmission;
    ASSERT_EQ(::send(p.fds[0], &admission, 1, MSG_NOSIGNAL), 1);
    ASSERT_TRUE(receiveTestWorkerProtection(p, child));
    struct rlimit limits{};
    ASSERT_EQ(::prlimit(pid, RLIMIT_CORE, nullptr, &limits), 0);
    EXPECT_EQ(limits.rlim_cur, 0u); EXPECT_EQ(limits.rlim_max, 0u);
    const int after = ::open(memory.constData(), O_RDONLY | O_CLOEXEC);
    const int failure = errno;
    if (after >= 0) ::close(after);
    EXPECT_EQ(after, -1);
    EXPECT_TRUE(failure == EACCES || failure == EPERM);
    EXPECT_EQ(child.state(), QProcess::Running);
    EXPECT_EQ(restore_executable_trust::processExecutable(pid, QString::fromUtf8(RESTORE_TEST_WORKER)),
        restore_executable_trust::Failure::ProcessUnavailable);
    ASSERT_EQ(::shutdown(p.fds[0], SHUT_WR), 0);
    ASSERT_TRUE(child.waitForFinished(3000));
    EXPECT_EQ(child.exitStatus(), QProcess::NormalExit); EXPECT_EQ(child.exitCode(), 65);
}
TEST(RestoreJobTest, ProtectionRefusalPreventsAdmissionAndNoLateRestart) {
    const auto original = qgetenv("PW_RESTORE_TEST_PROTECTION_REFUSAL");
    const bool existed = qEnvironmentVariableIsSet("PW_RESTORE_TEST_PROTECTION_REFUSAL");
    const auto reset = qScopeGuard([&] {
        if (existed) qputenv("PW_RESTORE_TEST_PROTECTION_REFUSAL", original);
        else qunsetenv("PW_RESTORE_TEST_PROTECTION_REFUSAL");
    });
    ASSERT_TRUE(qputenv("PW_RESTORE_TEST_PROTECTION_REFUSAL", "1"));
    RestoreJob job(QString::fromUtf8(RESTORE_TEST_WORKER));
    int accepted = 0;
    QObject::connect(&job, &RestoreJob::admissionFinished, &job, [&](bool ok) { if (ok) ++accepted; });
    EXPECT_FALSE(job.preinitialize()); EXPECT_FALSE(job.isPrepared()); EXPECT_FALSE(job.isActive());
    EXPECT_FALSE(job.startError().isEmpty()); EXPECT_FALSE(job.preinitialize()); EXPECT_EQ(accepted, 0);
}
TEST(RestoreJobTest, MissingAuthorityCannotStartAWorker) {
    ASSERT_GE(sodium_init(), 0);
    RestoreJob job(QString::fromUtf8(RESTORE_TEST_WORKER));
    passwall::core::SecureBuffer password(16);
    EXPECT_FALSE(job.start({}, "/fictitious/source.db", std::move(password)));
    EXPECT_FALSE(job.isActive()); EXPECT_FALSE(job.startError().isEmpty());
}
TEST(RestoreJobTest, RelativeWorkerPathRejected) {
    ASSERT_GE(sodium_init(), 0); RestoreJob job("relative-worker");
    passwall::core::SecureBuffer password(16);
    EXPECT_FALSE(job.start({}, "/fictitious/source.db", std::move(password))); EXPECT_FALSE(job.isActive());
}
TEST(RestoreJobTest, ConstructorRefusalWipesSenderAndDoesNotLeakPrivateDescriptors) {
    ASSERT_GE(sodium_init(), 0);
    { RestoreJob warm(QString::fromUtf8(RESTORE_TEST_WORKER));
      passwall::core::SecureBuffer data(1); EXPECT_FALSE(warm.start({}, "/fictitious/source.db", std::move(data))); }
    const auto before = QDir("/proc/self/fd").entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size();
    observeSecure = true; secureWiped = true;
    for (int i = 0; i < 16; ++i) {
        RestoreJob job(QString::fromUtf8(RESTORE_TEST_WORKER)); passwall::core::SecureBuffer sender(32);
        sender.data()[0] = 42;
        EXPECT_FALSE(job.start({}, "/fictitious/source.db", std::move(sender))); EXPECT_FALSE(job.isActive());
    }
    observeSecure = false; EXPECT_EQ(secureLive, 0); EXPECT_TRUE(secureWiped);
    EXPECT_EQ(QDir("/proc/self/fd").entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size(), before);
}
// Keep the event loop alive only for a bounded period; no production sleeps.
bool waitForIdleTermination(const bool& terminated) {
    QElapsedTimer timer; timer.start();
    while (!terminated && timer.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    return terminated;
}
TEST(RestoreJobTest, PreinitializedWorkerHasNoSecretOrActiveOperationAndCancelsOnce) {
    ASSERT_GE(sodium_init(), 0);
    RestoreJob job(QString::fromUtf8(RESTORE_TEST_WORKER));
    bool terminated = false; int admissions = 0, results = 0, cleanups = 0;
    QObject::connect(&job, &RestoreJob::admissionFinished, &job, [&](bool accepted) { EXPECT_TRUE(accepted); ++admissions; });
    QObject::connect(&job, &RestoreJob::finished, &job, [&](auto) { ++results; });
    QObject::connect(&job, &RestoreJob::secretsCleared, &job, [&](auto) { ++cleanups; });
    QObject::connect(&job, &RestoreJob::processTerminated, &job, [&] { terminated = true; });
    observeSecure = true;
    const bool ready = job.preinitialize();
    observeSecure = false;
    ASSERT_TRUE(ready) << job.startError().toStdString();
    EXPECT_EQ(secureLive, 0); EXPECT_TRUE(job.isPrepared()); EXPECT_FALSE(job.isActive());
    EXPECT_FALSE(job.preinitialize()); EXPECT_EQ(admissions, 1);
    job.cancel(); EXPECT_FALSE(job.isPrepared());
    ASSERT_TRUE(waitForIdleTermination(terminated));
    EXPECT_EQ(results, 0); EXPECT_EQ(cleanups, 0); EXPECT_FALSE(job.isActive());
    EXPECT_FALSE(job.preinitialize());
}
TEST(RestoreJobTest, PreinitializedWorkerRefusesMissingAuthorityAndNeverRestarts) {
    ASSERT_GE(sodium_init(), 0);
    RestoreJob job(QString::fromUtf8(RESTORE_TEST_WORKER));
    bool terminated = false;
    QObject::connect(&job, &RestoreJob::processTerminated, &job, [&] { terminated = true; });
    ASSERT_TRUE(job.preinitialize()) << job.startError().toStdString();
    observeSecure = true; secureWiped = true;
    passwall::core::SecureBuffer password(32); password.data()[0] = 42;
    EXPECT_FALSE(job.start({}, "/fictitious/source.db", std::move(password)));
    observeSecure = false;
    EXPECT_EQ(secureLive, 0); EXPECT_TRUE(secureWiped);
    ASSERT_TRUE(waitForIdleTermination(terminated));
    EXPECT_FALSE(job.isPrepared()); EXPECT_FALSE(job.isActive()); EXPECT_FALSE(job.preinitialize());
    EXPECT_FALSE(job.start({}, "/fictitious/source.db", passwall::core::SecureBuffer(1)));
}
TEST(RestoreJobTest, FailedPreinitializationCannotFallBackToOnDemandLaunch) {
    ASSERT_GE(sodium_init(), 0);
    // Production executable refuses this test parent.
    RestoreJob job(QString::fromUtf8(RESTORE_REAL_WORKER));
    int results = 0;
    QObject::connect(&job, &RestoreJob::finished, &job, [&](auto) { ++results; });
    EXPECT_FALSE(job.preinitialize()); EXPECT_FALSE(job.isPrepared()); EXPECT_FALSE(job.isActive());
    EXPECT_FALSE(job.start({}, "/fictitious/source.db", passwall::core::SecureBuffer(1)));
    EXPECT_FALSE(job.preinitialize()); EXPECT_EQ(results, 0);
}
TEST(RestoreExecutableTrustTest, AdmittedIdentityRejectsReplacementOfInstalledWorker) {
    using namespace passwall::services::restore_executable_trust;
    QTemporaryDir directory; ASSERT_TRUE(directory.isValid());
    const auto path = directory.filePath("worker");
    ASSERT_TRUE(QFile::copy(QString::fromUtf8(RESTORE_TEST_WORKER), path));
    ASSERT_EQ(::chmod(QFile::encodeName(path).constData(), 0755), 0);
    RestoreJob job(path); bool terminated = false;
    QObject::connect(&job, &RestoreJob::processTerminated, &job, [&] { terminated = true; });
    ASSERT_TRUE(job.preinitialize()) << job.startError().toStdString();
    ASSERT_TRUE(job.isPrepared());
    ASSERT_TRUE(QFile::rename(path, directory.filePath("previous-worker")));
    ASSERT_TRUE(QFile::copy(QString::fromUtf8(RESTORE_TEST_WORKER), path));
    ASSERT_EQ(::chmod(QFile::encodeName(path).constData(), 0755), 0);
    EXPECT_FALSE(job.isPrepared());
    job.cancel(); ASSERT_TRUE(waitForIdleTermination(terminated));
}
TEST(RestoreWorkerTest, ParentExitCannotLeaveAnExecutingGrantOrAutomaticallyRepeatExchange) {
    QTemporaryDir root; ASSERT_TRUE(root.isValid());
    QProcess child;
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert("PW_RESTORE_PARENT_ROOT", root.path());
    child.setProcessEnvironment(environment);
    child.start(RESTORE_GUI_TEST_PROGRAM, {"--gtest_filter=MainWindowEditorLockTest.RestoreParentExitProbe"});
    ASSERT_TRUE(child.waitForFinished(20000)); EXPECT_EQ(child.exitStatus(), QProcess::NormalExit);
    ASSERT_EQ(child.exitCode(), 88);
    QFile metadata(root.filePath("probe.json")); ASSERT_TRUE(metadata.open(QIODevice::ReadOnly));
    const auto object = QJsonDocument::fromJson(metadata.readAll()).object(); ASSERT_EQ(object.size(), 9);
    passwall::storage::VaultOperationGuard access; std::string failure;
    QElapsedTimer elapsed; elapsed.start(); bool acquired = false;
    while (!(acquired = access.tryAccess(object["principal"].toString().toStdString(), failure)) && elapsed.elapsed() < 10000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    ASSERT_TRUE(acquired); access.reset();
    // At Armed the dead parent has not issued the next permit. The worker
    // must release both inodes without exchanging or discarding either file.
    elapsed.restart(); acquired = false;
    while (!(acquired = access.tryAccess(object["artifact"].toString().toStdString(), failure)) && elapsed.elapsed() < 10000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    ASSERT_TRUE(acquired); access.reset();
    for (const auto* key : {"config", "principal", "source", "artifact"}) {
        QFile file(object[key].toString()); ASSERT_TRUE(file.open(QIODevice::ReadOnly));
        EXPECT_EQ(QString::fromLatin1(QCryptographicHash::hash(file.readAll(), QCryptographicHash::Sha256).toHex()),
            object[QString::fromLatin1(key) + "Hash"].toString());
    }
    struct stat current {};
    ASSERT_EQ(::lstat(QFile::encodeName(object["principal"].toString()), &current), 0);
    EXPECT_EQ(QString::number(qulonglong(current.st_ino)), object["inode"].toString());
}
}
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv); ::testing::InitGoogleTest(&argc, argv); return RUN_ALL_TESTS();
}
