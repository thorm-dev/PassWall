#pragma once

// Private LOCAL protocol. JSON is metadata only. Password frames are read/written
// directly from owned SecureBuffer, never from a Qt/process/JSON owning buffer.
#include "services/vault_replacement_service.hpp"
#include <QJsonDocument>
#include <QJsonObject>
#include <QtEndian>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace passwall::services::restore_protocol {
enum Type : unsigned char { Begin = 1, Probe, Permit, Ready, Password, Received,
    Cleaned, Phase, Result, CancelReceived };
inline constexpr int version = 8; // Mutual admission and confirmed worker protection before reservations.
inline constexpr quint32 metadataLimit = 32768, passwordLimit = 1048576;
inline constexpr int admissionMs = 10000; // Startup only; no deadline on healthy restoration.
inline constexpr int cooperativeMs = 1000, terminateMs = 1000, unknownMs = 1000;
inline std::array<char, 5> header(Type type, quint32 size) {
    std::array<char, 5> result{};
    qToLittleEndian(size, result.data()); result[4] = char(type); return result;
}
inline bool transfer(int fd, void* data, std::size_t size, bool writing,
                     bool (*stopped)() noexcept = nullptr) noexcept {
    auto* bytes = static_cast<char*>(data);
    while (size) {
        if (stopped && stopped()) return false;
        const auto count = writing ? ::send(fd, bytes, size, MSG_NOSIGNAL | MSG_DONTWAIT)
            : ::recv(fd, bytes, size, MSG_DONTWAIT);
        if (count > 0) { bytes += count; size -= count; continue; }
        if (count == 0) return false;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
        pollfd wait{fd, short(writing ? POLLOUT : POLLIN), 0};
        int ready;
        do { ready = ::poll(&wait, 1, -1); } while (ready < 0 && errno == EINTR && !(stopped && stopped()));
        if (ready <= 0 || (wait.revents & (POLLERR | POLLNVAL))) return false;
        // POLLHUP can accompany the last readable bytes. recv decides EOF.
    }
    return true;
}
// SO_PEERCRED on a pre-exec socketpair describes its creator, not the
// subsequently executed child. Require kernel-supplied credentials on the
// child's first byte, then verify its executable before acknowledging it.
inline constexpr char workerHello = '8', parentAdmission = 'A', workerProtected = 'P';
enum class HelloReceive { Accepted, Retry, Closed, Rejected };
inline bool enableHelloCredentials(int fd, bool enabled) noexcept {
    const int value = enabled ? 1 : 0;
    return ::setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &value, sizeof(value)) == 0;
}
inline HelloReceive receiveWorkerHello(int fd, pid_t pid, uid_t uid, char expected = workerHello) noexcept {
    char marker = 0;
    iovec data{&marker, 1};
    // Reject all ancillary data other than exactly one credential record.
    // If unexpected rights were installed, close them even on truncation.
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(2 * sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &data; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    const auto n = ::recvmsg(fd, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return HelloReceive::Retry;
    if (n == 0) return HelloReceive::Closed;
    if (n < 0) return HelloReceive::Rejected;
    bool valid = n == 1 && marker == expected && pid > 0
        && !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
    int credentials = 0;
    for (auto* c = CMSG_FIRSTHDR(&message); c; c = CMSG_NXTHDR(&message, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS
            && c->cmsg_len == CMSG_LEN(sizeof(ucred))) {
            ucred sender{};
            std::memcpy(&sender, CMSG_DATA(c), sizeof(sender));
            ++credentials;
            if (sender.pid != pid || sender.uid != uid) valid = false;
        } else {
            valid = false;
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len >= CMSG_LEN(0)) {
                const auto bytes = c->cmsg_len - CMSG_LEN(0);
                for (std::size_t offset = 0; offset + sizeof(int) <= bytes; offset += sizeof(int)) {
                    int received = -1;
                    std::memcpy(&received, CMSG_DATA(c) + offset, sizeof(received));
                    if (received >= 0) ::close(received);
                }
            }
        }
    }
    return valid && credentials == 1 ? HelloReceive::Accepted : HelloReceive::Rejected;
}
// Worker-side: the parent was already verified by SO_PEERCRED + /proc/exe.
// Do not accept reservations until it has checked this worker's identity.
inline bool exchangeWorkerHello(int fd, bool (*stop)() noexcept = nullptr) noexcept {
    char marker = workerHello;
    if (!transfer(fd, &marker, 1, true, stop)) return false;
    marker = 0;
    return transfer(fd, &marker, 1, false, stop) && marker == parentAdmission && !(stop && stop());
}
// Exactly one marker byte carries exactly two reservation descriptors. Keeping
// this separate from Begin preserves the metadata framing and partial-write
// handling. No descriptors are inherited across exec except the private socket.
enum class ReservationSend { Sent, Retry, Failed };
inline constexpr char reservationMarker = 'R';
inline ReservationSend sendReservations(int fd, const std::array<int, 2>& locks) noexcept {
    if (locks[0] < 64 || locks[1] < 64 || locks[0] == locks[1]) return ReservationSend::Failed;
    char marker = reservationMarker;
    iovec data{&marker, 1};
    alignas(cmsghdr) char control[CMSG_SPACE(2 * sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &data; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    auto* c = CMSG_FIRSTHDR(&message);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(2 * sizeof(int));
    std::memcpy(CMSG_DATA(c), locks.data(), 2 * sizeof(int));
    const auto n = ::sendmsg(fd, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n == 1) return ReservationSend::Sent;
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return ReservationSend::Retry;
    return ReservationSend::Failed;
}
// Returns two owned, distinct CLOEXEC descriptors >= 64, or no descriptors.
// A truncated ancillary record can still install some FDs: close them too.
inline bool receiveReservations(int fd, std::array<int, 2>& locks,
                                bool (*stop)() noexcept = nullptr) noexcept {
    locks = {-1, -1};
    for (;;) {
        if (stop && stop()) return false;
        char marker = 0;
        iovec data{&marker, 1};
        alignas(cmsghdr) char control[CMSG_SPACE(2 * sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &data; message.msg_iovlen = 1;
        message.msg_control = control; message.msg_controllen = sizeof(control);
        const auto n = ::recvmsg(fd, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            pollfd wait{fd, POLLIN, 0};
            const int ready = ::poll(&wait, 1, -1);
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0 || (wait.revents & (POLLERR | POLLNVAL))) return false;
            continue;
        }
        if (n <= 0) return false;
        bool valid = n == 1 && marker == reservationMarker && !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
        std::size_t count = 0;
        for (auto* c = CMSG_FIRSTHDR(&message); c; c = CMSG_NXTHDR(&message, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) {
                valid = false; continue;
            }
            const auto bytes = c->cmsg_len - CMSG_LEN(0);
            if (bytes != 2 * sizeof(int) || count != 0) valid = false;
            for (std::size_t offset = 0; offset + sizeof(int) <= bytes; offset += sizeof(int)) {
                int received = -1;
                std::memcpy(&received, CMSG_DATA(c) + offset, sizeof(received));
                if (count < locks.size()) locks[count] = received;
                else ::close(received);
                ++count;
            }
        }
        valid = valid && count == locks.size() && locks[0] >= 0 && locks[1] >= 0 && locks[0] != locks[1]
            && !(stop && stop());
        if (valid) for (auto& lock : locks) {
            if (lock < 64) {
                const int high = ::fcntl(lock, F_DUPFD_CLOEXEC, 64);
                ::close(lock); lock = high;
            }
            if (lock < 64 || ::fcntl(lock, F_GETFD) != FD_CLOEXEC) { valid = false; break; }
        }
        if (valid) return true;
        for (auto& lock : locks) { if (lock >= 0) ::close(lock); lock = -1; }
        return false;
    }
}
inline bool send(int fd, Type type, const QJsonObject& object = {}) {
    auto bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    if (bytes.size() > metadataLimit) return false;
    auto prefix = header(type, bytes.size());
    return transfer(fd, prefix.data(), prefix.size(), true)
        && transfer(fd, bytes.data(), bytes.size(), true);
}
inline bool readHeader(int fd, Type& type, quint32& size, bool (*stop)() noexcept = nullptr) {
    std::array<char, 5> prefix{};
    if (!transfer(fd, prefix.data(), prefix.size(), false, stop)) return false;
    size = qFromLittleEndian<quint32>(prefix.data());
    type = Type(static_cast<unsigned char>(prefix[4]));
    return type >= Begin && type <= CancelReceived
        && size <= (type == Password ? passwordLimit : metadataLimit);
}
inline bool readObject(int fd, quint32 size, QJsonObject& object, bool (*stop)() noexcept = nullptr) {
    if (size > metadataLimit) return false;
    QByteArray bytes(size, Qt::Uninitialized);
    if (!transfer(fd, bytes.data(), size, false, stop)) return false;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(bytes, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject()) return false;
    object = document.object(); return true;
}
inline bool bound(const QJsonObject& object, const QString& operation, const QString& session) {
    return object["operation"].isString() && object["operation"].toString() == operation
        && object["session"].isString() && object["session"].toString() == session;
}
inline QJsonObject encode(const ReplacementResult& r) {
    return {{"outcome", int(r.outcome)}, {"finalization", int(r.finalization.state)},
        {"operation", r.operationId}, {"artifact", r.recoveryArtifact},
        {"diagnostic", r.diagnostic.left(4096)}, {"finalDiagnostic", r.finalization.diagnostic.left(4096)},
        {"authenticationFailed", r.sourceAuthenticationFailed}};
}
inline bool decode(const QJsonObject& o, ReplacementResult& r) {
    const auto number = [&](const char* key, int limit) {
        return o[key].isDouble() && o[key].toInt(-1) >= 0 && o[key].toInt(-1) <= limit
            && o[key].toDouble() == o[key].toInt(-1);
    };
    if (o.size() != 7 || !o["authenticationFailed"].isBool() || !number("outcome", int(ReplacementOutcome::Replaced))
        || !number("finalization", int(ReplacementFinalizationState::RecoveryRequired))) return false;
    for (const auto* key : {"operation", "artifact", "diagnostic", "finalDiagnostic"})
        if (!o[key].isString() || o[key].toString().size() > 4096) return false;
    r.outcome = ReplacementOutcome(o["outcome"].toInt());
    r.sourceAuthenticationFailed = o["authenticationFailed"].toBool();
    r.finalization.state = ReplacementFinalizationState(o["finalization"].toInt());
    r.operationId = o["operation"].toString(); r.recoveryArtifact = o["artifact"].toString();
    r.diagnostic = o["diagnostic"].toString(); r.finalization.diagnostic = o["finalDiagnostic"].toString();
    return true;
}
inline bool consistent(const ReplacementResult& r, int phase) {
    if (r.sourceAuthenticationFailed && r.outcome != ReplacementOutcome::NotReplaced) return false;
    switch (r.outcome) {
    case ReplacementOutcome::NotReplaced:
    case ReplacementOutcome::CancelledBeforeEngagement:
        return phase < int(ReplacementCheckpoint::Armed);
    case ReplacementOutcome::EngagedRecoveryRequired:
        return phase >= int(ReplacementCheckpoint::BeforeArm) && phase < int(ReplacementCheckpoint::AfterExchange);
    case ReplacementOutcome::ReplacedDurabilityUnconfirmed:
        return phase >= int(ReplacementCheckpoint::AfterExchange);
    case ReplacementOutcome::ReplacedFinalizationPending:
        return phase == int(ReplacementCheckpoint::AfterDirectorySync);
    case ReplacementOutcome::Replaced:
        return phase == int(ReplacementCheckpoint::AfterDirectorySync)
            && r.finalization.state == ReplacementFinalizationState::Resolved;
    }
    return false;
}
} // namespace passwall::services::restore_protocol
