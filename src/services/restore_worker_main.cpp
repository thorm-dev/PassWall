#include "services/restore_protocol.hpp"
#include "platform/linux_process_memory.hpp"
#include "services/restore_job.hpp"
#include "services/restore_delegation.hpp"
#include "services/restore_executable_trust.hpp"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QUuid>
#include <QFileInfo>
#include <QSettings>
#include <csignal>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sodium.h>
#include <climits>
#include <stdexcept>

namespace {
volatile std::sig_atomic_t interrupted = 0;
pid_t parentPid = 0;
void interrupt(int) { interrupted = 1; }
bool stopped() noexcept { return interrupted || ::getppid() != parentPid; }
bool canonicalUuid(const QString& value) {
    const QUuid uuid(value);
    return !uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == value;
}
}

namespace passwall::services {
namespace wire = restore_protocol;
// Friend of the narrow bridge only, never of the authority/6A issuer.
class RestoreWorker final {
public:
    int run(int fd, std::array<int, 2> locks) {
        fd_ = fd;
        try {
            wire::Type type; quint32 size; QJsonObject begin;
            if (!wire::readHeader(fd_, type, size, stopped) || type != wire::Begin
                || !wire::readObject(fd_, size, begin, stopped) || begin.size() != 6 || begin["v"] != QJsonValue(wire::version)
                || !begin["source"].isString()
                || !begin["size"].isDouble()) return 65;
            operation_ = begin["operation"].toString(); session_ = begin["session"].toString();
            const auto grant = begin["grant"].toObject();
            const int passwordSize = begin["size"].toInt(-1);
            const bool unreadable = grant["kind"] == QJsonValue(QStringLiteral("unreadable-principal"))
                || grant["kind"] == QJsonValue(QStringLiteral("unreadable-principal-v2"));
            if (!canonicalUuid(operation_) || !canonicalUuid(session_) || grant.size() != (unreadable ? 8 : 9)
                || grant["operation"] != QJsonValue(operation_) || passwordSize <= 0
                || quint32(passwordSize) > wire::passwordLimit || begin["size"].toDouble() != passwordSize) return 65;
            for (auto it = grant.begin(); it != grant.end(); ++it)
                if (!it.value().isString()) return 65;
            result_.operationId = operation_;
            RestoreOutcome kind = RestoreOutcome::Refused;
            const bool readable = grant["kind"] == QJsonValue(QStringLiteral("readable-principal"))
                || grant["kind"] == QJsonValue(QStringLiteral("readable-principal-v2"));
            // No executable accepts a persistent restoration grant.
            if (!unreadable && !readable) {
                // No registry lookup, inherited lock adoption or password request.
                // Do not modify any pre-existing intent or recovery file.
                result_.diagnostic = QStringLiteral("Délégation historique interdite ; autorisation transitoire requise.");
            } else {
                // Retain the V5 configuration-path binding.
                QDir configRoot(QFileInfo(grant["config"].toString()).absolutePath());
                if (!configRoot.cdUp()) return 65;
                for (auto format : {QSettings::NativeFormat, QSettings::IniFormat})
                    for (auto scope : {QSettings::UserScope, QSettings::SystemScope})
                        QSettings::setPath(format, scope, configRoot.absolutePath());
                if (QSettings("PassWall", "PassWall").fileName() != grant["config"].toString()) return 65;
                // Parent executable/socket origin was established BEFORE this API.
                auto authority = RestoreWorkerAdmission::receive(grant, locks,
                    [this] { return live(); }, result_.diagnostic);
                retained_ = RestoreWorkerAdmission::retain(authority); // Holds all inode locks until _exit.
                if (retained_) kind = execute(authority, begin, passwordSize);
            }
            // execute has returned: every password/DEK/credential RAII scope
            // has ended, including malformed input, exceptions and cancellation.
            clean();
            auto output = bound(); output["kind"] = int(kind); output["result"] = wire::encode(result_);
            const bool sent = wire::send(fd_, wire::Result, output);
            // Do not destruct retained_ before process termination. This is an
            // intentional descriptor lifetime, NOT a shortcut for secret RAII.
            ::_exit(sent ? 0 : 74);
        } catch (...) {
            try { clean(); } catch (...) {}
            ::_exit(70); // Keep retained inode guards until actual OS exit too.
        }
    }
private:
    QJsonObject bound() const { return {{"operation", operation_}, {"session", session_}}; }
    bool live() noexcept {
        try {
            if (cancelled_ || stopped() || sequence_ == INT_MAX) return cancelReceived();
            auto request = bound(); request["n"] = ++sequence_;
            if (!wire::send(fd_, wire::Probe, request)) return cancelReceived();
            wire::Type type; quint32 size; QJsonObject permit;
            if (!wire::readHeader(fd_, type, size, stopped) || type != wire::Permit
                || !wire::readObject(fd_, size, permit, stopped) || permit.size() != 3
                || !wire::bound(permit, operation_, session_) || permit["n"] != QJsonValue(sequence_)
                || stopped()) return cancelReceived();
            return true;
        } catch (...) { return cancelReceived(); }
    }
    bool cancelReceived() noexcept {
        if (!cancelled_) {
            cancelled_ = true;
            try { wire::send(fd_, wire::CancelReceived, bound()); } catch (...) {}
        }
        return false;
    }
    void clean() {
        if (cleaned_) return;
        if (!wire::send(fd_, wire::Cleaned, bound())) throw std::runtime_error("Cleanup transport failed");
        cleaned_ = true;
    }
    static bool checkpoint(void* pointer, ReplacementCheckpoint point) noexcept {
        auto& worker = *static_cast<RestoreWorker*>(pointer);
        try {
            if (point == ReplacementCheckpoint::SourceAuthenticated) worker.clean();
            auto message = worker.bound(); message["phase"] = int(point);
            if (!wire::send(worker.fd_, wire::Phase, message)) return true;
            // Admission boundary: after this permit a syscall already admitted
            // cannot be recalled by an in-flight parent cancellation.
            return !worker.live();
        } catch (...) { return true; }
    }
    RestoreOutcome execute(VaultReplacementAuthorization& authority, const QJsonObject& begin, int size) {
        core::SecureBuffer password(0);
        try {
            // Refuse before asking the parent to transmit the master password.
            try {
                password = core::SecureBuffer(size);
            } catch (const core::MemoryProtectionError&) {
                result_.diagnostic = QStringLiteral("Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable.");
                return RestoreOutcome::Refused;
            } catch (const std::bad_alloc&) {
                result_.diagnostic = QStringLiteral("Impossible d'allouer la mémoire sécurisée.");
                return RestoreOutcome::Refused;
            }
            if (!wire::send(fd_, wire::Ready, bound())) return RestoreOutcome::TransportFailed;
            wire::Type type; quint32 length;
            if (!wire::readHeader(fd_, type, length, stopped) || type != wire::Password || length != quint32(size)) {
                cancelReceived(); return RestoreOutcome::TransportFailed;
            }
            if (!wire::transfer(fd_, password.data(), password.size(), false, stopped)) {
                cancelReceived(); return RestoreOutcome::TransportFailed;
            }
            if (!wire::send(fd_, wire::Received, bound())) return RestoreOutcome::TransportFailed;
            const bool replaced = authority.replacePrincipal(begin["grant"].toObject()["principal"].toString(), begin["source"].toString(),
                std::move(password), result_, {checkpoint, this});
            Q_UNUSED(replaced); // Structured outcome, not this bool, crosses IPC.
            if (cancelled_ && result_.outcome == ReplacementOutcome::NotReplaced) {
                result_.outcome = ReplacementOutcome::CancelledBeforeEngagement;
                result_.sourceAuthenticationFailed = false;
            }
            if (result_.sourceAuthenticationFailed) return RestoreOutcome::SourceAuthenticationFailed;
            return RestoreOutcome::EngineResult;
        } catch (...) {
            result_.diagnostic = QStringLiteral("Phase sensible interrompue ; aucun résultat complet confirmé.");
            return RestoreOutcome::Unknown;
        }
    }
    int fd_ = -1, sequence_ = 0;
    QString operation_, session_;
    bool cancelled_ = false, cleaned_ = false;
    ReplacementResult result_;
    std::shared_ptr<void> retained_; // No access to private State or issuer methods.
};
} // namespace passwall::services

int main(int argc, char** argv) {
    if (!passwall::platform::disableCoreDumps()) return 77;
    parentPid = ::getppid();
    ::signal(SIGPIPE, SIG_IGN);
    struct sigaction action{}; action.sa_handler = interrupt; sigemptyset(&action.sa_mask);
    if (::sigaction(SIGTERM, &action, nullptr) != 0
        || ::prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || stopped()) return 70;
    QCoreApplication app(argc, argv);
    if (argc != 3 || QByteArray(argv[1]) != "--restore-v3") return 64;
    bool ok = false; const QByteArray value(argv[2]);
    const int fd = value.toInt(&ok);
    if (!ok || fd < 64 || QByteArray::number(fd) != value
        || ::fcntl(fd, F_GETFD) < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) return 64;
    ucred peer{}; socklen_t length = sizeof(peer);
    int type = 0; socklen_t typeLength = sizeof(type);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0
        || length != sizeof(peer) || peer.pid != parentPid || peer.uid != ::geteuid()
        || ::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) != 0
        || type != SOCK_STREAM) return 77;
    using passwall::services::restore_executable_trust::Failure;
    using passwall::services::restore_executable_trust::processExecutable;
    bool trusted = processExecutable(parentPid,
        QCoreApplication::applicationDirPath() + "/passwall_app") == Failure::None;
#ifdef PASSWALL_RESTORE_WORKER_TESTING
    // Separate executable only. No alternate parents in the production worker.
    trusted = processExecutable(parentPid, QString::fromUtf8(RESTORE_TEST_PARENT)) == Failure::None
        || processExecutable(parentPid, QString::fromUtf8(RESTORE_GUI_PARENT)) == Failure::None
        || processExecutable(parentPid, QString::fromUtf8(RESTORE_V2_GUI_PARENT)) == Failure::None
        || processExecutable(parentPid, QString::fromUtf8(RESTORE_ENGINE_PARENT)) == Failure::None;
#endif
    if (!trusted || stopped() || sodium_init() < 0) return 77;
#ifdef PASSWALL_RESTORE_WORKER_TESTING
    if (qEnvironmentVariableIsSet("PW_RESTORE_TEST_ADMISSION_REFUSAL")) return 77;
#endif
    if (!passwall::services::restore_protocol::exchangeWorkerHello(fd, stopped)) return 77;
    // Only now has the parent inspected /proc/<worker>/exe. No grant or
    // password has crossed the socket. Confirm protection before admission.
#ifdef PASSWALL_RESTORE_WORKER_TESTING
    if (qEnvironmentVariableIsSet("PW_RESTORE_TEST_PROTECTION_REFUSAL")) return 77;
#endif
    if (!passwall::platform::protectProcessMemory() || stopped()) return 77;
#ifdef PASSWALL_RESTORE_WORKER_TESTING
    // Actual kernel refusal, confined to the separate test executable.
    if (qEnvironmentVariableIsSet("PW_RESTORE_TEST_MEMLOCK_REFUSAL")) {
        rlimit limit{};
        if (::getrlimit(RLIMIT_MEMLOCK, &limit) != 0) return 77;
        limit.rlim_cur = 0;
        if (::setrlimit(RLIMIT_MEMLOCK, &limit) != 0) return 77;
    }
#endif
    char protectedMarker = passwall::services::restore_protocol::workerProtected;
    if (!passwall::services::restore_protocol::transfer(fd, &protectedMarker, 1, true, stopped)) return 77;
    std::array<int, 2> locks;
    if (!passwall::services::restore_protocol::receiveReservations(fd, locks, stopped)) return 65;
    passwall::services::RestoreWorker worker;
    return worker.run(fd, locks);
}
