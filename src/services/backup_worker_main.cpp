#include "storage/vault_file_checks.hpp"
#include "services/managed_backup_zone.hpp"
#include "services/backup_protocol.hpp"
#include "services/v2_backup_candidate.hpp"
#include "services/vault_snapshot_service.hpp"
#include "services/backup_publication_verifier.hpp"
#include "storage/vault_operation_guard.hpp"

#include <QCoreApplication>
#include <cerrno>
#include <chrono>
#include <poll.h>
#include <csignal>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
volatile std::sig_atomic_t stopping = 0;
void stop(int) { stopping = 1; }

struct ParentChannel {
    pid_t parent = ::getppid();
    bool cancelled = false;
    bool alive() noexcept {
        if (stopping || ::getppid() != parent || parent <= 1) cancelled = true;
        return !cancelled;
    }
    static bool check(void* context, passwall::services::SnapshotCheckpoint) noexcept
    {
        auto& self = *static_cast<ParentChannel*>(context);
        if (!self.alive()) return true;
        char byte;
        for (;;) {
            const auto count = ::read(STDIN_FILENO, &byte, 1);
            if (count > 0 || count == 0) { self.cancelled = true; break; }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) self.cancelled = true;
            break;
        }
        return self.cancelled;
    }
    // Bounded V2 input phases only: initial request, then one authorization.
    // Any other phase treats input as cancellation. EOF, timeout, malformed
    // or extra data and parent loss never authorize publication.
    bool readV2Frame(QByteArray& bytes) {
        namespace p = passwall::services::backup_protocol_v2;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(p::authorizationMs);
        bytes.clear();
        while (alive() && std::chrono::steady_clock::now()<deadline && bytes.size()<p::frameLimit) {
            char byte;
            const auto count=::read(STDIN_FILENO,&byte,1);
            if (count==1) {
                if (bytes.isEmpty() && byte!='{') { cancelled=true; return false; }
                bytes+=byte;
                if (byte=='\n') return true;
                continue;
            }
            if (count==0) { cancelled=true; return false; }
            if (errno==EINTR) continue;
            if (errno!=EAGAIN && errno!=EWOULDBLOCK) { cancelled=true; return false; }
            struct pollfd fd{STDIN_FILENO,POLLIN,0};
            const auto ready=::poll(&fd,1,50);
            if (ready<0 && errno!=EINTR) { cancelled=true; return false; }
        }
        return false;
    }
    bool authorize(const passwall::services::backup_protocol_v2::Candidate& candidate) {
        namespace p = passwall::services::backup_protocol_v2;
        QByteArray bytes;
        p::Candidate received;
        return readV2Frame(bytes) && p::parseCandidate(bytes,received,true) && received==candidate
            && !check(this,passwall::services::SnapshotCheckpoint::BeforePublication);
    }
};

bool writeResult(const QByteArray& result, bool v2 = false)
{
    const auto limit=v2 ? passwall::services::backup_protocol_v2::frameLimit : passwall::services::backup_protocol::resultLimit;
    if (result.size() > limit) return false;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(passwall::services::backup_protocol_v2::authorizationMs);
    qsizetype offset = 0;
    while (offset < result.size()) {
        const auto count = ::write(STDOUT_FILENO, result.constData() + offset, result.size() - offset);
        if (v2 && (stopping || std::chrono::steady_clock::now()>=deadline)) return false;
        if (count < 0 && errno == EINTR) continue;
        if (v2 && count<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            struct pollfd fd{STDOUT_FILENO,POLLOUT,0};
            const auto ready=::poll(&fd,1,50);
            if (ready<0 && errno!=EINTR) return false;
            continue;
        }
        if (count <= 0) return false;
        offset += count;
    }
    return true;
}
// V2 private-candidate boundary. Retain O_PATH across publication; the
// evidence's normal hashing descriptors are never open during SQLite reads.
struct V2EvidenceContext {
    passwall::services::backup_protocol_v2::Request request;
    ParentChannel* channel;
    std::optional<passwall::services::backup_protocol_v2::Candidate> selected;
    int pinnedFile=-1;
    ~V2EvidenceContext() { if (pinnedFile>=0) ::close(pinnedFile); }
    static bool verify(void* p, const std::string& path, std::string& error) {
        using namespace passwall::services;
        auto& self=*static_cast<V2EvidenceContext*>(p);
        if (self.pinnedFile>=0 || self.selected) return false;
        self.pinnedFile=::open(path.c_str(),O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (self.pinnedFile<0) { error="Identification du candidat V2 impossible."; return false; }
        backup_protocol_v2::Candidate candidate;
        QString diagnostic;
        const SnapshotCancellation cancel{&ParentChannel::check,self.channel};
        const auto name=QString::fromStdString(path);
        if (!inspectV2BackupCandidate(name,self.request,candidate,diagnostic,cancel)) {
            error=diagnostic.isEmpty() ? "Contrôle du candidat V2 impossible." : diagnostic.toStdString(); return false;
        }
        struct stat pinned{};
        if (::fstat(self.pinnedFile,&pinned)!=0
            || !passwall::storage::privateVaultFile(pinned,passwall::storage::VaultFileMode::Writable)
            || quint64(pinned.st_dev)!=candidate.material.device || quint64(pinned.st_ino)!=candidate.material.inode) {
            error="Identité du candidat V2 incohérente."; return false;
        }
        if (!writeResult(backup_protocol_v2::candidate(candidate),true) || !self.channel->authorize(candidate)) {
            error="Autorisation de publication V2 absente ou invalide."; return false;
        }
        BackupFileEvidence after;
        if (!BackupPublicationVerifier::inspectEncryptedFile(name,after,diagnostic,cancel)
            || after!=candidate.material) {
            error="Le candidat V2 a changé après autorisation."; return false;
        }
        self.selected=std::move(candidate);
        return true;
    }
};
} // namespace

int main(int argc, char** argv)
{
    using namespace passwall::services;
    ParentChannel channel; // Capture parent before any initialization/work.
    // Outlive Qt teardown too: no application callback can outlive the source
    // reservation. Parent supervision additionally retains it until child exit.
    passwall::storage::VaultOperationGuard reservation;
    struct sigaction action{};
    action.sa_handler = stop;
    ::sigemptyset(&action.sa_mask);
    if (::sigaction(SIGTERM, &action, nullptr) != 0
        || ::prctl(PR_SET_PDEATHSIG, SIGTERM) != 0) return 2;
    ::signal(SIGPIPE, SIG_IGN); // A vanished reader is an IPC failure, not a dump.
    QCoreApplication application(argc, argv);
    const auto arguments = application.arguments();
    const bool v2 = arguments.size() >= 2 && (arguments[1] == QStringLiteral("--snapshot-v2")
        || arguments[1] == QStringLiteral("--protocol-v2"));
    const bool snapshotAccess = arguments.size() >= 2
        && (arguments[1] == QStringLiteral("--snapshot-v1") || arguments[1] == QStringLiteral("--snapshot-v2"));
    const bool exclusiveCopy = arguments.size() >= 2
        && (arguments[1] == QStringLiteral("--protocol-v1") || arguments[1] == QStringLiteral("--protocol-v2"));
    if ((!snapshotAccess && !exclusiveCopy)
        || (exclusiveCopy && arguments.size() != 2 && arguments.size() != 4)
        || (snapshotAccess && arguments.size() != 2 && arguments.size() != 5))
        return 2;
    SnapshotResult snapshot;
    std::optional<BackupFileEvidence> receipt;
    QString receiptDestination;
    backup_protocol_v2::Request requestV2;
    std::optional<backup_protocol_v2::Candidate> selected;
    const auto sendResult=[&](const BackupResult& result) {
        return v2 ? writeResult(backup_protocol_v2::completion({requestV2.token,result,
            result.receipt ? selected : std::nullopt}),true) : writeResult(backup_protocol::result(result));
    };
    if (v2) {
        for (const int fd : {STDIN_FILENO,STDOUT_FILENO}) {
            const int flags=::fcntl(fd,F_GETFL);
            if (flags<0 || ::fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0) return 2;
        }
    }
    try {
        // Exactly one bounded request line; V2 additionally admits one authorization.
        QByteArray request;
        if (v2) {
            if (!channel.readV2Frame(request)) return 2;
        } else {
            while (!stopping && request.size() <= backup_protocol::requestLimit) {
                char byte;
                const auto count = ::read(STDIN_FILENO, &byte, 1);
                if (count < 0 && errno == EINTR) continue;
                if (count != 1) return 2;
                request += byte;
                if (byte == '\n') break;
            }
        }
        QString source, destination;
        std::optional<SnapshotDirectoryIdentity> expectedDirectory;
        bool wantReceipt = false;
        if (stopping || !request.endsWith('\n')) return 2;
        if (v2) {
            if (!backup_protocol_v2::parseRequest(request,requestV2) || requestV2.snapshotAccess!=snapshotAccess) return 2;
            source=requestV2.source; destination=requestV2.destination;
            expectedDirectory=requestV2.directory; wantReceipt=true;
        } else if (!backup_protocol::parseRequest(request,source,destination,&expectedDirectory,&wantReceipt)) return 2;
        std::string reservationError;
        if ((!snapshotAccess && !checkIndependentVaultDestination(destination.toStdString(), reservationError))
            || (snapshotAccess && isManagedBackupZone(source))) {
            return sendResult({BackupOutcome::FailedBeforePublication,
                reservationError.empty() ? QStringLiteral("Une sauvegarde gérée ne peut pas être sauvegardée à nouveau.")
                    : QString::fromStdString(reservationError)}) ? 0 : 2;
        }
        if (snapshotAccess && arguments.size() == 5) {
            bool first = false, second = false, third = false;
            const int a = arguments[2].toInt(&first), b = arguments[3].toInt(&second);
            const int c = arguments[4].toInt(&third);
            if (!first || !second || !third || a < 64 || c < 64
                || (b != -1 && b < 64)
                || !reservation.adoptSnapshotAccess(source.toStdString(), {a, b, c}, reservationError))
                return 2;
        } else if (arguments.size() == 4) {
            bool first = false, second = false;
            const int a = arguments[2].toInt(&first), b = arguments[3].toInt(&second);
            if (!first || !second || a < 64 || (b != -1 && (b < 64 || b == a))
                || !reservation.adoptReservation(source.toStdString(), {a, b}, reservationError)) return 2;
        } else if (!(snapshotAccess
                ? reservation.trySnapshotAccess(source.toStdString(), reservationError)
                : reservation.tryReserve(source.toStdString(), reservationError))) {
            snapshot.diagnostic = reservationError;
            return sendResult({BackupOutcome::FailedBeforePublication,
                QString::fromStdString(reservationError)}) ? 0 : 2;
        }
        const int flags = ::fcntl(STDIN_FILENO, F_GETFL);
        if (flags < 0 || ::fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) != 0) return 2;
        struct EvidenceContext {
            BackupFileEvidence evidence;
            ParentChannel* channel;
            // Pin the validated inode across publication, including rename on
            // filesystems whose inode numbers depend on the in-memory inode.
            int pinnedFile = -1;
            ~EvidenceContext() { if (pinnedFile >= 0) ::close(pinnedFile); }
            static bool verify(void* pointer, const std::string& path, std::string& error) {
                auto& self = *static_cast<EvidenceContext*>(pointer);
                if (self.pinnedFile >= 0) return false;
                self.pinnedFile = ::open(path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
                if (self.pinnedFile < 0) {
                    error = "Identification de la copie temporaire impossible.";
                    return false;
                }
                QString diagnostic;
                const bool ok = BackupPublicationVerifier::inspectEncryptedFile(QString::fromStdString(path),
                    self.evidence, diagnostic, {&ParentChannel::check, self.channel});
                error = diagnostic.toStdString();
                if (!ok) return false;
                struct stat pinned {};
                if (::fstat(self.pinnedFile, &pinned) != 0 || !passwall::storage::privateVaultFile(pinned, passwall::storage::VaultFileMode::Writable)
                    || quint64(pinned.st_dev) != self.evidence.device
                    || quint64(pinned.st_ino) != self.evidence.inode) {
                    error = "Identité de la copie temporaire incohérente.";
                    return false;
                }
                return true;
            }
        } evidence{{}, &channel};
        V2EvidenceContext v2Evidence{requestV2,&channel};
        const bool success = VaultSnapshotService::createSnapshot(source.toStdString(), destination.toStdString(),
            snapshot, {&ParentChannel::check, &channel},
            v2 ? SnapshotVerification{&V2EvidenceContext::verify,&v2Evidence}
                : wantReceipt ? SnapshotVerification{&EvidenceContext::verify, &evidence} : SnapshotVerification{}, &reservation,
            expectedDirectory ? &*expectedDirectory : nullptr, v2 ? &requestV2.sourceIdentity : nullptr);
        (void)success; // Publication state, not bool/exit code, is authoritative.
        if (v2) {
            if (snapshot.publicationIdentityUnconfirmed) return 2;
            selected=std::move(v2Evidence.selected);
            if (channel.cancelled && snapshot.publication==SnapshotPublication::NotPublished)
                snapshot.publication=SnapshotPublication::CancelledBeforePublication;
        }
        if (wantReceipt && (snapshot.publication == SnapshotPublication::Published
            || snapshot.publication == SnapshotPublication::PublishedDurabilityUnconfirmed)) {
            BackupFileEvidence published;
            QString error;
            if (!BackupPublicationVerifier::inspectEncryptedFile(destination, published, error,
                    {&ParentChannel::check, &channel})) return 2;
            if (v2 ? (!selected || !backup_protocol_v2::matchesPublished(*selected,published,requestV2.directory))
                : (published.device != evidence.evidence.device || published.inode != evidence.evidence.inode
                || published.birth != evidence.evidence.birth || published.size != evidence.evidence.size
                || published.modified != evidence.evidence.modified || published.sha256 != evidence.evidence.sha256
                || published.mount != evidence.evidence.mount
                || (expectedDirectory && (published.directoryDevice != expectedDirectory->device
                    || published.directoryInode != expectedDirectory->inode)))) return 2;
            receiptDestination = destination;
	    receipt = std::move(published);
        }
    } catch (...) {
        // Never print exception text, paths or database contents.
        snapshot.diagnostic.clear();
        if (v2) return 2; // An exceptional V2 termination is conservatively Unknown.
    }
    BackupOutcome outcome = BackupOutcome::FailedBeforePublication;
    switch (snapshot.publication) {
    case SnapshotPublication::NotPublished: break;
    case SnapshotPublication::CancelledBeforePublication: outcome = BackupOutcome::CancelledBeforePublication; break;
    case SnapshotPublication::Published: outcome = BackupOutcome::Published; break;
    case SnapshotPublication::PublishedDurabilityUnconfirmed: outcome = BackupOutcome::DurabilityUnconfirmed; break;
    }
    try {
        if (v2 && (outcome==BackupOutcome::Published || outcome==BackupOutcome::DurabilityUnconfirmed)
            && (!receipt || !selected)) return 2;
        return sendResult({outcome, QString::fromStdString(snapshot.diagnostic),
            receipt, receipt ? receiptDestination : QString{}}) ? 0 : 2;
    } catch (...) { return 2; } // Missing record is UNKNOWN to the parent.
}
