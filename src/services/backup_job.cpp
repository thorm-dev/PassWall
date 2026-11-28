#include "services/managed_backup_zone.hpp"
#include "services/backup_job.hpp"
#include "services/backup_publication_verifier.hpp"
#include <atomic>
#include "storage/vault_operation_guard.hpp"

#include <QCoreApplication>
#include <QProcess>
#include <QThread>
#include <QTimer>
#include <fcntl.h>
#include <unistd.h>
#include <memory>
#include <utility>

namespace passwall::services {

// Intentionally NOT owned by the facade/application. An active QProcess must
// never be destroyed on GUI shutdown: Qt's destructor kills and then waits.
// This short-lived supervisor deletes itself only after NotRunning. If the
// kernel cannot reap a SIGKILLed child, retain ownership rather than block.
class BackupProcessSession final : public QObject {
public:
    BackupProcessSession(BackupJob* job, QString program, QByteArray request,
                         storage::VaultOperationGuard reservation, BackupJob::Finalizer finalize,
                         QString destination, bool snapshotAccess,
                         bool receiptRequired,
                         std::optional<backup_protocol_v2::Request> v2 = {},
                         BackupJob::V2Callbacks callbacks = {})
        : job_(job), owner_(job), program_(std::move(program)), request_(std::move(request)),
          reservation_(std::move(reservation)), finalize_(std::move(finalize)),
          destination_(std::move(destination)), snapshotAccess_(snapshotAccess),
          receiptRequired_(receiptRequired), v2_(std::move(v2)), callbacks_(std::move(callbacks))
    {
        const auto exclusiveHandles = reservation_.inheritedHandles();
        const auto snapshotHandles = reservation_.inheritedSnapshotHandles();
        process_.setChildProcessModifier([exclusiveHandles, snapshotHandles] {
            for (int fd : exclusiveHandles)
                if (fd >= 0 && ::fcntl(fd, F_SETFD, 0) != 0) ::_exit(127);
            for (int fd : snapshotHandles)
                if (fd >= 0 && ::fcntl(fd, F_SETFD, 0) != 0) ::_exit(127);
        });
        process_.setStandardErrorFile(QProcess::nullDevice());
        process_.setReadChannel(QProcess::StandardOutput);
        connect(&process_, &QProcess::started, this, [this] {
            launched_ = true;
            if (process_.write(request_) != request_.size()) protocolFailure();
            request_.clear();
            if (cancelled_) sendCancel();
        });
        connect(&process_, &QProcess::readyReadStandardOutput, this, [this] { read(); });
        connect(&process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                BackupResult result{BackupOutcome::FailedBeforePublication,
                    QStringLiteral("Auxiliaire impossible à démarrer.")};
                if (v2_) settleV2(result, {});
                stopped();
                report(std::move(result));
                notifyStopped();
                deleteLater(); // NotRunning, hence nonblocking destruction.
            } else if (error == QProcess::ReadError || error == QProcess::WriteError) {
                protocolFailure();
            }
        });
        connect(&process_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
            escalation_.stop();
            if (v2_) {
                // A guarded callback can indirectly dispatch owner-thread
                // events. Never settle or destroy its active read stack.
                if (readingV2_) { deferredExitV2_ = std::pair{code, status}; return; }
                read();
                workerFinishedV2(code, status);
                return;
            }
            read();
            if (reported_) { stopped(); notifyStopped(); deleteLater(); return; }
            BackupResult result;
            if (invalid_ || status != QProcess::NormalExit || code != 0
                || !backup_protocol::parseResult(output_, result))
                result = {BackupOutcome::Unknown, QStringLiteral("Résultat de publication non confirmé ; ne pas relancer automatiquement.")};
            if (receiptRequired_ && result.outcome == BackupOutcome::Published
                && (!result.receipt || result.publishedPath != destination_
                    || (snapshotAccess_ && !result.receipt->permitsPublication())))
                result = {BackupOutcome::Unknown,
                    QStringLiteral("Preuve de publication absente ou incohérente.")};
            finalizeCopy(result);
            stopped();
            report(copyResult_);
            notifyStopped();
            deleteLater();
        });
        escalation_.setSingleShot(true);
        connect(&escalation_, &QTimer::timeout, this, [this] {
            if (process_.state() == QProcess::NotRunning) return;
            if (stage_++ == 0) {
                process_.terminate();
                escalation_.start(backup_protocol::terminateMs);
            } else if (stage_ == 2) {
                process_.kill();
                escalation_.start(backup_protocol::killReportMs);
            } else {
                report({BackupOutcome::Unknown,
                    QStringLiteral("Arrêt non confirmé ; publication et nettoyage incertains.")});
                // Still own process_. Never destroy/wait on a live process.
            }
        });
        connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, this, [this] {
            cancel();
            // No more event-loop timers can be assumed after aboutToQuit.
            // Kill asynchronously; the worker also checks EOF/parent death.
            if (process_.state() != QProcess::NotRunning) process_.kill();
        });
    }
    void begin()
    {
        if (cancelled_) {
            BackupResult result{BackupOutcome::CancelledBeforePublication, {}};
            if (v2_) settleV2(result, {});
            stopped();
            report(std::move(result));
            notifyStopped();
            deleteLater();
            return;
        }
        QStringList arguments;
        if (snapshotAccess_) {
            const auto handles = reservation_.inheritedSnapshotHandles();
            arguments = {v2_ ? QStringLiteral("--snapshot-v2") : QStringLiteral("--snapshot-v1"), QString::number(handles[0]),
                QString::number(handles[1]), QString::number(handles[2])};
        } else {
            const auto handles = reservation_.inheritedHandles();
            arguments = {v2_ ? QStringLiteral("--protocol-v2") : QStringLiteral("--protocol-v1"),
                QString::number(handles[0]), QString::number(handles[1])};
        }
        process_.start(program_, arguments);
    }
    void cancel()
    {
        // The child may already have exited while the independent material
        // check is still running. Keep the reservation until it ends as well.
        if (verification_) verification_->cancelled.store(true);
        if (cancelled_) return;
        cancelled_ = true;
        if (launched_) sendCancel();
        if (process_.state() != QProcess::NotRunning)
            escalation_.start(backup_protocol::cooperativeCancelMs);
    }
private:
    void stopped()
    {
        const auto owner = owner_;
        if (owner && owner->active_) {
            owner->active_ = false;
        }
    }
    void notifyStopped()
    {
        reservation_.reset(); // AFTER result finalization, never LOCK_UN.
        const auto owner = owner_;
        owner_.clear();
        if (owner) emit owner->processTerminated();
    }
    void sendCancel() { process_.write("!", 1); process_.closeWriteChannel(); }
    void protocolFailure()
    {
        invalid_ = true;
        cancel();
        // A flooding/broken peer must not keep filling QProcess's Qt buffers
        // during the cooperative cancellation grace period.
        if (process_.state() != QProcess::NotRunning) process_.kill();
    }
    void read()
    {
        if (v2_) {
            if (readingV2_ || exitedV2_) return;
            readingV2_ = true;
            try { readV2(); }
            catch (...) { protocolFailure(); }
            readingV2_ = false;
            if (deferredExitV2_) {
                const auto [code, status] = *deferredExitV2_;
                deferredExitV2_.reset();
                workerFinishedV2(code, status);
            }
            return;
        }
        // Bound retained data; never readAll() on an untrusted/erroring worker.
        const auto room = backup_protocol::resultLimit + 1 - output_.size();
        if (room > 0) output_ += process_.read(room);
        if (output_.size() > backup_protocol::resultLimit || process_.bytesAvailable() > 0)
            protocolFailure();
    }
    static BackupResult unknownV2()
    {
        return {BackupOutcome::Unknown,
            QStringLiteral("Publication V2 non confirmée ; ne pas relancer automatiquement.")};
    }
    void readV2()
    {
        namespace p = backup_protocol_v2;
        if (invalid_) return;
        // A terminal record is unique. An incomplete frame may never exceed
        // the V2 bound; do not retain an unbounded peer-controlled stream.
        while (process_.bytesAvailable() > 0) {
            if (terminalV2_) { protocolFailure(); return; }
            if (!process_.canReadLine()) {
                if (process_.bytesAvailable() >= p::frameLimit) protocolFailure();
                return;
            }
            const auto bytes = process_.readLine(p::frameLimit + 1);
            p::Candidate candidate;
            if (p::parseCandidate(bytes, candidate)) {
                if (candidateSeen_ || candidate.token != v2_->token
                    || candidate.reference.vaultId != v2_->family) {
                    protocolFailure(); return;
                }
                candidateSeen_ = true;
                // A peer cannot legitimately have sent a second record before
                // receiving our authorization. Never authorize post-mortem.
                if (process_.bytesAvailable() > 0) { protocolFailure(); return; }
                if (cancelled_ || process_.state() != QProcess::Running) {
                    cancel(); continue;
                }
                std::optional<std::uint64_t> generation;
                try { generation = callbacks_.authorize(candidate); }
                catch (...) { /* fail closed */ }
                // The callback may have revoked/cancelled or destroyed the
                // facade. The independent supervisor remains alive.
                if (!generation || cancelled_ || invalid_ || !job_
                    || process_.state() != QProcess::Running) {
                    cancel(); continue;
                }
                const auto authorization = p::authorization(candidate);
                if (authorization.size() > p::frameLimit
                    || process_.write(authorization) != authorization.size()) {
                    protocolFailure(); return;
                }
                selectedV2_ = std::move(candidate);
                selectedGeneration_ = generation;
            } else {
                p::Completion completion;
                if (!p::parseCompletion(bytes, *v2_, completion)
                    || (completion.selected && completion.selected != selectedV2_)) {
                    protocolFailure(); return;
                }
                terminalV2_ = std::move(completion);
            }
        }
    }
    // No authority callback runs on the hashing thread. The guard belongs
    // to this supervisor until the child AND material check have ended.
    struct Verification {
        std::atomic_bool cancelled{false};
        std::atomic_bool matched{false};
        // Unlike the child, this hash runs in the same process as business
        // SQLite. Exclude cooperative opens of this file before opening a
        // normal hashing fd (POSIX locks are process-wide).
        storage::VaultOperationGuard destinationGuard;
        static bool stop(void* p, SnapshotCheckpoint) noexcept {
            return static_cast<Verification*>(p)->cancelled.load();
        }
    };
    void workerFinishedV2(int code, QProcess::ExitStatus status)
    {
        if (exitedV2_) return;
        exitedV2_ = true;
        if (reported_ || invalid_ || process_.bytesAvailable() != 0
            || status != QProcess::NormalExit || code != 0 || !terminalV2_) {
            completeV2(unknownV2(), false); return;
        }
        auto result = terminalV2_->result;
        if (result.outcome != BackupOutcome::Published
            && result.outcome != BackupOutcome::DurabilityUnconfirmed) {
            completeV2(std::move(result), false); return;
        }
        if (!selectedV2_ || !selectedGeneration_ || !result.receipt
            || terminalV2_->selected != selectedV2_) {
            completeV2(unknownV2(), false); return;
        }
        try {
            auto work = std::make_shared<Verification>();
            auto thread = std::unique_ptr<QThread>(QThread::create(
                [work, path = destination_, expected = *result.receipt] {
                    try {
                        BackupFileEvidence actual;
                        QString diagnostic;
                        std::string reservationError;
                        const auto name = path.toStdString();
                        work->matched.store(!work->cancelled.load()
                            && work->destinationGuard.tryReserve(name, reservationError)
                            && BackupPublicationVerifier::inspectEncryptedFile(
                                path, actual, diagnostic, {&Verification::stop, work.get()})
                            && actual == expected && !work->cancelled.load()
                            && work->destinationGuard.matchesReservation(name, reservationError));
                    } catch (...) { work->matched.store(false); }
                }));
            auto* verifier = thread.get();
            connect(verifier, &QThread::finished, this,
                [this, verifier, work, result = std::move(result)]() mutable {
                    verifier->deleteLater();
                    completeV2(std::move(result), work->matched.load() && !work->cancelled.load());
                }, Qt::QueuedConnection);
            verification_ = std::move(work);
            thread.release()->start();
        } catch (...) {
            verification_.reset();
            completeV2(unknownV2(), false);
        }
    }
    void settleV2(BackupResult& result, const std::optional<storage::V2StateReference>& reference)
    {
        if (settledV2_) return;
        settledV2_ = true;
        std::optional<std::uint64_t> covered;
        try { covered = callbacks_.settle(reference); }
        catch (...) { /* no proof of coverage */ }
        callbacks_ = {};
        if (result.outcome == BackupOutcome::Published) {
            if (!reference || !covered || covered != selectedGeneration_ || reported_ || !owner_) {
                result = unknownV2();
            } else {
                owner_->confirmedV2Generation_ = covered;
                owner_->confirmedV2Publication_ = backup_protocol_v2::ConfirmedPublication{
                    *reference, v2_->publicKey, *covered, v2_->token};
            }
        }
    }
    void completeV2(BackupResult result, bool materialVerified)
    {
        // Publication already possible: a failed material check is Unknown,
        // not FailedBeforePublication. DurabilityUnconfirmed never covers.
        if ((result.outcome == BackupOutcome::Published
                || result.outcome == BackupOutcome::DurabilityUnconfirmed) && !materialVerified)
            result = unknownV2();
        const auto reference = result.outcome == BackupOutcome::Published && !reported_ && owner_ && selectedV2_
            ? std::optional<storage::V2StateReference>(selectedV2_->reference) : std::nullopt;
        settleV2(result, reference);
        stopped();
        report(std::move(result));
        // Release destination before notifying the rotation consumer; the
        // source exclusion also remains held until notifyStopped().
        if (verification_) {
            verification_->destinationGuard.reset();
            verification_.reset();
        }
        notifyStopped();
        deleteLater();
    }
    void report(BackupResult result)
    {
        if (reported_) return;
        reported_ = true;
        finalizeCopy(result);
        const auto recipient = job_;
        job_.clear();
        if (recipient) emit recipient->finished(copyResult_);
    }
    void finalizeCopy(BackupResult result)
    {
        if (finalized_) return;
        finalized_ = true;
        if (finalize_) {
            try { finalize_(result, reservation_); }
            catch (...) { result = {BackupOutcome::Unknown, QStringLiteral("Suivi de sauvegarde non confirmé.")}; }
            finalize_ = {};
        }
        copyResult_ = std::move(result);
    }
    QPointer<BackupJob> job_;
    QPointer<BackupJob> owner_;
    QString program_;
    QByteArray request_, output_;
    QProcess process_;
    storage::VaultOperationGuard reservation_;
    BackupJob::Finalizer finalize_;
    QString destination_;
    BackupResult copyResult_;
    QTimer escalation_;
    int stage_ = 0;
    bool cancelled_ = false, launched_ = false, invalid_ = false, reported_ = false;
    bool finalized_ = false;
    bool snapshotAccess_ = false;
    bool receiptRequired_ = false;
    std::optional<backup_protocol_v2::Request> v2_;
    BackupJob::V2Callbacks callbacks_;
    bool candidateSeen_ = false, settledV2_ = false, readingV2_ = false, exitedV2_ = false;
    std::optional<std::pair<int, QProcess::ExitStatus>> deferredExitV2_;
    std::optional<backup_protocol_v2::Candidate> selectedV2_;
    std::optional<std::uint64_t> selectedGeneration_;
    std::optional<backup_protocol_v2::Completion> terminalV2_;
    std::shared_ptr<Verification> verification_;
};

QString BackupJob::siblingWorkerPath()
{
    return QCoreApplication::applicationDirPath() + QStringLiteral("/passwall_backup_worker");
}
BackupJob::BackupJob(QObject* parent) : BackupJob(siblingWorkerPath(), parent) {}
BackupJob::BackupJob(QString workerPath, QObject* parent)
    : QObject(parent), workerPath_(std::move(workerPath)) {}
BackupJob::~BackupJob()
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (session_) session_->cancel(); // No wait, no destruction of active QProcess.
}
bool BackupJob::start(const QString& source, const QString& destination)
{
    Q_ASSERT(QThread::currentThread() == thread());
    startError_ = QStringLiteral("Paramètres de sauvegarde invalides ou opération déjà démarrée.");
    if (started_ || !backup_protocol::validPath(workerPath_)
        || QDir::cleanPath(workerPath_) != workerPath_
        || !backup_protocol::validPath(source) || !backup_protocol::validPath(destination)) return false;
    storage::VaultOperationGuard reservation;
    std::string error;
    if (!reservation.tryReserve(source.toStdString(), error)) {
        startError_ = QString::fromStdString(error);
        return false;
    }
    return startReserved(source, destination, std::move(reservation), {});
}
bool BackupJob::startSnapshotReserved(const QString& source, const QString& destination,
    storage::VaultOperationGuard access, Finalizer finalize,
    std::optional<SnapshotDirectoryIdentity> directory)
{
    return startWithAccess(source, destination, std::move(access), std::move(finalize),
        directory, true);
}
bool BackupJob::startReserved(const QString& source, const QString& destination,
    storage::VaultOperationGuard reservation, Finalizer finalize,
    std::optional<SnapshotDirectoryIdentity> directory)
{
    return startWithAccess(source, destination, std::move(reservation), std::move(finalize),
        directory, false);
}
bool BackupJob::startWithAccess(const QString& source, const QString& destination,
    storage::VaultOperationGuard reservation, Finalizer finalize,
    std::optional<SnapshotDirectoryIdentity> directory,
    bool snapshotAccess)
{
    Q_ASSERT(QThread::currentThread() == thread());
    std::string error;
    if (started_ || !backup_protocol::validPath(workerPath_) || QDir::cleanPath(workerPath_) != workerPath_
        || !backup_protocol::validPath(source) || !backup_protocol::validPath(destination)
        || !(snapshotAccess ? reservation.matchesSnapshotAccess(source.toStdString(), error)
                            : reservation.matchesReservation(source.toStdString(), error))) {
        startError_ = QStringLiteral("Accès réservé ou paramètres de sauvegarde invalides.");
        return false;
    }
    if ((!snapshotAccess && !checkIndependentVaultDestination(destination.toStdString(), error))
        || (snapshotAccess && isManagedBackupZone(source))) {
        startError_ = error.empty() ? QStringLiteral("Une sauvegarde gérée ne peut pas être sauvegardée à nouveau.")
            : QString::fromStdString(error);
        return false;
    }
    const bool receiptRequired = snapshotAccess;
    const auto request = backup_protocol::request(source, destination, directory, receiptRequired);
    if (request.size() > backup_protocol::requestLimit) return false;
    try {
        // No process starts until the queued callback. Constructor/queueing
        // exceptions can therefore destroy this candidate without waiting.
        auto candidate = std::make_unique<BackupProcessSession>(
            this, workerPath_, request, std::move(reservation), std::move(finalize),
            destination, snapshotAccess, receiptRequired);
        const QPointer<BackupProcessSession> session(candidate.get());
        QTimer::singleShot(0, candidate.get(), [session] { if (session) session->begin(); });
        session_ = candidate.release();
        started_ = true;
        active_ = true;
        startError_.clear();
    } catch (...) {
        startError_ = QStringLiteral("Impossible de préparer le processus de sauvegarde.");
        return false;
    }
    return true;
}
bool BackupJob::startV2Reserved(const backup_protocol_v2::Request& request,
    storage::VaultOperationGuard reservation, V2Callbacks callbacks)
{
    Q_ASSERT(QThread::currentThread() == thread());
    namespace p = backup_protocol_v2;
    startError_ = QStringLiteral("Autorité ou accès réservé V2 invalide.");
    std::string error;
    p::Request decoded;
    const auto bytes = p::request(request);
    if (started_ || !p::path(workerPath_) || !callbacks.authorize || !callbacks.settle
        || !p::parseRequest(bytes, decoded)
        || !(request.snapshotAccess
            ? reservation.matchesSnapshotIdentity(request.source.toStdString(),
                request.sourceIdentity.device, request.sourceIdentity.inode, error)
            : reservation.matchesReservation(request.source.toStdString(), error))
        || (request.snapshotAccess && isManagedBackupZone(request.source))
        || (!request.snapshotAccess && !checkIndependentVaultDestination(request.destination.toStdString(), error)))
        return false;
    try {
        auto candidate = std::make_unique<BackupProcessSession>(this, workerPath_, bytes,
            std::move(reservation), Finalizer{}, request.destination,
            request.snapshotAccess, true, request, std::move(callbacks));
        const QPointer<BackupProcessSession> session(candidate.get());
        QTimer::singleShot(0, candidate.get(), [session] { if (session) session->begin(); });
        session_ = candidate.release();
        started_ = true;
        active_ = true;
        startError_.clear();
    } catch (...) {
        startError_ = QStringLiteral("Impossible de préparer le processus de sauvegarde V2.");
        return false;
    }
    return true;
}
void BackupJob::cancel()
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (session_) session_->cancel();
}
} // namespace passwall::services
