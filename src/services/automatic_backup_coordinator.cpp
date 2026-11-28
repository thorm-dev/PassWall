#include "services/managed_backup_zone.hpp"
#include "services/vault_file_identity.hpp"
#include "services/automatic_backup_coordinator.hpp"
#include "services/backup_job.hpp"
#include "services/credential_service.hpp"

#include <QDir>
#include <QFileInfo>
#include <QSocketNotifier>
#include <QScopedValueRollback>
#include <QThread>
#include <QTimer>
#include <algorithm>
#include <type_traits>

namespace passwall::services {
namespace {
static_assert(std::is_nothrow_move_constructible_v<storage::VaultOperationGuard>);
static_assert(std::is_nothrow_move_constructible_v<PreparedBackupDestination>);

MutationBackupOutcome mutationOutcome(BackupOutcome outcome)
{
    switch (outcome) {
    case BackupOutcome::Published:
        return MutationBackupOutcome::Published;
    case BackupOutcome::FailedBeforePublication:
    case BackupOutcome::CancelledBeforePublication:
        return MutationBackupOutcome::Failed;
    case BackupOutcome::DurabilityUnconfirmed:
    case BackupOutcome::Unknown:
        return MutationBackupOutcome::Unknown;
    }
    return MutationBackupOutcome::Unknown;
}

GenerationalBackupRotationContext rotationContext(
    const PreparedBackupDestination& prepared)
{
    GenerationalBackupRotationContext context;
    context.rootDirectory = prepared.rootDirectory();
    context.vaultId = prepared.vaultId();
    context.seriesId = prepared.seriesId();
    context.preparedPreferences = prepared.preparedPreferences();
    context.preferencesSourceFile = prepared.preferencesSourceFile();
    context.preferencesSourceIdentity = prepared.preferencesSourceIdentity();
    context.rootIdentity = prepared.rootIdentity();
    context.familyIdentity = prepared.familyIdentity();
    context.seriesIdentity = prepared.seriesIdentity();
    return context;
}

QString normalizedPath(const QString& path)
{
    return path.isEmpty() ? QString{}
        : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
}

bool samePhysicalVault(const VaultFileIdentity& a, const VaultFileIdentity& b)
{
    return a.device == b.device && a.inode == b.inode && a.vaultId == b.vaultId;
}
VaultFileIdentity v2Identity(const VaultV2Session& session, const VaultV2Session::Evidence& e)
{
    const auto path = session.absolutePath();
    return {QString::fromUtf8(path.data(), qsizetype(path.size())),
        QByteArray(reinterpret_cast<const char*>(e.reference.vaultId.data()),
            qsizetype(e.reference.vaultId.size())), e.device, e.inode};
}
BackupJob::V2Callbacks v2Callbacks(const std::shared_ptr<V2BackupAuthority>& authority,
    const std::weak_ptr<VaultV2Session>& owner, quint64 token)
{
    return {
        [authority, owner, token](const backup_protocol_v2::Candidate& candidate)
            -> std::optional<std::uint64_t> {
            const auto session = owner.lock();
            if (!session) { authority->revoke(); return {}; }
            if (candidate.token != token) { authority->revoke(); return {}; }
            return authority->select(token, candidate.reference, *session);
        },
        [authority, owner, token](const std::optional<storage::V2StateReference>& reference)
            -> std::optional<std::uint64_t> {
            const auto session = owner.lock();
            if (!session) { authority->discardTerminated(token); return {}; }
            return authority->settle(token, true, reference, *session);
        }
    };
}

bool blocksUserOperation(GenerationalOperationPhase phase)
{
    switch (phase) {
    case GenerationalOperationPhase::PendingRequest:
    case GenerationalOperationPhase::OfferedRequest:
    case GenerationalOperationPhase::WaitingForReservation:
    case GenerationalOperationPhase::AttemptActive:
    case GenerationalOperationPhase::WorkerActive:
        return true;
    case GenerationalOperationPhase::Idle:
    case GenerationalOperationPhase::Completed:
    case GenerationalOperationPhase::Cancelled:
        return false;
    }
    return true;
}

}

struct ManualBackupOperationAdmission::State {
    QPointer<AutomaticBackupCoordinator> owner;
    BackupUserOperation operation = BackupUserOperation::ManualExport;
    QString path;
    QByteArray vaultId;
    quint64 device = 0;
    quint64 inode = 0;
    quint64 id = 0;
    std::atomic_bool active{true};
    std::atomic_bool consumed{false};
    // V2 export capability: its independent public authority cannot clear or
    // poison a generational need. The exclusive guard is acquired BEFORE lock.
    std::shared_ptr<V2BackupAuthority> exportAuthority;
    std::weak_ptr<VaultV2Session> exportSession;
    std::optional<V2BackupAuthority::Anchor> exportAnchor;
    std::optional<PreparedManualExportDestination> exportDestination;
    storage::VaultOperationGuard exportReservation;
    QPointer<BackupJob> exportJob;
    bool exportLocked = false;
    bool exportHandedOff = false;

    void abandonUnstartedExport() noexcept {
        if (!exportAuthority || exportHandedOff) return;
        exportAuthority->discardTerminated(id);
        exportAuthority->revoke();
        exportReservation.reset();
        exportAnchor.reset();
        exportDestination.reset();
    }
};

ManualBackupOperationAdmission::ManualBackupOperationAdmission(
    std::shared_ptr<State> state) noexcept : state_(std::move(state)) {}

ManualBackupOperationAdmission::~ManualBackupOperationAdmission() noexcept
{
    reset();
}

ManualBackupOperationAdmission::ManualBackupOperationAdmission(
    ManualBackupOperationAdmission&& other) noexcept
    : state_(std::move(other.state_)) {}

ManualBackupOperationAdmission& ManualBackupOperationAdmission::operator=(
    ManualBackupOperationAdmission&& other) noexcept
{
    if (this != &other) {
        reset();
        state_ = std::move(other.state_);
    }
    return *this;
}

bool ManualBackupOperationAdmission::valid() const noexcept
{
    return state_ && state_->active.load(std::memory_order_acquire)
        && !state_->consumed.load(std::memory_order_acquire);
}

bool ManualBackupOperationAdmission::generational() const noexcept
{
    return bool(state_);
}

bool ManualBackupOperationAdmission::consumeForExclusive(
    BackupUserOperation operation, const QString& vaultPath, QString& error)
{
    error.clear();
    const QString source = normalizedPath(vaultPath);
    if (!state_ || source.isEmpty() || state_->operation != operation
        || state_->path != source
        || !state_->active.load(std::memory_order_acquire)) {
        error = QStringLiteral(
            "Admission manuelle absente, révoquée ou liée à une autre opération.");
        return false;
    }
    bool expected = false;
    if (!state_->consumed.compare_exchange_strong(expected, true,
            std::memory_order_acq_rel)) {
        error = QStringLiteral("Admission manuelle déjà consommée.");
        return false;
    }
    return true;
}

bool ManualBackupOperationAdmission::acquireExclusive(
    BackupUserOperation operation, const QString& vaultPath,
    storage::VaultOperationGuard& reservation, QString& error)
{
    if (!consumeForExclusive(operation, vaultPath, error)) return false;
    const QString source = normalizedPath(vaultPath);
    std::string reservationError;
    if (!reservation.tryReserve(source.toStdString(), reservationError)
        || !reservation.matchesReservation(source.toStdString(), reservationError)) {
        reservation.reset();
        error = reservationError.empty()
            ? QStringLiteral("Réservation exclusive de l'opération manuelle refusée.")
            : QString::fromStdString(reservationError);
        return false;
    }
    // Generational admissions are tied to the authenticated physical session.
    // The kernel reservation is already held while this metadata is reread, so
    // a cooperative snapshot/replacement cannot interleave here.
    if (state_->device != 0 && state_->inode != 0) {
        VaultFileIdentity observed;
        QString identityError;
	if (!VaultFileIdentityInspector::inspectReserved(source, reservation, observed, identityError)
	    || observed.path != source || observed.vaultId != state_->vaultId
	    || observed.device != state_->device || observed.inode != state_->inode)
	  {
            reservation.reset();
            error = identityError.isEmpty()
	      ? QStringLiteral("Identité physique du coffre devenue incohérente.")
	      : identityError;
            return false;
	  }
    }
    return true;
}

bool ManualBackupOperationAdmission::startExport(BackupJob& job,
    const QString& source, const QString& destination, QString& error)
{
    if (state_ && state_->exportAuthority) {
        const auto state = state_;
        const auto session = state->exportSession.lock();
        auto refuse = [&](QString message) {
            error = std::move(message);
            reset();
            return false;
        };
        if (!state->owner || QThread::currentThread() != state->owner->thread()
            || job.thread() != state->owner->thread())
            return refuse(QStringLiteral("Export V2 hors du thread propriétaire."));
        if (!session || session->unlocked() || session->operationInProgress()
            || !state->exportLocked || !state->exportAnchor
            || !state->exportAuthority->valid() || !state->exportAuthority->attemptActive()
            || source != state->path || !consumeForExclusive(BackupUserOperation::ManualExport, source, error))
            return refuse(QStringLiteral("Verrouillage ou autorité d'export V2 non confirmés."));
        try {
            std::string diagnostic;
            if (!state->exportDestination || state->exportDestination->path != destination
                || !state->exportReservation.matchesReservation(source.toStdString(), diagnostic))
                return refuse(diagnostic.empty() ? QStringLiteral("Destination ou réservation V2 invalide.")
                    : QString::fromStdString(diagnostic));
            const auto& anchor = *state->exportAnchor;
            // No destination preflight or SQL in the lock acknowledgement.
            // The chosen directory was prepared before admission and is
            // independently revalidated in the worker.
            const backup_protocol_v2::Request request{source,destination,
                {anchor.device,anchor.inode},state->exportDestination->directory,
                anchor.family,anchor.publicKey,anchor.requestId,false};
            auto callbacks = v2Callbacks(state->exportAuthority,state->exportSession,state->id);
            // The supervisor owns these callbacks until real termination, even
            // if the BackupJob facade or the initiating admission disappears.
            const auto settle = std::move(callbacks.settle);
            callbacks.settle = [state, settle](const std::optional<storage::V2StateReference>& reference) {
                const auto result = settle(reference);
                state->active.store(false,std::memory_order_release);
                if (state->owner) state->owner->releaseManualOperation(state->id);
                return result;
            };
            if (!job.startV2Reserved(request,std::move(state->exportReservation),std::move(callbacks)))
                return refuse(job.startError());
            state->exportHandedOff = true;
            state->exportJob = &job;
            // Logical exclusion is retained until the terminal callback. No
            // legacy startReserved fallback, no re-acquisition after lock.
            state_.reset();
            error.clear();
            return true;
        } catch (...) {
            return refuse(QStringLiteral("Préparation de l'export V2 interrompue."));
        }
    }
    storage::VaultOperationGuard reservation;
    if (!acquireExclusive(BackupUserOperation::ManualExport,
            source, reservation, error)) {
        reset();
        return false;
    }
    const bool started = job.startReserved(
        source, destination, std::move(reservation), {});
    if (!started)
        error = job.startError();
    // startReserved either owns the physical guard or has synchronously
    // refused and released it. The logical admission can now end in both cases.
    reset();
    return started;
}

void ManualBackupOperationAdmission::reset() noexcept
{
    auto state = std::move(state_);
    if (!state || !state->active.exchange(false, std::memory_order_acq_rel)
        || state->id == 0)
        return;
    const QPointer<AutomaticBackupCoordinator> owner = state->owner;
    const quint64 id = state->id;
    if (!owner) return;
    if (QThread::currentThread() == owner->thread()) {
        owner->releaseManualOperation(id);
        return;
    }
    QMetaObject::invokeMethod(owner, [owner, id] {
        if (owner) owner->releaseManualOperation(id);
    }, Qt::QueuedConnection);
}

AutomaticBackupCoordinator::AutomaticBackupCoordinator(
    QString worker, int mutationGroupingDelayMs, int mutationContentionWaitMs,
    BackupTriggerMode triggerMode, QObject* parent)
    : QObject(parent), triggerMode_(triggerMode), worker_(std::move(worker))
{
    setObjectName(QStringLiteral("automaticBackupCoordinator"));
    mutationGroupingTimer_.setObjectName(QStringLiteral("automaticBackupMutationGroupingTimer"));
    mutationGroupingTimer_.setSingleShot(true);
    mutationGroupingTimer_.setTimerType(Qt::PreciseTimer);
    mutationGroupingTimer_.setInterval(std::max(1, mutationGroupingDelayMs));
    mutationContentionTimer_.setObjectName(QStringLiteral("automaticBackupMutationContentionTimer"));
    mutationContentionTimer_.setSingleShot(true);
    mutationContentionTimer_.setTimerType(Qt::PreciseTimer);
    mutationContentionTimer_.setInterval(std::max(1, mutationContentionWaitMs));
    connect(&mutationGroupingTimer_, &QTimer::timeout, this, [this] {
        // A stale timeout already queued before a restart sees the new timer
        // active and cannot consume the new session's generation.
        if (!usesGenerationalTrigger()
            || mutationGroupingTimer_.isActive()
            || modificationSessionPath_.isEmpty()
            || scheduledMutationGeneration_ == 0
            || scheduledSessionGeneration_ != modificationSessionGeneration_)
            return;
        const QString path = modificationSessionPath_;
        const quint64 generation = scheduledMutationGeneration_;
        const quint64 session = scheduledSessionGeneration_;
        MutationBatch batch{path, generation, session, 0,
            modificationSessionDevice_, modificationSessionInode_};
        batch.vaultId = modificationSessionVaultId_;
        batch.v2SourceGeneration = scheduledV2SourceGeneration_;
        scheduledMutationGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
        retainReadyMutationBatch(std::move(batch));
    });
    connect(&mutationContentionTimer_, &QTimer::timeout,
        this, &AutomaticBackupCoordinator::expireMutationContention);
    const int releaseDescriptor = usesGenerationalTrigger()
        ? storage::VaultOperationGuard::releaseNotificationDescriptor() : -1;
    if (releaseDescriptor >= 0) {
        reservationReleaseNotifier_ = new QSocketNotifier(
            releaseDescriptor, QSocketNotifier::Read, this);
        connect(reservationReleaseNotifier_, &QSocketNotifier::activated, this, [this] {
            storage::VaultOperationGuard::consumeReleaseNotifications();
            retryMutationBatchAfterRelease();
        });
    }
    if (usesGenerationalTrigger()) {
        connect(&CredentialService::events(), &CredentialEvents::committed, this,
            [this](const QString& path, CredentialMutation, quint64 generation) {
                if (usesGenerationalTrigger() && !v2Mode_) observeCommittedMutation(path, generation);
            });
        connect(&GlobalBackupPreferencesStore::events(),
            &GlobalBackupPreferencesEvents::changed, this,
            [this](const QString& settingsFile, bool persistenceConfirmed) {
                if (!usesGenerationalTrigger()) return;
                const QString observed = normalizedPath(settingsFile);
                const QString expected = globalBackupPreferences_
                        && !globalBackupPreferences_->sourceFile.isEmpty()
                    ? normalizedPath(globalBackupPreferences_->sourceFile)
                    : normalizedPath(GlobalBackupPreferencesStore().fileName());
                if (observed.isEmpty() || observed != expected) return;
                reloadGlobalBackupPreferencesAsync(
                    settingsFile, persistenceConfirmed);
            }, Qt::QueuedConnection);
    }
}
AutomaticBackupCoordinator::~AutomaticBackupCoordinator() { shutdown(); }
void AutomaticBackupCoordinator::trackAuthenticatedVault(const VaultFileIdentity& identity)
{
    if (v2Mode_) return; // Structural V1 identity can never introduce V2 authority.
    trackIdentity(identity);
}
void AutomaticBackupCoordinator::trackIdentity(const VaultFileIdentity& identity)
{
    readOnlyVault_.reset();
    if (usesGenerationalTrigger()) {
        // A newly authenticated owner session revokes every unconsumed manual
        // admission from the previous session. Ordinary locking does not call
        // trackAuthenticatedVault(), so an export/restoration that deliberately locked the
        // vault retains its short transition capability.
        for (const auto& admission : manualOperations_) {
            if (!admission.state || admission.state->exportHandedOff) continue;
            admission.state->active.store(false, std::memory_order_release);
            admission.state->abandonUnstartedExport();
        }
        manualOperations_.erase(std::remove_if(manualOperations_.begin(),manualOperations_.end(),
            [](const ManualOperationRecord& record) {
                return !record.state || !record.state->exportHandedOff;
            }),manualOperations_.end());
        beginModificationSession(identity);
        return;
    }
}
void AutomaticBackupCoordinator::trackReadOnlyVault(const VaultFileIdentity& identity)
{
    if (v2Mode_) return;
    trackAuthenticatedVault({}); // Revoke prior admissions without starting a mutation session.
    if (isManagedBackupZone(identity.path) && identity.vaultId.size() == 16
        && identity.device != 0 && identity.inode != 0)
        readOnlyVault_ = identity;
}
bool AutomaticBackupCoordinator::bindV2Session(const std::shared_ptr<VaultV2Session>& owner)
{
    if (QThread::currentThread() != thread() || !usesGenerationalTrigger() || !owner
        || v2Mode_ || closing_ || job_ || hasOutstandingGenerationalRequest()
        || !generationalSuspensions_.isEmpty() || !modificationSessionPath_.isEmpty()
        || readOnlyVault_ || !manualOperations_.isEmpty()) return false;
    v2Session_ = owner;
    v2Mode_ = true;
    return true;
}

std::shared_ptr<AutomaticBackupCoordinator::V2Context>
AutomaticBackupCoordinator::v2ContextFor(const VaultFileIdentity& identity) const
{
    for (const auto& context : v2Contexts_)
        if (samePhysicalVault(context->identity, identity)) return context;
    return {};
}

bool AutomaticBackupCoordinator::hasV2Need(const VaultFileIdentity& identity) const
{
    const auto matches = [&](const MutationBatch& batch) {
        return batch.vaultId == identity.vaultId && batch.device == identity.device
            && batch.inode == identity.inode;
    };
    if (scheduledMutationGeneration_ && modificationSessionVaultId_ == identity.vaultId
        && modificationSessionDevice_ == identity.device && modificationSessionInode_ == identity.inode)
        return true;
    if ((offeredMutationBatch_ && matches(*offeredMutationBatch_))
        || (waitingMutationBatch_ && matches(*waitingMutationBatch_))
        || (activeMutationBatch_ && matches(*activeMutationBatch_))) return true;
    if (std::any_of(readyMutationBatches_.cbegin(),readyMutationBatches_.cend(),matches)
        || std::any_of(lockCapturedMutationBatches_.cbegin(),lockCapturedMutationBatches_.cend(),matches)) return true;
    return std::any_of(generationalSuspensions_.cbegin(),generationalSuspensions_.cend(),
        [&](const GenerationalSuspension& entry) {
            return entry.vaultId == identity.vaultId && entry.device == identity.device
                && entry.inode == identity.inode;
        });
}

void AutomaticBackupCoordinator::pruneV2Contexts()
{
    v2Contexts_.erase(std::remove_if(v2Contexts_.begin(),v2Contexts_.end(),
        [&](const std::shared_ptr<V2Context>& context) {
            return !context->live && !context->authority->valid()
                && !context->authority->attemptActive() && !hasV2Need(context->identity);
        }),v2Contexts_.end());
}

bool AutomaticBackupCoordinator::trackV2Session(QString& error)
{
    error.clear();
    const auto owner = v2Session_.lock();
    const auto evidence = owner ? owner->evidence() : std::nullopt;
    if (!v2Mode_ || QThread::currentThread() != thread() || closing_ || v2ContinuityTransition_ || !evidence
        || owner->operationInProgress()) {
        error = QStringLiteral("Session V2 authentifiée nécessaire."); return false;
    }
    const auto identity = v2Identity(*owner,*evidence);
    if (currentV2Context_) {
        if (currentV2Context_->live && currentV2Context_->authority->valid()
            && currentV2Context_->identity == identity
            && currentV2Context_->admission == owner->admissionGeneration()) return true;
        if (currentV2Context_->live && !currentV2Context_->authority->valid()
            && currentV2Context_->identity == identity && currentV2Context_->recoveryAdmission
            && currentV2Context_->recoveryAdmission == owner->admissionGeneration()) {
            error = QStringLiteral("Ancienne couverture V2 indéterminée ; consentement de reprise nécessaire.");
            return false;
        }
        error = QStringLiteral("Frontière de verrouillage V2 manquante ; suivi de sauvegarde refusé.");
        // Do not silently transfer an active authority to another admission.
        const auto oldPath = currentV2Context_->identity.path;
        suspendForVaultFailure(oldPath);
        return false;
    }
    try {
        auto context = v2ContextFor(identity);
        const auto retainRecoveryAdmission = [&] {
            // No fresh public authority here. Only record real commits in the
            // suspended need while the user decides whether to consent. A
            // further lock cannot silently erase these confirmed obligations.
            const auto admitted = owner->admissionGeneration();
            suspendV2Continuity(context->identity);
            if (owner->evidence() != evidence || owner->admissionGeneration() != admitted
                || admitted <= context->admission || isManagedBackupZone(identity.path)
                || !suspensionFor(context->identity.path,identity.vaultId,identity.device,identity.inode)) return;
            QScopedValueRollback<bool> transition(v2ContinuityTransition_,true);
            context->identity = identity;
            context->live = true;
            context->recoveryAdmission = admitted;
            currentV2Context_ = context;
            trackIdentity(identity);
            minimumCommitGeneration_ = lastAcceptedCommitGeneration_ = owner->commitGeneration();
            if (const auto* suspended = suspensionFor(identity.path,identity.vaultId,identity.device,identity.inode)) {
                const auto announcement = *suspended;
                publishSuspension(announcement);
            }
        };
        if (context && context->authority->valid()) {
            if (!context->authority->rebind(*owner, context->identity.path != identity.path)) {
                error = QStringLiteral("Continuité de sauvegarde V2 non démontrée ; reprise explicite nécessaire.");
                // Rebind failure is not permission to dispatch old requests
                // under a different authenticated state. Keep every obligation.
                context->authority->revoke();
                retainRecoveryAdmission();
                return false;
            }
        } else {
            // A revoked context with outstanding needs is NOT a fresh admission.
            // The incident recovery path must explicitly distinguish old
            // indeterminate coverage from a new authenticated baseline.
            if (context && hasV2Need(identity)) {
                error = QStringLiteral("Ancienne couverture V2 indéterminée ; réassociation automatique interdite.");
                retainRecoveryAdmission();
                return false;
            }
            if (context && context->authority->attemptActive()) {
                error = QStringLiteral("Un ancien worker possède encore son autorité."); return false;
            }
            if (context) v2Contexts_.removeAll(context);
            context = std::make_shared<V2Context>();
            context->authority = std::make_shared<V2BackupAuthority>();
            if (!context->authority->admit(*owner)) {
                error = QStringLiteral("Ancre publique V2 refusée."); return false;
            }
            v2Contexts_.push_back(context);
        }
        context->identity = identity;
        context->admission = owner->admissionGeneration();
        context->recoveryAdmission = 0;
        context->live = true;
        currentV2Context_ = context;
        if (isManagedBackupZone(identity.path)) {
            trackIdentity({});
            readOnlyVault_ = identity;
        } else {
            trackIdentity(identity);
            minimumCommitGeneration_ = owner->commitGeneration();
            lastAcceptedCommitGeneration_ = minimumCommitGeneration_;
        }
        pruneV2Contexts();
        return true;
    } catch (...) {
        if (currentV2Context_) {
            currentV2Context_->authority->revoke(); currentV2Context_->live = false;
            currentV2Context_->recoveryAdmission = 0;
            currentV2Context_.reset();
        }
        error = QStringLiteral("Suivi public V2 indisponible."); return false;
    }
}

void AutomaticBackupCoordinator::observeV2Commit(const QString& path, quint64 generation,
    const VaultV2Session::Evidence& evidence)
{
    if (!v2Mode_ || QThread::currentThread() != thread() || closing_) return;
    const auto owner = v2Session_.lock();
    const auto actual = owner ? owner->evidence() : std::nullopt;
    if (!actual || *actual != evidence || owner->commitGeneration() != generation
        || normalizedPath(path) != v2Identity(*owner,*actual).path) {
        // An untrusted notification cannot fabricate a need or a coverage state.
        // If the engine itself confirms a new state, retain the actual need
        // without certifying the missing/invalid notification sequence.
        const auto context = currentV2Context_;
        if (context && actual && samePhysicalVault(context->identity,v2Identity(*owner,*actual)))
            observeCommittedMutation(context->identity.path,owner->commitGeneration());
        for (const auto& retained : v2Contexts_) retained->authority->revoke();
        for (const auto& record : manualOperations_)
            if (record.state && record.state->exportAuthority) record.state->exportAuthority->revoke();
        if (context) suspendV2Tracking(context->identity.path);
        return;
    }
    for (const auto& context : v2Contexts_)
        if (context->authority->valid())
            static_cast<void>(context->authority->observeCommit(*owner,generation,evidence));
    for (const auto& record : manualOperations_)
        if (record.state && record.state->exportAuthority && record.state->exportAuthority->valid())
            static_cast<void>(record.state->exportAuthority->observeCommit(*owner,generation,evidence));
    const auto context = currentV2Context_;
    if (!context || !samePhysicalVault(context->identity,v2Identity(*owner,evidence))) return;
    // The real engine commit remains a business success even if tracking failed.
    const bool continuity = context->authority->valid();
    observeCommittedMutation(path,generation);
    if (!continuity && currentV2Context_ == context) suspendV2Tracking(path);
}

void AutomaticBackupCoordinator::retainUnobservedV2Need()
{
    const auto owner = v2Session_.lock();
    const auto context = currentV2Context_;
    const auto evidence = owner ? owner->evidence() : std::nullopt;
    if (!context || !evidence || !samePhysicalVault(context->identity,v2Identity(*owner,*evidence))
        || owner->commitGeneration() <= lastAcceptedCommitGeneration_) return;
    context->authority->revoke();
    observeCommittedMutation(context->identity.path,owner->commitGeneration());
    suspendV2Tracking(context->identity.path);
}

void AutomaticBackupCoordinator::suspendV2Tracking(const QString& path)
{
    // Coverage failure is not a business-session failure. Preserve the actual
    // authenticated source binding so subsequent commits still create needs.
    if (path != modificationSessionPath_) return;
    suspendV2Continuity({path, modificationSessionVaultId_,
        modificationSessionDevice_, modificationSessionInode_});
}

void AutomaticBackupCoordinator::suspendV2Continuity(const VaultFileIdentity& identity)
{
    // Also called after a failed rebind of a locked source. Do not rely on
    // the current modification session, which can belong to another vault.
    MutationBatch seed{identity.path,0,0,0,identity.device,identity.inode};
    seed.vaultId = identity.vaultId;
    const auto sameFile = [&](const auto& need) {
        return need.vaultId == identity.vaultId && need.device == identity.device
            && need.inode == identity.inode;
    };
    const auto keep = [&](quint64 session, quint64 generation, std::optional<quint64> watermark) {
        if (session > seed.session || (session == seed.session && generation > seed.generation)) {
            seed.session = session;
            seed.generation = generation;
            seed.v2SourceGeneration = watermark;
        }
    };
    const auto keepBatch = [&](const MutationBatch& need) {
        if (sameFile(need)) keep(need.session,need.generation,need.v2SourceGeneration);
    };
    for (const auto& existing : generationalSuspensions_)
        if (sameFile(existing)) keep(existing.latestSessionGeneration,
            existing.latestMutationGeneration,existing.latestV2SourceGeneration);
    const bool scheduled = scheduledMutationGeneration_ && modificationSessionPath_ == identity.path
        && modificationSessionVaultId_ == identity.vaultId
        && modificationSessionDevice_ == identity.device && modificationSessionInode_ == identity.inode;
    if (scheduled) keep(scheduledSessionGeneration_,scheduledMutationGeneration_,scheduledV2SourceGeneration_);
    for (const auto& need : readyMutationBatches_) keepBatch(need);
    for (const auto& need : lockCapturedMutationBatches_) keepBatch(need);
    if (offeredMutationBatch_) keepBatch(*offeredMutationBatch_);
    if (waitingMutationBatch_) keepBatch(*waitingMutationBatch_);
    if (activeMutationBatch_) keepBatch(*activeMutationBatch_);
    if (!seed.generation) return;

    // Fold old requests, including previously consented retries, into one
    // suspension BEFORE emitting any signals. No stale resume token may be
    // dispatched while we are notifying the GUI of the continuity failure.
    auto ready = readyMutationBatches_;
    auto captured = lockCapturedMutationBatches_;
    const auto erase = [&](QVector<MutationBatch>& needs) {
        needs.erase(std::remove_if(needs.begin(),needs.end(),sameFile),needs.end());
    };
    erase(ready); erase(captured);
    auto suspensions = generationalSuspensions_;
    suspensions.erase(std::remove_if(suspensions.begin(),suspensions.end(),sameFile),suspensions.end());
    quint64 epoch = nextSuspensionEpoch_ + 1;
    if (!epoch) ++epoch;
    GenerationalSuspension suspended;
    suspended.path = identity.path;
    suspended.vaultId = identity.vaultId;
    suspended.device = identity.device;
    suspended.inode = identity.inode;
    suspended.latestSessionGeneration = seed.session;
    suspended.latestMutationGeneration = seed.generation;
    suspended.latestV2SourceGeneration = seed.v2SourceGeneration;
    suspended.epoch = epoch;
    suspended.reason = GenerationalBackupSuspensionReason::Unknown;
    suspended.requiresVerifiedSession = true;
    suspended.diagnostic = QStringLiteral("Continuité des notifications V2 non démontrée.");
    suspensions.push_back(suspended);
    const quint64 offered = offeredMutationBatch_ && sameFile(*offeredMutationBatch_)
        ? offeredMutationBatch_->requestId : 0;
    const quint64 waiting = waitingMutationBatch_ && sameFile(*waitingMutationBatch_)
        ? waitingMutationBatch_->requestId : 0;

    QScopedValueRollback<bool> transition(v2ContinuityTransition_,true);
    readyMutationBatches_ = std::move(ready);
    lockCapturedMutationBatches_ = std::move(captured);
    generationalSuspensions_ = std::move(suspensions);
    nextSuspensionEpoch_ = epoch;
    if (scheduled) {
        mutationGroupingTimer_.stop();
        scheduledMutationGeneration_ = scheduledSessionGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
    }
    if (offeredMutationBatch_ && sameFile(*offeredMutationBatch_)) offeredMutationBatch_.reset();
    if (waitingMutationBatch_ && sameFile(*waitingMutationBatch_)) waitingMutationBatch_.reset();
    if (offered || waiting) {
        mutationContentionTimer_.stop();
        mutationContentionCycle_ = false;
    }
    if (activeMutationBatch_ && sameFile(*activeMutationBatch_)) {
        activeMutationBatch_->resumeEpoch = 0;
        activeMutationBatch_->sourceSafetyInvalidated = true;
        // Supervision and reservations remain with the actual worker.
    }
    try { if (offered) emit generationalBackupRequestInvalidated(offered); } catch (...) {}
    try { if (waiting && waiting != offered) emit generationalBackupRequestInvalidated(waiting); } catch (...) {}
    try { publishSuspension(suspended); } catch (...) {}
    try { scheduleReadyMutationBatch(); } catch (...) {}
    evaluateGenerationalShutdownDrain();
}

void AutomaticBackupCoordinator::revokeV2Contexts(const QString& path)
{
    for (const auto& context : v2Contexts_) {
        if (!path.isEmpty() && context->identity.path != path) continue;
        context->authority->revoke();
        context->live = false;
        context->recoveryAdmission = 0;
        if (currentV2Context_ == context) currentV2Context_.reset();
    }
    // Revoke before any possible cancellation signal. The physical and logical
    // exclusion of a launched export is retained by its terminal callback.
    for (const auto& record : manualOperations_) {
        const auto& state = record.state;
        if (!state || !state->exportAuthority || (!path.isEmpty() && state->path != path)) continue;
        state->exportAuthority->revoke();
        if (!state->exportHandedOff) {
            state->active.store(false,std::memory_order_release);
            state->abandonUnstartedExport();
        }
    }
    manualOperations_.erase(std::remove_if(manualOperations_.begin(),manualOperations_.end(),
        [](const ManualOperationRecord& record) {
            return record.state && record.state->exportAuthority && !record.state->exportHandedOff
                && !record.state->active.load(std::memory_order_acquire);
        }),manualOperations_.end());
    // All matching authorities are already revoked, even if allocation or
    // notification fails while requesting cooperative cancellation.
    try {
        QVector<QPointer<BackupJob>> cancelExports;
        for (const auto& record : manualOperations_) {
            const auto& state = record.state;
            if (state && state->exportAuthority && state->exportHandedOff
                && (path.isEmpty() || state->path == path) && state->exportJob)
                cancelExports.push_back(state->exportJob);
        }
        for (const auto& job : cancelExports) if (job) job->cancel();
    } catch (...) { /* publication authority remains revoked */ }
}

bool AutomaticBackupCoordinator::captureV2Lock(const QString& path, quint64* deferredCommit)
{
    if (!v2Mode_) return true;
    const auto owner = v2Session_.lock();
    for (const auto& record : manualOperations_) {
        const auto& state = record.state;
        if (!state || !state->exportAuthority || state->exportHandedOff
            || !state->active.load(std::memory_order_acquire) || state->path != normalizedPath(path)) continue;
        if (state->exportLocked) continue; // repeated cleanup of the same admission
        if (owner && state->exportAuthority->ordinaryLock(*owner)) {
            state->exportLocked = true;
        } else {
            // A failed export authorization is not itself a vault failure.
            state->active.store(false,std::memory_order_release);
            state->abandonUnstartedExport();
        }
    }
    manualOperations_.erase(std::remove_if(manualOperations_.begin(),manualOperations_.end(),
        [](const ManualOperationRecord& record) {
            return record.state && record.state->exportAuthority && !record.state->exportHandedOff
                && !record.state->active.load(std::memory_order_acquire);
        }),manualOperations_.end());
    if (!currentV2Context_) return true;
    const auto context = currentV2Context_;
    if (!owner || context->identity.path != normalizedPath(path)) return false;
    if (context->recoveryAdmission) {
        const auto evidence = owner->evidenceForOrdinaryLock();
        if (!evidence || owner->admissionGeneration() != context->recoveryAdmission
            || context->identity != v2Identity(*owner,*evidence)) return false;
        if (owner->commitGeneration() > lastAcceptedCommitGeneration_) {
            if (deferredCommit) *deferredCommit = owner->commitGeneration();
            else observeCommittedMutation(path,owner->commitGeneration());
        }
        context->live = false;
        context->recoveryAdmission = 0;
        currentV2Context_.reset();
        // Only a suspended need survives; there was no publication authority.
        pruneV2Contexts();
        return true;
    }
    const auto latest = context->authority->latestSourceGeneration();
    // The actual engine counter is authoritative; a lost final commit must
    // neither go unnoticed nor become an automatically admissible state.
    if (!isManagedBackupZone(path) && owner->evidenceForOrdinaryLock()
        && owner->commitGeneration() > lastAcceptedCommitGeneration_) {
        if (deferredCommit) *deferredCommit = owner->commitGeneration();
        else observeCommittedMutation(path,owner->commitGeneration());
    }
    const auto need = hasV2Need(context->identity) ? latest : std::nullopt;
    if (!context->authority->ordinaryLock(*owner,need)) return false;
    context->live = false;
    currentV2Context_.reset();
    pruneV2Contexts();
    return true;
}

void AutomaticBackupCoordinator::beginModificationSession(const VaultFileIdentity& identity)
{
    if (!usesGenerationalTrigger()) return;
    const QString path = normalizedPath(identity.path);
    const bool valid = !path.isEmpty() && identity.vaultId.size() == 16
        && identity.device != 0 && identity.inode != 0
        && !isManagedBackupZone(path);
    // The old deadline normally has already been captured by lock. If the
    // same physical vault is reauthenticated at another path before that
    // capture, keep its confirmed need rather than resetting it silently.
    std::optional<MutationBatch> relocatedScheduled;
    if (valid && path != modificationSessionPath_
        && identity.vaultId == modificationSessionVaultId_
        && identity.device == modificationSessionDevice_
        && identity.inode == modificationSessionInode_
        && scheduledMutationGeneration_ != 0
        && scheduledSessionGeneration_ == modificationSessionGeneration_) {
        relocatedScheduled = MutationBatch{path, scheduledMutationGeneration_,
            scheduledSessionGeneration_, 0, identity.device, identity.inode};
        relocatedScheduled->vaultId = identity.vaultId;
        relocatedScheduled->v2SourceGeneration = scheduledV2SourceGeneration_;
    }
    stopModificationGrouping();
    if (!valid) return;
    modificationSessionPath_ = path;
    modificationSessionVaultId_ = identity.vaultId;
    modificationSessionDevice_ = identity.device;
    modificationSessionInode_ = identity.inode;
    minimumCommitGeneration_ = CredentialService::currentCommitGeneration();
    lastAcceptedCommitGeneration_ = minimumCommitGeneration_;
    VaultFileIdentity authenticated = identity;
    authenticated.path = path;
    relocateAuthenticatedNeeds(authenticated);
    if (relocatedScheduled)
        retainReadyMutationBatch(std::move(*relocatedScheduled));
}

void AutomaticBackupCoordinator::relocateAuthenticatedNeeds(
    const VaultFileIdentity& identity)
{
    // Only a newly authenticated local physical identity can rebind a need.
    // A copy with the same vault_id on another inode is an independent file.
    const auto sameFile = [&](const auto& record) {
        return record.vaultId == identity.vaultId
            && record.device == identity.device && record.inode == identity.inode;
    };
    if (activeMutationBatch_ && sameFile(*activeMutationBatch_))
        activeMutationBatch_->relocatedPath = identity.path;
    for (auto& suspension : generationalSuspensions_)
        if (sameFile(suspension)) suspension.path = identity.path;
    for (auto& gap : v2CoverageGaps_)
        if (samePhysicalVault(gap.vault,identity)) gap.vault.path = identity.path;
    for (auto& batch : readyMutationBatches_)
        if (sameFile(batch)) batch.path = identity.path;

    // The deferred lock callbacks are bound to the old path/session. Move
    // their exact captured needs into the ordinary ready queue instead.
    QVector<MutationBatch> captured;
    for (qsizetype i = lockCapturedMutationBatches_.size(); i > 0; --i) {
        const auto& batch = lockCapturedMutationBatches_[i - 1];
        if (sameFile(batch) && batch.path != identity.path)
            captured.prepend(lockCapturedMutationBatches_.takeAt(i - 1));
    }
    for (auto& batch : captured) {
        batch.path = identity.path;
        retainCrudAfterConfigurationInvalidation(std::move(batch));
    }

    // An offered token is bound to a path and may already be preparing a
    // destination asynchronously. Revoke it; never transfer its preparation.
    // If it was already in the bounded contention cycle, end that attempt
    // as Failed rather than restarting/extending the wait on a new path.
    std::optional<MutationBatch> interrupted;
    quint64 invalidated = 0;
    const auto relocateOffer = [&](std::optional<MutationBatch>& batch) {
        if (!batch || !sameFile(*batch) || batch->path == identity.path) return;
        MutationBatch retained = std::move(*batch);
        batch.reset();
        invalidated = retained.requestId;
        if (mutationContentionCycle_) {
            retained.relocatedPath = identity.path;
            interrupted = std::move(retained);
            return;
        }
        retained.path = identity.path;
        retained.rotationContext.reset();
        if (retained.resumeEpoch != 0) {
            if (auto* suspension = suspensionFor(retained.path, retained.vaultId,
                    retained.device, retained.inode))
                suspension->resumeRequestId = 0;
        }
        retainCrudAfterConfigurationInvalidation(std::move(retained));
    };
    relocateOffer(offeredMutationBatch_);
    relocateOffer(waitingMutationBatch_);
    if (invalidated != 0)
        emit generationalBackupRequestInvalidated(invalidated);
    if (interrupted)
        settleUnstartedMutationBatch(std::move(*interrupted),
            BackupOutcome::FailedBeforePublication,
            QStringLiteral("Coffre déplacé pendant l'attente de réservation ; reprise explicite nécessaire."));
    // Never dispatch a relocated offer ahead of the old worker. The existing
    // single active attempt and actual kernel reservations remain authoritative.
    scheduleReadyMutationBatch();
}

void AutomaticBackupCoordinator::stopModificationGrouping()
{
    readOnlyVault_.reset();
    mutationGroupingTimer_.stop();
    modificationSessionPath_.clear();
    modificationSessionVaultId_.clear();
    modificationSessionDevice_ = 0;
    modificationSessionInode_ = 0;
    backupGeneration_ = 0;
    mutationGeneration_ = 0;
    scheduledMutationGeneration_ = 0;
    scheduledV2SourceGeneration_.reset();
    scheduledSessionGeneration_ = 0;
    minimumCommitGeneration_ = CredentialService::currentCommitGeneration();
    lastAcceptedCommitGeneration_ = minimumCommitGeneration_;
    if (++modificationSessionGeneration_ == 0) ++modificationSessionGeneration_;
}

AutomaticBackupCoordinator::GenerationalSuspension*
AutomaticBackupCoordinator::suspensionFor(
    const QString& path, const QByteArray& vaultId,
    quint64 device, quint64 inode)
{
    const auto found = std::find_if(generationalSuspensions_.begin(),
        generationalSuspensions_.end(), [&](const GenerationalSuspension& suspension) {
            return suspension.path == path && suspension.vaultId == vaultId
                && suspension.device == device
                && suspension.inode == inode;
        });
    return found == generationalSuspensions_.end() ? nullptr : &*found;
}

const AutomaticBackupCoordinator::GenerationalSuspension*
AutomaticBackupCoordinator::suspensionFor(
    const QString& path, const QByteArray& vaultId,
    quint64 device, quint64 inode) const
{
    const auto found = std::find_if(generationalSuspensions_.cbegin(),
        generationalSuspensions_.cend(), [&](const GenerationalSuspension& suspension) {
            return suspension.path == path && suspension.vaultId == vaultId
                && suspension.device == device
                && suspension.inode == inode;
        });
    return found == generationalSuspensions_.cend() ? nullptr : &*found;
}

void AutomaticBackupCoordinator::publishSuspension(
    const GenerationalSuspension& suspension)
{
    GenerationalBackupSuspensionState state;
    state.suspended = true;
    state.reason = suspension.reason;
    state.vaultPath = suspension.path;
    state.vaultId = suspension.vaultId;
    state.device = suspension.device;
    state.inode = suspension.inode;
    state.latestMutationGeneration = suspension.latestMutationGeneration;
    state.latestSessionGeneration = suspension.latestSessionGeneration;
    state.resumeRequested = suspension.resumeRequested;
    state.workerAlive = job_ && job_->isActive()
        && ((activeMutationBatch_
                && (activeMutationBatch_->path == suspension.path
                    || activeMutationBatch_->relocatedPath == suspension.path)
                && activeMutationBatch_->device == suspension.device
                && activeMutationBatch_->inode == suspension.inode)
            || (mutationWorkerState_
                && mutationWorkerState_->vaultPath == suspension.path));
    state.diagnostic = suspension.diagnostic;
    if (v2Mode_) {
        const auto context = v2ContextFor({suspension.path,suspension.vaultId,suspension.device,suspension.inode});
        state.requiresContinuityRecovery = !context || !context->authority->valid();
    }
    emit generationalBackupSuspensionChanged(std::move(state));
}

GenerationalBackupSuspensionState
AutomaticBackupCoordinator::generationalBackupSuspension(
    const QString& vaultPath) const
{
    GenerationalBackupSuspensionState state;
    if (!usesGenerationalTrigger()) return state;
    const QString source = normalizedPath(vaultPath);
    const GenerationalSuspension* found = nullptr;
    for (const auto& suspension : generationalSuspensions_)
        if (suspension.path == source
            && (modificationSessionPath_ != source
                || (suspension.vaultId == modificationSessionVaultId_
                    && suspension.device == modificationSessionDevice_
                    && suspension.inode == modificationSessionInode_))
            && (!found || suspension.epoch > found->epoch))
            found = &suspension;
    if (!found) return state;
    state.suspended = true;
    state.reason = found->reason;
    state.vaultPath = found->path;
    state.vaultId = found->vaultId;
    state.device = found->device;
    state.inode = found->inode;
    state.latestMutationGeneration = found->latestMutationGeneration;
    state.latestSessionGeneration = found->latestSessionGeneration;
    state.resumeRequested = found->resumeRequested;
    state.workerAlive = job_ && job_->isActive()
        && ((activeMutationBatch_
                && (activeMutationBatch_->path == found->path
                    || activeMutationBatch_->relocatedPath == found->path)
                && activeMutationBatch_->device == found->device
                && activeMutationBatch_->inode == found->inode)
            || (mutationWorkerState_
                && mutationWorkerState_->vaultPath == found->path));
    state.diagnostic = found->diagnostic;
    if (v2Mode_) {
        const auto context = v2ContextFor({found->path,found->vaultId,found->device,found->inode});
        state.requiresContinuityRecovery = !context || !context->authority->valid();
    }
    return state;
}

void AutomaticBackupCoordinator::retainSuspendedNeed(const MutationBatch& batch)
{
    auto* suspension = suspensionFor(
        batch.path, batch.vaultId, batch.device, batch.inode);
    if (!suspension || batch.resumeEpoch != 0) return;
    const bool newerSession = batch.session > suspension->latestSessionGeneration;
    const bool newerGeneration = batch.session == suspension->latestSessionGeneration
        && batch.generation > suspension->latestMutationGeneration;
    if (newerSession || newerGeneration) {
        suspension->latestSessionGeneration = batch.session;
        suspension->latestMutationGeneration = batch.generation;
        suspension->latestV2SourceGeneration = batch.v2SourceGeneration;
    }
    publishSuspension(*suspension);
}

void AutomaticBackupCoordinator::suspendGenerationalBackup(
    const MutationBatch& failed, MutationBackupOutcome outcome,
    const QString& diagnostic, bool requiresVerifiedSession)
{
    if (!usesGenerationalTrigger() || outcome == MutationBackupOutcome::Published)
        return;
    const QString needPath = failed.relocatedPath.isEmpty()
        ? failed.path : failed.relocatedPath;
    auto* suspension = suspensionFor(
        needPath, failed.vaultId, failed.device, failed.inode);
    if (!suspension) {
        GenerationalSuspension created;
        created.path = needPath;
        created.vaultId = failed.vaultId;
        created.device = failed.device;
        created.inode = failed.inode;
        generationalSuspensions_.push_back(std::move(created));
        suspension = &generationalSuspensions_.last();
    }
    suspension->requiresVerifiedSession |= requiresVerifiedSession;
    const bool sameFailure = failed.requestId != 0
        && suspension->failureRequestId == failed.requestId;
    if (!sameFailure) {
        if (++nextSuspensionEpoch_ == 0) ++nextSuspensionEpoch_;
        suspension->epoch = nextSuspensionEpoch_;
        suspension->failureRequestId = failed.requestId;
        suspension->resumeRequestId = 0;
        suspension->resumeRequested = false;
    }
    suspension->vaultId = failed.vaultId;
    suspension->reason = outcome == MutationBackupOutcome::Unknown
        ? GenerationalBackupSuspensionReason::Unknown
        : GenerationalBackupSuspensionReason::Failed;
    suspension->diagnostic = diagnostic;
    const bool newerSession = failed.session > suspension->latestSessionGeneration;
    const bool newerGeneration = failed.session == suspension->latestSessionGeneration
        && failed.generation > suspension->latestMutationGeneration;
    if (newerSession || newerGeneration || suspension->latestMutationGeneration == 0) {
        suspension->latestSessionGeneration = failed.session;
        suspension->latestMutationGeneration = failed.generation;
        suspension->latestV2SourceGeneration = failed.v2SourceGeneration;
    }

    if (scheduledMutationGeneration_ != 0
        && modificationSessionPath_ == suspension->path
        && modificationSessionVaultId_ == suspension->vaultId
        && modificationSessionDevice_ == suspension->device
        && modificationSessionInode_ == suspension->inode) {
        MutationBatch scheduled{suspension->path, scheduledMutationGeneration_,
            scheduledSessionGeneration_, 0, suspension->device, suspension->inode};
        scheduled.vaultId = modificationSessionVaultId_;
        scheduled.v2SourceGeneration = scheduledV2SourceGeneration_;
        retainSuspendedNeed(scheduled);
        scheduledMutationGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
        scheduledSessionGeneration_ = 0;
        mutationGroupingTimer_.stop();
    }
    const auto absorb = [&](QVector<MutationBatch>& batches) {
        batches.erase(std::remove_if(batches.begin(), batches.end(),
            [&](const MutationBatch& batch) {
                if (batch.path != suspension->path
                    || batch.vaultId != suspension->vaultId
                    || batch.device != suspension->device
                    || batch.inode != suspension->inode
                    || batch.resumeEpoch != 0)
                    return false;
                retainSuspendedNeed(batch);
                return true;
            }), batches.end());
    };
    absorb(lockCapturedMutationBatches_);
    absorb(readyMutationBatches_);
    const auto absorbSingle = [&](std::optional<MutationBatch>& batch) {
        if (!batch || batch->path != suspension->path
            || batch->vaultId != suspension->vaultId
            || batch->device != suspension->device
            || batch->inode != suspension->inode
            || batch->resumeEpoch != 0)
            return;
        const quint64 invalidated = batch->requestId;
        retainSuspendedNeed(*batch);
        batch.reset();
        if (invalidated != 0)
            emit generationalBackupRequestInvalidated(invalidated);
    };
    absorbSingle(offeredMutationBatch_);
    absorbSingle(waitingMutationBatch_);
    publishSuspension(*suspension);
}

void AutomaticBackupCoordinator::clearSuspensionAfterPublishedResume(
    const MutationBatch& completed)
{
    if (completed.resumeEpoch == 0) return;
    const QString needPath = completed.relocatedPath.isEmpty()
        ? completed.path : completed.relocatedPath;
    auto* suspension = suspensionFor(
        needPath, completed.vaultId, completed.device, completed.inode);
    if (!suspension || suspension->epoch != completed.resumeEpoch
        || suspension->resumeRequestId != completed.requestId)
        return;
    const bool newerCrud = v2Mode_
        ? (!completed.v2SourceGeneration || !suspension->latestV2SourceGeneration
            || *suspension->latestV2SourceGeneration > *completed.v2SourceGeneration)
        : (suspension->latestSessionGeneration > completed.session
            || (suspension->latestSessionGeneration == completed.session
                && suspension->latestMutationGeneration > completed.generation));
    const GenerationalSuspension retained = *suspension;
    generationalSuspensions_.erase(std::remove_if(
        generationalSuspensions_.begin(), generationalSuspensions_.end(),
        [&](const GenerationalSuspension& candidate) {
            return candidate.path == needPath
                && candidate.vaultId == completed.vaultId
                && candidate.device == completed.device
                && candidate.inode == completed.inode
                && candidate.epoch == completed.resumeEpoch;
        }), generationalSuspensions_.end());
    GenerationalBackupSuspensionState cleared;
    cleared.vaultPath = needPath;
    cleared.vaultId = completed.vaultId;
    cleared.device = completed.device;
    cleared.inode = completed.inode;
    emit generationalBackupSuspensionChanged(std::move(cleared));
    if (!newerCrud) return;
    MutationBatch followUp{retained.path, retained.latestMutationGeneration,
        retained.latestSessionGeneration, 0, retained.device, retained.inode};
    followUp.vaultId = retained.vaultId;
    followUp.v2SourceGeneration = retained.latestV2SourceGeneration;
    if (modificationSessionPath_ == retained.path
        && modificationSessionDevice_ == retained.device
        && modificationSessionInode_ == retained.inode
        && modificationSessionGeneration_ == retained.latestSessionGeneration) {
        scheduledMutationGeneration_ = retained.latestMutationGeneration;
        scheduledV2SourceGeneration_ = retained.latestV2SourceGeneration;
        scheduledSessionGeneration_ = retained.latestSessionGeneration;
        mutationGroupingTimer_.start();
        publishOperationState(stateFor(
            GenerationalOperationPhase::PendingRequest, followUp));
    } else {
        retainReadyMutationBatch(std::move(followUp));
    }
}

bool AutomaticBackupCoordinator::resumeGenerationalBackup(
    const QString& vaultPath, QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral("Reprise générationnelle hors du thread propriétaire.");
        return false;
    }
    if (!usesGenerationalTrigger() || closing_ || v2ContinuityTransition_
        || generationalShutdownDrainRequested_) {
        error = QStringLiteral("Reprise générationnelle indisponible dans l'état courant.");
        return false;
    }
    const QString source = normalizedPath(vaultPath);
    if (isManagedBackupZone(source)) {
        error = QStringLiteral("Une sauvegarde gérée ne peut pas être sauvegardée à nouveau.");
        return false;
    }
    VaultFileIdentity current;
    if (source.isEmpty() || !VaultPreferencesStore::inspectVault(source, current, error,
            v2Mode_ ? storage::VaultSchemaVersion::V2 : storage::VaultSchemaVersion::V1))
        return false;
    auto* suspension = suspensionFor(
        source, current.vaultId, current.device, current.inode);
    if (!suspension || suspension->vaultId != current.vaultId) {
        error = QStringLiteral(
            "Aucune suspension ne correspond à l'identité physique actuelle du coffre.");
        return false;
    }
    if (suspension->requiresVerifiedSession
        && (modificationSessionPath_ != source || modificationSessionVaultId_ != current.vaultId
            || modificationSessionDevice_ != current.device || modificationSessionInode_ != current.inode)) {
        error = QStringLiteral("Déverrouille et vérifie le coffre avant de relancer sa sauvegarde.");
        return false;
    }
    if (suspension->resumeRequested) {
        error = QStringLiteral("Une reprise explicite est déjà en attente.");
        return false;
    }
    if ((job_ && job_->isActive()) || activeMutationBatch_ || mutationWorkerState_) {
        error = QStringLiteral(
            "Un ancien worker peut encore agir ; attendre sa terminaison effective.");
        return false;
    }
    if (v2Mode_) {
        const auto owner = v2Session_.lock();
        const auto context = v2ContextFor(current);
        if (!owner || !context || !context->live || !context->authority->valid()
            || !suspension->latestV2SourceGeneration
            || (context->authority->suspended() && !context->authority->resume(*owner))) {
            error = QStringLiteral("Nouvelle authentification et continuité V2 nécessaires à la reprise.");
            return false;
        }
    }
    suspension->resumeRequested = true;
    suspension->resumeRequestId = 0;
    publishSuspension(*suspension);
    MutationBatch resumed{source, suspension->latestMutationGeneration,
        suspension->latestSessionGeneration, 0, current.device, current.inode};
    resumed.vaultId = current.vaultId;
    resumed.v2SourceGeneration = suspension->latestV2SourceGeneration;
    resumed.resumeEpoch = suspension->epoch;
    retainReadyMutationBatch(std::move(resumed));
    return true;
}
std::optional<V2CoverageGap> AutomaticBackupCoordinator::v2CoverageGap(
    const VaultFileIdentity& identity) const
{
    if (!v2Mode_ || QThread::currentThread() != thread()) return {};
    for (const auto& gap : v2CoverageGaps_)
        if (samePhysicalVault(gap.vault,identity)) return gap;
    return {};
}

bool AutomaticBackupCoordinator::resumeV2AfterContinuityLoss(const QString& vaultPath, QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread() || !v2Mode_ || closing_ || v2ContinuityTransition_
        || generationalShutdownDrainRequested_ || !globalPreferencesAllowDispatch()) {
        error = QStringLiteral("Reprise V2 après rupture indisponible dans l'état courant."); return false;
    }
    const auto owner = v2Session_.lock();
    const auto evidence = owner ? owner->evidence() : std::nullopt;
    const auto source = normalizedPath(vaultPath);
    if (!evidence || owner->operationInProgress() || source.isEmpty()
        || isManagedBackupZone(source)) {
        error = QStringLiteral("Réauthentification complète du principal nécessaire."); return false;
    }
    const auto identity = v2Identity(*owner,*evidence);
    if (identity.path != source) {
        error = QStringLiteral("Session authentifiée d'un autre coffre."); return false;
    }
    const auto old = v2ContextFor(identity);
    if (!old || old->authority->valid() || !old->live || currentV2Context_ != old
        || old->identity != identity || old->recoveryAdmission != owner->admissionGeneration()
        || owner->admissionGeneration() <= old->admission) {
        error = QStringLiteral("Une nouvelle admission authentifiée après la rupture est nécessaire."); return false;
    }
    if (owner->commitGeneration() != lastAcceptedCommitGeneration_) {
        // A last notification could have been lost even in the quarantined
        // admission. Retain the actual new obligation and require a fresh
        // explicit action, not an implicit authorization of a changed state.
        retainUnobservedV2Need();
        error = QStringLiteral("Modification non observée ; vérifier et confirmer de nouveau la reprise."); return false;
    }
    const auto* suspension = suspensionFor(old->identity.path,identity.vaultId,identity.device,identity.inode);
    if (!suspension || !suspension->latestMutationGeneration || suspension->resumeRequested) {
        error = QStringLiteral("Aucun besoin ancien indéterminé admissible à cette reprise."); return false;
    }
    // No old capability, terminal callback or reservation may survive the
    // baseline change. Other queued sources are left untouched.
    if (job_ || mutationWorkerState_ || activeMutationBatch_ || old->authority->attemptActive()
        || offeredMutationBatch_ || waitingMutationBatch_ || !manualOperations_.isEmpty()
        || modificationSessionPath_ != source || modificationSessionVaultId_ != identity.vaultId
        || modificationSessionDevice_ != identity.device || modificationSessionInode_ != identity.inode
        || scheduledMutationGeneration_) {
        error = QStringLiteral("Attendre la terminaison effective des opérations précédentes."); return false;
    }
    const auto sameNeed = [&](const MutationBatch& need) {
        return need.vaultId == identity.vaultId && need.device == identity.device && need.inode == identity.inode;
    };
    if (std::any_of(readyMutationBatches_.cbegin(),readyMutationBatches_.cend(),sameNeed)
        || std::any_of(lockCapturedMutationBatches_.cbegin(),lockCapturedMutationBatches_.cend(),sameNeed)) {
        error = QStringLiteral("Anciennes demandes V2 non stabilisées."); return false;
    }

    // Prepare everything that can allocate before changing the old authority
    // or scheduling a request. No signal is emitted during this transition.
    try {
        auto fresh = std::make_shared<V2Context>();
        fresh->identity = identity;
        fresh->authority = std::make_shared<V2BackupAuthority>();
        if (!fresh->authority->admit(*owner)) {
            error = QStringLiteral("Nouvelle ancre V2 refusée."); return false;
        }
        fresh->admission = owner->admissionGeneration();
        fresh->live = true;
        auto contexts = v2Contexts_;
        contexts.removeAll(old);
        contexts.push_back(fresh);
        auto gaps = v2CoverageGaps_;
        auto gap = std::find_if(gaps.begin(),gaps.end(),[&](const V2CoverageGap& entry) {
            return samePhysicalVault(entry.vault,identity);
        });
        V2CoverageGap historical{identity,suspension->latestMutationGeneration,
            suspension->latestSessionGeneration,suspension->latestV2SourceGeneration,
            fresh->admission,owner->commitGeneration(),false};
        if (gap == gaps.end()) gaps.push_back(historical);
        else {
            // Keep at least the last known unproven obligation even across a
            // second rupture. Never remove this record upon publication.
            if (gap->latestUnprovenSessionGeneration > historical.latestUnprovenSessionGeneration
                || (gap->latestUnprovenSessionGeneration == historical.latestUnprovenSessionGeneration
                    && gap->latestUnprovenMutationGeneration > historical.latestUnprovenMutationGeneration)) {
                historical.latestUnprovenSessionGeneration = gap->latestUnprovenSessionGeneration;
                historical.latestUnprovenMutationGeneration = gap->latestUnprovenMutationGeneration;
                historical.latestUnprovenV2Generation = gap->latestUnprovenV2Generation;
            }
            *gap = historical;
        }
        quint64 newSession = modificationSessionGeneration_ + 1;
        if (!newSession) ++newSession;
        quint64 newEpoch = nextSuspensionEpoch_ + 1;
        if (!newEpoch) ++newEpoch;
        auto suspensions = generationalSuspensions_;
        auto changed = std::find_if(suspensions.begin(),suspensions.end(),[&](const GenerationalSuspension& entry) {
            return entry.epoch == suspension->epoch && entry.path == old->identity.path
                && entry.device == identity.device && entry.inode == identity.inode && entry.vaultId == identity.vaultId;
        });
        if (changed == suspensions.end()) return false;
        // The new request is not an old commit. It gets its own ordering
        // ordinal, baseline and resume epoch, with no synthetic CRUD event.
        changed->path = source;
        changed->latestSessionGeneration = newSession;
        changed->latestMutationGeneration = 1;
        changed->latestV2SourceGeneration = owner->commitGeneration();
        changed->epoch = newEpoch;
        changed->failureRequestId = changed->resumeRequestId = 0;
        changed->reason = GenerationalBackupSuspensionReason::Unknown;
        changed->diagnostic = QStringLiteral("Ancienne couverture indéterminée ; nouvelle sauvegarde de référence demandée.");
        changed->resumeRequested = true;
        changed->requiresVerifiedSession = true;
        MutationBatch baseline{source,1,newSession,0,identity.device,identity.inode};
        baseline.vaultId = identity.vaultId;
        baseline.v2SourceGeneration = owner->commitGeneration();
        baseline.resumeEpoch = newEpoch;
        auto ready = readyMutationBatches_;
        ready.push_back(baseline);
        const auto announcement = *changed;

        QScopedValueRollback<bool> transition(v2ContinuityTransition_,true);
        stopModificationGrouping();
        modificationSessionPath_ = source;
        modificationSessionVaultId_ = identity.vaultId;
        modificationSessionDevice_ = identity.device;
        modificationSessionInode_ = identity.inode;
        minimumCommitGeneration_ = lastAcceptedCommitGeneration_ = owner->commitGeneration();
        backupGeneration_ = 1;
        nextSuspensionEpoch_ = newEpoch;
        v2Contexts_ = std::move(contexts);
        currentV2Context_ = std::move(fresh);
        v2CoverageGaps_ = std::move(gaps);
        generationalSuspensions_ = std::move(suspensions);
        readyMutationBatches_ = std::move(ready);
        // From here the consent has been consumed even if an observer fails.
        try { publishSuspension(announcement); } catch (...) {}
        try { publishOperationState(stateFor(GenerationalOperationPhase::PendingRequest,baseline)); } catch (...) {}
        // Schedule even if a presentation observer failed. The new request
        // and historical gap remain in memory; no proof is fabricated.
        try { scheduleReadyMutationBatch(); } catch (...) {}
        return true;
    } catch (...) {
        error = QStringLiteral("Préparation de la nouvelle référence V2 impossible."); return false;
    }
}

bool AutomaticBackupCoordinator::requestGenerationalBackup(
    const QString& vaultPath, QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral("Demande de sauvegarde hors du thread propriétaire.");
        return false;
    }
    const QString source = normalizedPath(vaultPath);
    if (!usesGenerationalTrigger() || closing_ || v2ContinuityTransition_ || generationalShutdownDrainRequested_
        || source.isEmpty() || source != modificationSessionPath_
        || modificationSessionGeneration_ == 0
        || modificationSessionVaultId_.size() != 16
        || modificationSessionDevice_ == 0 || modificationSessionInode_ == 0) {
        error = QStringLiteral("Une session authentifiée du coffre est nécessaire.");
        return false;
    }
    if (!globalPreferencesAllowDispatch()) {
        error = QStringLiteral("Configuration globale de sauvegarde indisponible ou invalide.");
        return false;
    }
    if (suspensionFor(source, modificationSessionVaultId_,
            modificationSessionDevice_, modificationSessionInode_)) {
        error = QStringLiteral("Utiliser la relance explicite après l'incident de sauvegarde.");
        return false;
    }
    // The grouping timer is the only outstanding work we may accelerate.
    // Never add a second voluntary copy while an earlier offer, reservation
    // or worker is outstanding, including a worker with an Unknown result.
    if (job_ || activeMutationBatch_ || mutationWorkerState_
        || offeredMutationBatch_ || waitingMutationBatch_
        || !readyMutationBatches_.isEmpty() || !lockCapturedMutationBatches_.isEmpty()
        || manualOperationBlocks(source)) {
        error = QStringLiteral("Une opération de sauvegarde ou du coffre est déjà en cours ou en attente.");
        return false;
    }
    // Carry the authenticated identity, not one re-read from a potentially
    // replaced path. The existing asynchronous preparation revalidates this
    // exact identity while holding its snapshot reservation.
    quint64 generation = scheduledMutationGeneration_;
    const auto watermark = v2Mode_ && currentV2Context_
        ? currentV2Context_->authority->latestSourceGeneration() : std::nullopt;
    if (v2Mode_ && !watermark) {
        error = QStringLiteral("Autorité V2 indisponible."); return false;
    }
    if (generation != 0) {
        if (scheduledSessionGeneration_ != modificationSessionGeneration_) {
            error = QStringLiteral("Génération planifiée incohérente.");
            return false;
        }
        mutationGroupingTimer_.stop();
        scheduledMutationGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
        scheduledSessionGeneration_ = 0;
    } else {
        // Reserve a non-zero binding for the common pipeline without emitting
        // a fake COMMIT or scheduling an automatic backup.
        if (++backupGeneration_ == 0) ++backupGeneration_;
        generation = backupGeneration_;
    }
    MutationBatch batch{source, generation, modificationSessionGeneration_,
        0, modificationSessionDevice_, modificationSessionInode_};
    batch.vaultId = modificationSessionVaultId_;
    batch.v2SourceGeneration = watermark;
    retainReadyMutationBatch(std::move(batch));
    return true;
}

void AutomaticBackupCoordinator::suspendForVaultFailure(const QString& path)
{
    const QString source = normalizedPath(path);
    // An incident concerning a retained export of A must not discard the
    // current authenticated tracking/confirmed commits of an independent B.
    const bool resetCurrent = !v2Mode_ || source.isEmpty()
        || source == modificationSessionPath_
        || (readOnlyVault_ && readOnlyVault_->path == source)
        || (currentV2Context_ && currentV2Context_->identity.path == source);
    if (v2Mode_) revokeV2Contexts(source);
    if (usesGenerationalTrigger() && !source.isEmpty()
        && source == modificationSessionPath_ && modificationSessionVaultId_.size() == 16) {
        MutationBatch seed{source, scheduledMutationGeneration_, scheduledSessionGeneration_,
            0, modificationSessionDevice_, modificationSessionInode_};
        seed.vaultId = modificationSessionVaultId_;
        seed.v2SourceGeneration = scheduledV2SourceGeneration_;
        const auto matches = [&](const MutationBatch& batch) {
            return (batch.path == source || batch.relocatedPath == source)
                && batch.vaultId == seed.vaultId && batch.device == seed.device && batch.inode == seed.inode;
        };
        const auto retain = [&](MutationBatch& batch) {
            if (!matches(batch)) return;
            batch.resumeEpoch = 0;
            if (batch.session > seed.session || (batch.session == seed.session && batch.generation > seed.generation)) {
                seed.session = batch.session;
                seed.generation = batch.generation;
                seed.v2SourceGeneration = batch.v2SourceGeneration;
            }
        };
        for (auto& batch : lockCapturedMutationBatches_) retain(batch);
        for (auto& batch : readyMutationBatches_) retain(batch);
        if (offeredMutationBatch_) retain(*offeredMutationBatch_);
        if (waitingMutationBatch_) retain(*waitingMutationBatch_);
        const bool active = activeMutationBatch_ && matches(*activeMutationBatch_);
        if (active) {
            retain(*activeMutationBatch_);
            activeMutationBatch_->sourceSafetyInvalidated = true;
        }
        if (const auto* existing = suspensionFor(source, seed.vaultId, seed.device, seed.inode)) {
            if (existing->latestSessionGeneration > seed.session
                || (existing->latestSessionGeneration == seed.session && existing->latestMutationGeneration > seed.generation)) {
                seed.session = existing->latestSessionGeneration;
                seed.generation = existing->latestMutationGeneration;
                seed.v2SourceGeneration = existing->latestV2SourceGeneration;
            }
        }
        // Preserve only previously confirmed needs, never fabricate a commit.
        if (seed.generation != 0)
            suspendGenerationalBackup(seed, MutationBackupOutcome::Unknown,
                QStringLiteral("Coffre à vérifier. Déverrouille-le puis relance manuellement la sauvegarde."), true);
        // The existing supervisor retains exclusions until actual termination.
        if (active && job_) job_->cancel();
    }
    if (resetCurrent) trackIdentity({});
    scheduleReadyMutationBatch();
    evaluateGenerationalShutdownDrain();
}

void AutomaticBackupCoordinator::requestPendingMutationsForLock(const QString& path)
{
    if (v2Mode_ && !captureV2Lock(path)) {
        suspendForVaultFailure(path);
        return;
    }
    queuePendingMutationsForLock(path);
}

void AutomaticBackupCoordinator::lockBoundV2Session(const QString& path, bool vaultFailure)
{
    const auto owner = v2Session_.lock();
    if (!v2Mode_ || QThread::currentThread() != thread() || !owner) return;
    quint64 deferredCommit = 0;
    bool captured = false;
    // captureV2Lock's deferred path performs no signal emission or worker
    // cancellation. A missed notification is retained after key cleanup,
    // never turned into an admissible publication state.
    try {
        if (!vaultFailure && !path.isEmpty())
            captured = captureV2Lock(path,&deferredCommit);
    } catch (...) { captured = false; }
    owner->lock();
    if (path.isEmpty()) {
        if (vaultFailure) suspendForVaultFailure(path);
        return;
    }
    try {
        if (deferredCommit) observeCommittedMutation(normalizedPath(path),deferredCommit);
    } catch (...) { captured = false; }
    if (vaultFailure || !captured) {
        suspendForVaultFailure(path);
        return;
    }
    queuePendingMutationsForLock(normalizedPath(path));
}

void AutomaticBackupCoordinator::boundV2OperationSettled()
{
    const auto owner = v2Session_.lock();
    if (!v2Mode_ || QThread::currentThread() != thread() || !owner
        || owner->operationInProgress()) return;
    scheduleReadyMutationBatch();
}

void AutomaticBackupCoordinator::queuePendingMutationsForLock(const QString& path)
{
    readOnlyVault_.reset();
    if (!usesGenerationalTrigger()) return;
    // Locking revokes the authenticated session immediately. Confirmed CRUD
    // generations remain drainable.
    if (generationalShutdownDrainRequested_) {
        // beginGenerationalShutdownDrain() already captured the scheduled
        // generation before GUI cleanup.  Keep the authenticated physical
        // identity until the drain is terminal so that a COMMIT completing
        // concurrently with the lock remains a distinct immediate request.
        mutationGroupingTimer_.stop();
        evaluateGenerationalShutdownDrain();
        return;
    }
    auto captured = takeScheduledMutationBatch(path);
    if (!captured) return;
    const QString source = captured->path;
    const quint64 session = captured->session;
    retainLockCapturedMutationBatch(std::move(*captured));

    // A request is deliberately delivered only after lockVault() has returned:
    // no present or future consumer may delay secret cleanup or lock approval.
    QTimer::singleShot(0, this, [this, source, session] {
        if (!usesGenerationalTrigger() || closing_) return;
        const auto found = std::find_if(lockCapturedMutationBatches_.begin(),
            lockCapturedMutationBatches_.end(), [&](const MutationBatch& batch) {
                return batch.path == source && batch.session == session;
            });
        if (found == lockCapturedMutationBatches_.end()) return;
        MutationBatch batch = std::move(*found);
        lockCapturedMutationBatches_.erase(found);
        retainReadyMutationBatch(std::move(batch));
    });
}

void AutomaticBackupCoordinator::publishGenerationalShutdownDrain(
    GenerationalShutdownDrainState state)
{
    if (generationalShutdownDrainState_ == state) return;
    generationalShutdownDrainState_ = state;
    emit generationalShutdownDrainChanged(std::move(state));
}

quint64 AutomaticBackupCoordinator::latestOutstandingMutationGeneration() const noexcept
{
    quint64 latest = scheduledMutationGeneration_;
    const auto observe = [&latest](const MutationBatch& batch) {
        if (batch.kind == GenerationalBackupRequestKind::CrudGeneration)
            latest = std::max(latest, batch.generation);
    };
    for (const auto& batch : lockCapturedMutationBatches_) observe(batch);
    for (const auto& batch : readyMutationBatches_) observe(batch);
    if (offeredMutationBatch_) observe(*offeredMutationBatch_);
    if (waitingMutationBatch_) observe(*waitingMutationBatch_);
    if (activeMutationBatch_) observe(*activeMutationBatch_);
    for (const auto& suspension : generationalSuspensions_)
        latest = std::max(latest, suspension.latestMutationGeneration);
    return latest;
}

bool AutomaticBackupCoordinator::hasOutstandingGenerationalRequest() const noexcept
{
    return scheduledMutationGeneration_ != 0
        || !lockCapturedMutationBatches_.isEmpty()
        || !readyMutationBatches_.isEmpty()
        || offeredMutationBatch_.has_value()
        || waitingMutationBatch_.has_value()
        || activeMutationBatch_.has_value();
}

void AutomaticBackupCoordinator::captureScheduledMutationForShutdownDrain()
{
    if (!usesGenerationalTrigger() || scheduledMutationGeneration_ == 0)
        return;
    mutationGroupingTimer_.stop();
    const bool valid = !modificationSessionPath_.isEmpty()
        && scheduledSessionGeneration_ == modificationSessionGeneration_
        && modificationSessionDevice_ != 0 && modificationSessionInode_ != 0
        && modificationSessionVaultId_.size() == 16;
    if (!valid) {
        scheduledMutationGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
        scheduledSessionGeneration_ = 0;
        generationalShutdownDrainFailure_ = QStringLiteral(
            "Génération planifiée incohérente ; vidange refusée par prudence.");
        return;
    }
    MutationBatch batch{modificationSessionPath_, scheduledMutationGeneration_,
        scheduledSessionGeneration_, 0, modificationSessionDevice_,
        modificationSessionInode_};
    batch.vaultId = modificationSessionVaultId_;
    batch.v2SourceGeneration = scheduledV2SourceGeneration_;
    scheduledMutationGeneration_ = 0;
    scheduledV2SourceGeneration_.reset();
    scheduledSessionGeneration_ = 0;
    retainReadyMutationBatch(std::move(batch));
}

void AutomaticBackupCoordinator::evaluateGenerationalShutdownDrain()
{
    if (!generationalShutdownDrainRequested_) return;
    GenerationalShutdownDrainState state;
    state.workerAlive = job_ && job_->isActive();
    state.requestPending = hasOutstandingGenerationalRequest();
    state.latestMutationGeneration = latestOutstandingMutationGeneration();
    state.priorV2CoverageIndeterminate = !v2CoverageGaps_.isEmpty();

    if (state.workerAlive) {
        state.status = GenerationalShutdownDrainStatus::WorkerActive;
        state.diagnostic = QStringLiteral(
            "Vidange en attente de la terminaison effective du worker.");
    } else if (!generationalShutdownDrainFailure_.isEmpty()) {
        state.status =
            GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
        state.diagnostic = generationalShutdownDrainFailure_;
    } else if (!generationalSuspensions_.isEmpty()) {
        state.status =
            GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
        state.diagnostic = QStringLiteral(
            "Vidange incomplète : une sauvegarde est suspendue après un échec ou un résultat incertain.");
    } else if (state.requestPending && !globalPreferencesAllowDispatch()) {
        state.status =
            GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
        state.diagnostic = QStringLiteral(
            "Vidange incomplète : la configuration globale de sauvegarde n'est plus admissible.");
    } else if (state.requestPending) {
        state.status = GenerationalShutdownDrainStatus::Draining;
        state.diagnostic = QStringLiteral("Vidange des demandes de sauvegarde en cours.");
    } else {
        state.status = GenerationalShutdownDrainStatus::Completed;
        if (state.priorV2CoverageIndeterminate)
            state.diagnostic = QStringLiteral("Vidange des nouveaux besoins terminée ; une couverture antérieure reste indéterminée.");
    }
    publishGenerationalShutdownDrain(std::move(state));
}

bool AutomaticBackupCoordinator::beginGenerationalShutdownDrain(QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral(
            "Demande de vidange hors du thread propriétaire.");
        return false;
    }
    if (!usesGenerationalTrigger() || closing_) {
        error = QStringLiteral(
            "Vidange générationnelle indisponible dans l'état courant.");
        return false;
    }
    if (!generationalShutdownDrainRequested_) {
        generationalShutdownDrainRequested_ = true;
        captureScheduledMutationForShutdownDrain();
        scheduleReadyMutationBatch();
    }
    evaluateGenerationalShutdownDrain();
    return true;
}

bool AutomaticBackupCoordinator::continueAfterGenerationalShutdownFailure(
    QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral(
            "Reprise après fermeture hors du thread propriétaire.");
        return false;
    }
    if (!usesGenerationalTrigger() || closing_
        || !generationalShutdownDrainRequested_
        || generationalShutdownDrainState_.status
            != GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension) {
        error = QStringLiteral(
            "La vidange générationnelle n'est pas dans un état d'échec terminal.");
        return false;
    }
    if ((job_ && job_->isActive()) || activeMutationBatch_
        || mutationWorkerState_) {
        error = QStringLiteral(
            "Un worker de sauvegarde peut encore agir ; reprise locale refusée.");
        return false;
    }

    // Preserve every suspension and retained CRUD need; only the close intent
    // is withdrawn. The GUI may still be authenticated, or may have locked
    // meanwhile. A later retry remains explicit and revalidates admission.
    generationalShutdownDrainRequested_ = false;
    generationalShutdownDrainFailure_.clear();
    publishGenerationalShutdownDrain({});
    return true;
}

bool AutomaticBackupCoordinator::globalPreferencesMatch(
    const GlobalBackupPreferencesResult& configuration) const noexcept
{
    return globalBackupPreferences_
        && globalBackupPreferences_->status == configuration.status
        && globalBackupPreferences_->preferences == configuration.preferences
        && globalBackupPreferences_->sourceFile == configuration.sourceFile
        && globalBackupPreferences_->sourceIdentity
            == configuration.sourceIdentity;
}

bool AutomaticBackupCoordinator::globalPreferencesAllowDispatch() const noexcept
{
    // Foundation tests may inject prepared requests without a persistent
    // configuration owner. A real integration owner explicitly closes that
    // injection boundary before exposing an authenticated session.
    return globalBackupPreferences_
        ? globalBackupPreferences_->valid()
        : !globalPreferencesInitializationRequired_;
}

void AutomaticBackupCoordinator::retainCrudAfterConfigurationInvalidation(
    MutationBatch batch)
{
    if (batch.kind != GenerationalBackupRequestKind::CrudGeneration) return;
    batch.requestId = 0;
    batch.destination.clear();
    const auto existing = std::find_if(readyMutationBatches_.begin(),
        readyMutationBatches_.end(), [&](const MutationBatch& candidate) {
            return candidate.kind == GenerationalBackupRequestKind::CrudGeneration
                && candidate.path == batch.path
                && candidate.device == batch.device
                && candidate.inode == batch.inode
                && candidate.session == batch.session;
        });
    if (existing == readyMutationBatches_.end())
        readyMutationBatches_.push_back(std::move(batch));
    else if (batch.generation > existing->generation) {
        existing->generation = batch.generation;
        existing->v2SourceGeneration = batch.v2SourceGeneration;
    }
}

void AutomaticBackupCoordinator::invalidatePreparedRequestsForGlobalPreferences()
{
    const auto invalidateSingle = [&](std::optional<MutationBatch>& batch) {
        if (!batch) return;
        const quint64 invalidated = batch->requestId;
        MutationBatch retained = std::move(*batch);
        batch.reset();
        retainCrudAfterConfigurationInvalidation(std::move(retained));
        if (invalidated != 0)
            emit generationalBackupRequestInvalidated(invalidated);
    };
    invalidateSingle(offeredMutationBatch_);
    invalidateSingle(waitingMutationBatch_);
    mutationContentionTimer_.stop();
    mutationContentionCycle_ = false;

    scheduleReadyMutationBatch();
}

void AutomaticBackupCoordinator::applyGlobalBackupPreferences(
    GlobalBackupPreferencesResult configuration)
{
    if (QThread::currentThread() != thread() || !usesGenerationalTrigger())
        return;
    if (globalPreferencesMatch(configuration)) return;
    globalBackupPreferences_ = std::move(configuration);
    invalidatePreparedRequestsForGlobalPreferences();
    evaluateGenerationalShutdownDrain();
}

void AutomaticBackupCoordinator::requireGlobalBackupPreferencesInitialization()
{
    if (QThread::currentThread() != thread() || !usesGenerationalTrigger()
        || globalPreferencesInitializationRequired_)
        return;
    globalPreferencesInitializationRequired_ = true;
    if (globalBackupPreferences_) return;
    invalidatePreparedRequestsForGlobalPreferences();
    evaluateGenerationalShutdownDrain();
}

void AutomaticBackupCoordinator::reloadGlobalBackupPreferencesAsync(
    const QString& settingsFile, bool persistenceConfirmed)
{
    if (QThread::currentThread() != thread() || !usesGenerationalTrigger())
        return;
    const quint64 serial = ++globalPreferencesReloadSerial_;
    GlobalBackupPreferencesResult pending;
    pending.status = GlobalBackupPreferencesStatus::ReadError;
    pending.sourceFile = settingsFile;
    pending.diagnostic = QStringLiteral(
        "Préférences modifiées ; relecture sécurisée en cours.");
    applyGlobalBackupPreferences(std::move(pending));

    std::shared_ptr<GlobalBackupPreferencesResult> result;
    QObject* delivery = nullptr;
    QThread* task = nullptr;
    try {
        result = std::make_shared<GlobalBackupPreferencesResult>();
        delivery = new QObject;
        task = QThread::create([settingsFile, persistenceConfirmed, result] {
            try {
                *result = GlobalBackupPreferencesStore(settingsFile).load();
                if (!persistenceConfirmed) {
                    result->status = GlobalBackupPreferencesStatus::WriteError;
                    result->diagnostic = QStringLiteral(
                        "Modification visible, mais persistance des préférences non confirmée.");
                }
            } catch (...) {
                result->status = GlobalBackupPreferencesStatus::ReadError;
                result->sourceFile = settingsFile;
                result->diagnostic = QStringLiteral(
                    "Relecture des préférences globales interrompue.");
            }
        });
    } catch (...) {
        delete delivery;
        return; // The immediate fail-closed state remains authoritative.
    }
    const QPointer<AutomaticBackupCoordinator> guarded(this);
    connect(task, &QThread::finished, delivery,
        [task, delivery, guarded, serial, result] {
            if (guarded && guarded->globalPreferencesReloadSerial_ == serial)
                guarded->applyGlobalBackupPreferences(std::move(*result));
            task->deleteLater();
            delivery->deleteLater();
        }, Qt::QueuedConnection);
    task->start();
}

GenerationalOperationState AutomaticBackupCoordinator::stateFor(
    GenerationalOperationPhase phase, const MutationBatch& batch,
    bool reservationHeld, bool workerAlive) const
{
    GenerationalOperationState state;
    state.phase = phase;
    state.kind = batch.kind;
    state.vaultPath = batch.path;
    state.mutationGeneration = batch.generation;
    state.sessionGeneration = batch.session;
    state.requestId = batch.requestId;
    state.reservationHeld = reservationHeld;
    state.workerAlive = workerAlive;
    return state;
}

void AutomaticBackupCoordinator::publishOperationState(GenerationalOperationState state)
{
    lastGenerationalOperationState_ = state;
    emit generationalOperationStateChanged(std::move(state));
}

GenerationalOperationState AutomaticBackupCoordinator::generationalOperationState(
    const QString& vaultPath) const
{
    const QString source = normalizedPath(vaultPath);
    if (!usesGenerationalTrigger() || source.isEmpty()) return {};
    const auto matches = [&](const MutationBatch& batch) { return batch.path == source; };
    const bool relocatedActive = activeMutationBatch_
        && activeMutationBatch_->relocatedPath == source;
    if (mutationWorkerState_
        && (mutationWorkerState_->vaultPath == source || relocatedActive))
        return *mutationWorkerState_;
    if (activeMutationBatch_ && (matches(*activeMutationBatch_) || relocatedActive))
        return stateFor(GenerationalOperationPhase::AttemptActive,
            *activeMutationBatch_, false, false);
    if (waitingMutationBatch_ && matches(*waitingMutationBatch_))
        return stateFor(GenerationalOperationPhase::WaitingForReservation,
            *waitingMutationBatch_);
    if (offeredMutationBatch_ && matches(*offeredMutationBatch_))
        return stateFor(GenerationalOperationPhase::OfferedRequest,
            *offeredMutationBatch_);
    const auto ready = std::find_if(readyMutationBatches_.cbegin(),
        readyMutationBatches_.cend(), matches);
    if (ready != readyMutationBatches_.cend())
        return stateFor(GenerationalOperationPhase::PendingRequest, *ready);
    const auto captured = std::find_if(lockCapturedMutationBatches_.cbegin(),
        lockCapturedMutationBatches_.cend(), matches);
    if (captured != lockCapturedMutationBatches_.cend())
        return stateFor(GenerationalOperationPhase::PendingRequest, *captured);
    if (scheduledMutationGeneration_ != 0 && modificationSessionPath_ == source) {
        MutationBatch scheduled{source, scheduledMutationGeneration_,
            scheduledSessionGeneration_, 0, modificationSessionDevice_,
            modificationSessionInode_};
        scheduled.vaultId = modificationSessionVaultId_;
        return stateFor(GenerationalOperationPhase::PendingRequest, scheduled);
    }
    if (lastGenerationalOperationState_
        && lastGenerationalOperationState_->vaultPath == source)
        return *lastGenerationalOperationState_;
    return {};
}

BackupUserOperationAdmission AutomaticBackupCoordinator::admitUserOperation(
    BackupUserOperation operation, const QString& vaultPath) const
{
    BackupUserOperationAdmission admission;
    const QString source = normalizedPath(vaultPath);
    if (usesGenerationalTrigger() && generationalShutdownDrainRequested_) {
        admission.compatible = false;
        admission.diagnostic = QStringLiteral(
            "Opération manuelle différée : la vidange de fermeture est en cours.");
        return admission;
    }
    if (usesGenerationalTrigger() && manualOperationBlocks(source)) {
        admission.compatible = false;
        admission.diagnostic = operation == BackupUserOperation::ManualExport
            ? QStringLiteral("Export différé : une autre opération manuelle possède déjà l'admission de ce coffre.")
            : QStringLiteral("Restauration différée : une autre opération manuelle possède déjà l'admission de ce coffre.");
        return admission;
    }
    admission.blockingState = generationalOperationState(vaultPath);
    if (!blocksUserOperation(admission.blockingState.phase)) return admission;
    admission.compatible = false;
    admission.diagnostic = operation == BackupUserOperation::ManualExport
        ? QStringLiteral("Export différé : une sauvegarde automatique concernant ce coffre est en préparation ou encore supervisée.")
        : QStringLiteral("Restauration différée : une sauvegarde automatique concernant ce coffre est en préparation ou encore supervisée.");
    return admission;
}

ManualBackupOperationAdmission AutomaticBackupCoordinator::acquireUserOperation(
    BackupUserOperation operation, const QString& vaultPath, QString& error,
    std::optional<PreparedManualExportDestination> exportDestination)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral(
            "Admission d'opération manuelle hors du thread propriétaire.");
        return {};
    }
    const QString source = normalizedPath(vaultPath);
    if (source.isEmpty() || closing_ || generationalShutdownDrainRequested_) {
        error = QStringLiteral(
            "Chemin de coffre invalide ou coordinateur en cours de fermeture.");
        return {};
    }
    if (isManagedBackupZone(source) && (operation != BackupUserOperation::ManualExport
        || !readOnlyVault_ || readOnlyVault_->path != source)) {
        error = QStringLiteral("Une consultation authentifiée est nécessaire pour créer une copie de travail.");
        return {};
    }
    // Restoration has its own exclusive reservation/opaque authorization
    // after logical admission. Only export needs the public exact-state
    // authority captured from the unlocked session before locking.
    const bool v2Export = v2Mode_ && operation == BackupUserOperation::ManualExport;
    if (v2Export) {
        std::string destinationError;
        if (!exportDestination || !backup_protocol_v2::path(exportDestination->path)
            || exportDestination->path == source || !exportDestination->directory.inode
            || !checkIndependentVaultDestination(exportDestination->path.toStdString(),destinationError)) {
            error = destinationError.empty() ? QStringLiteral("Destination d'export V2 non préparée ou invalide.")
                : QString::fromStdString(destinationError);
            return {};
        }
    } else if (exportDestination) {
        error = QStringLiteral("Préparation de destination incompatible avec cette opération."); return {};
    }
    const auto diagnostic = admitUserOperation(operation, source);
    if (!diagnostic.compatible) {
        error = diagnostic.diagnostic;
        return {};
    }
    try {
        auto state = std::make_shared<ManualBackupOperationAdmission::State>();
        state->operation = operation;
        state->path = source;
        if (!usesGenerationalTrigger()) {
            error = QStringLiteral("Mode de sauvegarde inconnu.");
            return {};
        }
        if (++nextManualOperationId_ == 0) ++nextManualOperationId_;
        state->owner = this;
        state->id = nextManualOperationId_;
        if (readOnlyVault_ && source == readOnlyVault_->path) {
            state->vaultId = readOnlyVault_->vaultId;
            state->device = readOnlyVault_->device;
            state->inode = readOnlyVault_->inode;
        } else if (source == modificationSessionPath_) {
            state->vaultId = modificationSessionVaultId_;
            state->device = modificationSessionDevice_;
            state->inode = modificationSessionInode_;
        }
        if (v2Export) {
            const auto owner = v2Session_.lock();
            const auto before = owner ? owner->evidence() : std::nullopt;
            if (!before || owner->operationInProgress() || source != vaultPath
                || v2Identity(*owner,*before).path != source) {
                error = QStringLiteral("Session d'export V2 authentifiée nécessaire."); return {};
            }
            const auto identity = v2Identity(*owner,*before);
            std::string diagnostic;
            storage::VaultFilePin pin;
            const bool managed = isManagedBackupZone(source);
            if (!state->exportReservation.tryReserve(source.toStdString(),diagnostic)
                || !state->exportReservation.matchesReservation(source.toStdString(),diagnostic)
                || !pin.open(source.toStdString(),managed ? storage::VaultFileMode::Readable
                    : storage::VaultFileMode::Writable,diagnostic)
                || quint64(pin.identity().st_dev) != identity.device
                || quint64(pin.identity().st_ino) != identity.inode
                || !pin.companions(managed ? storage::VaultCompanions::None
                    : storage::VaultCompanions::AllowRollbackJournal,diagnostic)
                || !state->exportReservation.matchesReservation(source.toStdString(),diagnostic)
                || owner->evidence() != before) {
                if (error.isEmpty()) error = diagnostic.empty()
                    ? QStringLiteral("Identité ou réservation exclusive V2 non confirmée.")
                    : QString::fromStdString(diagnostic);
                return {};
            }
            state->vaultId = identity.vaultId;
            state->device = identity.device;
            state->inode = identity.inode;
            state->exportSession = owner;
            state->exportDestination = std::move(exportDestination);
            state->exportAuthority = std::make_shared<V2BackupAuthority>();
            if (!state->exportAuthority->admit(*owner)) {
                error = QStringLiteral("Ancre publique d'export refusée."); return {};
            }
            state->exportAnchor = state->exportAuthority->begin(state->id,owner->commitGeneration(),
                V2BackupAuthority::Mode::ExactExport,*owner);
            if (!state->exportAnchor) {
                error = QStringLiteral("État exact d'export non admis."); return {};
            }
        }
        manualOperations_.push_back({state->id, state});
        return ManualBackupOperationAdmission(std::move(state));
    } catch (...) {
        error = QStringLiteral(
            "Impossible de conserver l'admission de l'opération manuelle.");
        return {};
    }
}

bool AutomaticBackupCoordinator::manualOperationBlocks(const QString& path) const
{
    if (!usesGenerationalTrigger() || path.isEmpty()) return false;
    return std::any_of(manualOperations_.cbegin(), manualOperations_.cend(),
        [&](const ManualOperationRecord& record) {
            return record.state
                && record.state->active.load(std::memory_order_acquire)
                && record.state->path == path;
        });
}

void AutomaticBackupCoordinator::releaseManualOperation(quint64 id) noexcept
{
    if (QThread::currentThread() != thread()) {
        const QPointer<AutomaticBackupCoordinator> guarded(this);
        QMetaObject::invokeMethod(this, [guarded, id] {
            if (guarded) guarded->releaseManualOperation(id);
        }, Qt::QueuedConnection);
        return;
    }
    manualOperations_.erase(std::remove_if(manualOperations_.begin(),
        manualOperations_.end(), [id](const ManualOperationRecord& record) {
            if (record.id != id) return false;
            if (record.state) record.state->abandonUnstartedExport();
            return true;
        }), manualOperations_.end());
    scheduleReadyMutationBatch();
    evaluateGenerationalShutdownDrain();
}

std::optional<AutomaticBackupCoordinator::MutationBatch>
AutomaticBackupCoordinator::takeScheduledMutationBatch(const QString& expectedPath)
{
    if (!usesGenerationalTrigger()) return {};
    const QString source = expectedPath.isEmpty()
        ? modificationSessionPath_
        : QDir::cleanPath(QFileInfo(expectedPath).absoluteFilePath());
    const bool pending = !closing_
        && !source.isEmpty()
        && source == modificationSessionPath_
        && scheduledMutationGeneration_ != 0
        && scheduledSessionGeneration_ == modificationSessionGeneration_
        && modificationSessionDevice_ != 0
        && modificationSessionInode_ != 0;
    std::optional<MutationBatch> batch;
    if (pending) {
        batch = MutationBatch{source, scheduledMutationGeneration_,
            scheduledSessionGeneration_, 0,
            modificationSessionDevice_, modificationSessionInode_};
        batch->vaultId = modificationSessionVaultId_;
        batch->v2SourceGeneration = scheduledV2SourceGeneration_;
    }
    // End the unlocked session synchronously. This both cancels its deadline
    // and makes a repeated/reentrant lock unable to capture the same generation.
    stopModificationGrouping();
    return batch;
}
void AutomaticBackupCoordinator::retainLockCapturedMutationBatch(MutationBatch batch)
{
    if (!usesGenerationalTrigger()) return;
    if (suspensionFor(batch.path, batch.vaultId, batch.device, batch.inode)
        && batch.resumeEpoch == 0) {
        retainSuspendedNeed(batch);
        return;
    }
    const auto existing = std::find_if(lockCapturedMutationBatches_.begin(),
        lockCapturedMutationBatches_.end(), [&](const MutationBatch& value) {
            return value.path == batch.path && value.session == batch.session;
        });
    if (existing == lockCapturedMutationBatches_.end()) {
        lockCapturedMutationBatches_.push_back(std::move(batch));
        publishOperationState(stateFor(GenerationalOperationPhase::PendingRequest,
            lockCapturedMutationBatches_.constLast()));
    } else {
        if (batch.generation > existing->generation) {
            existing->generation = batch.generation;
            existing->v2SourceGeneration = batch.v2SourceGeneration;
        }
        publishOperationState(stateFor(
            GenerationalOperationPhase::PendingRequest, *existing));
    }
}
void AutomaticBackupCoordinator::retainReadyMutationBatch(MutationBatch batch)
{
    const QString retainedPath = batch.path;
    const quint64 retainedDevice = batch.device;
    const quint64 retainedInode = batch.inode;
    const bool validCrud = batch.kind == GenerationalBackupRequestKind::CrudGeneration
        && batch.generation != 0;
    if (!usesGenerationalTrigger() || closing_ || batch.path.isEmpty()
        || !validCrud || batch.session == 0
        || batch.device == 0 || batch.inode == 0 || batch.vaultId.size() != 16)
        return;
    if (suspensionFor(batch.path, batch.vaultId, batch.device, batch.inode)
        && batch.resumeEpoch == 0) {
        retainSuspendedNeed(batch);
        return;
    }
    const auto existing = std::find_if(readyMutationBatches_.begin(), readyMutationBatches_.end(),
        [&](const MutationBatch& value) {
            const bool samePhysicalVault = value.path == batch.path
                && value.device == batch.device && value.inode == batch.inode;
            if (!samePhysicalVault) return false;
            if (generationalShutdownDrainRequested_) return false;
            return value.session == batch.session;
        });
    if (existing == readyMutationBatches_.end())
        readyMutationBatches_.push_back(std::move(batch));
    else if (batch.generation > existing->generation) {
        existing->generation = batch.generation;
        existing->v2SourceGeneration = batch.v2SourceGeneration;
    }
    const auto pending = std::find_if(readyMutationBatches_.cbegin(),
        readyMutationBatches_.cend(), [&](const MutationBatch& value) {
            return value.path == retainedPath && value.device == retainedDevice
                && value.inode == retainedInode;
        });
    if (pending != readyMutationBatches_.cend())
        publishOperationState(stateFor(
            GenerationalOperationPhase::PendingRequest, *pending));
    scheduleReadyMutationBatch();
    evaluateGenerationalShutdownDrain();
}

GenerationalBackupRequestOffer AutomaticBackupCoordinator::offerFor(
    const MutationBatch& batch) const
{
    GenerationalBackupRequestOffer offer;
    offer.kind = batch.kind;
    offer.vaultPath = batch.path;
    offer.vault = {batch.path, batch.vaultId, batch.device, batch.inode};
    offer.requestId = batch.requestId;
    offer.mutationGeneration = batch.generation;
    return offer;
}
void AutomaticBackupCoordinator::scheduleReadyMutationBatch()
{
    if (!usesGenerationalTrigger() || !globalPreferencesAllowDispatch()
        || mutationDispatchQueued_ || closing_ || activeMutationBatch_
        || offeredMutationBatch_ || waitingMutationBatch_ || readyMutationBatches_.isEmpty())
        return;
    if (std::none_of(readyMutationBatches_.cbegin(), readyMutationBatches_.cend(),
            [&](const MutationBatch& batch) {
                return !manualOperationBlocks(batch.path);
            }))
        return;
    mutationDispatchQueued_ = true;
    QTimer::singleShot(0, this, [this] {
        mutationDispatchQueued_ = false;
        if (usesGenerationalTrigger()) dispatchReadyMutationBatch();
    });
}
void AutomaticBackupCoordinator::dispatchReadyMutationBatch()
{
    if (v2Mode_) {
        const auto owner = v2Session_.lock();
        if (!owner || owner->operationInProgress()) return;
    }
    if (!usesGenerationalTrigger() || !globalPreferencesAllowDispatch()
        || closing_ || activeMutationBatch_
        || offeredMutationBatch_ || waitingMutationBatch_
        || readyMutationBatches_.isEmpty())
        return;
    const auto eligible = std::find_if(readyMutationBatches_.cbegin(),
        readyMutationBatches_.cend(), [&](const MutationBatch& batch) {
            return !manualOperationBlocks(batch.path);
        });
    if (eligible == readyMutationBatches_.cend()) return;
    const qsizetype eligibleIndex = std::distance(
        readyMutationBatches_.cbegin(), eligible);
    MutationBatch batch = readyMutationBatches_.takeAt(eligibleIndex);
    if (++nextMutationRequestId_ == 0) ++nextMutationRequestId_;
    batch.requestId = nextMutationRequestId_;
    if (batch.resumeEpoch != 0) {
        auto* suspension = suspensionFor(
            batch.path, batch.vaultId, batch.device, batch.inode);
        if (!suspension || suspension->epoch != batch.resumeEpoch
            || !suspension->resumeRequested) {
            publishOperationState(stateFor(
                GenerationalOperationPhase::Cancelled, batch));
            scheduleReadyMutationBatch();
            return;
        }
        suspension->resumeRequestId = batch.requestId;
        publishSuspension(*suspension);
    }
    offeredMutationBatch_ = batch;
    publishOperationState(stateFor(
        GenerationalOperationPhase::OfferedRequest, batch));
    emit generationalBackupRequested(offerFor(batch));
    evaluateGenerationalShutdownDrain();
}
void AutomaticBackupCoordinator::retryMutationBatchAfterRelease()
{
    if (!usesGenerationalTrigger() || !globalPreferencesAllowDispatch()
        || closing_ || activeMutationBatch_ || offeredMutationBatch_
        || !waitingMutationBatch_ || !mutationContentionCycle_
        || manualOperationBlocks(waitingMutationBatch_->path))
        return;
    MutationBatch batch = std::move(*waitingMutationBatch_);
    waitingMutationBatch_.reset();
    if (++nextMutationRequestId_ == 0) ++nextMutationRequestId_;
    batch.requestId = nextMutationRequestId_;
    if (batch.resumeEpoch != 0) {
        auto* suspension = suspensionFor(
            batch.path, batch.vaultId, batch.device, batch.inode);
        if (!suspension || suspension->epoch != batch.resumeEpoch
            || !suspension->resumeRequested)
            return;
        suspension->resumeRequestId = batch.requestId;
        publishSuspension(*suspension);
    }
    offeredMutationBatch_ = batch;
    publishOperationState(stateFor(
        GenerationalOperationPhase::OfferedRequest, batch));
    emit generationalBackupRequested(offerFor(batch));
    evaluateGenerationalShutdownDrain();
}
void AutomaticBackupCoordinator::settleUnstartedMutationBatch(MutationBatch batch,
    BackupOutcome outcome, const QString& diagnostic)
{
    if (!usesGenerationalTrigger()) return;
    mutationContentionTimer_.stop();
    mutationContentionCycle_ = false;
    const auto terminalPhase = outcome == BackupOutcome::CancelledBeforePublication
        ? GenerationalOperationPhase::Cancelled
        : GenerationalOperationPhase::Completed;
    const MutationBackupOutcome coarseOutcome = mutationOutcome(outcome);
    if (coarseOutcome != MutationBackupOutcome::Published)
        suspendGenerationalBackup(batch, coarseOutcome, diagnostic);
    if (!diagnostic.isEmpty())
        emit mutationBatchDiagnostic(batch.path, batch.generation, diagnostic);
    publishOperationState(stateFor(terminalPhase, batch));
    MutationBackupResult result{batch.path, batch.generation,
        batch.requestId, mutationOutcome(outcome), outcome, diagnostic, {}};
    if (v2Mode_) result.priorV2Coverage = v2CoverageGap({batch.path,batch.vaultId,batch.device,batch.inode});
    emit mutationBatchSettled(std::move(result));
    scheduleReadyMutationBatch();
    evaluateGenerationalShutdownDrain();
}
void AutomaticBackupCoordinator::expireMutationContention()
{
    if (!usesGenerationalTrigger() || !mutationContentionCycle_) return;
    std::optional<MutationBatch> expired;
    if (waitingMutationBatch_) {
        expired = std::move(waitingMutationBatch_);
        waitingMutationBatch_.reset();
    } else if (offeredMutationBatch_) {
        expired = std::move(offeredMutationBatch_);
        offeredMutationBatch_.reset();
    }
    if (!expired) {
        mutationContentionCycle_ = false;
        return;
    }
    settleUnstartedMutationBatch(std::move(*expired), BackupOutcome::FailedBeforePublication,
        QStringLiteral("Réservation d'instantané toujours indisponible ; sauvegarde non démarrée."));
}
bool AutomaticBackupCoordinator::markMutationBackupStarted(
    quint64 requestId, const QString& path, quint64 generation, QString destination)
{
    if (v2Mode_) return false;
    return markMutationBackupStartedInternal(requestId,path,generation,std::move(destination));
}
bool AutomaticBackupCoordinator::markMutationBackupStartedInternal(
    quint64 requestId, const QString& path, quint64 generation, QString destination)
{
    if (!usesGenerationalTrigger() || closing_ || activeMutationBatch_ || !offeredMutationBatch_
        || offeredMutationBatch_->kind != GenerationalBackupRequestKind::CrudGeneration
        || requestId == 0 || requestId != offeredMutationBatch_->requestId
        || generation != offeredMutationBatch_->generation)
        return false;
    const QString source = path.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (source != offeredMutationBatch_->path) return false;
    if (!destination.isEmpty()) {
        destination = QDir::cleanPath(QFileInfo(destination).absoluteFilePath());
        if (!backup_protocol::validPath(destination)) return false;
    }
    mutationContentionTimer_.stop();
    mutationContentionCycle_ = false;
    offeredMutationBatch_->destination = std::move(destination);
    activeMutationBatch_ = std::move(offeredMutationBatch_);
    offeredMutationBatch_.reset();
    publishOperationState(stateFor(
        GenerationalOperationPhase::AttemptActive, *activeMutationBatch_));
    return true;
}
bool AutomaticBackupCoordinator::markMutationBackupFinished(
    quint64 requestId, MutationBackupOutcome outcome,
    std::optional<MutationBackupPublicationReceipt> receipt)
{
    if (v2Mode_ || !usesGenerationalTrigger() || !activeMutationBatch_
        || activeMutationBatch_->kind
            != GenerationalBackupRequestKind::CrudGeneration)
        return false;
    BackupResult result;
    switch (outcome) {
    case MutationBackupOutcome::Published:
        result.outcome = BackupOutcome::Published;
        if (receipt) {
            result.receipt = receipt->evidence;
            result.publishedPath = receipt->destination;
        }
        break;
    case MutationBackupOutcome::Failed:
        result.outcome = BackupOutcome::FailedBeforePublication;
        break;
    case MutationBackupOutcome::Unknown:
        result.outcome = BackupOutcome::Unknown;
        break;
    }
    return finishMutationBackup(requestId, std::move(result), std::move(receipt));
}
void AutomaticBackupCoordinator::removeCoveredV2Needs(const MutationBatch& completed, quint64 covered)
{
    const auto matches = [&](const MutationBatch& need) {
        return need.vaultId == completed.vaultId && need.device == completed.device
            && need.inode == completed.inode && need.v2SourceGeneration
            && *need.v2SourceGeneration <= covered;
    };
    const auto erase = [&](QVector<MutationBatch>& needs) {
        needs.erase(std::remove_if(needs.begin(),needs.end(),matches),needs.end());
    };
    erase(readyMutationBatches_);
    erase(lockCapturedMutationBatches_);
    if (scheduledMutationGeneration_ && scheduledV2SourceGeneration_
        && *scheduledV2SourceGeneration_ <= covered
        && modificationSessionVaultId_ == completed.vaultId
        && modificationSessionDevice_ == completed.device
        && modificationSessionInode_ == completed.inode) {
        mutationGroupingTimer_.stop();
        scheduledMutationGeneration_ = 0;
        scheduledSessionGeneration_ = 0;
        scheduledV2SourceGeneration_.reset();
    }
    // No offer or contention token is allowed to coexist with an active job.
    // A suspension is cleared solely by the existing matching resume epoch.
}

bool AutomaticBackupCoordinator::finishMutationBackup(
    quint64 requestId, BackupResult result,
    std::optional<MutationBackupPublicationReceipt> publication,
    bool workerTerminated)
{
    if (!usesGenerationalTrigger() || !activeMutationBatch_ || requestId == 0
        || requestId != activeMutationBatch_->requestId)
        return false;
    const MutationBatch completed = *activeMutationBatch_;
    if (completed.sourceSafetyInvalidated && result.outcome == BackupOutcome::Published) {
        result = {BackupOutcome::Unknown, QStringLiteral("Coffre à vérifier ; publication non confirmée.")};
        publication.reset();
    }
    constexpr quint64 completedSessionGeneration = 0;
    const MutationBackupOutcome outcome = mutationOutcome(result.outcome);
    if (outcome == MutationBackupOutcome::Published) {
        if (v2Mode_ && (!workerTerminated || !publication || !publication->v2Proof
            || !publication->coveredV2Generation || !completed.v2SourceGeneration
            || *publication->coveredV2Generation < *completed.v2SourceGeneration
            || publication->v2Proof->token != requestId
            || publication->v2Proof->coveredGeneration != *publication->coveredV2Generation
            || QByteArray(reinterpret_cast<const char*>(publication->v2Proof->reference.vaultId.data()),
                qsizetype(publication->v2Proof->reference.vaultId.size())) != completed.vaultId))
            return false;
        if (!publication || !result.receipt
            || publication->requestId != completed.requestId
            || publication->generation != completed.generation
            || publication->kind != completed.kind
            || publication->sessionGeneration != completedSessionGeneration
            || publication->vaultPath != completed.path
            || completed.destination.isEmpty()
            || publication->destination != completed.destination
            || result.publishedPath != completed.destination
            || publication->evidence != *result.receipt
            || !publication->evidence.permitsPublication())
            return false;
    } else if (publication) {
        return false;
    }
    const bool workerStillAlive = mutationWorkerState_
        && mutationWorkerState_->requestId == completed.requestId
        && job_ && job_->isActive();
    const QString suspensionDiagnostic = result.diagnostic;
    if (outcome != MutationBackupOutcome::Published)
        suspendGenerationalBackup(completed, outcome, suspensionDiagnostic);
    activeMutationBatch_.reset();
    const auto covered = publication ? publication->coveredV2Generation : std::nullopt;
    std::optional<V2CoverageGap> priorCoverage;
    bool recoveryPublication = false;
    if (v2Mode_) {
        const VaultFileIdentity identity{completed.path,completed.vaultId,completed.device,completed.inode};
        for (auto& gap : v2CoverageGaps_) {
            if (!samePhysicalVault(gap.vault,identity)) continue;
            const auto* suspension = suspensionFor(completed.relocatedPath.isEmpty() ? completed.path : completed.relocatedPath,
                completed.vaultId,completed.device,completed.inode);
            if (!gap.baselinePublished && outcome == MutationBackupOutcome::Published
                && covered && *covered >= gap.baselineV2Generation && completed.resumeEpoch != 0
                && suspension && suspension->epoch == completed.resumeEpoch
                && suspension->resumeRequestId == completed.requestId) {
                gap.baselinePublished = true;
                recoveryPublication = true;
            }
            priorCoverage = gap;
            break;
        }
    }
    if (outcome == MutationBackupOutcome::Published) {
        auto effective = completed;
        if (v2Mode_ && covered) {
            effective.v2SourceGeneration = covered;
            removeCoveredV2Needs(completed,*covered);
        }
        clearSuspensionAfterPublishedResume(effective);
    }
    if (v2Mode_) pruneV2Contexts();
    if (!workerStillAlive)
        publishOperationState(stateFor(
            GenerationalOperationPhase::Completed, completed));
    std::optional<BackupResult> confirmedPublication;
    if (outcome == MutationBackupOutcome::Published && workerTerminated)
        confirmedPublication = result;
    emit mutationBatchSettled(MutationBackupResult{completed.path,
        completed.generation, completed.requestId, outcome, result.outcome,
        std::move(result.diagnostic), std::move(publication), completed.kind,
        completedSessionGeneration, std::move(confirmedPublication),
        workerTerminated, covered, std::move(priorCoverage), recoveryPublication});
    // A terminal failure is retained by the volatile suspension instead of
    // being requeued. Only an explicit resume can create the next attempt.
    scheduleReadyMutationBatch();
    evaluateGenerationalShutdownDrain();
    return true;
}
bool AutomaticBackupCoordinator::startMutationBackupSnapshot(
    quint64 requestId, const QString& path, quint64 generation, const QString& destination,
    storage::VaultOperationGuard access,
    std::optional<SnapshotDirectoryIdentity> directory, QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral(
            "Consommation de la génération CRUD hors du thread propriétaire.");
        return false;
    }
    if (v2Mode_) {
        error = QStringLiteral("Une destination préparée et une autorité V2 sont obligatoires."); return false;
    }
    if (!usesGenerationalTrigger()) {
        error = QStringLiteral("Le moteur générationnel n'est pas sélectionné.");
        return false;
    }
    if (!globalPreferencesAllowDispatch() || closing_ || activeMutationBatch_) {
        error = QStringLiteral("Une sauvegarde générationnelle est déjà active ou le coordinateur se ferme.");
        return false;
    }
    const QString source = path.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    const QString target = destination.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(destination).absoluteFilePath());
    if (!offeredMutationBatch_ || requestId == 0
        || offeredMutationBatch_->kind != GenerationalBackupRequestKind::CrudGeneration
        || requestId != offeredMutationBatch_->requestId
        || generation != offeredMutationBatch_->generation
        || source != offeredMutationBatch_->path) {
        error = QStringLiteral("Demande générationnelle absente, obsolète ou incohérente.");
        return false;
    }
    if (!backup_protocol::validPath(target) || target != destination) {
        error = QStringLiteral("Destination générationnelle invalide ou non canonique.");
        return false;
    }
    std::string accessError;
    if (!access.matchesSnapshotAccess(source.toStdString(), accessError)) {
        if (access.contended()) {
            waitingMutationBatch_ = std::move(offeredMutationBatch_);
            offeredMutationBatch_.reset();
            if (!mutationContentionCycle_) {
                mutationContentionCycle_ = true;
                mutationContentionTimer_.start();
            }
            publishOperationState(stateFor(
                GenerationalOperationPhase::WaitingForReservation,
                *waitingMutationBatch_));
            error = QStringLiteral("Réservation d'instantané temporairement indisponible ; attente d'une libération.");
            return false;
        }
        if (access.attempted()) {
            MutationBatch rejected = std::move(*offeredMutationBatch_);
            offeredMutationBatch_.reset();
            error = accessError.empty()
                ? QStringLiteral("Réservation d'instantané définitivement refusée.")
                : QString::fromStdString(accessError);
            settleUnstartedMutationBatch(std::move(rejected),
                BackupOutcome::FailedBeforePublication, error);
            return false;
        }
        error = accessError.empty()
            ? QStringLiteral("Réservation d'instantané absente ou incompatible.")
            : QString::fromStdString(accessError);
        return false;
    }
    if (job_) {
        // A capability alone must never authorize a second worker inside
        // the coordinator.
        error = QStringLiteral("Une autre sauvegarde est encore active.");
        return false;
    }
    const quint64 expectedDevice = offeredMutationBatch_->device;
    const quint64 expectedInode = offeredMutationBatch_->inode;
    if (!access.matchesSnapshotIdentity(source.toStdString(),
            expectedDevice, expectedInode, accessError)) {
        // A valid capability for the current pathname proves that this is not
        // transient contention: the physical source no longer matches the
        // authenticated session that emitted the request. Consume this stale
        // generation as a confirmed pre-publication failure; never run a
        // worker against the replacement file and never retry it in a loop.
        error = accessError.empty()
            ? QStringLiteral("Identité physique du coffre divergente ; demande annulée.")
            : QString::fromStdString(accessError);
        static_cast<void>(markMutationBackupStarted(requestId, source, generation));
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    VaultFileIdentity observed;
    QString identityError;
    if (!VaultPreferencesStore::inspectVault(source, observed, identityError)
        || observed.path != source
        || observed.device != expectedDevice || observed.inode != expectedInode
        || observed.vaultId != offeredMutationBatch_->vaultId) {
        error = identityError.isEmpty()
            ? QStringLiteral("Identité ou vault_id du coffre divergents ; demande annulée.")
            : identityError;
        static_cast<void>(markMutationBackupStarted(requestId, source, generation));
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    if (!markMutationBackupStarted(requestId, source, generation, target)) {
        error = QStringLiteral("Demande générationnelle absente, obsolète ou incohérente.");
        return false;
    }

    BackupJob* job = nullptr;
    try {
        job = new BackupJob(worker_, this);
    } catch (...) {
        error = QStringLiteral("Impossible de préparer le processus de sauvegarde.");
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    // From this point the generation is attempted before any worker can be
    // launched. A preparation/start failure settles it without auto-retry.
    superviseGenerationalJob(job, requestId);
    if (!job->startSnapshotReserved(source, destination, std::move(access), {}, directory)) {
        error = job->startError();
        job_.clear();
        mutationJobRequestId_ = 0;
        mutationJobResult_.reset();
        mutationJobReceipt_.reset();
        mutationJobSettled_ = false;
        job->deleteLater();
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    mutationWorkerState_ = stateFor(GenerationalOperationPhase::WorkerActive,
        *activeMutationBatch_, true, true);
    publishOperationState(*mutationWorkerState_);
    emit activityChanged(true);
    evaluateGenerationalShutdownDrain();
    return true;
}

bool AutomaticBackupCoordinator::startPreparedMutationBackupSnapshot(
    quint64 requestId, const QString& path, quint64 generation,
    PreparedBackupDestination prepared, QString& error)
{
    error.clear();
    if (QThread::currentThread() != thread()) {
        error = QStringLiteral(
            "Consommation de la génération préparée hors du thread propriétaire.");
        return false;
    }
    if (!usesGenerationalTrigger() || !globalPreferencesAllowDispatch()
        || closing_ || activeMutationBatch_ || job_) {
        error = QStringLiteral(
            "Une sauvegarde générationnelle est déjà active ou le coordinateur se ferme.");
        return false;
    }
    const QString source = path.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (!offeredMutationBatch_ || requestId == 0
        || offeredMutationBatch_->kind
            != GenerationalBackupRequestKind::CrudGeneration
        || offeredMutationBatch_->requestId != requestId
        || offeredMutationBatch_->generation != generation
        || offeredMutationBatch_->path != source
        || offeredMutationBatch_->vaultId.size() != 16) {
        error = QStringLiteral(
            "Demande CRUD préparée absente, obsolète ou incohérente.");
        return false;
    }

    const VaultFileIdentity expected{source, offeredMutationBatch_->vaultId,
        offeredMutationBatch_->device, offeredMutationBatch_->inode};
    const QString destination = prepared.destinationPath();
    if (prepared.vaultPath() != source
        || prepared.vaultId() != expected.vaultId
        || prepared.bindingGeneration() != generation
        || destination.isEmpty()) {
        error = QStringLiteral(
            "Destination préparée liée à un autre coffre ou à une autre génération.");
        return false;
    }
    const auto* currentConfiguration = globalBackupPreferences_
        ? &*globalBackupPreferences_ : nullptr;
    if (!BackupDestinationPreparer::revalidateConfiguration(
            prepared, currentConfiguration, error)) {
        MutationBatch retained = std::move(*offeredMutationBatch_);
        offeredMutationBatch_.reset();
        emit generationalBackupRequestInvalidated(requestId);
        retainCrudAfterConfigurationInvalidation(std::move(retained));
        scheduleReadyMutationBatch();
        return false;
    }
    offeredMutationBatch_->rotationContext = rotationContext(prepared);
    if (!markMutationBackupStartedInternal(
            requestId, source, generation, destination)) {
        error = QStringLiteral(
            "Demande CRUD préparée absente, obsolète ou déjà consommée.");
        return false;
    }

    if (!activeMutationBatch_ || activeMutationBatch_->requestId != requestId || job_) {
        error = QStringLiteral("Demande invalidée avant lancement.");
        return false;
    }
    if (closing_ || activeMutationBatch_->sourceSafetyInvalidated) {
        error = QStringLiteral("Autorité révoquée avant lancement.");
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::CancelledBeforePublication,error}));
        return false;
    }
    BackupJob* job = nullptr;
    try {
        job = new BackupJob(worker_, this);
    } catch (...) {
        error = QStringLiteral("Impossible de préparer le processus de sauvegarde.");
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    superviseGenerationalJob(job, requestId);
    bool started = false;
    std::shared_ptr<V2BackupAuthority> authority;
    bool begun = false;
    try {
        if (v2Mode_) {
            const auto owner = v2Session_.lock();
            const auto context = v2ContextFor(expected);
            const auto latest = context ? context->authority->latestSourceGeneration() : std::nullopt;
            if (owner && context && latest && activeMutationBatch_
                && !activeMutationBatch_->sourceSafetyInvalidated && activeMutationBatch_->v2SourceGeneration
                && *latest >= *activeMutationBatch_->v2SourceGeneration) {
                authority = context->authority;
                const auto anchor = authority->begin(requestId, *latest,
                    V2BackupAuthority::Mode::ConcurrentSnapshot, *owner);
                begun = anchor.has_value();
                if (anchor && QString::fromStdString(anchor->sourcePath) == source
                    && anchor->device == expected.device && anchor->inode == expected.inode) {
                    const backup_protocol_v2::Request request{source,destination,
                        {anchor->device,anchor->inode},prepared.seriesIdentity(),
                        anchor->family,anchor->publicKey,anchor->requestId,true};
                    started = BackupDestinationPreparer::startPreparedV2Snapshot(
                        prepared,expected,generation,*job,request,
                        v2Callbacks(authority,v2Session_,requestId),error);
                }
            }
            if (!started && error.isEmpty())
                error = QStringLiteral("Autorité V2 ou continuité du besoin non démontrée.");
        } else {
            started = BackupDestinationPreparer::startPreparedSnapshot(
                prepared, expected, generation, *job, error);
        }
    } catch (...) {
        error = QStringLiteral("Préparation du lancement de sauvegarde interrompue.");
    }
    if (!started) {
        if (v2Mode_) retainUnobservedV2Need();
        if (begun) {
            if (const auto owner = v2Session_.lock())
                static_cast<void>(authority->settle(requestId,true,{},*owner));
            else authority->discardTerminated(requestId);
        }
        if (error.isEmpty())
            error = QStringLiteral("Démarrage de la génération préparée refusé.");
        job_.clear();
        mutationJobRequestId_ = 0;
        mutationJobResult_.reset();
        mutationJobReceipt_.reset();
        mutationJobSettled_ = false;
        job->deleteLater();
        static_cast<void>(finishMutationBackup(requestId,
            BackupResult{BackupOutcome::FailedBeforePublication, error}));
        return false;
    }
    mutationWorkerState_ = stateFor(GenerationalOperationPhase::WorkerActive,
        *activeMutationBatch_, true, true);
    publishOperationState(*mutationWorkerState_);
    emit activityChanged(true);
    evaluateGenerationalShutdownDrain();
    return true;
}

void AutomaticBackupCoordinator::superviseGenerationalJob(
    BackupJob* job, quint64 requestId)
{
    Q_ASSERT(job != nullptr);
    Q_ASSERT(QThread::currentThread() == thread());
    Q_ASSERT(activeMutationBatch_ && activeMutationBatch_->requestId == requestId);
    Q_ASSERT(!job_);
    job_ = job;
    mutationJobRequestId_ = requestId;
    mutationJobResult_.reset();
    mutationJobReceipt_.reset();
    mutationJobSettled_ = false;
    connect(job, &BackupJob::finished, this,
        [this, job, requestId](BackupResult result) {
            if (job_ != job || mutationJobRequestId_ != requestId) return;
            mutationJobReceipt_.reset();
            if (v2Mode_ && result.outcome != BackupOutcome::Published) retainUnobservedV2Need();
            if (result.outcome == BackupOutcome::Published
                && activeMutationBatch_ && activeMutationBatch_->sourceSafetyInvalidated) {
                result = {BackupOutcome::Unknown, QStringLiteral("Coffre à vérifier ; publication non confirmée.")};
            }
            if (result.outcome == BackupOutcome::Published
                && activeMutationBatch_
                && activeMutationBatch_->requestId == requestId
                && (!v2Mode_ || (job->confirmedV2Publication()
                    && activeMutationBatch_->v2SourceGeneration
                    && job->confirmedV2Publication()->coveredGeneration >= *activeMutationBatch_->v2SourceGeneration))
                && result.receipt
                && result.publishedPath == activeMutationBatch_->destination
                && result.receipt->permitsPublication()) {
                constexpr quint64 sessionGeneration = 0;
                mutationJobReceipt_ = MutationBackupPublicationReceipt{
                    activeMutationBatch_->path, activeMutationBatch_->destination,
                    activeMutationBatch_->generation, requestId, *result.receipt,
                    activeMutationBatch_->kind, sessionGeneration,
                    activeMutationBatch_->rotationContext};
                if (v2Mode_) {
                    mutationJobReceipt_->v2Proof = job->confirmedV2Publication();
                    mutationJobReceipt_->coveredV2Generation = job->confirmedV2Publication()->coveredGeneration;
                }
            } else if (result.outcome == BackupOutcome::Published) {
                result = {BackupOutcome::Unknown,
                    QStringLiteral("Preuve de publication absente ou incohérente.")};
            }
            mutationJobResult_ = std::move(result);
            if (activeMutationBatch_
                && mutationOutcome(mutationJobResult_->outcome)
                    != MutationBackupOutcome::Published) {
                suspendGenerationalBackup(*activeMutationBatch_,
                    mutationOutcome(mutationJobResult_->outcome),
                    mutationJobResult_->diagnostic);
            }
            if (mutationWorkerState_) {
                mutationWorkerState_->resultObserved = true;
                mutationWorkerState_->workerOutcome = mutationJobResult_->outcome;
                publishOperationState(*mutationWorkerState_);
            }
            if (closing_ && mutationOutcome(mutationJobResult_->outcome)
                    == MutationBackupOutcome::Unknown) {
                if (!mutationJobSettled_) {
                    mutationJobSettled_ = finishMutationBackup(
                        requestId, *mutationJobResult_);
                }
                closeReady_ = true;
                emit closeReady(); // The independent supervisor still owns the live child and locks.
            }
            evaluateGenerationalShutdownDrain();
        });
    connect(job, &BackupJob::processTerminated, this, [this, job, requestId] {
        if (job_ != job || mutationJobRequestId_ != requestId) return;
        const bool resultAlreadySettled = mutationJobSettled_;
        BackupResult result = mutationJobResult_.value_or(BackupResult{
            BackupOutcome::Unknown,
            QStringLiteral("Résultat du worker absent après sa terminaison.")});
        auto publication = std::move(mutationJobReceipt_);
        mutationJobResult_.reset();
        mutationJobReceipt_.reset();
        mutationJobRequestId_ = 0;
        job_.clear();
        job->deleteLater();
        emit activityChanged(false);
        if (!mutationJobSettled_) {
            if (!finishMutationBackup(requestId, result, std::move(publication), true)
                && result.outcome == BackupOutcome::Published) {
                static_cast<void>(finishMutationBackup(requestId,
                    BackupResult{BackupOutcome::Unknown,
                        QStringLiteral("Preuve de publication générationnelle incohérente.")}));
            }
        }
        if (v2Mode_) pruneV2Contexts();
        if (resultAlreadySettled && mutationWorkerState_) {
            auto terminal = *mutationWorkerState_;
            terminal.phase = GenerationalOperationPhase::Completed;
            terminal.reservationHeld = false;
            terminal.workerAlive = false;
            publishOperationState(std::move(terminal));
        }
        mutationWorkerState_.reset();
        mutationJobSettled_ = false;
        if (closing_) {
            closeReady_ = true;
            emit closeReady();
        }
        evaluateGenerationalShutdownDrain();
    });
}
bool AutomaticBackupCoordinator::cancelMutationBackupBeforeLaunch(
    quint64 requestId, const QString& path, quint64 generation)
{
    if (!usesGenerationalTrigger()) return false;
    const QString source = path.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    std::optional<MutationBatch> cancelled;
    auto matches = [&](const std::optional<MutationBatch>& batch) {
        return batch && requestId != 0 && batch->requestId == requestId
            && batch->kind == GenerationalBackupRequestKind::CrudGeneration
            && batch->generation == generation && batch->path == source;
    };
    if (matches(waitingMutationBatch_)) {
        cancelled = std::move(waitingMutationBatch_);
        waitingMutationBatch_.reset();
    } else if (matches(offeredMutationBatch_)) {
        cancelled = std::move(offeredMutationBatch_);
        offeredMutationBatch_.reset();
    }
    if (!cancelled) return false;
    settleUnstartedMutationBatch(std::move(*cancelled), BackupOutcome::CancelledBeforePublication,
        QStringLiteral("Demande de sauvegarde annulée avant lancement."));
    return true;
}

bool AutomaticBackupCoordinator::failMutationBackupPreparation(
    quint64 requestId, const QString& path, quint64 generation,
    QString diagnostic)
{
    if (QThread::currentThread() != thread()
        || !usesGenerationalTrigger() || requestId == 0)
        return false;
    const QString source = path.isEmpty()
        ? QString{} : QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (!offeredMutationBatch_
        || offeredMutationBatch_->kind
            != GenerationalBackupRequestKind::CrudGeneration
        || offeredMutationBatch_->requestId != requestId
        || offeredMutationBatch_->generation != generation
        || offeredMutationBatch_->path != source)
        return false;
    MutationBatch failed = std::move(*offeredMutationBatch_);
    offeredMutationBatch_.reset();
    if (diagnostic.isEmpty())
        diagnostic = QStringLiteral(
            "Préparation de la destination de sauvegarde refusée.");
    settleUnstartedMutationBatch(std::move(failed),
        BackupOutcome::FailedBeforePublication, std::move(diagnostic));
    return true;
}
void AutomaticBackupCoordinator::observeCommittedMutation(
    const QString& path, quint64 commitGeneration)
{
    if (!usesGenerationalTrigger() || closing_ || modificationSessionPath_.isEmpty()
        || commitGeneration <= minimumCommitGeneration_
        || commitGeneration <= lastAcceptedCommitGeneration_)
        return;
    const QString source = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
    if (source != modificationSessionPath_) return;
    lastAcceptedCommitGeneration_ = commitGeneration;
    if (++backupGeneration_ == 0) ++backupGeneration_;
    mutationGeneration_ = backupGeneration_;
    MutationBatch committed{source, mutationGeneration_,
        modificationSessionGeneration_, 0, modificationSessionDevice_,
        modificationSessionInode_};
    committed.vaultId = modificationSessionVaultId_;
    if (v2Mode_) committed.v2SourceGeneration = commitGeneration;
    if (auto* suspension = suspensionFor(source, modificationSessionVaultId_,
            modificationSessionDevice_, modificationSessionInode_)) {
        retainSuspendedNeed(committed);
        if (suspension->resumeRequested
            && !(activeMutationBatch_
                && activeMutationBatch_->resumeEpoch == suspension->epoch)) {
            const quint64 epoch = suspension->epoch;
            const auto removeResume = [&](QVector<MutationBatch>& batches) {
                batches.erase(std::remove_if(batches.begin(), batches.end(),
                    [&](const MutationBatch& batch) {
                        return batch.path == source && batch.resumeEpoch == epoch;
                    }), batches.end());
            };
            removeResume(lockCapturedMutationBatches_);
            removeResume(readyMutationBatches_);
            const auto invalidateResume = [&](std::optional<MutationBatch>& batch) {
                if (!batch || batch->path != source || batch->resumeEpoch != epoch)
                    return;
                const quint64 stale = batch->requestId;
                batch.reset();
                if (stale != 0) emit generationalBackupRequestInvalidated(stale);
            };
            invalidateResume(offeredMutationBatch_);
            invalidateResume(waitingMutationBatch_);
            suspension->resumeRequestId = 0;
            committed.resumeEpoch = epoch;
            retainReadyMutationBatch(std::move(committed));
        }
        evaluateGenerationalShutdownDrain();
        return;
    }
    if (generationalShutdownDrainRequested_) {
        retainReadyMutationBatch(std::move(committed));
        evaluateGenerationalShutdownDrain();
        return;
    }
    scheduledMutationGeneration_ = mutationGeneration_;
    scheduledV2SourceGeneration_ = committed.v2SourceGeneration;
    scheduledSessionGeneration_ = modificationSessionGeneration_;
    MutationBatch scheduled{source, scheduledMutationGeneration_,
        scheduledSessionGeneration_, 0, modificationSessionDevice_,
        modificationSessionInode_};
    scheduled.vaultId = modificationSessionVaultId_;
    publishOperationState(stateFor(
        GenerationalOperationPhase::PendingRequest, scheduled));
    mutationGroupingTimer_.start();
}
bool AutomaticBackupCoordinator::isActive() const noexcept { return job_ && job_->isActive(); }
void AutomaticBackupCoordinator::cancel()
{
    if (job_) job_->cancel();
    else if (v2Mode_ && activeMutationBatch_) {
        const auto token = activeMutationBatch_->requestId;
        static_cast<void>(finishMutationBackup(token,
            BackupResult{BackupOutcome::CancelledBeforePublication,
                QStringLiteral("Demande annulée avant lancement.")}));
    }
}
void AutomaticBackupCoordinator::shutdown()
{
    if (closing_) return;
    if (v2Mode_) revokeV2Contexts({});
    for (const auto& admission : manualOperations_)
        if (admission.state)
            admission.state->active.store(false, std::memory_order_release);
    manualOperations_.clear();
    // A direct destruction path must not silently erase the last committed
    // generation even when MainWindow did not get a normal closeEvent.
    if (auto captured = takeScheduledMutationBatch())
        retainLockCapturedMutationBatch(std::move(*captured));
    closing_ = true;
    settleMutationBatchesForShutdown();
    mutationDispatchQueued_ = false;
    if (job_) {
        job_->cancel();
    }
    else { closeReady_ = true; emit closeReady(); }
    evaluateGenerationalShutdownDrain();
}
void AutomaticBackupCoordinator::settleMutationBatchesForShutdown()
{
    if (!usesGenerationalTrigger()) return;
    mutationContentionTimer_.stop();
    mutationContentionCycle_ = false;
    QVector<MutationBatch> notStarted = std::move(lockCapturedMutationBatches_);
    lockCapturedMutationBatches_.clear();
    for (MutationBatch& batch : readyMutationBatches_)
        notStarted.push_back(std::move(batch));
    readyMutationBatches_.clear();
    if (offeredMutationBatch_) {
        notStarted.push_back(std::move(*offeredMutationBatch_));
        offeredMutationBatch_.reset();
    }
    if (waitingMutationBatch_) {
        notStarted.push_back(std::move(*waitingMutationBatch_));
        waitingMutationBatch_.reset();
    }
    for (MutationBatch& batch : notStarted)
        settleUnstartedMutationBatch(std::move(batch),
            BackupOutcome::CancelledBeforePublication,
            QStringLiteral("Fermeture normale avant lancement ; sauvegarde générationnelle non effectuée."));
    // A simulated/external attempt has no supervised child capable of
    // producing a later result. Its state is therefore explicitly unknown.
    // A real BackupJob remains owned and is cancelled below; its process result
    // settles the active generation without releasing its live reservation.
    if (activeMutationBatch_ && mutationJobRequestId_ == 0) {
        const MutationBatch active = *activeMutationBatch_;
        activeMutationBatch_.reset();
        const QString diagnostic = QStringLiteral(
            "Fermeture pendant une tentative active ; résultat non confirmé.");
        emit mutationBatchDiagnostic(active.path, active.generation, diagnostic);
        publishOperationState(stateFor(
            GenerationalOperationPhase::Completed, active));
        emit mutationBatchSettled(MutationBackupResult{active.path,
            active.generation, active.requestId, MutationBackupOutcome::Unknown,
            BackupOutcome::Unknown, diagnostic, {}});
    }
}
}
