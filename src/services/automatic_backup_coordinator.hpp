#pragma once

#include "services/backup_trigger_mode.hpp"
#include "services/v2_backup_authority.hpp"
#include "services/backup_destination_preparer.hpp"
#include "services/vault_preferences_store.hpp"
#include <QPointer>
#include <QTimer>
#include <atomic>
#include <memory>
#include <optional>
#include <QVector>

class QSocketNotifier;
namespace passwall::gui { class MainWindow; }

namespace passwall::services {
class BackupJob;
class VaultReplacementAuthorization;

// Request kind remains explicit for the common publication/rotation contract.
enum class GenerationalBackupRequestKind {
    CrudGeneration
};

// Exact, transient preparation facts retained until the matching worker has
// really terminated. They authorize no deletion by themselves; the rotation
// consumer must reload the preferences and the destructive service must still
// reopen and revalidate the complete series.
struct GenerationalBackupRotationContext {
    QString rootDirectory;
    QByteArray vaultId;
    QString seriesId;
    GlobalBackupPreferences preparedPreferences;
    QString preferencesSourceFile;
    std::optional<GlobalBackupPreferencesFileIdentity> preferencesSourceIdentity;
    SnapshotDirectoryIdentity rootIdentity;
    SnapshotDirectoryIdentity familyIdentity;
    SnapshotDirectoryIdentity seriesIdentity;
    bool operator==(const GenerationalBackupRotationContext&) const = default;
};

// Transient, owner-thread proof for the exact generation attempt that produced
// a published file. It is deliberately not a persistent catalogue entry.
struct MutationBackupPublicationReceipt {
    QString vaultPath;
    QString destination;
    quint64 generation = 0;
    quint64 requestId = 0;
    BackupFileEvidence evidence;
    GenerationalBackupRequestKind kind = GenerationalBackupRequestKind::CrudGeneration;
    quint64 sessionGeneration = 0;
    std::optional<GenerationalBackupRotationContext> rotationContext;
    // Exact authenticated V2 source watermark, not the request ordinal.
    std::optional<quint64> coveredV2Generation;
    std::optional<backup_protocol_v2::ConfirmedPublication> v2Proof;
    bool operator==(const MutationBackupPublicationReceipt&) const = default;
};

enum class MutationBackupOutcome {
    Published,
    Failed,
    Unknown
};

// A generation failure pauses only the in-memory generational engine. This is
// deliberately unrelated to the historical persistent suspension stored in
// PassWall.conf and disappears with this coordinator/process.
enum class GenerationalBackupSuspensionReason {
    None,
    Failed,
    Unknown
};

struct GenerationalBackupSuspensionState {
    bool suspended = false;
    GenerationalBackupSuspensionReason reason =
        GenerationalBackupSuspensionReason::None;
    QString vaultPath;
    QByteArray vaultId;
    quint64 device = 0;
    quint64 inode = 0;
    quint64 latestMutationGeneration = 0;
    quint64 latestSessionGeneration = 0;
    bool resumeRequested = false;
    bool workerAlive = false;
    QString diagnostic;
    // A normal retry must not silently adopt a new cryptographic baseline.
    bool requiresContinuityRecovery = false;
    bool operator==(const GenerationalBackupSuspensionState&) const = default;
};

// Historical obligation whose coverage could not be established. This is
// deliberately NOT a schedulable need or proof of coverage. One aggregate
// per physical source for the lifetime of the coordinator. The new baseline
// identifies the scope of subsequent confirmed V2 watermarks only.
struct V2CoverageGap {
    VaultFileIdentity vault;
    quint64 latestUnprovenMutationGeneration = 0;
    quint64 latestUnprovenSessionGeneration = 0;
    std::optional<quint64> latestUnprovenV2Generation;
    quint64 baselineAdmission = 0;
    quint64 baselineV2Generation = 0;
    bool baselinePublished = false;
    bool operator==(const V2CoverageGap&) const = default;
};

// Transient close-drain presentation for the generational engine. A drain is
// deliberately distinct from shutdown(): it keeps dispatch and supervision
// alive until every eligible automatic request has reached a real result.
enum class GenerationalShutdownDrainStatus {
    NotRequested,
    Draining,
    WorkerActive,
    Completed,
    CompletedWithFailureOrSuspension
};

struct GenerationalShutdownDrainState {
    GenerationalShutdownDrainStatus status =
        GenerationalShutdownDrainStatus::NotRequested;
    bool workerAlive = false;
    bool requestPending = false;
    quint64 latestMutationGeneration = 0;
    QString diagnostic;
    bool priorV2CoverageIndeterminate = false;
    bool operator==(const GenerationalShutdownDrainState&) const = default;
};

struct GenerationalBackupRequestOffer {
    GenerationalBackupRequestKind kind = GenerationalBackupRequestKind::CrudGeneration;
    QString vaultPath;
    // Non-secret physical binding copied from the coordinator's immutable
    // batch.  A GUI consumer needs it to prepare a CRUD destination without
    // reinterpreting a path that may already have been substituted.
    VaultFileIdentity vault;
    quint64 mutationGeneration = 0;
    quint64 sessionGeneration = 0;
    quint64 requestId = 0;
    bool operator==(const GenerationalBackupRequestOffer&) const = default;
};

// Read-only, transient presentation of the generational engine. These phases
// are coordination hints only: VaultOperationGuard remains the final authority
// for every export, replacement and snapshot.
enum class GenerationalOperationPhase {
    Idle,
    PendingRequest,
    OfferedRequest,
    WaitingForReservation,
    AttemptActive,
    WorkerActive,
    Completed,
    Cancelled
};

struct GenerationalOperationState {
    GenerationalOperationPhase phase = GenerationalOperationPhase::Idle;
    GenerationalBackupRequestKind kind = GenerationalBackupRequestKind::CrudGeneration;
    QString vaultPath;
    quint64 mutationGeneration = 0;
    quint64 sessionGeneration = 0;
    quint64 requestId = 0;
    bool reservationHeld = false;
    bool workerAlive = false;
    bool resultObserved = false;
    BackupOutcome workerOutcome = BackupOutcome::Unknown;
    bool operator==(const GenerationalOperationState&) const = default;
};

enum class BackupUserOperation {
    ManualExport,
    Restoration
};

struct BackupUserOperationAdmission {
    bool compatible = true;
    GenerationalOperationState blockingState;
    QString diagnostic;
};

// Public, non-authorizing result of destination preflight. The caller runs
// VaultSnapshotService::inspectDestinationDirectory outside the GUI/lock
// cleanup stack, then binds the chosen path and directory at admission.
// The V2 worker independently revalidates both before publication.
struct PreparedManualExportDestination {
    QString path;
    SnapshotDirectoryIdentity directory;
};

// Move-only owner-thread arbitration. V1 fixtures acquire the exclusive guard
// at hand-off; V2 export owns the actual guard from admission, before lock.
// RAII releases an unstarted admission, while a launched V2 export retains
// its exclusion via the independent supervisor until actual termination.
class ManualBackupOperationAdmission final {
public:
    ManualBackupOperationAdmission() noexcept = default;
    ~ManualBackupOperationAdmission() noexcept;
    ManualBackupOperationAdmission(const ManualBackupOperationAdmission&) = delete;
    ManualBackupOperationAdmission& operator=(const ManualBackupOperationAdmission&) = delete;
    ManualBackupOperationAdmission(ManualBackupOperationAdmission&&) noexcept;
    ManualBackupOperationAdmission& operator=(ManualBackupOperationAdmission&&) noexcept;
    [[nodiscard]] bool valid() const noexcept;
    // Narrow export hand-off: V1 fixtures acquire the exclusive guard here.
    // V2 transfers the guard and exact public authority captured at admission
    // BEFORE ordinary lock; start is refused unless that lock was confirmed.
    // The supervisor retains physical and logical exclusion until termination.
    [[nodiscard]] bool startExport(BackupJob&, const QString& source,
        const QString& destination, QString& error);

private:
    struct State;
    std::shared_ptr<State> state_;
    explicit ManualBackupOperationAdmission(std::shared_ptr<State>) noexcept;
    [[nodiscard]] bool generational() const noexcept;
    [[nodiscard]] bool consumeForExclusive(BackupUserOperation,
        const QString&, QString&);
    [[nodiscard]] bool acquireExclusive(BackupUserOperation,
        const QString&, storage::VaultOperationGuard&, QString&);
    void reset() noexcept;
    friend class AutomaticBackupCoordinator;
    friend class BackupJob;
    friend class VaultReplacementAuthorization;
    friend class gui::MainWindow;
};

// Complete transient result for one exact generation attempt. The coarse
// outcome drives coordination, while workerOutcome and diagnostic retain the
// validated worker/protocol result without creating persistent history.
struct MutationBackupResult {
    QString vaultPath;
    quint64 generation = 0;
    quint64 requestId = 0;
    MutationBackupOutcome outcome = MutationBackupOutcome::Unknown;
    BackupOutcome workerOutcome = BackupOutcome::Unknown;
    QString diagnostic;
    std::optional<MutationBackupPublicationReceipt> publication;
    GenerationalBackupRequestKind kind = GenerationalBackupRequestKind::CrudGeneration;
    quint64 sessionGeneration = 0;
    // Exact worker result copied only after all publication/token bindings have
    // been validated. Rotation consumers pass it through unchanged and never
    // synthesize Published from a path or a visible file.
    std::optional<BackupResult> confirmedPublicationResult;
    bool workerTerminated = false;
    std::optional<quint64> coveredV2Generation;
    // coveredV2Generation only refers to the current authenticated baseline,
    // never to the obligations retained in this historical gap.
    std::optional<V2CoverageGap> priorV2Coverage;
    bool v2RecoveryPublication = false;
};

// Owner-thread Qt coordinator. No key, credential, unbounded retry loop or
// copy engine; only in-memory grouping/coordination timers and generations live here.
// Destination preflight runs only from deferred dispatch, never from
// lockVault's cleanup/acknowledgement stack. Copy I/O belongs to the worker.
class AutomaticBackupCoordinator final : public QObject {
    Q_OBJECT
public:
    AutomaticBackupCoordinator(QString worker, int mutationGroupingDelayMs,
        int mutationContentionWaitMs, BackupTriggerMode triggerMode,
        QObject* parent = nullptr);
    ~AutomaticBackupCoordinator() override;
    // Identity supplied by an authenticated session, independent of the
    // legacy registry.
    void trackAuthenticatedVault(const VaultFileIdentity& identity);
    // Explicit, one-way V2 composition, before any tracking. The session owner
    // must keep its shared_ptr; coordinator/supervisor only borrow via weak_ptr.
    // Call trackV2Session after full admission; route EVERY synchronous commit,
    // even when it reports that coverage is suspended pending explicit recovery.
    // requestPendingMutationsForLock must precede ordinary secret cleanup.
    [[nodiscard]] bool bindV2Session(const std::shared_ptr<VaultV2Session>&);
    [[nodiscard]] bool trackV2Session(QString& error);
    void observeV2Commit(const QString& path, quint64 generation,
        const VaultV2Session::Evidence& evidence);
    void trackReadOnlyVault(const VaultFileIdentity& identity);
    void stopModificationGrouping();
    void requestPendingMutationsForLock(const QString& path);
    // Integrated owner-thread lock: retain public authority without emitting
    // observers, erase session secrets, then settle/queue the existing needs.
    // The GUI must already have revoked its Native/UI authorization gate.
    void lockBoundV2Session(const QString& path, bool vaultFailure);
    // Wake deferred offers only after the actual business transaction ended.
    void boundV2OperationSettled();
    void suspendForVaultFailure(const QString& path);
    // Integration owners call this before exposing a real generational
    // session. Until an authoritative Valid result is applied, CRUD needs are
    // retained but no request is offered and no artificial failure is emitted.
    // Foundation tests that inject prepared capabilities remain independent.
    void requireGlobalBackupPreferencesInitialization();
    // Owner-thread notification/revalidation boundary for global preferences.
    // Invalid configurations pause new offers but retain CRUD generations.
    // A live worker is deliberately not interrupted.
    void applyGlobalBackupPreferences(
        GlobalBackupPreferencesResult configuration);
    [[nodiscard]] GenerationalBackupSuspensionState
        generationalBackupSuspension(const QString& vaultPath) const;
    // Explicit, owner-thread resumption. A retained CRUD need is offered exactly
    // once. No worker is started by this method.
    [[nodiscard]] bool resumeGenerationalBackup(
        const QString& vaultPath, QString& error);
    // Distinct explicit consent after a full NEW admission. Never call this
    // automatically or as a fallback from ordinary resume. A successful call
    // queues a new baseline, not a proof of coverage of older obligations.
    [[nodiscard]] bool resumeV2AfterContinuityLoss(const QString& vaultPath, QString& error);
    [[nodiscard]] std::optional<V2CoverageGap> v2CoverageGap(const VaultFileIdentity&) const;
    // Explicit fresh generation from the current authenticated vault. A
    // scheduled CRUD batch is accelerated rather than duplicated. The same
    // preparation, reservation, worker and publication proof are used.
    [[nodiscard]] bool requestGenerationalBackup(
        const QString& vaultPath, QString& error);
    [[nodiscard]] GenerationalOperationState generationalOperationState(
        const QString& vaultPath) const;
    // Conservative early diagnostic only. A positive answer never replaces
    // the exclusive reservation required by export/restoration.
    [[nodiscard]] BackupUserOperationAdmission admitUserOperation(
        BackupUserOperation operation, const QString& vaultPath) const;
    // Atomic owner-thread arbitration boundary used immediately before a
    // manual operation starts its lock/reservation transition. V2 export
    // acquires its actual exclusive reservation and public anchor here.
    [[nodiscard]] ManualBackupOperationAdmission acquireUserOperation(
        BackupUserOperation operation, const QString& vaultPath, QString& error,
        std::optional<PreparedManualExportDestination> exportDestination = {});
    // A request token is single-use and only its matching active attempt may
    // settle a mutation generation.
    [[nodiscard]] bool markMutationBackupStarted(
        quint64 requestId, const QString& path, quint64 generation,
        QString destination = {});
    [[nodiscard]] bool markMutationBackupFinished(
        quint64 requestId, MutationBackupOutcome outcome,
        std::optional<MutationBackupPublicationReceipt> receipt = {});
    // Prepared integration boundary only: no production signal is connected to
    // this method in lot 2E. The caller owns destination selection/preflight.
    [[nodiscard]] bool startMutationBackupSnapshot(quint64 requestId,
        const QString& path, quint64 generation, const QString& destination,
        storage::VaultOperationGuard access,
        std::optional<SnapshotDirectoryIdentity> directory, QString& error);
    // Preferred 2I-4E-2 CRUD consumer: the potentially slow preparation is
    // completed beforehand, then this owner-thread boundary revalidates and
    // transfers its single retained capability without reacquisition.
    [[nodiscard]] bool startPreparedMutationBackupSnapshot(quint64 requestId,
        const QString& path, quint64 generation,
        PreparedBackupDestination prepared, QString& error);
    [[nodiscard]] bool cancelMutationBackupBeforeLaunch(
        quint64 requestId, const QString& path, quint64 generation);
    // The asynchronous GUI preparation could not produce a destination for
    // this exact unstarted CRUD offer.  This is terminal for the attempt and
    // deliberately installs the existing suspension; it never retries.
    [[nodiscard]] bool failMutationBackupPreparation(
        quint64 requestId, const QString& path, quint64 generation,
        QString diagnostic);
    void cancel(); // Explicit voluntary cancellation suspends subsequent attempts.
    // Owner-thread progressive close boundary for the injectable generational
    // engine. Unlike shutdown(), this does not cancel workers or discard
    // requests. It is idempotent and never blocks waiting for I/O.
    [[nodiscard]] bool beginGenerationalShutdownDrain(QString& error);
    // A user who declined to leave after a terminal failed drain may reopen
    // coordination for a fresh authenticated session. This never clears the
    // suspension, retries a request or revives the invalidated session.
    [[nodiscard]] bool continueAfterGenerationalShutdownFailure(
        QString& error);
    [[nodiscard]] GenerationalShutdownDrainState
        generationalShutdownDrainState() const noexcept
        { return generationalShutdownDrainState_; }
    void shutdown();
    [[nodiscard]] bool isActive() const noexcept;
    [[nodiscard]] bool isClosing() const noexcept { return closing_; }
    [[nodiscard]] bool canClose() const noexcept { return closeReady_; }
    [[nodiscard]] bool requiresV2Publication() const noexcept { return v2Mode_; }
    [[nodiscard]] BackupTriggerMode triggerMode() const noexcept { return triggerMode_; }
    [[nodiscard]] bool modificationGroupingPending() const noexcept
        { return mutationGroupingTimer_.isActive(); }
    [[nodiscard]] quint64 mutationGeneration() const noexcept { return mutationGeneration_; }
    [[nodiscard]] bool mutationBackupActive() const noexcept
        { return activeMutationBatch_.has_value(); }
    [[nodiscard]] bool mutationContentionPending() const noexcept
        { return waitingMutationBatch_.has_value(); }
signals:
    void activityChanged(bool active);
    void closeReady();
    // A request is not a started or successful backup.
    void generationalBackupRequested(passwall::services::GenerationalBackupRequestOffer offer);
    // Revocation only invalidates an unstarted token. It is not a backup result.
    void generationalBackupRequestInvalidated(quint64 requestId);
    void mutationBatchSettled(passwall::services::MutationBackupResult result);
    void mutationBatchDiagnostic(QString vaultPath, quint64 generation, QString diagnostic);
    void generationalOperationStateChanged(
        passwall::services::GenerationalOperationState state);
    void generationalBackupSuspensionChanged(
        passwall::services::GenerationalBackupSuspensionState state);
    void generationalShutdownDrainChanged(
        passwall::services::GenerationalShutdownDrainState state);
private:
    friend class ManualBackupOperationAdmission;
    struct MutationBatch {
        QString path;
        quint64 generation = 0;
        quint64 session = 0;
        quint64 requestId = 0;
        quint64 device = 0;
        quint64 inode = 0;
        QString destination;
        GenerationalBackupRequestKind kind = GenerationalBackupRequestKind::CrudGeneration;
        QByteArray vaultId;
        quint64 resumeEpoch = 0;
        std::optional<GenerationalBackupRotationContext> rotationContext;
        // The worker/token keep path immutable; only future needs follow a
        // later authenticated observation of the same physical file.
        QString relocatedPath;
        bool sourceSafetyInvalidated = false;
        std::optional<quint64> v2SourceGeneration;
    };
    struct GenerationalSuspension {
        QString path;
        QByteArray vaultId;
        quint64 device = 0;
        quint64 inode = 0;
        quint64 latestMutationGeneration = 0;
        quint64 latestSessionGeneration = 0;
        quint64 epoch = 0;
        quint64 failureRequestId = 0;
        quint64 resumeRequestId = 0;
        GenerationalBackupSuspensionReason reason =
            GenerationalBackupSuspensionReason::Failed;
        QString diagnostic;
        bool resumeRequested = false;
        bool requiresVerifiedSession = false;
        std::optional<quint64> latestV2SourceGeneration;
    };
    struct ManualOperationRecord {
        quint64 id = 0;
        std::shared_ptr<ManualBackupOperationAdmission::State> state;
    };
    struct V2Context {
        VaultFileIdentity identity;
        std::shared_ptr<V2BackupAuthority> authority;
        quint64 admission = 0;
        bool live = false;
        // New authenticated admission tracking needs only, without an anchor.
        // The previous admission number remains available for consent checks.
        quint64 recoveryAdmission = 0;
    };
    void trackIdentity(const VaultFileIdentity& identity);
    [[nodiscard]] std::shared_ptr<V2Context> v2ContextFor(const VaultFileIdentity&) const;
    [[nodiscard]] bool hasV2Need(const VaultFileIdentity&) const;
    void pruneV2Contexts();
    void revokeV2Contexts(const QString& path);
    [[nodiscard]] bool markMutationBackupStartedInternal(quint64 requestId, const QString& path,
        quint64 generation, QString destination);
    void suspendV2Tracking(const QString& path);
    void suspendV2Continuity(const VaultFileIdentity&);
    void retainUnobservedV2Need();
    [[nodiscard]] bool captureV2Lock(const QString& path, quint64* deferredCommit = nullptr);
    void queuePendingMutationsForLock(const QString& path);
    void removeCoveredV2Needs(const MutationBatch&, quint64 covered);
    void beginModificationSession(const VaultFileIdentity& identity);
    void relocateAuthenticatedNeeds(const VaultFileIdentity& identity);
    void observeCommittedMutation(const QString& path, quint64 commitGeneration);
    [[nodiscard]] std::optional<MutationBatch> takeScheduledMutationBatch(
        const QString& expectedPath = {});
    void retainLockCapturedMutationBatch(MutationBatch batch);
    void settleMutationBatchesForShutdown();
    void retainReadyMutationBatch(MutationBatch batch);
    [[nodiscard]] GenerationalSuspension* suspensionFor(
        const QString& path, const QByteArray& vaultId,
        quint64 device, quint64 inode);
    [[nodiscard]] const GenerationalSuspension* suspensionFor(
        const QString& path, const QByteArray& vaultId,
        quint64 device, quint64 inode) const;
    void retainSuspendedNeed(const MutationBatch& batch);
    void suspendGenerationalBackup(const MutationBatch& failed,
        MutationBackupOutcome outcome, const QString& diagnostic,
        bool requiresVerifiedSession = false);
    void publishSuspension(const GenerationalSuspension& suspension);
    void clearSuspensionAfterPublishedResume(const MutationBatch& completed);
    [[nodiscard]] GenerationalBackupRequestOffer offerFor(
        const MutationBatch& batch) const;
    [[nodiscard]] GenerationalOperationState stateFor(
        GenerationalOperationPhase phase, const MutationBatch& batch,
        bool reservationHeld = false, bool workerAlive = false) const;
    void publishOperationState(GenerationalOperationState state);
    [[nodiscard]] bool manualOperationBlocks(const QString& path) const;
    void releaseManualOperation(quint64 id) noexcept;
    void captureScheduledMutationForShutdownDrain();
    void evaluateGenerationalShutdownDrain();
    void publishGenerationalShutdownDrain(
        GenerationalShutdownDrainState state);
    [[nodiscard]] bool hasOutstandingGenerationalRequest() const noexcept;
    [[nodiscard]] quint64 latestOutstandingMutationGeneration() const noexcept;
    [[nodiscard]] bool globalPreferencesAllowDispatch() const noexcept;
    [[nodiscard]] bool globalPreferencesMatch(
        const GlobalBackupPreferencesResult& configuration) const noexcept;
    void reloadGlobalBackupPreferencesAsync(
        const QString& settingsFile, bool persistenceConfirmed);
    void invalidatePreparedRequestsForGlobalPreferences();
    void retainCrudAfterConfigurationInvalidation(MutationBatch batch);
    void scheduleReadyMutationBatch();
    void dispatchReadyMutationBatch();
    void retryMutationBatchAfterRelease();
    void expireMutationContention();
    void settleUnstartedMutationBatch(MutationBatch batch,
        BackupOutcome outcome, const QString& diagnostic);
    [[nodiscard]] bool finishMutationBackup(quint64 requestId, BackupResult result,
        std::optional<MutationBackupPublicationReceipt> publication = {},
        bool workerTerminated = false);
    void superviseGenerationalJob(BackupJob* job, quint64 requestId);
    [[nodiscard]] bool usesGenerationalTrigger() const noexcept
        { return triggerMode_ == BackupTriggerMode::Generational; }
    const BackupTriggerMode triggerMode_;
    QString worker_;
    QPointer<BackupJob> job_;
    QTimer mutationGroupingTimer_;
    QTimer mutationContentionTimer_;
    QSocketNotifier* reservationReleaseNotifier_ = nullptr;
    std::optional<VaultFileIdentity> readOnlyVault_; // Explicit copy only, never a mutation session.
    QString modificationSessionPath_;
    QByteArray modificationSessionVaultId_;
    quint64 modificationSessionDevice_ = 0;
    quint64 modificationSessionInode_ = 0;
    quint64 modificationSessionGeneration_ = 0;
    // Shared volatile ordering of admitted backup needs within this session.
    // A manual request reserves an ordinal but is not a committed mutation.
    quint64 backupGeneration_ = 0;
    quint64 mutationGeneration_ = 0; // Latest actual committed mutation ordinal.
    quint64 scheduledMutationGeneration_ = 0;
    std::optional<quint64> scheduledV2SourceGeneration_;
    quint64 scheduledSessionGeneration_ = 0;
    quint64 minimumCommitGeneration_ = 0;
    quint64 lastAcceptedCommitGeneration_ = 0;
    quint64 nextMutationRequestId_ = 0;
    quint64 nextManualOperationId_ = 0;
    std::optional<GlobalBackupPreferencesResult> globalBackupPreferences_;
    bool globalPreferencesInitializationRequired_ = false;
    quint64 globalPreferencesReloadSerial_ = 0;
    std::optional<MutationBatch> offeredMutationBatch_;
    std::optional<MutationBatch> waitingMutationBatch_;
    std::optional<MutationBatch> activeMutationBatch_;
    QVector<MutationBatch> lockCapturedMutationBatches_;
    QVector<MutationBatch> readyMutationBatches_;
    QVector<GenerationalSuspension> generationalSuspensions_;
    QVector<ManualOperationRecord> manualOperations_;
    quint64 nextSuspensionEpoch_ = 0;
    quint64 mutationJobRequestId_ = 0;
    std::optional<BackupResult> mutationJobResult_;
    std::optional<MutationBackupPublicationReceipt> mutationJobReceipt_;
    std::optional<GenerationalOperationState> mutationWorkerState_;
    std::optional<GenerationalOperationState> lastGenerationalOperationState_;
    bool mutationJobSettled_ = false;
    bool v2Mode_ = false;
    bool v2ContinuityTransition_ = false;
    std::weak_ptr<VaultV2Session> v2Session_;
    QVector<std::shared_ptr<V2Context>> v2Contexts_;
    QVector<V2CoverageGap> v2CoverageGaps_;
    std::shared_ptr<V2Context> currentV2Context_;
    bool closing_ = false, closeReady_ = false;
    bool mutationDispatchQueued_ = false;
    bool mutationContentionCycle_ = false;
    bool generationalShutdownDrainRequested_ = false;
    QString generationalShutdownDrainFailure_;
    GenerationalShutdownDrainState generationalShutdownDrainState_;
};
}

Q_DECLARE_METATYPE(passwall::services::MutationBackupPublicationReceipt)
Q_DECLARE_METATYPE(passwall::services::MutationBackupResult)
Q_DECLARE_METATYPE(passwall::services::GenerationalBackupRequestOffer)
Q_DECLARE_METATYPE(passwall::services::GenerationalOperationState)
Q_DECLARE_METATYPE(passwall::services::GenerationalBackupSuspensionState)
Q_DECLARE_METATYPE(passwall::services::GenerationalShutdownDrainState)
