#pragma once

#include "services/backup_protocol_v2.hpp"
#include <QObject>
#include <QPointer>
#include "storage/vault_operation_guard.hpp"
#include <functional>

namespace passwall::services {
class BackupProcessSession;

// Single-use asynchronous Qt Core driver. All methods/destruction on its owner
// thread, with a running Qt event loop. No GUI, keys, or auto-retry. The caller
// authorizes both paths. No PATH search: default executable is an app sibling;
// the explicit constructor accepts an absolute trusted deployment/test path.
// Destroying the driver requests cancellation without waiting. While the event
// loop lives, its independent supervisor escalates/reaps. On aboutToQuit it sends
// SIGKILL without waiting; parent exit also closes IPC and triggers worker stop.
// Forced termination may leave private staging. No final file is ever removed.
class BackupJob final : public QObject {
    Q_OBJECT
public:
    explicit BackupJob(QObject* parent = nullptr);
    explicit BackupJob(QString workerPath, QObject* parent = nullptr);
    ~BackupJob() override;
    // Manual export entry point: retain an exclusive reservation until the
    // worker has effectively terminated, including after an unknown result.
    bool start(const QString& source, const QString& destination);
    // Finalization runs on the owner thread, BEFORE releasing the reservation,
    // including after a facade was destroyed. It must not capture that facade.
    using Finalizer = std::function<void(BackupResult&, const storage::VaultOperationGuard&)>;
    // Keyless snapshot path: shared with business SQL, serialized with
    // other snapshots and incompatible with replacement reservations.
    bool startSnapshotReserved(const QString& source, const QString& destination,
        storage::VaultOperationGuard access, Finalizer finalize,
        std::optional<SnapshotDirectoryIdentity> directory = {});
    // Manual export with an already acquired exclusive reservation.
    bool startReserved(const QString& source, const QString& destination,
        storage::VaultOperationGuard reservation, Finalizer finalize,
        std::optional<SnapshotDirectoryIdentity> directory = {});
    // Explicit V2 path, never falls back to V1. Caller has already admitted
    // the anchor under its source policy, and transfers the matching guard.
    // Callbacks run on the owner thread; they must remain safe after facade
    // destruction (use weak/guarded owners). No secrets may be captured.
    struct V2Callbacks {
        std::function<std::optional<std::uint64_t>(const backup_protocol_v2::Candidate&)> authorize;
        // Invoked exactly once after actual termination (or confirmed no launch),
        // while the guard is still held. Null reference never grants coverage.
        std::function<std::optional<std::uint64_t>(
            const std::optional<storage::V2StateReference>&)> settle;
    };
    // On synchronous refusal ownership of settling an unstarted authority
    // remains with the caller; no callback is invoked.
    bool startV2Reserved(const backup_protocol_v2::Request&,
        storage::VaultOperationGuard, V2Callbacks);
    [[nodiscard]] std::optional<std::uint64_t> confirmedV2Generation() const noexcept {
        return confirmedV2Generation_;
    }
    [[nodiscard]] const std::optional<backup_protocol_v2::ConfirmedPublication>&
    confirmedV2Publication() const noexcept { return confirmedV2Publication_; }
    void cancel();
    [[nodiscard]] bool isActive() const noexcept { return active_; }
    [[nodiscard]] QString startError() const { return startError_; }
    static QString siblingWorkerPath();
signals:
    // After launch, definitive states require a valid terminal record AND normal
    // child exit. Failed launch/pre-launch cancellation need no child record.
    // Unknown may be reported while a killed child is still stuck in the kernel.
    void finished(passwall::services::BackupResult result);
    // Separate from finished(Unknown). No child can still access the source.
    void processTerminated();
private:
    QString workerPath_;
    QPointer<BackupProcessSession> session_;
    bool started_ = false;
    bool active_ = false;
    QString startError_;
    std::optional<std::uint64_t> confirmedV2Generation_;
    std::optional<backup_protocol_v2::ConfirmedPublication> confirmedV2Publication_;
    bool startWithAccess(const QString& source, const QString& destination,
        storage::VaultOperationGuard access, Finalizer finalize,
        std::optional<SnapshotDirectoryIdentity> directory,
        bool snapshotAccess);
    friend class BackupProcessSession;
};
} // namespace passwall::services
