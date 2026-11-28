#pragma once

#include "services/vault_preferences_store.hpp"
#include <memory>
#include <array>
#include <functional>
#include <QJsonObject>

namespace passwall::gui { class MainWindow; }
namespace passwall::core { class SecureBuffer; }
namespace passwall::services {

struct ReplacementResult;
struct ReplacementControl;

enum class ReplacementFinalizationState {
    NotStarted,
    IdentityUnconfirmed,
    IdentityConfirmedResolutionPending,
    Resolved,
    SafeResolutionUnconfirmed,
    RecoveryRequired
};
struct ReplacementFinalizationResult {
    ReplacementFinalizationState state = ReplacementFinalizationState::NotStarted;
    QString diagnostic;
};

// A local, move-only authority, NOT a serializable token or CRUD permission.
// Issuer: MainWindow, after its real queued external-lock acknowledgement.
// Public direct operations run on that Qt owner thread. Private issuance I/O is
// isolated while no authority is published. Delegated execution has its own
// child-thread context, with live admissions by the real owner's GUI thread.
// Destruction revokes the live authority; no persistent state is written.
class VaultReplacementAuthorization final {
public:
    VaultReplacementAuthorization() noexcept = default;
    ~VaultReplacementAuthorization() noexcept;
    VaultReplacementAuthorization(const VaultReplacementAuthorization&) = delete;
    VaultReplacementAuthorization& operator=(const VaultReplacementAuthorization&) = delete;
    VaultReplacementAuthorization(VaultReplacementAuthorization&&) noexcept;
    VaultReplacementAuthorization& operator=(VaultReplacementAuthorization&&) noexcept;

    [[nodiscard]] bool valid(QString& error) const;
    [[nodiscard]] QString operationId() const;
    // Capability-scoped abort ONLY before substitution was authorized, after
    // verifying original metadata, physical identity AND the original digest.
    // Never deletes candidate/recovery files. No id-only abort API.
    [[nodiscard]] bool abandonPreparation(QString& error);
    // 6B synchronous engine, no Widgets/event loop. Before engagement the caller
    // can explicitly abandonPreparation() if the original proofs still match.
    // After arm, the capability is consumed; retained files are not removed.
    // Call on the capability's owner thread, not a newly invented worker thread.
    // RestoreWorker alone can adopt a constrained delegated execution context.
    [[nodiscard]] bool replacePrincipal(const QString& principal, const QString& source,
        core::SecureBuffer password,
        ReplacementResult&, ReplacementControl) noexcept;
    void reset() noexcept;

private:
    friend class gui::MainWindow;
    friend class RestoreDelegation;
    friend class RestoreWorkerAdmission;
#ifdef PASSWALL_REPLACEMENT_TESTING
    friend class ReplacementTestAccess; // Only in the separately compiled test binary.
#endif
    struct State;
    std::shared_ptr<State> state_;
    explicit VaultReplacementAuthorization(std::shared_ptr<State>) noexcept;
    // Owner-only path. The caller must explicitly confirm that lineage is
    // unreadable. No journal is created or consulted in production.
    // Owner-only observation before cleanup. Neither a reservation nor an authority.
    static bool observePhysicalSelection(const QString&, VaultPhysicalFileIdentity&, QString&);
    static std::shared_ptr<State> reserveUnreadablePrincipal(const VaultPhysicalFileIdentity&,
        bool unknownLineageConfirmed, std::function<bool()> cleanupStillValid,
        storage::VaultOperationGuard, QString&,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
    static bool observeReadableSelection(const QString&, VaultFileIdentity&, QString&,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
    // Known-lineage route, independent of any registry.
    // The caller supplies the identity bound to the explicit replacement consent.
    static std::shared_ptr<State> reserveReadablePrincipal(const VaultFileIdentity&,
        bool replacementConfirmed, std::function<bool()> cleanupStillValid,
        storage::VaultOperationGuard, QString&,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
    static bool proveTransientPrincipal(const VaultFileIdentity&,
        const storage::VaultOperationGuard&, QByteArray& observedDigest, QString&,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
    static VaultReplacementAuthorization acknowledge(std::shared_ptr<State>, QString&);
    // Three-part issuance: owner-thread cleanup, secretless I/O, owner-thread
    // revalidation. The state is not otherwise used while its I/O is running.
    static bool beginPreparation(const std::shared_ptr<State>&, QString&);
    static bool prepare(const std::shared_ptr<State>&, QString&);
    static VaultReplacementAuthorization finishPreparation(std::shared_ptr<State>, QString&);
    static void revoke(const std::shared_ptr<State>&) noexcept;
    static bool active(const std::shared_ptr<State>&) noexcept;
    static bool targetsSession(const std::shared_ptr<State>&, const QString&);
    // Read-only GUI consent binding. No I/O, issuance or authorization bypass.
    [[nodiscard]] static bool matchesSelection(const std::shared_ptr<State>&,
        const VaultFileIdentity&) noexcept;
    // Internal delegation only; callers cannot import an authority. The worker
    // additionally verifies the executable parent and private inherited socket.
    [[nodiscard]] QJsonObject delegate(QString& error);
    [[nodiscard]] bool delegationCurrent() const noexcept;
    [[nodiscard]] std::array<int, 2> delegationHandles() const noexcept;
    static VaultReplacementAuthorization receiveDelegation(const QJsonObject&,
        std::array<int, 2>, std::function<bool()>, QString&);
    // Limited transitions used internally by the 6B member engine. They remain
    // private: no external engine friendship grants reserve()/acknowledge().
    // The engine supplies the digest of the fully authenticated private copy.
    [[nodiscard]] bool stageCandidate(const QString& privatePath, QString& error,
        const QByteArray& authenticatedDigest);
    [[nodiscard]] bool armPublication(QString& error);
    [[nodiscard]] ReplacementFinalizationResult finalizePublication();
    // Only expose the volatile context needed to start the engine; never hand
    // the engine a registry intent or a partially consumed preparation.
    [[nodiscard]] bool preparedPrincipal(VaultFileIdentity&, QString& operation, QString&) const;
    [[nodiscard]] bool verifyBeforeExchange(QString&) const;
    [[nodiscard]] storage::VaultSchemaVersion schemaVersion() const noexcept;
    // Physical proofs, independent of registry records and persistence. These
    // private helpers do not issue or validate an authority by themselves.
    // Preparatory proof for an unreadable principal. No lineage is inferred.
    // The candidate must have a separately authenticated identity and digest.
    // This helper neither issues authority nor performs an exchange.
    [[nodiscard]] static bool verifyPhysicalReplacementFiles(const VaultPhysicalFileIdentity& previous,
        const QByteArray& previousDigest, const storage::VaultOperationGuard& reservation,
        const VaultFileIdentity& candidate, const QByteArray& candidateDigest,
        const storage::VaultOperationGuard& candidateReservation, bool exchanged, QString&,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
};

// The 6B API takes SecureBuffer BY VALUE (explicit ownership move), destroys
// password/DEK/temporary credentials BEFORE publication, and consumes authority
// after engagement. RestoreJob owns the private IPC. restoreBackup's existing
// borrowed-span contract is unchanged.
} // namespace passwall::services
