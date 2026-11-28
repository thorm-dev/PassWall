#pragma once

#include "services/credential_service.hpp"
#include "storage/vault_v2_content.hpp"
#include "storage/vault_file_checks.hpp"
#include <memory>
#include <optional>
#include <string_view>

namespace passwall::services {

// R5b-2b development boundary. One owner on the GUI/business thread; not
// thread-safe. No session secret can be borrowed by a consumer, and no open
// SQLite connection or transaction survives an operation. R5c will consume
// authenticated public evidence, never the DEK.
class VaultV2Session final {
public:
    VaultV2Session() = default;
    VaultV2Session(const VaultV2Session&) = delete;
    VaultV2Session& operator=(const VaultV2Session&) = delete;

    struct Evidence {
        storage::V2StateReference reference;
        core::v2::PublicKey publicKey;
        std::uint64_t device = 0;
        std::uint64_t inode = 0;
        bool operator==(const Evidence&) const = default;
    };
    [[nodiscard]] bool unlocked() const noexcept;
    [[nodiscard]] bool operationInProgress() const noexcept { return busy_; }
    // Last authenticated public reference, not a fresh physical observation
    // or an authorization to publish a backup.
    [[nodiscard]] std::optional<Evidence> evidence() const noexcept;
    void lock() noexcept;
    [[nodiscard]] std::uint64_t commitGeneration() const noexcept { return commitGeneration_; }
    // Distinguishes successive admissions, even of the same authenticated state.
    [[nodiscard]] std::uint64_t admissionGeneration() const noexcept { return admissionGeneration_; }
    [[nodiscard]] std::string_view absolutePath() const noexcept { return path_; }


    [[nodiscard]] bool create(const std::string& path, std::string_view master, std::string& error);
    [[nodiscard]] bool unlock(const std::string& path, std::string_view master, std::string& error);
    [[nodiscard]] bool get(const models::EntryId&, models::Credential&, std::string&,
        CredentialFailure* = nullptr, bool* memoryProtectionFailed = nullptr);
    // Target selection and result consumption use one authenticated view.
    // The predicate sees a borrowed summary only; no full record escapes
    // unless the predicate accepts and the read transaction is confirmed.
    [[nodiscard]] bool getIf(const models::EntryId&, const CredentialService::SummaryVisitor&,
        models::Credential&, std::string&, CredentialFailure* = nullptr,
        bool* memoryProtectionFailed = nullptr);
    // Borrowed summaries are ONLY for bounded private staging; a false return
    // (including from this operation after the callback) requires discarding
    // every staged result. No reentry into the session is permitted. A lock
    // request in a visitor invalidates the operation before returning success.
    [[nodiscard]] bool visitSummaries(const CredentialService::SummaryVisitor&, std::string&,
        CredentialFailure* = nullptr, bool* memoryProtectionFailed = nullptr);
    [[nodiscard]] bool add(models::Credential&, std::string&, CredentialFailure* = nullptr);
    [[nodiscard]] bool update(const models::Credential&, std::string&, CredentialFailure* = nullptr);
    [[nodiscard]] bool remove(const models::EntryId&, std::string&, CredentialFailure* = nullptr);
private:
    friend class V2BackupAuthority;
    friend class AutomaticBackupCoordinator;
    // Only retention of an existing authority at the lock boundary may use
    // this observation during a verified read callback. It is not admission,
    // selection, or publication evidence, and never authorizes a mutation.
    [[nodiscard]] std::optional<Evidence> evidenceForOrdinaryLock() const noexcept;
    struct Operation;
    [[nodiscard]] bool mutate(storage::V2MutationKind, const models::EntryId&,
        const models::Credential*, std::string&, CredentialFailure*);
    [[nodiscard]] bool read(const models::EntryId*, models::Credential*,
        const CredentialService::SummaryVisitor*, std::string&, CredentialFailure*, bool*);
    void admit(std::string&&, std::unique_ptr<storage::VaultFilePin>&&,
        core::SecureBuffer&&, const storage::V2VerifiedContent&) noexcept;
    core::SecureBuffer root_{0};
    std::unique_ptr<storage::VaultFilePin> pin_;
    std::string path_;
    storage::V2StateReference reference_{};
    core::v2::PublicKey publicKey_{};
    std::uint64_t commitGeneration_ = 0;
    std::uint64_t admissionGeneration_ = 0;
    bool busy_ = false;
    bool verifiedReadCallback_ = false;
};

} // namespace passwall::services

Q_DECLARE_METATYPE(passwall::services::VaultV2Session::Evidence)
