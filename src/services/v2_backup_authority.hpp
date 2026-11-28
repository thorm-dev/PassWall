#pragma once

#include "services/vault_v2_session.hpp"
#include <array>
#include <memory>
#include <optional>
#include <string>

namespace passwall::services {
namespace backup_authority_internal {
// Public bytes only. Source commit numbers are strictly increasing, but may
// skip numbers belonging to a different source. The outer authority checks
// the continuity of EVERY engine commit notification.
struct State {
    core::v2::StateId id{};
    core::v2::Mac mac{};
    std::uint64_t generation = 0;
    bool operator==(const State&) const = default;
};
class CoverageWindow final {
public:
    static constexpr std::size_t Capacity = 4096;
    [[nodiscard]] bool append(const State&) noexcept;
    [[nodiscard]] std::optional<State> find(const core::v2::StateId&, const core::v2::Mac&) const noexcept;
    [[nodiscard]] bool valid() const noexcept { return valid_; }
private:
    std::array<State,Capacity> states_{};
    std::size_t size_ = 0;
    bool valid_ = true;
};
}

// R5c-1: owner-thread cryptographic sub-boundary for ONE physical source.
// The existing coordinator owns scheduling, needs, suspension, worker lifetime,
// reservations and rotation. This class neither launches nor authorizes a file
// publication by itself; R5c-2 binds the selected state to material evidence.
// No secret key, filesystem inspection, Qt signal, timer, persistence or
// worker ownership here. Call only at coherent owner-thread boundaries.
// The session owner is borrowed ONLY for the duration of a call, including
// when locked. Its global commit counter detects a missing last notification.
// The owner must call ordinaryLock before clearing the session, or revoke on
// S03. For retained contexts, route every commit (including foreign sources)
// and every admission of that source. Never destroy the session owner before
// invalidating its contexts.
class V2BackupAuthority final {
public:
    enum class Mode { ConcurrentSnapshot, ExactExport };
    struct Anchor {
        core::v2::VaultId family{};
        core::v2::PublicKey publicKey{};
        std::uint64_t device = 0, inode = 0, admission = 0;
        std::uint64_t requestId = 0;
        std::string sourcePath;
        bool managedReadOnly = false;
        bool operator==(const Anchor&) const = default;
    };
    V2BackupAuthority() = default;
    V2BackupAuthority(const V2BackupAuthority&) = delete;
    V2BackupAuthority& operator=(const V2BackupAuthority&) = delete;

    // Only an actual fully admitted session can introduce a trusted key.
    [[nodiscard]] bool admit(const VaultV2Session&) noexcept;
    // Exact continuity after ordinary lock. A path change additionally requires
    // the coordinator's explicit relocation policy (§3.1). An active anchor
    // retains its original path and token; only future attempts use the new path.
    [[nodiscard]] bool rebind(const VaultV2Session&, bool relocationAdmitted = false) noexcept;
    // Observe the synchronous typed notification AFTER the real COMMIT.
    // Duplicate, missing, stale or mismatching evidence poisons this context.
    // While locked, an authenticated commit on a DIFFERENT physical source
    // advances only the observation counter, never the source coverage.
    [[nodiscard]] bool observeCommit(const VaultV2Session&, std::uint64_t generation,
        const VaultV2Session::Evidence&) noexcept;
    // The optional admitted need is the latest source watermark (0 is valid
    // for an explicit empty-vault request). Not a new manual request.
    // Managed read-only sources can authorize an exact export, never CRUD
    // backup needs.
    // The coordinator captures it BEFORE the ordinary secret cleanup.
    [[nodiscard]] bool ordinaryLock(const VaultV2Session&,
        std::optional<std::uint64_t> admittedNeed = {}) noexcept;
    void revoke() noexcept;
    // Only explicit user-driven resumption with authenticated continuity; no
    // retry, dispatch or clearing of the coordinator's own suspension here.
    [[nodiscard]] bool resume(const VaultV2Session&) noexcept;

    // expectedLatestGeneration is the last source watermark, NOT a filename
    // number, coordinator ordinal or global counter from a different source.
    // The coordinator binds its request to this exact watermark. A fresh
    // admission baseline does not attest to needs from an older context.
    [[nodiscard]] std::optional<Anchor> begin(std::uint64_t requestId,
        std::uint64_t expectedLatestGeneration, Mode, const VaultV2Session&) noexcept;
    // Call only after R5c-2 signature + material verification. The value is
    // eligibility of an exact state, not a proof of publication. One selection.
    [[nodiscard]] std::optional<std::uint64_t> select(std::uint64_t requestId,
        const storage::V2StateReference&, const VaultV2Session&) noexcept;
    // Called by the existing supervisor, after confirmed real termination.
    // Pass the exact selected state ONLY if final receipt/material checks
    // succeed. No coverage on nullopt. False termination retains supervision.
    [[nodiscard]] std::optional<std::uint64_t> settle(std::uint64_t requestId,
        bool workerTerminated, const std::optional<storage::V2StateReference>& confirmed,
        const VaultV2Session&) noexcept;
    // Terminal supervisor path when the session owner no longer exists.
    // Never returns coverage; only the exact terminated token may be released.
    void discardTerminated(std::uint64_t requestId) noexcept;
    [[nodiscard]] bool attemptActive() const noexcept { return attempt_.has_value(); }
    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] bool suspended() const noexcept { return suspended_; }
    [[nodiscard]] std::optional<std::uint64_t> latestSourceGeneration() const noexcept {
        return valid() ? std::optional<std::uint64_t>(generation_) : std::nullopt;
    }
private:
    enum class Context { Empty, Live, Locked, Revoked };
    struct Attempt {
        Anchor anchor;
        Mode mode;
        std::unique_ptr<backup_authority_internal::CoverageWindow> window;
        std::optional<backup_authority_internal::State> selected;
        bool valid = true;
    };
    [[nodiscard]] bool samePhysicalSource(const VaultV2Session::Evidence&) const noexcept;
    [[nodiscard]] bool sameSource(const VaultV2Session&, const VaultV2Session::Evidence&) const noexcept;
    [[nodiscard]] bool checkCurrent(const VaultV2Session&) noexcept;
    void retireIfUnused() noexcept;
    void invalidateAttempt() noexcept;
    Context context_ = Context::Empty;
    const VaultV2Session* owner_ = nullptr; // identity only; never dereferenced
    std::string path_;
    VaultV2Session::Evidence latest_{};
    std::uint64_t admission_ = 0, generation_ = 0, observedEngineGeneration_ = 0, lastRequest_ = 0;
    std::optional<std::uint64_t> retainedNeed_;
    std::optional<Attempt> attempt_;
    bool suspended_ = false;
    bool managedReadOnly_ = false;
};
} // namespace passwall::services
