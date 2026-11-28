#include "services/v2_backup_authority.hpp"
#include "services/managed_backup_zone.hpp"
#include <limits>
#include <new>
#include <utility>

namespace passwall::services {
namespace {
using backup_authority_internal::State;
State stateOf(const VaultV2Session::Evidence& evidence, std::uint64_t generation) noexcept {
    return {evidence.reference.stateId,evidence.reference.mac,generation};
}
}
namespace backup_authority_internal {
bool CoverageWindow::append(const State& state) noexcept {
    if (!valid_) return false;
    if (size_ == Capacity || (size_ && state.generation <= states_[size_-1].generation)) {
        valid_ = false; return false;
    }
    for (std::size_t i = 0; i < size_; ++i) {
        if (states_[i].id == state.id) { valid_ = false; return false; }
    }
    states_[size_++] = state;
    return true;
}
std::optional<State> CoverageWindow::find(const core::v2::StateId& id,
    const core::v2::Mac& mac) const noexcept {
    if (!valid_) return {};
    for (std::size_t i = 0; i < size_; ++i)
        if (states_[i].id == id && states_[i].mac == mac) return states_[i];
    return {};
}
}

bool V2BackupAuthority::valid() const noexcept {
    return context_ == Context::Live || context_ == Context::Locked;
}
bool V2BackupAuthority::admit(const VaultV2Session& session) noexcept {
    if (context_ != Context::Empty || attempt_ || suspended_) return false;
    const auto evidence = session.evidence();
    if (!evidence || !evidence->device || !evidence->inode || !session.admissionGeneration()
        || session.absolutePath().empty()) return false;
    try {
        const std::string path(session.absolutePath());
        const bool managed = isManagedBackupZone(QString::fromStdString(path));
        path_ = path;
        managedReadOnly_ = managed;
    } catch (...) { return false; }
    owner_ = &session;
    latest_ = *evidence;
    admission_ = session.admissionGeneration();
    observedEngineGeneration_ = generation_ = session.commitGeneration();
    context_ = Context::Live;
    return true;
}
bool V2BackupAuthority::samePhysicalSource(const VaultV2Session::Evidence& evidence) const noexcept {
    return evidence.device == latest_.device && evidence.inode == latest_.inode;
}
bool V2BackupAuthority::sameSource(const VaultV2Session& session,
    const VaultV2Session::Evidence& evidence) const noexcept {
    return owner_ == &session && session.absolutePath() == path_
        && samePhysicalSource(evidence) && evidence.publicKey == latest_.publicKey
        && evidence.reference.vaultId == latest_.reference.vaultId;
}
bool V2BackupAuthority::rebind(const VaultV2Session& session, bool relocationAdmitted) noexcept {
    if (context_ != Context::Locked) return false;
    const auto evidence = session.evidence();
    if (!evidence || owner_ != &session || *evidence != latest_
        || session.commitGeneration() != observedEngineGeneration_
        || session.admissionGeneration() <= admission_) {
        revoke(); return false;
    }
    if (session.absolutePath() != path_) {
        if (!relocationAdmitted) { revoke(); return false; }
        try {
            std::string path(session.absolutePath());
            if (isManagedBackupZone(QString::fromStdString(path)) != managedReadOnly_) {
                revoke(); return false;
            }
            path_ = std::move(path);
        } catch (...) { revoke(); return false; }
    }
    admission_ = session.admissionGeneration();
    context_ = Context::Live;
    retainedNeed_.reset(); // the coordinator still owns the admitted need
    return true;
}
bool V2BackupAuthority::checkCurrent(const VaultV2Session& session) noexcept {
    if (!valid()) return false;
    if (owner_ != &session || session.operationInProgress()
        || session.commitGeneration() != observedEngineGeneration_) {
        revoke(); return false;
    }
    const auto evidence = session.evidence();
    if (context_ == Context::Locked) {
        // Either the owner is locked, or it is authentically using another
        // physical source. No implicit re-admission of this source.
        if (!session.unlocked() || (evidence && !samePhysicalSource(*evidence)
            && session.admissionGeneration() > admission_)) return true;
    } else if (evidence && sameSource(session,*evidence) && *evidence == latest_
        && session.admissionGeneration() == admission_) return true;
    revoke(); return false;
}
void V2BackupAuthority::invalidateAttempt() noexcept {
    if (attempt_) attempt_->valid = false;
    suspended_ = true;
}
void V2BackupAuthority::revoke() noexcept {
    context_ = Context::Revoked;
    invalidateAttempt();
    // Retain the attempt until actual termination; no transfer/re-admission.
    retainedNeed_.reset(); // owner retains the business obligation separately
    owner_ = nullptr;
    path_.clear(); latest_ = {}; admission_ = observedEngineGeneration_ = generation_ = 0;
    managedReadOnly_ = false;
}
bool V2BackupAuthority::observeCommit(const VaultV2Session& session, std::uint64_t generation,
    const VaultV2Session::Evidence& notified) noexcept {
    if (!valid()) return false;
    const auto evidence = session.evidence();
    if (!evidence || owner_ != &session || *evidence != notified
        || generation != session.commitGeneration()
        || observedEngineGeneration_ == std::numeric_limits<std::uint64_t>::max()
        || generation != observedEngineGeneration_+1) {
        revoke(); return false;
    }
    if (context_ == Context::Locked) {
        if (samePhysicalSource(*evidence) || session.admissionGeneration() <= admission_) {
            revoke(); return false;
        }
        observedEngineGeneration_ = generation;
        return true; // never a source state, never a coverage candidate
    }
    if (managedReadOnly_ || !sameSource(session,*evidence) || session.admissionGeneration() != admission_
        || notified.reference.stateId == latest_.reference.stateId) {
        revoke(); return false;
    }
    // Update the authenticated observation even if this particular attempt
    // exceeds its capacity. Never turn a confirmed CRUD into a failed CRUD.
    latest_ = notified; observedEngineGeneration_ = generation_ = generation;
    if (attempt_ && attempt_->valid) {
        if (attempt_->mode == Mode::ExactExport
            || !attempt_->window->append(stateOf(latest_,generation_))) {
            invalidateAttempt(); return false;
        }
    }
    return true;
}
void V2BackupAuthority::retireIfUnused() noexcept {
    if (context_ != Context::Locked || retainedNeed_ || attempt_) return;
    context_ = Context::Empty; owner_ = nullptr; path_.clear(); latest_ = {};
    admission_ = observedEngineGeneration_ = generation_ = 0;
    managedReadOnly_ = false;
}
bool V2BackupAuthority::ordinaryLock(const VaultV2Session& session,
    std::optional<std::uint64_t> admittedNeed) noexcept {
    if (context_ != Context::Live) return false;
    const auto evidence = session.evidenceForOrdinaryLock();
    if (!evidence || !sameSource(session,*evidence) || *evidence != latest_
        || session.admissionGeneration() != admission_
        || session.commitGeneration() != observedEngineGeneration_) {
        revoke(); return false;
    }
    if (admittedNeed && (managedReadOnly_ || *admittedNeed != generation_)) { revoke(); return false; }
    retainedNeed_ = admittedNeed;
    context_ = Context::Locked;
    retireIfUnused();
    return true;
}
bool V2BackupAuthority::resume(const VaultV2Session& session) noexcept {
    if (context_ != Context::Live || attempt_ || !suspended_ || !checkCurrent(session)) return false;
    suspended_ = false;
    return true;
}
std::optional<V2BackupAuthority::Anchor> V2BackupAuthority::begin(std::uint64_t requestId,
    std::uint64_t expectedLatestGeneration, Mode mode, const VaultV2Session& session) noexcept {
    if (!valid() || suspended_ || attempt_ || !requestId || requestId <= lastRequest_
        || (mode != Mode::ConcurrentSnapshot && mode != Mode::ExactExport)
        || (managedReadOnly_ && mode != Mode::ExactExport)
        || !checkCurrent(session) || expectedLatestGeneration != generation_) return {};
    if (context_ == Context::Locked && (mode != Mode::ConcurrentSnapshot
        || !retainedNeed_ || *retainedNeed_ != expectedLatestGeneration)) return {};
    // Consume this token even if resource admission fails. No retry by token.
    lastRequest_ = requestId;
    auto window = std::unique_ptr<backup_authority_internal::CoverageWindow>(
        new (std::nothrow) backup_authority_internal::CoverageWindow);
    if (!window || !window->append(stateOf(latest_,generation_))) {
        invalidateAttempt(); return {};
    }
    try {
        Anchor anchor{latest_.reference.vaultId,latest_.publicKey,latest_.device,
            latest_.inode,admission_,requestId,path_,managedReadOnly_};
        attempt_.emplace(Attempt{anchor,mode,std::move(window),{},true});
        return std::optional<Anchor>(std::move(anchor));
    } catch (...) {
        invalidateAttempt(); return {};
    }
}
std::optional<std::uint64_t> V2BackupAuthority::select(std::uint64_t requestId,
    const storage::V2StateReference& candidate, const VaultV2Session& session) noexcept {
    if (!attempt_ || requestId != attempt_->anchor.requestId || !attempt_->valid
        || !checkCurrent(session)) return {};
    if (attempt_->selected || candidate.vaultId != attempt_->anchor.family) {
        invalidateAttempt(); return {};
    }
    const auto state = attempt_->window->find(candidate.stateId,candidate.mac);
    if (!state) { invalidateAttempt(); return {}; }
    attempt_->selected = state;
    return state->generation;
}
std::optional<std::uint64_t> V2BackupAuthority::settle(std::uint64_t requestId,
    bool workerTerminated, const std::optional<storage::V2StateReference>& confirmed,
    const VaultV2Session& session) noexcept {
    if (!attempt_ || requestId != attempt_->anchor.requestId || !workerTerminated) return {};
    std::optional<std::uint64_t> covered;
    if (attempt_->valid && checkCurrent(session) && confirmed && attempt_->selected
        && confirmed->vaultId == attempt_->anchor.family
        && confirmed->stateId == attempt_->selected->id && confirmed->mac == attempt_->selected->mac)
        covered = attempt_->selected->generation;
    if (!covered) invalidateAttempt();
    else if (retainedNeed_ && *covered >= *retainedNeed_) retainedNeed_.reset();
    attempt_.reset();
    retireIfUnused();
    return covered;
}
void V2BackupAuthority::discardTerminated(std::uint64_t requestId) noexcept {
    if (!attempt_ || requestId != attempt_->anchor.requestId) return;
    revoke();
    attempt_.reset();
}
} // namespace passwall::services
