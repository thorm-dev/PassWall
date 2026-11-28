#include "services/v2_backup_authority.hpp"
#include <gtest/gtest.h>
#include <QTemporaryDir>
#include <QDir>
#include <QFile>
#include <limits>

namespace {
using passwall::services::VaultV2Session;
using passwall::services::V2BackupAuthority;
using passwall::services::backup_authority_internal::CoverageWindow;
using passwall::services::backup_authority_internal::State;
using passwall::models::Credential;
using Mode = V2BackupAuthority::Mode;
constexpr auto Master = "fictitious backup authority master";
using Generation = std::optional<std::uint64_t>;

State syntheticState(std::uint64_t generation) {
    State state;
    state.generation = generation;
    for (unsigned i = 0; i < 8; ++i) {
        state.id[i] = static_cast<unsigned char>(generation >> (8*i));
        state.mac[i] = static_cast<unsigned char>(~generation >> (8*i));
    }
    return state;
}

TEST(VaultV2CoverageWindowTest, ExactCapacityAndOverflowInvalidateAllSelection) {
    auto window = std::make_unique<CoverageWindow>();
    for (std::uint64_t n = 0; n < CoverageWindow::Capacity; ++n)
        ASSERT_TRUE(window->append(syntheticState(n))) << n;
    const auto first = syntheticState(0);
    const auto last = syntheticState(CoverageWindow::Capacity-1);
    EXPECT_EQ(window->find(first.id,first.mac),std::optional(first));
    EXPECT_EQ(window->find(last.id,last.mac),std::optional(last));
    EXPECT_FALSE(window->append(syntheticState(CoverageWindow::Capacity)));
    EXPECT_FALSE(window->valid());
    EXPECT_FALSE(window->find(first.id,first.mac));
    EXPECT_FALSE(window->append(syntheticState(CoverageWindow::Capacity+1)));
}
TEST(VaultV2CoverageWindowTest, NonIncreasingGenerationAndRepeatedStateIdInvalidate) {
    auto gap = std::make_unique<CoverageWindow>();
    ASSERT_TRUE(gap->append(syntheticState(10)));
    ASSERT_TRUE(gap->append(syntheticState(12))); // foreign commit numbers may be skipped
    EXPECT_FALSE(gap->append(syntheticState(11)));
    EXPECT_FALSE(gap->valid());
    auto repeat = std::make_unique<CoverageWindow>();
    const auto first = syntheticState(1);
    ASSERT_TRUE(repeat->append(first));
    auto second = syntheticState(2);
    second.id = first.id;
    EXPECT_FALSE(repeat->append(second));
    EXPECT_FALSE(repeat->find(first.id,first.mac));
}
TEST(VaultV2CoverageWindowTest, WrongMacAndCounterOverflowNeverMatch) {
    auto window = std::make_unique<CoverageWindow>();
    const auto max = syntheticState(std::numeric_limits<std::uint64_t>::max());
    ASSERT_TRUE(window->append(max));
    auto wrong = max.mac; wrong[0] ^= 1;
    EXPECT_FALSE(window->find(max.id,wrong));
    EXPECT_FALSE(window->append(syntheticState(0)));
    EXPECT_FALSE(window->valid());
}

class VaultV2BackupAuthorityTest : public testing::Test {
protected:
    QTemporaryDir dir;
    std::string path, error;
    VaultV2Session session;
    V2BackupAuthority authority;
    void SetUp() override {
        ASSERT_TRUE(dir.isValid());
        path = dir.filePath(QStringLiteral("test.pwdb")).toStdString();
    }
    void create() {
        ASSERT_TRUE(session.create(path,Master,error)) << error;
        ASSERT_TRUE(authority.admit(session));
    }
    void commit(bool notify = true) {
        Credential c;
        c.assignFields({"Example","https://example.test/","alice","secret","note"});
        ASSERT_TRUE(session.add(c,error)) << error;
        ASSERT_TRUE(session.evidence());
        if (notify) ASSERT_TRUE(authority.observeCommit(session,session.commitGeneration(),*session.evidence()));
    }
};

TEST_F(VaultV2BackupAuthorityTest, AdmissionRequiresLiveAuthenticatedSessionAndBindsAnchor) {
    EXPECT_FALSE(authority.admit(session));
    EXPECT_FALSE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_NO_FATAL_FAILURE(create());
    const auto evidence = *session.evidence();
    EXPECT_FALSE(authority.admit(session));
    EXPECT_FALSE(authority.begin(0,0,Mode::ConcurrentSnapshot,session));
    EXPECT_FALSE(authority.begin(1,1,Mode::ConcurrentSnapshot,session));
    const auto anchor = authority.begin(1,0,Mode::ConcurrentSnapshot,session);
    ASSERT_TRUE(anchor);
    EXPECT_EQ(anchor->family,evidence.reference.vaultId);
    EXPECT_EQ(anchor->publicKey,evidence.publicKey);
    EXPECT_EQ(anchor->inode,evidence.inode);
    EXPECT_EQ(anchor->device,evidence.device);
    EXPECT_EQ(anchor->sourcePath,path);
    EXPECT_EQ(anchor->admission,session.admissionGeneration());
    EXPECT_EQ(anchor->requestId,1u);
    EXPECT_FALSE(authority.begin(2,0,Mode::ConcurrentSnapshot,session));
    EXPECT_EQ(authority.select(1,evidence.reference,session),Generation(0));
    EXPECT_EQ(authority.settle(1,true,evidence.reference,session),Generation(0));
    EXPECT_FALSE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, IntermediateStateCoversOnlyItsOwnCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(authority.begin(11,1,Mode::ConcurrentSnapshot,session));
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto intermediate = session.evidence()->reference;
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_EQ(authority.select(11,intermediate,session),Generation(2));
    EXPECT_FALSE(authority.settle(11,false,intermediate,session));
    EXPECT_TRUE(authority.attemptActive());
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_EQ(authority.settle(11,true,intermediate,session),Generation(2));
    EXPECT_EQ(session.commitGeneration(),4u);
    EXPECT_FALSE(authority.attemptActive());
    EXPECT_FALSE(authority.suspended());
}
TEST_F(VaultV2BackupAuthorityTest, AuthenticPrelaunchStateRefusedAndNoImplicitRetry) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto old = session.evidence()->reference;
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(authority.begin(11,1,Mode::ConcurrentSnapshot,session));
    EXPECT_FALSE(authority.select(11,old,session));
    EXPECT_TRUE(authority.suspended());
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(authority.resume(session));
    EXPECT_FALSE(authority.settle(11,true,old,session));
    EXPECT_FALSE(authority.begin(12,1,Mode::ConcurrentSnapshot,session));
    ASSERT_TRUE(authority.resume(session));
    EXPECT_TRUE(authority.begin(12,1,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, UnobservedCommitBeforeSelectionRevokesAuthorityButNotSession) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto old = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(authority.select(1,old,session));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(authority.settle(1,true,old,session));
    EXPECT_TRUE(session.unlocked());
    EXPECT_FALSE(authority.resume(session));
}
TEST_F(VaultV2BackupAuthorityTest, MissingOrStaleNotificationCannotBeHealedByNewEvidence) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit(false));
    ASSERT_NO_FATAL_FAILURE(commit(false));
    ASSERT_TRUE(session.evidence());
    EXPECT_FALSE(authority.observeCommit(session,session.commitGeneration(),*session.evidence()));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(session.unlocked());
    EXPECT_FALSE(authority.admit(session));
}
TEST_F(VaultV2BackupAuthorityTest, DuplicateNotificationRevokesInsteadOfRebinding) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_FALSE(authority.observeCommit(session,session.commitGeneration(),*session.evidence()));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(session.unlocked());
}
TEST_F(VaultV2BackupAuthorityTest, OrdinaryLockKeepsPendingAuthorityAndWipesSession) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto evidence = *session.evidence();
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    EXPECT_FALSE(session.evidence());
    EXPECT_FALSE(authority.begin(1,1,Mode::ExactExport,session));
    EXPECT_FALSE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    const auto anchor = authority.begin(1,1,Mode::ConcurrentSnapshot,session);
    ASSERT_TRUE(anchor);
    EXPECT_EQ(anchor->publicKey,evidence.publicKey);
    EXPECT_EQ(authority.select(1,evidence.reference,session),Generation(1));
    EXPECT_EQ(authority.settle(1,true,evidence.reference,session),Generation(1));
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.begin(2,1,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, LockKeepsOnlyAlreadyAdmittedAttemptNotNewRequests) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto state = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ExactExport,session));
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    EXPECT_EQ(authority.select(1,state,session),Generation(0));
    EXPECT_EQ(authority.settle(1,true,state,session),Generation(0));
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.begin(2,0,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, LockWithoutNeedOrAttemptRetiresAnchor) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, ReopenSameStatePreservesAttemptAndTracksNewCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto anchor = authority.begin(1,1,Mode::ConcurrentSnapshot,session);
    ASSERT_TRUE(anchor);
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    EXPECT_GT(session.admissionGeneration(),anchor->admission);
    ASSERT_TRUE(authority.rebind(session));
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto state = session.evidence()->reference;
    EXPECT_EQ(authority.select(1,state,session),Generation(2));
    EXPECT_EQ(authority.settle(1,true,state,session),Generation(2));
}
TEST_F(VaultV2BackupAuthorityTest, SameFamilyDifferentPhysicalCopyCannotInheritAnchor) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto original = *session.evidence();
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    const auto copy = dir.filePath(QStringLiteral("other.pwdb"));
    ASSERT_TRUE(QFile::copy(QString::fromStdString(path),copy));
    ASSERT_TRUE(session.unlock(copy.toStdString(),Master,error)) << error;
    ASSERT_TRUE(session.evidence());
    EXPECT_EQ(session.evidence()->reference,original.reference);
    EXPECT_NE(session.evidence()->inode,original.inode);
    EXPECT_FALSE(authority.rebind(session));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(authority.settle(1,true,original.reference,session));
    EXPECT_TRUE(session.unlocked());
}
TEST_F(VaultV2BackupAuthorityTest, ReadOnlyManagedCopyCanAuthorizeOnlyExactExport) {
    ASSERT_NO_FATAL_FAILURE(create());
    session.lock();
    const auto sub = dir.filePath(QString(32,QChar('a')) + "/" + QString(64,QChar('b')));
    ASSERT_TRUE(QDir().mkpath(sub));
    const auto copy = sub + "/generation_1_test.pwdb";
    ASSERT_TRUE(QFile::copy(QString::fromStdString(path),copy));
    ASSERT_TRUE(session.unlock(copy.toStdString(),Master,error)) << error;
    V2BackupAuthority readOnly;
    ASSERT_TRUE(readOnly.admit(session));
    const auto generation = session.commitGeneration();
    const auto state = session.evidence()->reference;
    EXPECT_FALSE(readOnly.begin(1,generation,Mode::ConcurrentSnapshot,session));
    const auto anchor = readOnly.begin(1,generation,Mode::ExactExport,session);
    ASSERT_TRUE(anchor);
    EXPECT_TRUE(anchor->managedReadOnly);
    ASSERT_TRUE(readOnly.ordinaryLock(session));
    session.lock();
    EXPECT_EQ(readOnly.select(1,state,session),Generation(generation));
    EXPECT_EQ(readOnly.settle(1,true,state,session),Generation(generation));
    EXPECT_FALSE(readOnly.valid());
}
TEST_F(VaultV2BackupAuthorityTest, RevocationAfterSelectionPreservesSupervisionButForbidsCoverage) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto state = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_EQ(authority.select(1,state,session),Generation(0));
    authority.revoke(); session.lock();
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.settle(1,false,state,session));
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(authority.settle(2,true,state,session));
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(authority.settle(1,true,state,session));
    EXPECT_FALSE(authority.attemptActive());
    EXPECT_TRUE(authority.suspended());
}
TEST_F(VaultV2BackupAuthorityTest, MismatchingFinalStateCannotConfirmCoverage) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    const auto selected = session.evidence()->reference;
    ASSERT_EQ(authority.select(1,selected,session),Generation(0));
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_FALSE(authority.settle(1,true,session.evidence()->reference,session));
    EXPECT_TRUE(authority.suspended());
}
TEST_F(VaultV2BackupAuthorityTest, ExactExportRejectsCommitEvenIfNewStateIsAuthentic) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(authority.begin(1,0,Mode::ExactExport,session));
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(authority.observeCommit(session,session.commitGeneration(),*session.evidence()));
    EXPECT_TRUE(authority.suspended());
    EXPECT_TRUE(authority.valid());
    EXPECT_FALSE(authority.select(1,session.evidence()->reference,session));
    EXPECT_FALSE(authority.settle(1,true,{},session));
    EXPECT_TRUE(session.unlocked());
}
TEST_F(VaultV2BackupAuthorityTest, PendingCommitAfterSelectedStateSurvivesOrdinaryLock) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto first = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,1,Mode::ConcurrentSnapshot,session));
    ASSERT_EQ(authority.select(1,first,session),Generation(1));
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto second = session.evidence()->reference;
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(2)));
    session.lock();
    EXPECT_EQ(authority.settle(1,true,first,session),Generation(1));
    ASSERT_TRUE(authority.begin(2,2,Mode::ConcurrentSnapshot,session));
    EXPECT_EQ(authority.select(2,second,session),Generation(2));
    EXPECT_EQ(authority.settle(2,true,second,session),Generation(2));
    EXPECT_FALSE(authority.valid());
}
TEST_F(VaultV2BackupAuthorityTest, LockBoundaryDetectsLostLastCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.begin(1,1,Mode::ConcurrentSnapshot,session));
}
TEST_F(VaultV2BackupAuthorityTest, UnobservedCommitAfterSelectionPreventsFinalCoverage) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto selected = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_EQ(authority.select(1,selected,session),Generation(0));
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(authority.settle(1,true,selected,session));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(session.unlocked());
}
TEST_F(VaultV2BackupAuthorityTest, IncorrectMacCannotMatchKnownState) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    auto state = session.evidence()->reference;
    state.mac[0] ^= 1;
    EXPECT_FALSE(authority.select(1,state,session));
    EXPECT_TRUE(authority.suspended());
    EXPECT_FALSE(authority.settle(1,true,session.evidence()->reference,session));
}
TEST_F(VaultV2BackupAuthorityTest, IncorrectFamilyAndRepeatedSelectionRefused) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto state = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    auto foreign = state;
    foreign.vaultId[0] ^= 1;
    EXPECT_FALSE(authority.select(1,foreign,session));
    EXPECT_FALSE(authority.settle(1,true,state,session));
    ASSERT_TRUE(authority.resume(session));
    ASSERT_TRUE(authority.begin(2,0,Mode::ConcurrentSnapshot,session));
    EXPECT_FALSE(authority.select(1,state,session)); // wrong token does not affect current attempt
    ASSERT_EQ(authority.select(2,state,session),Generation(0));
    EXPECT_FALSE(authority.select(2,state,session));
    EXPECT_FALSE(authority.settle(2,true,state,session));
}
TEST_F(VaultV2BackupAuthorityTest, NewAdmissionWithoutLockHandoffCannotReuseLiveAuthority) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto state = session.evidence()->reference;
    const auto admission = session.admissionGeneration();
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    session.lock();
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    EXPECT_GT(session.admissionGeneration(),admission);
    EXPECT_FALSE(authority.select(1,state,session));
    EXPECT_FALSE(authority.valid());
    EXPECT_FALSE(authority.settle(1,true,state,session));
}
TEST_F(VaultV2BackupAuthorityTest, AuthenticatedRelocationRetainsImmutableActiveAnchor) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto anchor = authority.begin(1,1,Mode::ConcurrentSnapshot,session);
    ASSERT_TRUE(anchor);
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    const auto moved = dir.filePath(QStringLiteral("moved.pwdb"));
    ASSERT_TRUE(QFile::rename(QString::fromStdString(path),moved));
    ASSERT_TRUE(session.unlock(moved.toStdString(),Master,error)) << error;
    ASSERT_TRUE(authority.rebind(session,true));
    EXPECT_EQ(anchor->sourcePath,path);
    const auto state = session.evidence()->reference;
    ASSERT_EQ(authority.select(1,state,session),Generation(1));
    EXPECT_EQ(authority.settle(1,true,state,session),Generation(1));
    const auto next = authority.begin(2,1,Mode::ConcurrentSnapshot,session);
    ASSERT_TRUE(next);
    EXPECT_EQ(next->sourcePath,moved.toStdString());
    EXPECT_EQ(next->inode,anchor->inode);
}
TEST_F(VaultV2BackupAuthorityTest, ForeignCommitsAreObservedButNeverCountAsSourceCoverage) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto source = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,1,Mode::ConcurrentSnapshot,session));
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    const auto other = dir.filePath(QStringLiteral("other.pwdb")).toStdString();
    ASSERT_TRUE(session.create(other,Master,error)) << error;
    ASSERT_NO_FATAL_FAILURE(commit()); // locked source observes foreign commit 2
    EXPECT_EQ(authority.latestSourceGeneration(),Generation(1));
    ASSERT_EQ(authority.select(1,source,session),Generation(1));
    EXPECT_EQ(authority.settle(1,true,source,session),Generation(1));
    // Once the retained need is covered, no automatic authority survives.
    EXPECT_FALSE(authority.valid());
}
TEST_F(VaultV2BackupAuthorityTest, RebindAfterObservedForeignCommitDoesNotCreateCoverageForIt) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(authority.begin(1,1,Mode::ConcurrentSnapshot,session));
    ASSERT_TRUE(authority.ordinaryLock(session,Generation(1)));
    session.lock();
    ASSERT_TRUE(session.create(dir.filePath(QStringLiteral("other.pwdb")).toStdString(),Master,error)) << error;
    ASSERT_NO_FATAL_FAILURE(commit());
    session.lock();
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    ASSERT_TRUE(authority.rebind(session));
    EXPECT_EQ(authority.latestSourceGeneration(),Generation(1));
    ASSERT_NO_FATAL_FAILURE(commit()); // source commit 3, not 2
    EXPECT_EQ(authority.latestSourceGeneration(),Generation(3));
    EXPECT_EQ(authority.select(1,session.evidence()->reference,session),Generation(3));
    EXPECT_EQ(authority.settle(1,true,session.evidence()->reference,session),Generation(3));
}
TEST_F(VaultV2BackupAuthorityTest, MissingForeignCommitWhileLockedCannotBeIgnoredAtSettlement) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto source = session.evidence()->reference;
    ASSERT_TRUE(authority.begin(1,0,Mode::ConcurrentSnapshot,session));
    ASSERT_EQ(authority.select(1,source,session),Generation(0));
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    ASSERT_TRUE(session.create(dir.filePath(QStringLiteral("other.pwdb")).toStdString(),Master,error)) << error;
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(authority.settle(1,true,source,session));
    EXPECT_FALSE(authority.valid());
    EXPECT_TRUE(session.unlocked());
}
} // namespace
