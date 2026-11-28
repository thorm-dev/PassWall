#include "services/automatic_backup_coordinator.hpp"
#include "services/backup_series_rotation_service.hpp"
#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QThread>
#include <sodium.h>

namespace {
using namespace passwall::services;
using passwall::storage::VaultSchemaVersion;
constexpr auto Master = "fictitious coordinator master";
class VaultV2BackupCoordinatorTest : public testing::Test {
protected:
    QTemporaryDir directory{QStringLiteral("/tmp/passwall-v2-coord-XXXXXX")};
    QString source, root, diagnostic;
    std::string error;
    std::shared_ptr<VaultV2Session> session = std::make_shared<VaultV2Session>();
    std::unique_ptr<AutomaticBackupCoordinator> coordinator;
    QVector<GenerationalBackupRequestOffer> offers;
    QVector<MutationBackupResult> results;
    GlobalBackupPreferencesResult preferences;
    BackupInstallationIdentity installation{
        BackupInstallationIdentityDomain::LinuxSystemdMachineAppSpecificV1,
        QByteArray(BackupSeriesIdentityService::InstallationIdentitySize, '\x6d')};
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        ASSERT_GE(sodium_init(),0);
        root=directory.filePath("backups");
        ASSERT_TRUE(QDir().mkpath(root));
        ASSERT_TRUE(QFile::setPermissions(root,QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner));
        preferences.status=GlobalBackupPreferencesStatus::Valid;
        preferences.preferences={root,7};
    }
    void TearDown() override {
        if (coordinator) {
            coordinator->shutdown();
            EXPECT_TRUE(until([&]{return !coordinator->isActive();}));
            coordinator.reset();
        }
        QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    }
    template<class Predicate> bool until(Predicate predicate) {
        QElapsedTimer timer; timer.start();
        while (!predicate() && timer.elapsed()<20000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents,20);
            QThread::msleep(5);
        }
        return predicate();
    }
    void create(const QString& name=QStringLiteral("source.pwdb"),const char* worker=V2_COORD_REAL_WORKER) {
        source=directory.filePath(name);
        ASSERT_TRUE(session->create(source.toStdString(),Master,error)) << error;
        coordinator=std::make_unique<AutomaticBackupCoordinator>(QString::fromLatin1(worker),60000,3000,BackupTriggerMode::Generational);
        ASSERT_TRUE(coordinator->bindV2Session(session));
        ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
        coordinator->applyGlobalBackupPreferences(preferences);
        QObject::connect(coordinator.get(),&AutomaticBackupCoordinator::generationalBackupRequested,
            coordinator.get(),[this](GenerationalBackupRequestOffer offer){offers.push_back(std::move(offer));});
        QObject::connect(coordinator.get(),&AutomaticBackupCoordinator::mutationBatchSettled,
            coordinator.get(),[this](MutationBackupResult result){results.push_back(std::move(result));});
    }
    void commit(bool notify=true) {
        passwall::models::Credential c;
        c.assignFields({"Example","https://example.test/","alice","fictitious password","note"});
        ASSERT_TRUE(session->add(c,error)) << error;
        ASSERT_TRUE(session->evidence());
        if (notify) coordinator->observeV2Commit(source,session->commitGeneration(),*session->evidence());
    }
    void request() {
        ASSERT_TRUE(coordinator->requestGenerationalBackup(source,diagnostic)) << diagnostic.toStdString();
        ASSERT_TRUE(until([&]{return !offers.isEmpty();}));
    }
    void prepare(const GenerationalBackupRequestOffer& offer,PreparedBackupDestination& prepared) {
        ASSERT_TRUE(BackupDestinationPreparer::prepare(preferences,offer.vault,offer.mutationGeneration,
            QDateTime::currentDateTimeUtc(),prepared,diagnostic,nullptr,nullptr,nullptr,nullptr,&installation,
            VaultSchemaVersion::V2)) << diagnostic.toStdString();
    }
    void start(const GenerationalBackupRequestOffer& offer) {
        PreparedBackupDestination prepared;
        ASSERT_NO_FATAL_FAILURE(prepare(offer,prepared));
        ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(offer.requestId,offer.vaultPath,
            offer.mutationGeneration,std::move(prepared),diagnostic)) << diagnostic.toStdString();
    }
    void published(quint64 generation) {
        ASSERT_TRUE(until([&]{return !results.isEmpty();}));
        const auto& result=results.last();
        ASSERT_EQ(result.outcome,MutationBackupOutcome::Published) << result.diagnostic.toStdString();
        EXPECT_TRUE(result.workerTerminated);
        ASSERT_TRUE(result.coveredV2Generation);
        EXPECT_EQ(*result.coveredV2Generation,generation);
        ASSERT_TRUE(result.publication);
        ASSERT_TRUE(result.publication->v2Proof);
        EXPECT_EQ(result.publication->v2Proof->token,result.requestId);
        EXPECT_EQ(result.publication->v2Proof->coveredGeneration,generation);
        EXPECT_TRUE(QFile::exists(result.publication->destination));
    }
    void ordinaryLock() {
        coordinator->requestPendingMutationsForLock(source);
        session->lock();
    }
    void releaseBarrier() {
        QFile resume(source+".resume");
        EXPECT_TRUE(resume.open(QIODevice::WriteOnly));
    }
};

TEST_F(VaultV2BackupCoordinatorTest, EmptyManualGenerationDoesNotInventCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(request());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(0));
    EXPECT_EQ(coordinator->mutationGeneration(),0u);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
}
TEST_F(VaultV2BackupCoordinatorTest, NewerCommitBeforeLaunchCoversBothNeeds) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    const auto offer=offers.first();
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(start(offer));
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_EQ(results.last().generation,offer.mutationGeneration);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
}
TEST_F(VaultV2BackupCoordinatorTest, CommitAfterPublicationRemainsPending) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb",V2_COORD_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    auto release=qScopeGuard([&]{releaseBarrier();});
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    ASSERT_NO_FATAL_FAILURE(commit());
    releaseBarrier();
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_TRUE(coordinator->modificationGroupingPending());
}
TEST_F(VaultV2BackupCoordinatorTest, OrdinaryLockKeepsPendingAuthorityWithoutSecrets) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ordinaryLock();
    ASSERT_TRUE(until([&]{return !offers.isEmpty();}));
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_FALSE(session->unlocked());
}
TEST_F(VaultV2BackupCoordinatorTest, IntegratedLockRetainsMissedCommitOnlyAfterSecretCleanup) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit(false));
    bool callback = false;
    QObject receiver;
    QObject::connect(coordinator.get(),&AutomaticBackupCoordinator::generationalBackupSuspensionChanged,
        &receiver,[&](GenerationalBackupSuspensionState) {
            callback = true;
            EXPECT_FALSE(session->unlocked());
        });
    coordinator->lockBoundV2Session(source,false);
    EXPECT_FALSE(session->unlocked());
    EXPECT_TRUE(callback);
    const auto suspended = coordinator->generationalBackupSuspension(source);
    EXPECT_TRUE(suspended.suspended);
    EXPECT_TRUE(suspended.requiresContinuityRecovery);
    EXPECT_GT(suspended.latestMutationGeneration,0u);
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    EXPECT_TRUE(offers.isEmpty());
}
TEST_F(VaultV2BackupCoordinatorTest, ForeignCommitDoesNotCoverForeignNeed) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto first=source;
    ordinaryLock();
    source=directory.filePath("other.pwdb");
    ASSERT_TRUE(session->create(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(until([&]{return !offers.isEmpty();}));
    ASSERT_EQ(offers.first().vaultPath,first);
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_TRUE(coordinator->modificationGroupingPending());
}
TEST_F(VaultV2BackupCoordinatorTest, LostNotificationRefusesLaunchAndRetainsLaterNeeds) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    const auto offer=offers.first();
    ASSERT_NO_FATAL_FAILURE(commit(false));
    PreparedBackupDestination prepared;
    ASSERT_NO_FATAL_FAILURE(prepare(offer,prepared));
    const auto path=prepared.destinationPath();
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(offer.requestId,offer.vaultPath,
        offer.mutationGeneration,std::move(prepared),diagnostic));
    EXPECT_FALSE(QFile::exists(path));
    ASSERT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_GT(coordinator->generationalBackupSuspension(source).latestMutationGeneration,offer.mutationGeneration);
    const auto before=coordinator->generationalBackupSuspension(source).latestMutationGeneration;
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_GT(coordinator->generationalBackupSuspension(source).latestMutationGeneration,before);
    EXPECT_TRUE(session->unlocked());
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source,diagnostic));
}
TEST_F(VaultV2BackupCoordinatorTest, RevocationAfterPublicationNeverConfirmsCoverage) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb",V2_COORD_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    auto release=qScopeGuard([&]{releaseBarrier();});
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    coordinator->suspendForVaultFailure(source);
    session->lock();
    releaseBarrier();
    ASSERT_TRUE(until([&]{return !results.isEmpty();}));
    EXPECT_NE(results.last().outcome,MutationBackupOutcome::Published);
    EXPECT_FALSE(results.last().coveredV2Generation);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
}
TEST_F(VaultV2BackupCoordinatorTest, ExplicitRetryAfterRefusedPreparationUsesFreshToken) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    const auto first=offers.first();
    PreparedBackupDestination prepared;
    ASSERT_NO_FATAL_FAILURE(prepare(first,prepared));
    const auto destination=prepared.destinationPath();
    QFile occupied(destination);
    ASSERT_TRUE(occupied.open(QIODevice::WriteOnly|QIODevice::NewOnly));
    ASSERT_GT(occupied.write("fictitious occupied destination"),0);
    occupied.close();
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(first.requestId,first.vaultPath,
        first.mutationGeneration,std::move(prepared),diagnostic));
    ASSERT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    ASSERT_TRUE(occupied.remove());
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source,diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(until([&]{return offers.size()==2;}));
    const auto second=offers.last();
    EXPECT_NE(first.requestId,second.requestId);
    results.clear();
    ASSERT_NO_FATAL_FAILURE(start(second));
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}
TEST_F(VaultV2BackupCoordinatorTest, ShutdownDrainKeepsOrdinaryLockAuthority) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(diagnostic)) << diagnostic.toStdString();
    ordinaryLock();
    ASSERT_TRUE(until([&]{return !offers.isEmpty();}));
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,GenerationalShutdownDrainStatus::Completed);
    EXPECT_FALSE(session->unlocked());
}
TEST_F(VaultV2BackupCoordinatorTest, RotationRequiresFreshAuthenticPublication) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    // Prepare once to get the series, then release the guard; insert seven
    // older generations before selecting the real new destination.
    const auto offer=offers.first();
    PreparedBackupDestination prepared;
    ASSERT_NO_FATAL_FAILURE(prepare(offer,prepared));
    const auto series=prepared.seriesDirectory();
    prepared={};
    QStringList old;
    for (int i=1;i<=7;++i) {
        const auto path=QDir(series).filePath(QStringLiteral("generation_%1_2026-01-01_00-00-00.pwdb").arg(i));
        ASSERT_TRUE(QFile::copy(source,path));
        ASSERT_TRUE(QFile::setPermissions(path,QFile::ReadOwner|QFile::WriteOwner));
        old.push_back(path);
    }
    ASSERT_NO_FATAL_FAILURE(start(offer));
    ASSERT_NO_FATAL_FAILURE(published(1));
    const auto& receipt=*results.last().publication;
    ASSERT_TRUE(receipt.rotationContext);
    ASSERT_TRUE(receipt.evidence.permitsDeletion());
    const auto& context=*receipt.rotationContext;
    BackupSeriesRotationRequest rotation;
    rotation.rootDirectory=context.rootDirectory;
    rotation.vaultId=context.vaultId;
    rotation.seriesId=context.seriesId;
    rotation.expectedRoot=context.rootIdentity;
    rotation.expectedFamily=context.familyIdentity;
    rotation.expectedSeries=context.seriesIdentity;
    rotation.publication=*results.last().confirmedPublicationResult;
    rotation.v2Proof=receipt.v2Proof;
    auto wrong=rotation;
    wrong.v2Proof->publicKey[0]^=1;
    EXPECT_EQ(BackupSeriesRotationService::rotate(wrong).outcome,BackupSeriesRotationOutcome::Refused);
    auto missing=rotation;
    missing.v2Proof.reset();
    EXPECT_EQ(BackupSeriesRotationService::rotate(missing).outcome,BackupSeriesRotationOutcome::Refused);
    for (const auto& path:old) EXPECT_TRUE(QFile::exists(path));
    const auto rotated=BackupSeriesRotationService::rotate(rotation);
    ASSERT_EQ(rotated.outcome,BackupSeriesRotationOutcome::Complete) << rotated.diagnostic.toStdString();
    EXPECT_EQ(rotated.deleted.size(),1);
    EXPECT_FALSE(QFile::exists(old.first()));
    EXPECT_TRUE(QFile::exists(receipt.destination));
}
// Recovery is deliberately a separate, user-driven operation. These tests
// use the real session, coordinator, preparer, supervisor and worker.
class VaultV2RecoveryTest : public VaultV2BackupCoordinatorTest {
protected:
    VaultFileIdentity identity() const {
        const auto evidence=session->evidence();
        if (!evidence) return {};
        return {source,QByteArray(reinterpret_cast<const char*>(evidence->reference.vaultId.data()),
            qsizetype(evidence->reference.vaultId.size())),evidence->device,evidence->inode};
    }
    void loseNotification() {
        offers.clear(); results.clear();
        ASSERT_NO_FATAL_FAILURE(commit());
        ASSERT_NO_FATAL_FAILURE(request());
        const auto offer=offers.first();
        ASSERT_NO_FATAL_FAILURE(commit(false));
        PreparedBackupDestination prepared;
        ASSERT_NO_FATAL_FAILURE(prepare(offer,prepared));
        EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(offer.requestId,offer.vaultPath,
            offer.mutationGeneration,std::move(prepared),diagnostic));
        const auto suspension=coordinator->generationalBackupSuspension(source);
        ASSERT_TRUE(suspension.suspended);
        EXPECT_TRUE(suspension.requiresContinuityRecovery);
    }
    void reauthenticate() {
        ordinaryLock();
        ASSERT_FALSE(session->unlocked());
        ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
        EXPECT_FALSE(coordinator->trackV2Session(diagnostic));
        EXPECT_TRUE(coordinator->generationalBackupSuspension(source).requiresContinuityRecovery);
    }
    void consent() {
        offers.clear(); results.clear();
        ASSERT_TRUE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic)) << diagnostic.toStdString();
        ASSERT_TRUE(until([&]{return offers.size()==1;}));
    }
};

TEST_F(VaultV2RecoveryTest, ExplicitNewAdmissionAndConsentAreBothRequired) {
    ASSERT_NO_FATAL_FAILURE(create());
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    const auto vault=identity();
    const auto previousAdmission=session->admissionGeneration();
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source,diagnostic));
    EXPECT_FALSE(coordinator->v2CoverageGap(vault));
    ordinaryLock();
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    EXPECT_GT(session->admissionGeneration(),previousAdmission);
    EXPECT_FALSE(coordinator->trackV2Session(diagnostic));
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source,diagnostic));
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source+".other",diagnostic));
    const auto oldCount=offers.size();
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    EXPECT_EQ(offers.size(),oldCount);
    ASSERT_NO_FATAL_FAILURE(consent());
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source,diagnostic));
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source,diagnostic));
    EXPECT_EQ(coordinator->mutationGeneration(),0u);
    const auto gap=coordinator->v2CoverageGap(vault);
    ASSERT_TRUE(gap);
    EXPECT_FALSE(gap->baselinePublished);
    EXPECT_EQ(gap->baselineAdmission,session->admissionGeneration());
}

TEST_F(VaultV2RecoveryTest, SuccessfulNewBaselineNeverErasesHistoricalGap) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    const auto old=coordinator->generationalBackupSuspension(source);
    ASSERT_NO_FATAL_FAILURE(consent());
    const auto fresh=offers.first();
    ASSERT_NO_FATAL_FAILURE(start(fresh));
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    const auto gap=coordinator->v2CoverageGap(vault);
    ASSERT_TRUE(gap);
    EXPECT_TRUE(gap->baselinePublished);
    ASSERT_TRUE(gap->latestUnprovenV2Generation);
    EXPECT_EQ(*gap->latestUnprovenV2Generation,2u);
    // Equal numerical watermarks do NOT establish continuity across the gap.
    EXPECT_EQ(gap->baselineV2Generation,2u);
    EXPECT_EQ(gap->latestUnprovenMutationGeneration,old.latestMutationGeneration);
    EXPECT_EQ(gap->latestUnprovenSessionGeneration,old.latestSessionGeneration);
    EXPECT_EQ(results.last().priorV2Coverage,gap);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_EQ(coordinator->mutationGeneration(),0u);
    results.clear(); offers.clear();
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    ASSERT_NO_FATAL_FAILURE(request());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(3));
    EXPECT_FALSE(results.last().v2RecoveryPublication);
    EXPECT_EQ(results.last().priorV2Coverage,gap);
    EXPECT_EQ(coordinator->v2CoverageGap(vault),gap);
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(diagnostic));
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,GenerationalShutdownDrainStatus::Completed);
    EXPECT_TRUE(coordinator->generationalShutdownDrainState().priorV2CoverageIndeterminate);
}

TEST_F(VaultV2RecoveryTest, AuthenticReplayOnSameInodeDoesNotCoverEarlierCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto vault=identity();
    ASSERT_TRUE(session->evidence());
    const auto initial=session->evidence()->reference;
    QFile file(source);
    ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    const QByteArray original=file.readAll();
    ASSERT_FALSE(original.isEmpty());
    file.close();
    ASSERT_NO_FATAL_FAILURE(commit());
    ordinaryLock();
    // Deliberately replay an earlier authentic SQLite file without changing
    // its physical inode, while no SQLite connection is open.
    ASSERT_TRUE(file.open(QIODevice::WriteOnly|QIODevice::Truncate));
    ASSERT_EQ(file.write(original),original.size());
    ASSERT_TRUE(file.flush());
    file.close();
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    ASSERT_EQ(identity(),vault);
    ASSERT_EQ(session->evidence()->reference,initial);
    EXPECT_FALSE(coordinator->trackV2Session(diagnostic));
    ASSERT_TRUE(coordinator->generationalBackupSuspension(source).requiresContinuityRecovery);
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    EXPECT_TRUE(offers.isEmpty()); // deferred old lock capture was invalidated
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source,diagnostic));
    ASSERT_NO_FATAL_FAILURE(consent());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(1));
    ASSERT_TRUE(results.last().priorV2Coverage);
    EXPECT_EQ(results.last().publication->v2Proof->reference,initial);
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    EXPECT_EQ(results.last().priorV2Coverage->latestUnprovenV2Generation,1u);
    EXPECT_TRUE(results.last().priorV2Coverage->baselinePublished);
}

TEST_F(VaultV2RecoveryTest, CancelledBaselineRemainsSuspendedUntilAnotherExplicitRetry) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    ASSERT_NO_FATAL_FAILURE(consent());
    const auto first=offers.first();
    ASSERT_TRUE(coordinator->cancelMutationBackupBeforeLaunch(first.requestId,first.vaultPath,first.mutationGeneration));
    ASSERT_FALSE(results.isEmpty());
    EXPECT_NE(results.last().outcome,MutationBackupOutcome::Published);
    EXPECT_FALSE(results.last().coveredV2Generation);
    ASSERT_TRUE(results.last().priorV2Coverage);
    EXPECT_FALSE(results.last().priorV2Coverage->baselinePublished);
    ASSERT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    EXPECT_EQ(offers.size(),1);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source,diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(until([&]{return offers.size()==2;}));
    EXPECT_NE(offers.last().requestId,first.requestId);
    results.clear();
    ASSERT_NO_FATAL_FAILURE(start(offers.last()));
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    ASSERT_TRUE(coordinator->v2CoverageGap(vault));
    EXPECT_TRUE(coordinator->v2CoverageGap(vault)->baselinePublished);
}

TEST_F(VaultV2RecoveryTest, OrdinaryLockAfterConsentRetainsOnlyTheNewPublicAuthority) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    ASSERT_NO_FATAL_FAILURE(consent());
    ordinaryLock();
    EXPECT_FALSE(session->unlocked());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    EXPECT_TRUE(coordinator->v2CoverageGap(vault)->baselinePublished);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}

TEST_F(VaultV2RecoveryTest, ConcurrentCommitAfterRecoveryPublicationRemainsPending) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb",V2_COORD_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    ASSERT_NO_FATAL_FAILURE(consent());
    auto release=qScopeGuard([&]{releaseBarrier();});
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    ASSERT_NO_FATAL_FAILURE(commit());
    releaseBarrier();
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}

TEST_F(VaultV2RecoveryTest, IndependentCopyOfSameFamilyCannotConsentForOriginal) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    const auto original=identity();
    ordinaryLock();
    const QString copy=directory.filePath("independent.pwdb");
    ASSERT_TRUE(QFile::copy(source,copy));
    ASSERT_TRUE(QFile::setPermissions(copy,QFile::ReadOwner|QFile::WriteOwner));
    const auto originalPath=source;
    source=copy;
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
    EXPECT_EQ(identity().vaultId,original.vaultId);
    EXPECT_NE(identity().inode,original.inode);
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(originalPath,diagnostic));
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(copy,diagnostic));
    EXPECT_FALSE(coordinator->v2CoverageGap(original));
    EXPECT_TRUE(coordinator->generationalBackupSuspension(originalPath).suspended);
    offers.clear(); results.clear();
    ASSERT_NO_FATAL_FAILURE(request());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(2));
    EXPECT_FALSE(results.last().priorV2Coverage);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(originalPath).suspended);
}

TEST_F(VaultV2RecoveryTest, SecondRuptureRetainsHistoricalInformationAfterSecondBaseline) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    ASSERT_NO_FATAL_FAILURE(consent());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(2));
    const auto first=coordinator->v2CoverageGap(vault);
    ASSERT_TRUE(first);
    ASSERT_TRUE(first->baselinePublished);
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    ASSERT_NO_FATAL_FAILURE(consent());
    const auto second=coordinator->v2CoverageGap(vault);
    ASSERT_TRUE(second);
    EXPECT_FALSE(second->baselinePublished);
    EXPECT_GT(second->baselineAdmission,first->baselineAdmission);
    EXPECT_GT(second->latestUnprovenSessionGeneration,first->latestUnprovenSessionGeneration);
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(4));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    ASSERT_TRUE(results.last().priorV2Coverage);
    EXPECT_TRUE(results.last().priorV2Coverage->baselinePublished);
    EXPECT_EQ(results.last().priorV2Coverage->latestUnprovenV2Generation,4u);
}

TEST_F(VaultV2RecoveryTest, CommitsBeforeConsentSurviveAnotherOrdinaryLock) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    ASSERT_NO_FATAL_FAILURE(commit());
    const auto beforeLock=coordinator->generationalBackupSuspension(source);
    EXPECT_TRUE(beforeLock.suspended);
    EXPECT_TRUE(beforeLock.requiresContinuityRecovery);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    ordinaryLock();
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    EXPECT_FALSE(coordinator->trackV2Session(diagnostic));
    EXPECT_EQ(coordinator->generationalBackupSuspension(source).latestSessionGeneration,
        beforeLock.latestSessionGeneration);
    EXPECT_EQ(coordinator->generationalBackupSuspension(source).latestMutationGeneration,
        beforeLock.latestMutationGeneration);
    ASSERT_NO_FATAL_FAILURE(consent());
    const auto gap=coordinator->v2CoverageGap(vault);
    ASSERT_TRUE(gap);
    EXPECT_EQ(gap->latestUnprovenV2Generation,3u);
    EXPECT_EQ(gap->baselineV2Generation,3u);
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(3));
    EXPECT_TRUE(results.last().priorV2Coverage->baselinePublished);
}

TEST_F(VaultV2RecoveryTest, LostNotificationInQuarantinedAdmissionRequiresNewConsentAction) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(loseNotification());
    ASSERT_NO_FATAL_FAILURE(reauthenticate());
    const auto vault=identity();
    ASSERT_NO_FATAL_FAILURE(commit(false));
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    EXPECT_FALSE(coordinator->v2CoverageGap(vault));
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).requiresContinuityRecovery);
    ASSERT_NO_FATAL_FAILURE(consent());
    ASSERT_TRUE(coordinator->v2CoverageGap(vault));
    EXPECT_EQ(coordinator->v2CoverageGap(vault)->latestUnprovenV2Generation,3u);
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(3));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
}

TEST_F(VaultV2RecoveryTest, RevokedWorkerMustActuallyTerminateBeforeNewBaseline) {
    ASSERT_NO_FATAL_FAILURE(create("held-after.pwdb",V2_COORD_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(request());
    auto release=qScopeGuard([&]{releaseBarrier();});
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    coordinator->suspendForVaultFailure(source);
    session->lock();
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    EXPECT_FALSE(coordinator->trackV2Session(diagnostic));
    // Do not process queued QProcess termination/final verification callbacks
    // before testing the new admission. The old supervision is still owned.
    EXPECT_TRUE(coordinator->mutationBackupActive());
    EXPECT_FALSE(coordinator->resumeV2AfterContinuityLoss(source,diagnostic));
    EXPECT_FALSE(coordinator->v2CoverageGap(identity()));
    releaseBarrier();
    ASSERT_TRUE(until([&]{return !results.isEmpty() && !coordinator->mutationBackupActive()
        && !coordinator->isActive();}));
    EXPECT_NE(results.last().outcome,MutationBackupOutcome::Published);
    EXPECT_FALSE(results.last().coveredV2Generation);
    ASSERT_NO_FATAL_FAILURE(consent());
    ASSERT_NO_FATAL_FAILURE(start(offers.first()));
    ASSERT_NO_FATAL_FAILURE(published(1));
    EXPECT_TRUE(results.last().v2RecoveryPublication);
    ASSERT_TRUE(results.last().priorV2Coverage);
    EXPECT_EQ(results.last().priorV2Coverage->latestUnprovenV2Generation,1u);
}

// These tests go through the public manual-operation admission, not a
// reconstructed authority or a direct invocation of the worker protocol.
class VaultV2ManualExportTest : public VaultV2BackupCoordinatorTest {
protected:
    using Guard = passwall::storage::VaultOperationGuard;
    std::unique_ptr<BackupJob> exportJob;
    std::optional<BackupResult> exportResult;
    bool exportTerminated = false;
    QString destination;
    ManualBackupOperationAdmission acquireExport() {
        destination=directory.filePath("independent.pwdb");
        SnapshotDirectoryIdentity identity;
        if (!VaultSnapshotService::inspectDestinationDirectory(directory.path().toStdString(),identity,error)) {
            ADD_FAILURE() << error;
            return {};
        }
        return coordinator->acquireUserOperation(BackupUserOperation::ManualExport,source,diagnostic,
            PreparedManualExportDestination{destination,identity});
    }
    void prepareExportJob(const char* worker=V2_COORD_REAL_WORKER) {
        destination=directory.filePath("independent.pwdb");
        exportJob=std::make_unique<BackupJob>(QString::fromLatin1(worker));
        QObject::connect(exportJob.get(),&BackupJob::finished,coordinator.get(),
            [this](BackupResult result){exportResult=std::move(result);});
        QObject::connect(exportJob.get(),&BackupJob::processTerminated,coordinator.get(),
            [this]{exportTerminated=true;});
    }
    void finishExport() {
        ASSERT_TRUE(until([&]{return exportTerminated;}));
        ASSERT_TRUE(exportResult);
        EXPECT_FALSE(exportJob->isActive());
    }
    void TearDown() override {
        if (exportJob && exportJob->isActive()) {
            exportJob->cancel();
            EXPECT_TRUE(until([&]{return !exportJob->isActive();}));
        }
        exportJob.reset();
        VaultV2BackupCoordinatorTest::TearDown();
    }
};
TEST_F(VaultV2ManualExportTest, ExactExportReservesBeforeLockAndKeepsExclusionUntilTermination) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto expected=session->evidence()->reference;
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    EXPECT_TRUE(session->unlocked());
    { Guard competing; EXPECT_FALSE(competing.tryAccess(source.toStdString(),error)); }
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    ordinaryLock();
    EXPECT_FALSE(session->unlocked());
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    EXPECT_FALSE(admission.valid());
    EXPECT_FALSE(coordinator->admitUserOperation(BackupUserOperation::ManualExport,source).compatible);
    { Guard competing; EXPECT_FALSE(competing.tryReserve(source.toStdString(),error)); }
    ASSERT_NO_FATAL_FAILURE(finishExport());
    ASSERT_EQ(exportResult->outcome,BackupOutcome::Published) << exportResult->diagnostic.toStdString();
    ASSERT_TRUE(exportResult->receipt);
    ASSERT_TRUE(exportJob->confirmedV2Publication());
    EXPECT_EQ(exportJob->confirmedV2Publication()->reference,expected);
    EXPECT_EQ(exportJob->confirmedV2Generation(),std::optional<std::uint64_t>(0));
    EXPECT_TRUE(results.isEmpty());
    EXPECT_TRUE(offers.isEmpty());
    EXPECT_TRUE(coordinator->admitUserOperation(BackupUserOperation::ManualExport,source).compatible);
    { Guard competing; EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error; }
    VaultV2Session copy;
    ASSERT_TRUE(copy.unlock(destination.toStdString(),Master,error)) << error;
    EXPECT_EQ(copy.evidence()->reference,expected);
}
TEST_F(VaultV2ManualExportTest, MissingDestinationPreparationCannotAdmitV2Export) {
    ASSERT_NO_FATAL_FAILURE(create());
    auto admission=coordinator->acquireUserOperation(BackupUserOperation::ManualExport,source,diagnostic);
    EXPECT_FALSE(admission.valid());
    EXPECT_TRUE(session->unlocked());
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, DifferentDestinationCannotConsumePreparedAdmission) {
    ASSERT_NO_FATAL_FAILURE(create());
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    ordinaryLock();
    const auto other=directory.filePath("other-destination.pwdb");
    EXPECT_FALSE(admission.startExport(*exportJob,source,other,diagnostic));
    EXPECT_FALSE(exportJob->isActive());
    EXPECT_FALSE(QFile::exists(other));
    EXPECT_FALSE(QFile::exists(destination));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, SourceSubstitutionBeforeAdmissionRefusesExclusiveCapture) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto old=directory.filePath("original.pwdb");
    ASSERT_TRUE(QFile::rename(source,old));
    ASSERT_TRUE(QFile::copy(old,source));
    ASSERT_TRUE(QFile::setPermissions(source,QFile::ReadOwner|QFile::WriteOwner));
    auto admission=acquireExport();
    EXPECT_FALSE(admission.valid());
    EXPECT_TRUE(QFile::exists(old));
    EXPECT_TRUE(QFile::exists(source));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, ReplacedDestinationDirectoryIsRefusedByWorker) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto target=directory.filePath("chosen");
    ASSERT_TRUE(QDir().mkpath(target));
    ASSERT_TRUE(QFile::setPermissions(target,QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner));
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    destination=target+"/independent.pwdb";
    SnapshotDirectoryIdentity identity;
    ASSERT_TRUE(VaultSnapshotService::inspectDestinationDirectory(target.toStdString(),identity,error)) << error;
    auto admission=coordinator->acquireUserOperation(BackupUserOperation::ManualExport,source,diagnostic,
        PreparedManualExportDestination{destination,identity});
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ordinaryLock();
    const auto original=directory.filePath("original-directory");
    ASSERT_TRUE(QDir().rename(target,original));
    ASSERT_TRUE(QDir().mkpath(target));
    ASSERT_TRUE(QFile::setPermissions(target,QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner));
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(finishExport());
    EXPECT_EQ(exportResult->outcome,BackupOutcome::FailedBeforePublication);
    EXPECT_FALSE(exportJob->confirmedV2Publication());
    EXPECT_FALSE(QFile::exists(destination));
    EXPECT_FALSE(QFile::exists(original+"/independent.pwdb"));
}
TEST_F(VaultV2ManualExportTest, PendingAutomaticBackupHasPriority) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    auto admission=acquireExport();
    EXPECT_FALSE(admission.valid());
    EXPECT_TRUE(session->unlocked());
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, BusyPhysicalReservationRefusesBeforeLock) {
    ASSERT_NO_FATAL_FAILURE(create());
    Guard competing;
    ASSERT_TRUE(competing.trySnapshotAccess(source.toStdString(),error)) << error;
    auto admission=acquireExport();
    EXPECT_FALSE(admission.valid());
    EXPECT_TRUE(session->unlocked());
    EXPECT_TRUE(coordinator->admitUserOperation(BackupUserOperation::ManualExport,source).compatible);
}
TEST_F(VaultV2ManualExportTest, AbandonedAdmissionReleasesGuardWithoutStartingWorker) {
    ASSERT_NO_FATAL_FAILURE(create());
    {
        auto admission=acquireExport();
        ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
        Guard competing;
        EXPECT_FALSE(competing.tryAccess(source.toStdString(),error));
    }
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
    EXPECT_TRUE(session->unlocked());
    EXPECT_TRUE(offers.isEmpty());
}
TEST_F(VaultV2ManualExportTest, SecretCleanupWithoutCoordinatorAcknowledgementCannotLaunch) {
    ASSERT_NO_FATAL_FAILURE(create());
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    session->lock(); // deliberately bypass the required lock boundary
    EXPECT_FALSE(admission.startExport(*exportJob,source,destination,diagnostic));
    EXPECT_FALSE(exportJob->isActive());
    EXPECT_FALSE(QFile::exists(destination));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, S03BeforeLaunchRevokesAdmissionAndDoesNotPublish) {
    ASSERT_NO_FATAL_FAILURE(create());
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    coordinator->suspendForVaultFailure(source);
    session->lock();
    EXPECT_FALSE(admission.valid());
    EXPECT_FALSE(admission.startExport(*exportJob,source,destination,diagnostic));
    EXPECT_FALSE(exportJob->isActive());
    EXPECT_FALSE(QFile::exists(destination));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
TEST_F(VaultV2ManualExportTest, ManagedReadOnlyConsultationCanCreateIndependentCopy) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto expected=session->evidence()->reference;
    ordinaryLock();
    const auto managed=directory.filePath(QString(32,QChar('a'))+"/"+QString(64,QChar('b')));
    ASSERT_TRUE(QDir().mkpath(managed));
    const auto copy=managed+"/generation_1.pwdb";
    ASSERT_TRUE(QFile::copy(source,copy));
    ASSERT_TRUE(QFile::setPermissions(copy,QFile::ReadOwner));
    source=copy;
    ASSERT_TRUE(session->unlock(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source,diagnostic));
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob());
    ordinaryLock();
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(finishExport());
    ASSERT_EQ(exportResult->outcome,BackupOutcome::Published) << exportResult->diagnostic.toStdString();
    ASSERT_TRUE(exportJob->confirmedV2Publication());
    EXPECT_EQ(exportJob->confirmedV2Publication()->reference,expected);
    EXPECT_FALSE(QFile::exists(source+"-journal"));
    EXPECT_TRUE(QFile::exists(source));
    EXPECT_FALSE(QFile::permissions(source).testFlag(QFile::WriteOwner));
    EXPECT_TRUE(offers.isEmpty());
}
TEST_F(VaultV2ManualExportTest, ForeignCommitDuringExportDoesNotClearItsAutomaticNeed) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb"));
    const auto first=source;
    const auto expected=session->evidence()->reference;
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob(V2_COORD_PROBE_WORKER));
    auto release=qScopeGuard([&]{ QFile resume(first+".resume"); EXPECT_TRUE(resume.open(QIODevice::WriteOnly)); });
    ordinaryLock();
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(until([&]{return QFile::exists(first+".checkpoint");}));
    source=directory.filePath("other.pwdb");
    ASSERT_TRUE(session->create(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_FALSE(coordinator->admitUserOperation(BackupUserOperation::ManualExport,first).compatible);
    { QFile resume(first+".resume"); ASSERT_TRUE(resume.open(QIODevice::WriteOnly)); }
    ASSERT_NO_FATAL_FAILURE(finishExport());
    ASSERT_EQ(exportResult->outcome,BackupOutcome::Published) << exportResult->diagnostic.toStdString();
    ASSERT_TRUE(exportJob->confirmedV2Publication());
    EXPECT_EQ(exportJob->confirmedV2Publication()->reference,expected);
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    EXPECT_TRUE(results.isEmpty());
}
TEST_F(VaultV2ManualExportTest, IncidentOnRetainedExportDoesNotDiscardOtherVaultCommits) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb"));
    const auto first=source;
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob(V2_COORD_PROBE_WORKER));
    auto release=qScopeGuard([&]{ QFile resume(first+".resume"); EXPECT_TRUE(resume.open(QIODevice::WriteOnly)); });
    ordinaryLock();
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(until([&]{return QFile::exists(first+".checkpoint");}));
    source=directory.filePath("other.pwdb");
    ASSERT_TRUE(session->create(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(coordinator->trackV2Session(diagnostic)) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(commit());
    coordinator->suspendForVaultFailure(first);
    { QFile resume(first+".resume"); ASSERT_TRUE(resume.open(QIODevice::WriteOnly)); }
    ASSERT_NO_FATAL_FAILURE(finishExport());
    EXPECT_EQ(exportResult->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(exportJob->confirmedV2Publication());
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    const auto previous=coordinator->mutationGeneration();
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_GT(coordinator->mutationGeneration(),previous);
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}
TEST_F(VaultV2ManualExportTest, S03AfterPublicationPreservesFileButNeverConfirmsExport) {
    ASSERT_NO_FATAL_FAILURE(create("after.pwdb"));
    auto admission=acquireExport();
    ASSERT_TRUE(admission.valid()) << diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(prepareExportJob(V2_COORD_PROBE_WORKER));
    auto release=qScopeGuard([&]{releaseBarrier();});
    ordinaryLock();
    ASSERT_TRUE(admission.startExport(*exportJob,source,destination,diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    ASSERT_TRUE(QFile::exists(destination));
    coordinator->suspendForVaultFailure(source);
    releaseBarrier();
    ASSERT_NO_FATAL_FAILURE(finishExport());
    EXPECT_EQ(exportResult->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(exportJob->confirmedV2Publication());
    EXPECT_TRUE(QFile::exists(destination));
    EXPECT_TRUE(results.isEmpty());
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error)) << error;
}
} // namespace
int main(int argc,char** argv) {
    QCoreApplication app(argc,argv);
    ::testing::InitGoogleTest(&argc,argv);
    return RUN_ALL_TESTS();
}
