#include "retired_restore_evidence_test.hpp"
#include "services/automatic_backup_coordinator.hpp"
#include "services/backup_destination_preparer.hpp"
#include "services/backup_job.hpp"
#include "services/credential_service.hpp"
#include "storage/vault_storage.hpp"
#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QDir>
#include <QDateTime>
#include <QEventLoop>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUuid>
#include <QProcess>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QTimeZone>
#include <sodium.h>
#include <sqlite3.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <functional>
#include <algorithm>
#include <memory>
#include <stdexcept>

using namespace passwall::services;
using passwall::storage::VaultOperationGuard;
namespace {
thread_local bool unsupported = false, suppressStop = false;
thread_local QPointer<QProcess> stuck;
bool until(const std::function<bool()>& test, int limit = 6000)
{
    QElapsedTimer elapsed; elapsed.start();
    while (!test() && elapsed.elapsed() < limit) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    return test();
}
void touch(const QString& path, const QByteArray& value = {})
{
    QFile file(path); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write(value), value.size());
}
QByteArray encryptedRows(const QString& path)
{
    // SQLite backup may legitimately change header counters. Compare the real
    // encrypted records/metadata, not a byte-for-byte filesystem copy.
    sqlite3* raw = nullptr;
    const int opened = sqlite3_open_v2(QFile::encodeName(path).constData(), &raw, SQLITE_OPEN_READONLY, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db(raw, sqlite3_close_v2);
    EXPECT_EQ(opened, SQLITE_OK);
    if (opened != SQLITE_OK) return {};
    QByteArray rows;
    for (const char* sql : {"SELECT * FROM vault_metadata ORDER BY id", "SELECT * FROM entries ORDER BY entry_id"}) {
        sqlite3_stmt* statement = nullptr;
        const int prepared = sqlite3_prepare_v2(raw, sql, -1, &statement, nullptr);
        std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(statement, sqlite3_finalize);
        EXPECT_EQ(prepared, SQLITE_OK);
        if (prepared != SQLITE_OK) return {};
        int result;
        while ((result = sqlite3_step(statement)) == SQLITE_ROW)
            for (int column = 0; column < sqlite3_column_count(statement); ++column) {
                const int count = sqlite3_column_bytes(statement, column);
                rows += QByteArray::number(sqlite3_column_type(statement, column)) + ':'
                    + QByteArray::number(count) + ':';
                rows.append(static_cast<const char*>(sqlite3_column_blob(statement, column)), count);
            }
        EXPECT_EQ(result, SQLITE_DONE);
    }
    return rows;
}
}
extern "C" int __real_fstatfs(int, struct statfs*);
extern "C" int __wrap_fstatfs(int fd, struct statfs* output)
{
    const int result = __real_fstatfs(fd, output);
    if (result == 0 && unsupported) output->f_type = NFS_SUPER_MAGIC;
    return result;
}
extern "C" void realAutoKill(QProcess*) asm("__real__ZN8QProcess4killEv");
extern "C" void wrappedAutoKill(QProcess*) asm("__wrap__ZN8QProcess4killEv");
extern "C" void wrappedAutoKill(QProcess* process) { if (suppressStop) stuck = process; else realAutoKill(process); }
extern "C" void realAutoTerminate(QProcess*) asm("__real__ZN8QProcess9terminateEv");
extern "C" void wrappedAutoTerminate(QProcess*) asm("__wrap__ZN8QProcess9terminateEv");
extern "C" void wrappedAutoTerminate(QProcess* process) { if (suppressStop) stuck = process; else realAutoTerminate(process); }
namespace {
class AutomaticBackupTest : public ::testing::Test {
protected:
    QTemporaryDir temporary{QStringLiteral("/tmp/passwall-automatic-case-XXXXXX")};
    QString source, destination, error;
    VaultFileIdentity original;
    const QString retiredId = QStringLiteral("fictitious-retired-id");
    passwall::core::SecureBuffer key{0};
    std::unique_ptr<AutomaticBackupCoordinator> coordinator;
    int mutationBatchRequests = 0;
    QString mutationBatchPath;
    QVector<quint64> mutationBatchGenerations;
    QVector<quint64> mutationBatchRequestIds;
    QVector<GenerationalBackupRequestKind> generationalRequestKinds;
    QVector<quint64> generationalSessionGenerations;
    QVector<quint64> invalidatedGenerationalRequests;
    QVector<MutationBackupOutcome> mutationBatchOutcomes;
    QVector<MutationBackupResult> mutationBatchResults;
    QVector<MutationBackupPublicationReceipt> mutationPublicationReceipts;
    QVector<QString> mutationBatchDiagnostics;
    QVector<GenerationalBackupSuspensionState> generationalSuspensions;
    QVector<GenerationalShutdownDrainState> generationalShutdownDrainStates;
    BackupInstallationIdentity installationIdentity{
        BackupInstallationIdentityDomain::LinuxSystemdMachineAppSpecificV1,
        QByteArray(BackupSeriesIdentityService::InstallationIdentitySize, '\x6d')};
    void SetUp() override
    {
        ASSERT_TRUE(temporary.isValid()); ASSERT_GE(sodium_init(), 0);
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat}) {
            QSettings::setPath(format, QSettings::UserScope, temporary.filePath("settings"));
            QSettings::setPath(format, QSettings::SystemScope, temporary.filePath("settings"));
        }
        ASSERT_TRUE(VaultPreferencesStore().fileName().startsWith(temporary.path()));
        source = temporary.filePath("password.db"); destination = temporary.filePath("backups");
        ASSERT_TRUE(QDir().mkpath(destination));
        ASSERT_TRUE(QFile::setPermissions(destination, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        std::string failure;
        ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(source.toStdString(), failure));
        VaultKeyMetadata metadata; metadata.vaultId.fill(0x42);
        ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(source.toStdString(), metadata, failure));
        key = passwall::core::SecureBuffer(passwall::core::KeySize);
        std::fill_n(key.data(), key.size(), 0x42);
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(source, original, error)) << error.toStdString();
        ASSERT_NO_FATAL_FAILURE(writeRetiredPreferences(false));
    }
    void TearDown() override
    {
        unsupported = false; suppressStop = false;
        if (stuck) realAutoKill(stuck);
        if (coordinator) {
            coordinator->shutdown();
            EXPECT_TRUE(until([&] { return !coordinator->isActive(); }));
            coordinator.reset();
        }
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
    void control(const QString& worker = QString::fromLatin1(AUTO_REAL_WORKER),
                 int mutationGroupingDelayMs = 20000,
                 int mutationContentionWaitMs = 3000)
    {
        coordinator = std::make_unique<AutomaticBackupCoordinator>(
            worker, mutationGroupingDelayMs,
            mutationContentionWaitMs, BackupTriggerMode::Generational);
        coordinator->trackAuthenticatedVault(original);
        QObject::connect(coordinator.get(), &AutomaticBackupCoordinator::generationalBackupRequested,
            coordinator.get(), [this](GenerationalBackupRequestOffer offer) {
                ++mutationBatchRequests;
                mutationBatchPath = offer.vaultPath;
                mutationBatchGenerations.push_back(offer.mutationGeneration);
                mutationBatchRequestIds.push_back(offer.requestId);
                generationalRequestKinds.push_back(offer.kind);
                generationalSessionGenerations.push_back(offer.sessionGeneration);
            });
        QObject::connect(coordinator.get(),
            &AutomaticBackupCoordinator::generationalBackupRequestInvalidated,
            coordinator.get(), [this](quint64 requestId) {
                invalidatedGenerationalRequests.push_back(requestId);
            });
        QObject::connect(coordinator.get(), &AutomaticBackupCoordinator::mutationBatchSettled,
            coordinator.get(), [this](MutationBackupResult result) {
                mutationBatchOutcomes.push_back(result.outcome);
                if (result.publication)
                    mutationPublicationReceipts.push_back(*result.publication);
                mutationBatchResults.push_back(std::move(result));
            });
        QObject::connect(coordinator.get(), &AutomaticBackupCoordinator::mutationBatchDiagnostic,
            coordinator.get(), [this](const QString&, quint64, const QString& diagnostic) {
                mutationBatchDiagnostics.push_back(diagnostic);
            });
        QObject::connect(coordinator.get(),
            &AutomaticBackupCoordinator::generationalBackupSuspensionChanged,
            coordinator.get(), [this](GenerationalBackupSuspensionState state) {
                generationalSuspensions.push_back(std::move(state));
            });
        QObject::connect(coordinator.get(),
            &AutomaticBackupCoordinator::generationalShutdownDrainChanged,
            coordinator.get(), [this](GenerationalShutdownDrainState state) {
                generationalShutdownDrainStates.push_back(std::move(state));
            });
    }
    void fake(const QByteArray& mode, int mutationGroupingDelayMs = 20000,
              int mutationContentionWaitMs = 3000)
    {
        touch(source + ".fake-mode", mode);
        control(QString::fromLatin1(AUTO_FAKE_WORKER), mutationGroupingDelayMs,
            mutationContentionWaitMs);
    }
    static BackupFileEvidence syntheticPublicationEvidence()
    {
        BackupFileEvidence evidence;
        evidence.device = 1; evidence.inode = 2; evidence.size = 3; evidence.mount = 4;
        evidence.directoryDevice = 5; evidence.directoryInode = 6; evidence.directoryMount = 7;
        evidence.birth = QStringLiteral("1:0");
        evidence.modified = QStringLiteral("2:0");
        evidence.changed = QStringLiteral("3:0");
        evidence.directoryBirth = QStringLiteral("4:0");
        evidence.sha256 = QByteArray(32, 'p');
        return evidence;
    }
    MutationBackupPublicationReceipt simulatedReceipt(int index, const QString& target) const
    {
        return {mutationBatchPath, target, mutationBatchGenerations[index],
            mutationBatchRequestIds[index], syntheticPublicationEvidence()};
    }
    // Write opaque obsolete data solely for independence/non-rewrite tests.
    void writeRetiredPreferences(bool enabled, int retention = 7)
    {
        QSettings settings(VaultPreferencesStore().fileName(), QSettings::IniFormat);
        const QJsonObject file{{"path", original.path},
            {"vaultId", QString::fromLatin1(original.vaultId.toHex())},
            {"device", QString::number(original.device)}, {"inode", QString::number(original.inode)},
            {"birthTime", original.birthTime}};
        const QJsonObject record{{"localId", retiredId}, {"file", file},
            {"backup", QJsonObject{{"automatic", enabled}, {"directory", destination},
                {"retainedVersions", retention}}}};
        settings.setValue("vaultRegistry/data", QJsonDocument(QJsonObject{{"version", 1},
            {"vaults", QJsonArray{record}}}).toJson(QJsonDocument::Compact));
        settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    void mutate()
    {
        passwall::models::Credential credential;
        credential.title = "Fictitious title"; credential.username = "fictitious-user";
        credential.password = "fictitious-only-password";
        std::string failure;
        ASSERT_TRUE(CredentialService::add(source.toStdString(), key, credential, failure,
            BackupTriggerMode::Generational, &original)) << failure;
        sodium_memzero(credential.password.data(), credential.password.size());
    }
    GlobalBackupPreferencesResult initialPreferences(
        const QString& root = {}) const
    {
        GlobalBackupPreferencesResult preferences;
        preferences.status = GlobalBackupPreferencesStatus::Valid;
        preferences.preferences = {
            root.isEmpty() ? destination : root, 7};
        return preferences;
    }
    bool prepareDestination(const GlobalBackupPreferencesResult& preferences,
        quint64 generation, PreparedBackupDestination& output)
    {
        return BackupDestinationPreparer::prepare(preferences, original,
            generation, preparationTime(), output, error,
            nullptr, nullptr, nullptr, nullptr, &installationIdentity);
    }
    static QDateTime preparationTime()
    {
        return QDateTime(QDate(2026, 11, 21), QTime(10, 11, 14),
            QTimeZone::utc());
    }
    QString replaceSourceWithAnotherVault()
    {
        const QString replacement = temporary.filePath(QStringLiteral("replacement.pwdb"));
        const QString previous = temporary.filePath(QStringLiteral("previous-principal.pwdb"));
        std::string failure;
        EXPECT_TRUE(passwall::storage::VaultStorage::createSchema(
            replacement.toStdString(), failure)) << failure;
        VaultKeyMetadata metadata;
        metadata.vaultId.fill(0x61);
        EXPECT_TRUE(passwall::storage::VaultStorage::writeMetadata(
            replacement.toStdString(), metadata, failure)) << failure;
        EXPECT_TRUE(QFile::rename(source, previous));
        EXPECT_TRUE(QFile::rename(replacement, source));
        return previous;
    }
};

class GenerationalAutomaticBackupTest : public AutomaticBackupTest {
protected:
    // The production boundary receives an identity re-observed after a
    // successful authentication. These coordinator fixtures use the real
    // inspector on a deliberately fictitious SQLite vault.
    void moveAndTrack(const QString& moved)
    {
        ASSERT_TRUE(QFile::rename(source, moved));
        VaultFileIdentity identity;
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(moved, identity, error))
            << error.toStdString();
        ASSERT_EQ(identity.device, original.device);
        ASSERT_EQ(identity.inode, original.inode);
        ASSERT_EQ(identity.vaultId, original.vaultId);
        coordinator->trackAuthenticatedVault(identity);
        source = moved;
        original = identity;
    }
};

TEST_F(GenerationalAutomaticBackupTest, R033UnsafeVaultRetainsConfirmedNeedWithoutAutomaticDispatch)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());
    coordinator->suspendForVaultFailure(source);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_FALSE(generationalSuspensions.isEmpty());
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    coordinator->trackAuthenticatedVault(original);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
}

TEST_F(GenerationalAutomaticBackupTest, R033UnsafeVaultInvalidatesInFlightPublication)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString target = destination + QStringLiteral("unsafe-publication.pwdb");
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0], target));
    coordinator->suspendForVaultFailure(source);
    ASSERT_TRUE(coordinator->markMutationBackupFinished(mutationBatchRequestIds[0],
        MutationBackupOutcome::Published, simulatedReceipt(0, target)));
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Unknown);
    EXPECT_TRUE(mutationPublicationReceipts.isEmpty());
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
}

TEST_F(GenerationalAutomaticBackupTest,
    VoluntaryBackupWithoutNewCommitUsesRealSnapshotAndKeepsMutationTrackingClean)
{
    mutate(); // The populated vault predates the authenticated coordinator.
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    const QByteArray originalRows = encryptedRows(source);
    ASSERT_FALSE(originalRows.isEmpty());
    EXPECT_EQ(coordinator->mutationGeneration(), 0U);
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), 0U);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    const quint64 generation = mutationBatchGenerations[0];
    EXPECT_NE(generation, 0U);
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), generation, prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, generation, std::move(prepared), error))
        << error.toStdString();
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    ASSERT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Published)
        << mutationBatchResults[0].diagnostic.toStdString();
    ASSERT_TRUE(mutationBatchResults[0].publication.has_value());
    EXPECT_TRUE(mutationBatchResults[0].workerTerminated);
    EXPECT_EQ(encryptedRows(mutationBatchResults[0].publication->destination), originalRows);
    EXPECT_EQ(encryptedRows(source), originalRows);
    EXPECT_EQ(coordinator->mutationGeneration(), 0U);
    EXPECT_FALSE(coordinator->modificationGroupingPending());

    // The user may request another copy even without a subsequent commit.
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    const quint64 secondGeneration = mutationBatchGenerations[1];
    EXPECT_GT(secondGeneration, generation);
    const QString secondTarget = destination + QStringLiteral("second-manual.pwdb");
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[1], source, secondGeneration, secondTarget));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[1], MutationBackupOutcome::Published,
        simulatedReceipt(1, secondTarget)));
    EXPECT_EQ(coordinator->mutationGeneration(), 0U);
    EXPECT_FALSE(coordinator->modificationGroupingPending());

    // A genuine subsequent commit must have a strictly newer binding.
    mutate();
    EXPECT_GT(coordinator->mutationGeneration(), secondGeneration);
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 3; }, 1000));
    EXPECT_GT(mutationBatchGenerations[2], secondGeneration);
}

TEST_F(GenerationalAutomaticBackupTest,
    VoluntaryBackupAcceleratesPendingCommitsAndPreservesLaterGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    mutate();
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());
    const quint64 covered = coordinator->mutationGeneration();
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), covered);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[0], covered);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    const QString target = destination + QStringLiteral("manual-first.pwdb");
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], source, covered, target));
    mutate();
    const quint64 later = coordinator->mutationGeneration();
    EXPECT_GT(later, covered);
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published,
        simulatedReceipt(0, target)));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[1], later);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
}

TEST_F(GenerationalAutomaticBackupTest,
    VoluntaryBackupRefusesWrongSessionInvalidConfigurationAndManualReservation)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(
        temporary.filePath(QStringLiteral("another.pwdb")), error));
    coordinator->requireGlobalBackupPreferencesInitialization();
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    coordinator->applyGlobalBackupPreferences(initialPreferences());
    auto exportAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(exportAdmission.valid()) << error.toStdString();
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    exportAdmission = {};
    coordinator->requestPendingMutationsForLock(source);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    coordinator->trackAuthenticatedVault(original);
    // Explicit requests are allowed even for an empty authenticated vault.
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    EXPECT_EQ(coordinator->mutationGeneration(), 0U);
}

TEST_F(GenerationalAutomaticBackupTest,
    VoluntaryBackupFailureSuspendsAndRequiresTheExistingExplicitRetry)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->failMutationBackupPreparation(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0],
        QStringLiteral("Destination fictivement indisponible.")));
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_NE(mutationBatchRequestIds[0], mutationBatchRequestIds[1]);
    EXPECT_EQ(mutationBatchGenerations[0], mutationBatchGenerations[1]);
}

TEST_F(GenerationalAutomaticBackupTest,
    VoluntaryBackupPreparationRejectsSubstitutedAuthenticatedSource)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    ASSERT_TRUE(coordinator->requestGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(QFileInfo::exists(replaceSourceWithAnotherVault()));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    EXPECT_FALSE(prepareDestination(initialPreferences(),
        mutationBatchGenerations[0], prepared));
    ASSERT_FALSE(error.isEmpty());
    EXPECT_TRUE(coordinator->failMutationBackupPreparation(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0], error));
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QDir(destination).entryList(
        QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, ChangingHistoricalPreferencesDoesNotRequestGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 10);
    ASSERT_EQ(coordinator->triggerMode(), BackupTriggerMode::Generational);

    ASSERT_NO_FATAL_FAILURE(writeRetiredPreferences(true));
    QCoreApplication::processEvents();
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(QDir(destination).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());

    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_NO_FATAL_FAILURE(writeRetiredPreferences(true, 9));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest,
    RequiredGlobalPreferencesInitializationRetainsCrudWithoutOfferingWork)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    coordinator->requireGlobalBackupPreferencesInitialization();

    mutate();
    EXPECT_EQ(coordinator->mutationGeneration(), 1U);
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(mutationBatchResults.isEmpty());
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);

    GlobalBackupPreferencesResult absent;
    absent.status = GlobalBackupPreferencesStatus::Absent;
    absent.sourceFile = GlobalBackupPreferencesStore().fileName();
    coordinator->applyGlobalBackupPreferences(absent);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(mutationBatchResults.isEmpty());

    GlobalBackupPreferencesResult invalid = absent;
    invalid.status = GlobalBackupPreferencesStatus::Invalid;
    invalid.diagnostic = QStringLiteral("Configuration fictive invalide.");
    coordinator->applyGlobalBackupPreferences(invalid);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(mutationBatchResults.isEmpty());
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);

    coordinator->applyGlobalBackupPreferences(initialPreferences());
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 1);
    EXPECT_EQ(mutationBatchGenerations.front(), 1U);
    EXPECT_EQ(generationalRequestKinds.front(),
        GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_TRUE(mutationBatchResults.isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, PreparedCrudDestinationHoldsReservationUntilRaiiRelease)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    EXPECT_FALSE(coordinator->admitUserOperation(
        BackupUserOperation::ManualExport, source).compatible);
    VaultOperationGuard exclusive;
    std::string reservationError;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), reservationError));
    prepared = {};
    EXPECT_TRUE(exclusive.tryReserve(source.toStdString(), reservationError))
        << reservationError;
}

TEST_F(GenerationalAutomaticBackupTest, RestorationPrecheckDoesNotCreateHistoricalIntent)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    ASSERT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    const auto admission = coordinator->admitUserOperation(
        BackupUserOperation::Restoration, source);
    EXPECT_FALSE(admission.compatible);
    EXPECT_EQ(admission.blockingState.phase, GenerationalOperationPhase::OfferedRequest);
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    auto ownedAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    EXPECT_FALSE(ownedAdmission.valid());
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    VaultOperationGuard finalReservation;
    std::string reservationError;
    EXPECT_FALSE(finalReservation.tryReserve(source.toStdString(), reservationError));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    prepared = {};
    EXPECT_TRUE(finalReservation.tryReserve(source.toStdString(), reservationError));
}

TEST_F(GenerationalAutomaticBackupTest, OfferedCrudRequestIsNotReportedAsAWorker)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const auto state = coordinator->generationalOperationState(source);
    EXPECT_EQ(state.phase, GenerationalOperationPhase::OfferedRequest);
    EXPECT_EQ(state.kind, GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(state.mutationGeneration, mutationBatchGenerations[0]);
    EXPECT_FALSE(state.reservationHeld);
    EXPECT_FALSE(state.workerAlive);
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_FALSE(coordinator->admitUserOperation(
        BackupUserOperation::ManualExport, source).compatible);
}

TEST_F(GenerationalAutomaticBackupTest, PrecheckCannotReplaceFinalExclusiveReservation)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    EXPECT_TRUE(coordinator->admitUserOperation(
        BackupUserOperation::Restoration, source).compatible);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    auto exactAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    EXPECT_FALSE(exactAdmission.valid());
    VaultOperationGuard finalReservation;
    std::string reservationError;
    EXPECT_FALSE(finalReservation.tryReserve(source.toStdString(), reservationError));
    prepared = {};
    EXPECT_TRUE(finalReservation.tryReserve(source.toStdString(), reservationError))
        << reservationError;
}

TEST_F(GenerationalAutomaticBackupTest,
    PendingAutomaticBackupHasPriorityOverOwnedManualAdmission)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();

    auto exportAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    EXPECT_FALSE(exportAdmission.valid());
    EXPECT_FALSE(error.isEmpty());
    auto restorationAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    EXPECT_FALSE(restorationAdmission.valid());
    EXPECT_EQ(mutationBatchRequests, 0);
}

TEST_F(GenerationalAutomaticBackupTest,
    OwnedManualAdmissionMakesLaterAutomaticRequestWaitWithoutLoss)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    auto admission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(admission.valid()) << error.toStdString();

    mutate();
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);

    admission = {};
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchPath, source);
    EXPECT_EQ(mutationBatchGenerations[0], 1U);
}

TEST_F(GenerationalAutomaticBackupTest,
    ManualAdmissionRaiiReleasesAfterCancellationBeforeExclusiveAcquisition)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    {
        auto admission = coordinator->acquireUserOperation(
            BackupUserOperation::Restoration, source, error);
        ASSERT_TRUE(admission.valid()) << error.toStdString();
        EXPECT_FALSE(coordinator->admitUserOperation(
            BackupUserOperation::ManualExport, source).compatible);
    }

    auto next = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    EXPECT_TRUE(next.valid()) << error.toStdString();
}

TEST_F(GenerationalAutomaticBackupTest,
    FailedExclusiveHandoffLeavesNoLogicalOrKernelAdmission)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    auto admission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(admission.valid()) << error.toStdString();

    BackupJob job(QString::fromLatin1(AUTO_REAL_WORKER));
    EXPECT_FALSE(admission.startExport(job, source, QString{}, error));
    EXPECT_FALSE(error.isEmpty());
    EXPECT_FALSE(admission.startExport(job, source,
        destination + QStringLiteral("/must-not-start.pwdb"), error));

    VaultOperationGuard exclusive;
    std::string reservationError;
    EXPECT_TRUE(exclusive.tryReserve(source.toStdString(), reservationError))
        << reservationError;
    exclusive.reset();
    auto replacementAdmission = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    EXPECT_TRUE(replacementAdmission.valid()) << error.toStdString();
}

TEST_F(GenerationalAutomaticBackupTest,
    ManualAdmissionRejectsPhysicalSubstitutionBeforeExclusiveHandoff)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    auto admission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(admission.valid()) << error.toStdString();
    const QString previous = replaceSourceWithAnotherVault();
    ASSERT_TRUE(QFileInfo::exists(previous));

    BackupJob job(QString::fromLatin1(AUTO_REAL_WORKER));
    EXPECT_FALSE(admission.startExport(job, source,
        destination + QStringLiteral("/wrong-principal.pwdb"), error));
    EXPECT_TRUE(error.contains(QStringLiteral("identité"),
        Qt::CaseInsensitive)) << error.toStdString();
    EXPECT_FALSE(QFileInfo::exists(
        destination + QStringLiteral("/wrong-principal.pwdb")));
}

TEST_F(GenerationalAutomaticBackupTest,
    ManualAdmissionTransfersExclusiveReservationToRealBackupJob)
{
    fake("published-file", 1000);
    auto admission = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(admission.valid()) << error.toStdString();

    BackupJob job(QString::fromLatin1(AUTO_FAKE_WORKER));
    BackupResult result;
    bool finished = false;
    bool terminated = false;
    QObject::connect(&job, &BackupJob::finished, &job,
        [&](BackupResult value) { result = std::move(value); finished = true; });
    QObject::connect(&job, &BackupJob::processTerminated, &job,
        [&] { terminated = true; });
    const QString output = destination
        + QStringLiteral("/admitted-manual-export.pwdb");
    ASSERT_TRUE(admission.startExport(job, source, output, error))
        << error.toStdString();

    VaultOperationGuard incompatible;
    std::string reservationError;
    EXPECT_FALSE(incompatible.trySnapshotAccess(
        source.toStdString(), reservationError));
    ASSERT_TRUE(until([&] { return finished && terminated; }, 5000));
    EXPECT_EQ(result.outcome, BackupOutcome::Published)
        << result.diagnostic.toStdString();
    EXPECT_TRUE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest,
    ManualAdmissionsForIndependentVaultsDoNotBlockEachOther)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    const QString other = temporary.filePath(QStringLiteral("independent.pwdb"));
    std::string storageError;
    ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(
        other.toStdString(), storageError)) << storageError;
    VaultKeyMetadata metadata;
    metadata.vaultId.fill(0x24);
    ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(
        other.toStdString(), metadata, storageError)) << storageError;

    auto first = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(first.valid()) << error.toStdString();
    auto second = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, other, error);
    EXPECT_TRUE(second.valid()) << error.toStdString();
}

TEST_F(GenerationalAutomaticBackupTest,
    NewAuthenticatedSessionRevokesLateManualAdmission)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    auto stale = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    ASSERT_TRUE(stale.valid()) << error.toStdString();

    coordinator->trackAuthenticatedVault(original);
    EXPECT_FALSE(stale.valid());

    auto current = coordinator->acquireUserOperation(
        BackupUserOperation::Restoration, source, error);
    EXPECT_TRUE(current.valid()) << error.toStdString();
}

TEST_F(GenerationalAutomaticBackupTest, UnknownResultKeepsWorkerAndReservationObservableUntilExit)
{
    fake("ignore", 20);
    suppressStop = true;
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    const QString output = destination + QStringLiteral("/unknown-supervised.pwdb");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(output + ".ready"); }, 1000));

    coordinator->cancel();
    ASSERT_TRUE(until([&] {
        const auto state = coordinator->generationalOperationState(source);
        return state.phase == GenerationalOperationPhase::WorkerActive
            && state.resultObserved && state.workerOutcome == BackupOutcome::Unknown;
    }, 5000));
    const auto live = coordinator->generationalOperationState(source);
    EXPECT_TRUE(live.workerAlive);
    EXPECT_TRUE(live.reservationHeld);
    EXPECT_TRUE(coordinator->isActive());
    const auto suspendedWhileAlive =
        coordinator->generationalBackupSuspension(source);
    EXPECT_TRUE(suspendedWhileAlive.suspended);
    EXPECT_EQ(suspendedWhileAlive.reason,
        GenerationalBackupSuspensionReason::Unknown);
    EXPECT_TRUE(suspendedWhileAlive.workerAlive);
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    EXPECT_TRUE(error.contains(QStringLiteral("worker")));
    EXPECT_FALSE(coordinator->admitUserOperation(BackupUserOperation::Restoration, source).compatible);
    {
      VaultOperationGuard exclusive;
      EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), accessError));
    }
    suppressStop = false;
    ASSERT_TRUE(stuck);
    realAutoKill(stuck);
    ASSERT_TRUE(until([&] { return !coordinator->isActive(); }, 2000));
    const auto terminal = coordinator->generationalOperationState(source);
    EXPECT_EQ(terminal.phase, GenerationalOperationPhase::Completed);
    EXPECT_FALSE(terminal.workerAlive);
    EXPECT_FALSE(terminal.reservationHeld);
    auto manualAfterTermination = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    EXPECT_TRUE(manualAfterTermination.valid()) << error.toStdString();
    manualAfterTermination = {};
    {
      VaultOperationGuard exclusive;
      EXPECT_TRUE(exclusive.tryReserve(source.toStdString(), accessError)) << accessError;
    }
    error.clear();
    EXPECT_TRUE(coordinator->resumeGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
}

TEST_F(GenerationalAutomaticBackupTest,
    InvalidGlobalPreferencesRetainCrudGenerationUntilAValidConfigurationReturns)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    coordinator->applyGlobalBackupPreferences(initialPreferences());
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }));
    const quint64 staleRequest = mutationBatchRequestIds[0];

    GlobalBackupPreferencesResult unavailable;
    unavailable.status = GlobalBackupPreferencesStatus::Absent;
    coordinator->applyGlobalBackupPreferences(unavailable);
    EXPECT_TRUE(invalidatedGenerationalRequests.contains(staleRequest));

    mutate();
    ASSERT_TRUE(until([&] {
        return !coordinator->modificationGroupingPending();
    }));
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->isActive());

    auto changedRetention = initialPreferences();
    changedRetention.preferences.retainedVersions = 9;
    coordinator->applyGlobalBackupPreferences(changedRetention);
    ASSERT_TRUE(until([&] { return mutationBatchRequests >= 2; }));
    EXPECT_EQ(mutationBatchGenerations.last(), 2U);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}

TEST_F(GenerationalAutomaticBackupTest,
    FinalPreparedConsumptionReloadsPreferencesAndRejectsAStaleDestination)
{
    fake("snapshot-published-file", 20);
    const QString secondRoot = temporary.filePath(QStringLiteral("second-root"));
    ASSERT_TRUE(QDir().mkpath(secondRoot));
    ASSERT_TRUE(QFile::setPermissions(secondRoot,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    GlobalBackupPreferencesStore store;
    const auto first = store.save({destination, 7});
    ASSERT_TRUE(first.valid()) << first.diagnostic.toStdString();

    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }));
    const quint64 staleRequest = mutationBatchRequestIds[0];
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(first, generation, prepared))
        << error.toStdString();

    const auto second = store.save({secondRoot, 8});
    ASSERT_TRUE(second.valid()) << second.diagnostic.toStdString();
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(
        staleRequest, source, generation, std::move(prepared), error));
    EXPECT_TRUE(error.contains(QStringLiteral("configuration globale"),
        Qt::CaseInsensitive));
    EXPECT_TRUE(invalidatedGenerationalRequests.contains(staleRequest));
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(mutationBatchResults.isEmpty());
    ASSERT_TRUE(until([&] { return mutationBatchRequests >= 2; }));
    EXPECT_EQ(mutationBatchGenerations.last(), generation);
}

TEST_F(GenerationalAutomaticBackupTest,
    PersistedPreferenceNotificationInvalidatesAnUnstartedOffer)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    const QString secondRoot = temporary.filePath(QStringLiteral("notified-root"));
    ASSERT_TRUE(QDir().mkpath(secondRoot));
    ASSERT_TRUE(QFile::setPermissions(secondRoot,
        QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    GlobalBackupPreferencesStore store;
    ASSERT_TRUE(store.save({destination, 7}).valid());
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();

    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }));
    const quint64 staleRequest = mutationBatchRequestIds[0];
    ASSERT_TRUE(store.save({secondRoot, 10}).valid());
    ASSERT_TRUE(until([&] {
        return invalidatedGenerationalRequests.contains(staleRequest)
            && mutationBatchRequests >= 2;
    }));
    EXPECT_EQ(mutationBatchGenerations.last(), 1U);
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(mutationBatchResults.isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest,
    PreferenceChangeDoesNotInterruptAnAlreadyStartedWorker)
{
    fake("slow-snapshot-published-file", 1000);
    const auto current = initialPreferences();
    coordinator->applyGlobalBackupPreferences(current);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }));
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(current, generation, prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, generation,
        std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(coordinator->isActive());

    auto changed = current;
    changed.preferences.retainedVersions = 12;
    coordinator->applyGlobalBackupPreferences(changed);
    EXPECT_TRUE(coordinator->isActive());
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].outcome,
        MutationBackupOutcome::Published);
}

TEST_F(GenerationalAutomaticBackupTest,
    PreparedCrudGenerationUsesTheSameWorkerSupervisionAndFullBindings)
{
    fake("snapshot-published-file", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(
        initialPreferences(), generation, prepared)) << error.toStdString();

    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], mutationBatchPath, generation,
        std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    const auto& result = mutationBatchResults[0];
    EXPECT_EQ(result.kind, GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(result.generation, generation);
    EXPECT_EQ(result.sessionGeneration, 0U);
    EXPECT_EQ(result.outcome, MutationBackupOutcome::Published);
    ASSERT_TRUE(result.publication.has_value());
    EXPECT_EQ(result.publication->kind,
        GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_TRUE(QFileInfo::exists(result.publication->destination));
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest,
    CrudPreparationFailureSettlesOnlyTheExactOfferedGenerationWithoutRetry)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 requestId = mutationBatchRequestIds[0];
    const quint64 generation = mutationBatchGenerations[0];

    ASSERT_TRUE(coordinator->failMutationBackupPreparation(
        requestId, mutationBatchPath, generation,
        QStringLiteral("Destination fictivement indisponible.")));
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].requestId, requestId);
    EXPECT_EQ(mutationBatchResults[0].generation, generation);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome,
        BackupOutcome::FailedBeforePublication);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);

    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->failMutationBackupPreparation(
        requestId, mutationBatchPath, generation,
        QStringLiteral("Jeton déjà consommé.")));
}

TEST_F(GenerationalAutomaticBackupTest, PreparedCrudTokenIsSingleUseAndObsoleteTokenCannotStartWorker)
{
    fake("failed", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 requestId = mutationBatchRequestIds[0];
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination stale;
    ASSERT_TRUE(prepareDestination(initialPreferences(), generation, stale))
        << error.toStdString();
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(
        requestId + 1, source, generation, std::move(stale), error));
    EXPECT_FALSE(error.isEmpty());
    EXPECT_FALSE(coordinator->isActive());
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), generation, prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        requestId, source, generation, std::move(prepared), error)) << error.toStdString();
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(
        requestId, source, generation, PreparedBackupDestination{}, error));
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].kind, GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest, PreparedCrudFailedLaunchSettlesOnceAndReleasesReservation)
{
    const QString missingWorker = temporary.filePath(QStringLiteral("missing-backup-worker"));
    control(missingWorker, 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), generation, prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, generation, std::move(prepared), error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].kind, GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::FailedBeforePublication);
    EXPECT_FALSE(mutationBatchResults[0].diagnostic.isEmpty());
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->isActive());
    VaultOperationGuard exclusive;
    std::string reservationError;
    EXPECT_TRUE(exclusive.tryReserve(source.toStdString(), reservationError))
        << reservationError;
}

TEST_F(GenerationalAutomaticBackupTest, PreparedCrudUnconfirmedPublicationRequiresExplicitRetry)
{
    fake("snapshot-published-without-receipt", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 generation = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), generation, prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, generation, std::move(prepared), error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].kind, GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Unknown);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::Unknown);
    EXPECT_FALSE(mutationBatchResults[0].publication.has_value());
    EXPECT_TRUE(mutationBatchResults[0].diagnostic.contains(QStringLiteral("Preuve de publication")));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    const auto suspended = coordinator->generationalBackupSuspension(source);
    EXPECT_TRUE(suspended.suspended);
    EXPECT_EQ(suspended.reason, GenerationalBackupSuspensionReason::Unknown);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error)) << error.toStdString();
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(generationalRequestKinds[1], GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationBatchGenerations[1], generation);
    EXPECT_NE(mutationBatchRequestIds[0], mutationBatchRequestIds[1]);
}

TEST_F(GenerationalAutomaticBackupTest,
    GenerationalUnknownWorkerOutlivesItsDestroyedCoordinatorWithReservation)
{
    fake("ignore", 20);
    suppressStop = true;
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string reservationError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), reservationError))
        << reservationError;
    const QString output = destination + QStringLiteral("/unknown-owner.pwdb");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(
        mutationBatchRequestIds[0], mutationBatchPath,
        mutationBatchGenerations[0], output, std::move(access), {}, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(output + ".ready"); }, 1000));

    coordinator->cancel();
    ASSERT_TRUE(until([&] {
        const auto state = coordinator->generationalOperationState(source);
        return state.phase == GenerationalOperationPhase::WorkerActive
            && state.resultObserved
            && state.workerOutcome == BackupOutcome::Unknown;
    }, 5000));
    VaultOperationGuard exclusive;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), reservationError));
    coordinator.reset();
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), reservationError));

    suppressStop = false;
    ASSERT_TRUE(stuck);
    realAutoKill(stuck);
    ASSERT_TRUE(until([&] {
        return exclusive.tryReserve(source.toStdString(), reservationError);
    }, 2000));
}

TEST_F(GenerationalAutomaticBackupTest, ConfirmedMutationsRestartSingleShotAndFormSuccessiveBatches)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 100);

    mutate();
    EXPECT_TRUE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), 1u);
    QThread::msleep(40); // No event delivery: the next COMMIT deterministically restarts the timer first.
    mutate();
    EXPECT_EQ(coordinator->mutationGeneration(), 2u);
    QThread::msleep(40);
    mutate();
    EXPECT_EQ(coordinator->mutationGeneration(), 3u);

    QElapsedTimer beforeLastDeadline;
    beforeLastDeadline.start();
    while (beforeLastDeadline.elapsed() < 60) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 0);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 1);
    EXPECT_EQ(mutationBatchGenerations[0], 3u);
    EXPECT_EQ(mutationBatchPath, QFileInfo(source).absoluteFilePath());
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    const QString firstPublication = temporary.filePath(QStringLiteral("simulated-first.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], mutationBatchPath, mutationBatchGenerations[0],
        firstPublication));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published,
        simulatedReceipt(0, firstPublication)));
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Published);

    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 2);
    EXPECT_EQ(mutationBatchGenerations[1], 4u);
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QDir(destination).entryList(QDir::Files).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, OtherVaultAndObsoleteSessionEventsAreIgnored)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 40);

    const QString other = temporary.filePath(QStringLiteral("other.pwdb"));
    std::string failure;
    ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(other.toStdString(), failure));
    VaultKeyMetadata metadata;
    metadata.vaultId.fill(0x43);
    ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(other.toStdString(), metadata, failure));
    VaultFileIdentity otherIdentity;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(other, otherIdentity, error)) << error.toStdString();

    passwall::models::Credential foreign;
    foreign.title = "Fictitious foreign title";
    foreign.username = "fictitious-foreign-user";
    foreign.password = "fictitious-foreign-password";
    ASSERT_TRUE(CredentialService::add(other.toStdString(), key, foreign, failure, BackupTriggerMode::Generational, &otherIdentity)) << failure;
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), 0u);

    const quint64 obsolete = CredentialService::currentCommitGeneration();
    coordinator->trackAuthenticatedVault(original); // New session, even for the same physical vault.
    emit CredentialService::events().committed(source, CredentialMutation::Added, obsolete);
    EXPECT_FALSE(coordinator->modificationGroupingPending());

    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());
    coordinator->trackAuthenticatedVault(otherIdentity); // Ends the source session and cancels its deadline.
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    QElapsedTimer elapsed;
    elapsed.start();
    while (elapsed.elapsed() < 80) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 0);

    foreign.title = "Fictitious foreign title updated";
    ASSERT_TRUE(CredentialService::update(other.toStdString(), key, foreign, failure, BackupTriggerMode::Generational, &otherIdentity)) << failure;
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchPath, QFileInfo(other).absoluteFilePath());
}

TEST_F(GenerationalAutomaticBackupTest, StoppingGroupingCancelsPendingDeadlineWithoutStartingBackup)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 40);
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());

    coordinator->stopModificationGrouping();
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), 0u);
    QElapsedTimer elapsed;
    elapsed.start();
    while (elapsed.elapsed() < 80) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QDir(destination).entryList(QDir::Files).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, LockCapturesPendingMutationsAndDefersOneRequest)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();
    mutate();
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());

    coordinator->requestPendingMutationsForLock(source);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(coordinator->mutationGeneration(), 0u);
    EXPECT_EQ(mutationBatchRequests, 0); // Never delivered in the lock stack.

    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 1);
    EXPECT_EQ(mutationBatchGenerations[0], 3u);
    EXPECT_EQ(mutationBatchPath, QFileInfo(source).absoluteFilePath());
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QDir(destination).entryList(QDir::Files).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, PopulatedVaultAndPreferenceChangesWithoutNewCommitDoNotRequestBackup)
{
    mutate(); // Existing content, before the new coordinator observes commits.
    control(QString::fromLatin1(AUTO_REAL_WORKER), 10);
    coordinator->requireGlobalBackupPreferencesInitialization();
    coordinator->applyGlobalBackupPreferences(initialPreferences());
    auto changed = initialPreferences();
    changed.preferences.retainedVersions = 9;
    coordinator->applyGlobalBackupPreferences(changed);
    EXPECT_FALSE(until([&] {
        return coordinator->isActive() || mutationBatchRequests != 0;
    }, 100)); // Allow queued work and the short grouping delay to run.
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(mutationBatchResults.isEmpty());
    EXPECT_TRUE(QDir(destination).entryList(
        QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, LockWithoutPendingMutationEmitsNoRequest)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 10);
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);

    coordinator->trackAuthenticatedVault(original); // A new authenticated session.
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1); // The expired generation is not re-emitted.
}

TEST_F(GenerationalAutomaticBackupTest, LockAtPendingDeadlineDoesNotLoseOrDuplicateTheRequest)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    QThread::msleep(30); // Deadline elapsed, but its event has not been delivered.
    coordinator->requestPendingMutationsForLock(source);

    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    QElapsedTimer settle;
    settle.start();
    while (settle.elapsed() < 50) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_EQ(mutationBatchGenerations.size(), 1);
    EXPECT_EQ(mutationBatchGenerations[0], 1u);
}

TEST_F(GenerationalAutomaticBackupTest, CapturedLockRequestRetainsItsVaultIdentityAcrossANewSession)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    coordinator->trackAuthenticatedVault(original);

    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchPath, QFileInfo(source).absoluteFilePath());
    ASSERT_EQ(mutationBatchGenerations.size(), 1);
    EXPECT_EQ(mutationBatchGenerations[0], 1u);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainWithoutMutationCompletesIdempotentlyWithoutARequest)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);

    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error))
        << error.toStdString();
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Completed);
    EXPECT_FALSE(coordinator->generationalShutdownDrainState().requestPending);
    EXPECT_EQ(mutationBatchRequests, 0);

    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Completed);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainMakesTheLatestGroupedCrudGenerationImmediatelyEligibleOnce)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    mutate();
    mutate();
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());

    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error))
        << error.toStdString();
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[0], 3U);
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Draining);
    EXPECT_TRUE(coordinator->generationalShutdownDrainState().requestPending);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainWaitsForARealWorkerThenPublishesThePostSnapshotGeneration)
{
    fake("gated-snapshot-published-file", 20000);
    mutate();
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));

    const quint64 firstGeneration = mutationBatchGenerations[0];
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(),
        firstGeneration, prepared))
        << error.toStdString();
    const QString firstDestination = prepared.destinationPath();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, firstGeneration,
        std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] {
        return QFileInfo::exists(firstDestination + QStringLiteral(".ready"));
    }, 1000));
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::WorkerActive);
    EXPECT_TRUE(coordinator->generationalShutdownDrainState().workerAlive);

    mutate(); // A distinct COMMIT after the first snapshot attempt began.
    EXPECT_EQ(mutationBatchRequests, 1);
    touch(firstDestination + QStringLiteral(".release"), "continue");
    ASSERT_TRUE(until([&] {
        return mutationBatchResults.size() == 1 && mutationBatchRequests == 2;
    }, 5000));
    EXPECT_EQ(mutationBatchResults[0].outcome,
        MutationBackupOutcome::Published);
    EXPECT_EQ(mutationBatchGenerations[1], 2U);

    const QString secondDestination =
        temporary.filePath(QStringLiteral("close-drain-generation-2.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[1], mutationBatchPath,
        mutationBatchGenerations[1], secondDestination));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[1], MutationBackupOutcome::Published,
        simulatedReceipt(1, secondDestination)));
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Completed);
    EXPECT_EQ(mutationBatchRequests, 2);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainDoesNotCreateARedundantGenerationAfterPublishedAttempt)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString published =
        temporary.filePath(QStringLiteral("close-drain-single.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], mutationBatchPath,
        mutationBatchGenerations[0], published));

    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published,
        simulatedReceipt(0, published)));
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Completed);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainReportsFailureOrUnknownWithoutAutomaticRetry)
{
    for (const auto outcome : {MutationBackupOutcome::Failed,
             MutationBackupOutcome::Unknown}) {
        if (coordinator) {
            coordinator->shutdown();
            coordinator.reset();
        }
        control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
        mutationBatchRequests = 0;
        mutationBatchGenerations.clear();
        mutationBatchRequestIds.clear();
        mutationBatchResults.clear();
        mutate();
        ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
        ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
        const QString output = temporary.filePath(
            outcome == MutationBackupOutcome::Failed
                ? QStringLiteral("close-drain-failed.pwdb")
                : QStringLiteral("close-drain-unknown.pwdb"));
        ASSERT_TRUE(coordinator->markMutationBackupStarted(
            mutationBatchRequestIds[0], mutationBatchPath,
            mutationBatchGenerations[0], output));
        ASSERT_TRUE(coordinator->markMutationBackupFinished(
            mutationBatchRequestIds[0], outcome));
        EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
            GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension);
        ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
        QCoreApplication::sendPostedEvents();
        QCoreApplication::processEvents();
        EXPECT_EQ(mutationBatchRequests, 1);
        EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
        ASSERT_TRUE(coordinator->continueAfterGenerationalShutdownFailure(
            error)) << error.toStdString();
        EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
            GenerationalShutdownDrainStatus::NotRequested);
        EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
        EXPECT_EQ(mutationBatchRequests, 1);
        EXPECT_FALSE(coordinator->continueAfterGenerationalShutdownFailure(
            error));
        ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error))
            << error.toStdString();
        ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    }
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainKeepsAnUnknownLiveWorkerDistinctUntilEffectiveTermination)
{
    fake("ignore", 20000);
    suppressStop = true;
    mutate();
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(),
        mutationBatchGenerations[0], prepared)) << error.toStdString();
    const QString output = prepared.destinationPath();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0],
        std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] {
        return QFileInfo::exists(output + QStringLiteral(".ready"));
    }, 1000));

    coordinator->cancel();
    ASSERT_TRUE(until([&] {
        return coordinator->generationalShutdownDrainState().status
                == GenerationalShutdownDrainStatus::WorkerActive
            && coordinator->generationalBackupSuspension(source).suspended;
    }, 5000));
    EXPECT_TRUE(coordinator->generationalShutdownDrainState().workerAlive);
    VaultOperationGuard exclusive;
    std::string reservationError;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), reservationError));

    suppressStop = false;
    ASSERT_TRUE(stuck);
    realAutoKill(stuck);
    ASSERT_TRUE(until([&] {
        return coordinator->generationalShutdownDrainState().status
            == GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
    }, 2000));
    EXPECT_FALSE(coordinator->generationalShutdownDrainState().workerAlive);
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainWaitsBehindAnAdmittedManualOperationWithoutLosingTheGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    auto manual = coordinator->acquireUserOperation(
        BackupUserOperation::ManualExport, source, error);
    ASSERT_TRUE(manual.valid()) << error.toStdString();
    mutate();

    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    QCoreApplication::sendPostedEvents();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Draining);
    manual = {};
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[0], 1U);
}

TEST_F(GenerationalAutomaticBackupTest,
    CloseDrainRejectsStaleConfiguration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    coordinator->applyGlobalBackupPreferences(initialPreferences());
    mutate();
    ASSERT_TRUE(coordinator->beginGenerationalShutdownDrain(error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests >= 1; }, 1000));
    const quint64 staleRequest = mutationBatchRequestIds.last();
    const quint64 staleGeneration = mutationBatchGenerations.last();
    PreparedBackupDestination staleDestination;
    ASSERT_TRUE(prepareDestination(initialPreferences(),
        staleGeneration, staleDestination)) << error.toStdString();
    GlobalBackupPreferencesResult unavailable;
    unavailable.status = GlobalBackupPreferencesStatus::ReadError;
    unavailable.diagnostic = QStringLiteral("Configuration fictivement illisible.");
    coordinator->applyGlobalBackupPreferences(unavailable);
    EXPECT_TRUE(invalidatedGenerationalRequests.contains(staleRequest));
    EXPECT_FALSE(coordinator->startPreparedMutationBackupSnapshot(
        staleRequest, source, staleGeneration,
        std::move(staleDestination), error));
    EXPECT_EQ(coordinator->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension);
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownWithoutMutationProducesNoGenerationResult)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    coordinator->shutdown();

    EXPECT_TRUE(coordinator->canClose());
    EXPECT_EQ(mutationBatchRequests, 0);
    EXPECT_TRUE(mutationBatchOutcomes.isEmpty());
    EXPECT_TRUE(mutationBatchDiagnostics.isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownBeforeDeadlineExplicitlyFailsTheCapturedGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());

    coordinator->shutdown();

    EXPECT_TRUE(coordinator->canClose());
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    EXPECT_EQ(mutationBatchRequests, 0);
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    ASSERT_EQ(mutationBatchDiagnostics.size(), 1);
    EXPECT_TRUE(mutationBatchDiagnostics[0].contains(QStringLiteral("Fermeture normale")));
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownAfterOfferFailsItOnceWithoutStartingAWorker)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));

    coordinator->shutdown();
    QCoreApplication::processEvents();

    EXPECT_TRUE(coordinator->canClose());
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownSettlesActiveUnknownAndLaterGenerationFailed)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], mutationBatchPath, mutationBatchGenerations[0]));

    coordinator->trackAuthenticatedVault(original);
    mutate();
    coordinator->shutdown();

    EXPECT_TRUE(coordinator->canClose());
    ASSERT_EQ(mutationBatchOutcomes.size(), 2);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchOutcomes[1], MutationBackupOutcome::Unknown);
    EXPECT_FALSE(coordinator->mutationBackupActive());
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownDuringContentionEndsTheWaitWithoutRetry)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/contended-close.db",
        std::move(contended), {}, startError));
    ASSERT_TRUE(coordinator->mutationContentionPending());

    coordinator->shutdown();
    replacement.reset();
    QCoreApplication::processEvents();

    EXPECT_TRUE(coordinator->canClose());
    EXPECT_FALSE(coordinator->mutationContentionPending());
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownAfterFailedOrUnknownAddsNoResultOrRetry)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], mutationBatchPath,
        mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Failed));
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[1], mutationBatchPath,
        mutationBatchGenerations[1]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[1], MutationBackupOutcome::Unknown));
    ASSERT_EQ(mutationBatchOutcomes.size(), 2);

    coordinator->shutdown();
    QCoreApplication::processEvents();

    EXPECT_TRUE(coordinator->canClose());
    EXPECT_EQ(mutationBatchOutcomes.size(), 2);
    EXPECT_EQ(mutationBatchRequests, 2);
}

TEST_F(GenerationalAutomaticBackupTest, ShutdownCancelsRealGenerationAndRetainsReservationUntilTermination)
{
    fake("cancel", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    const QString output = destination + QStringLiteral("/cancel-on-close.db");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(output + ".ready"); }, 1000));
    VaultOperationGuard replacement;
    EXPECT_FALSE(replacement.tryReserve(source.toStdString(), accessError));

    coordinator->shutdown();
    ASSERT_TRUE(until([&] { return !coordinator->isActive(); }, 5000));
    ASSERT_TRUE(until([&] { return coordinator->canClose(); }, 1000));

    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    EXPECT_FALSE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, MutationDuringActiveBackupWaitsForItsOwnGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 firstRequest = mutationBatchRequestIds[0];
    const QString firstPublication = temporary.filePath(QStringLiteral("simulated-active.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        firstRequest, mutationBatchPath, mutationBatchGenerations[0], firstPublication));
    EXPECT_TRUE(coordinator->mutationBackupActive());

    mutate(); // This commit happened after the simulated start.
    QElapsedTimer expired;
    expired.start();
    while (expired.elapsed() < 60) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 1); // Never a concurrent second attempt.

    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        firstRequest, MutationBackupOutcome::Published,
        simulatedReceipt(0, firstPublication)));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 2);
    EXPECT_EQ(mutationBatchGenerations[0], 1u);
    EXPECT_EQ(mutationBatchGenerations[1], 2u);
    EXPECT_FALSE(coordinator->mutationBackupActive());
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest,
    LockDuringActiveBackupRetainsLaterGenerationBehindSuspension)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 1000);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 firstRequest = mutationBatchRequestIds[0];
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        firstRequest, mutationBatchPath, mutationBatchGenerations[0]));

    coordinator->trackAuthenticatedVault(original); // A later authenticated session.
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);

    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        firstRequest, MutationBackupOutcome::Unknown));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    const auto suspended = coordinator->generationalBackupSuspension(source);
    ASSERT_TRUE(suspended.suspended);
    EXPECT_EQ(suspended.latestMutationGeneration, 1u);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error))
        << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[1], 1u); // New session, distinct request token.
    EXPECT_NE(mutationBatchRequestIds[0], mutationBatchRequestIds[1]);
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Unknown);
}

TEST_F(GenerationalAutomaticBackupTest,
    FailedGenerationSuspendsLaterCommitsUntilOneExplicitResume)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    const auto settingsFile = VaultPreferencesStore().fileName();
    const auto initialRegistry = QSettings(settingsFile, QSettings::IniFormat)
        .value("vaultRegistry/data").toByteArray();
    ASSERT_FALSE(initialRegistry.isEmpty());
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 failedRequest = mutationBatchRequestIds[0];
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        failedRequest, mutationBatchPath, mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        failedRequest, MutationBackupOutcome::Failed));

    QElapsedTimer settle;
    settle.start();
    while (settle.elapsed() < 60) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);

    mutate();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->modificationGroupingPending());
    auto suspended = coordinator->generationalBackupSuspension(source);
    ASSERT_TRUE(suspended.suspended);
    EXPECT_EQ(suspended.reason, GenerationalBackupSuspensionReason::Failed);
    EXPECT_EQ(suspended.latestMutationGeneration, 2u);
    // The failure suspension is volatile; the registry remains unchanged.
    EXPECT_EQ(QSettings(settingsFile, QSettings::IniFormat)
        .value("vaultRegistry/data").toByteArray(), initialRegistry);

    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error))
        << error.toStdString();
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[1], 2u);
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        failedRequest, MutationBackupOutcome::Published));
    suspended = coordinator->generationalBackupSuspension(source);
    EXPECT_TRUE(suspended.suspended);
    EXPECT_TRUE(suspended.resumeRequested);

    const quint64 resumedRequest = mutationBatchRequestIds[1];
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        resumedRequest, mutationBatchPath, mutationBatchGenerations[1],
        temporary.filePath(QStringLiteral("explicit-resume.pwdb"))));
    auto receipt = simulatedReceipt(1,
        temporary.filePath(QStringLiteral("explicit-resume.pwdb")));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        resumedRequest, MutationBackupOutcome::Published, receipt));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 2);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
}

TEST_F(GenerationalAutomaticBackupTest,
    SuspensionIsIsolatedFromAnotherPhysicalVault)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], mutationBatchPath,
        mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Failed));

    const QString otherPath = temporary.filePath(QStringLiteral("other.pwdb"));
    std::string failure;
    ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(
        otherPath.toStdString(), failure)) << failure;
    VaultKeyMetadata metadata;
    metadata.vaultId.fill(0x63);
    ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(
        otherPath.toStdString(), metadata, failure)) << failure;
    VaultFileIdentity other;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(otherPath, other, error)) << error.toStdString();
    coordinator->trackAuthenticatedVault(other);
    passwall::models::Credential credential;
    credential.title = "Other fictitious vault";
    credential.username = "other-user";
    credential.password = "other-fictitious-password";
    ASSERT_TRUE(CredentialService::add(
        otherPath.toStdString(), key, credential, failure, BackupTriggerMode::Generational, &other)) << failure;
    sodium_memzero(credential.password.data(), credential.password.size());

    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchPath, QFileInfo(otherPath).absoluteFilePath());
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(otherPath).suspended);
}

TEST_F(GenerationalAutomaticBackupTest,
    RelocatedLockCapturedNeedPublishesThroughRealWorker)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    mutate();
    const auto oldPath = source;
    coordinator->requestPendingMutationsForLock(oldPath);
    ASSERT_EQ(mutationBatchRequests, 0);
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    EXPECT_EQ(coordinator->mutationGeneration(), 0u);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    EXPECT_EQ(mutationBatchPath, source);
    EXPECT_EQ(mutationBatchGenerations[0], 1u);
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0],
        std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    ASSERT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Published)
        << mutationBatchResults[0].diagnostic.toStdString();
    ASSERT_TRUE(mutationBatchResults[0].publication);
    EXPECT_TRUE(mutationBatchResults[0].workerTerminated);
    EXPECT_EQ(encryptedRows(mutationBatchResults[0].publication->destination),
        encryptedRows(source));
    EXPECT_FALSE(QFileInfo::exists(oldPath));
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest,
    RelocatedUnstartedOfferRevokesOldTokenAndRetainsGeneration)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString oldPath = source;
    const quint64 oldRequest = mutationBatchRequestIds[0];
    const quint64 generation = mutationBatchGenerations[0];
    coordinator->requestPendingMutationsForLock(oldPath);
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    EXPECT_TRUE(invalidatedGenerationalRequests.contains(oldRequest));
    EXPECT_FALSE(coordinator->markMutationBackupStarted(oldRequest, oldPath, generation));
    EXPECT_FALSE(coordinator->markMutationBackupStarted(oldRequest, source, generation));
    EXPECT_FALSE(coordinator->failMutationBackupPreparation(oldRequest, oldPath,
        generation, QStringLiteral("Obsolete preparation")));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_NE(mutationBatchRequestIds[1], oldRequest);
    EXPECT_EQ(mutationBatchPath, source);
    EXPECT_EQ(mutationBatchGenerations[1], generation);
    EXPECT_TRUE(mutationBatchResults.isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest,
    RelocatedFailedSuspensionRequiresExplicitResume)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Failed));
    const QString oldPath = source;
    const auto previous = coordinator->generationalBackupSuspension(oldPath);
    ASSERT_TRUE(previous.suspended);
    coordinator->requestPendingMutationsForLock(oldPath);
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    const auto moved = coordinator->generationalBackupSuspension(source);
    ASSERT_TRUE(moved.suspended);
    EXPECT_EQ(moved.reason, GenerationalBackupSuspensionReason::Failed);
    EXPECT_EQ(moved.latestMutationGeneration, previous.latestMutationGeneration);
    EXPECT_EQ(moved.latestSessionGeneration, previous.latestSessionGeneration);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(oldPath).suspended);
    EXPECT_FALSE(coordinator->requestGenerationalBackup(source, error));
    EXPECT_FALSE(until([&] { return mutationBatchRequests != 1; }, 80));
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error)) << error.toStdString();
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchPath, source);
    EXPECT_EQ(mutationBatchGenerations[1], previous.latestMutationGeneration);
}

TEST_F(GenerationalAutomaticBackupTest,
    LateUnknownAfterRelocationSuspendsNewPathAndRetainsLaterCommit)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20000);
    mutate();
    const QString oldPath = source;
    coordinator->requestPendingMutationsForLock(oldPath);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 request = mutationBatchRequestIds[0];
    ASSERT_TRUE(coordinator->markMutationBackupStarted(request, oldPath,
        mutationBatchGenerations[0]));
    // Keep obsolete data in place; the production admission must ignore it.
    QSettings settings(VaultPreferencesStore().fileName(), QSettings::IniFormat);
    const auto registryBefore = settings.value("vaultRegistry/data").toByteArray();
    ASSERT_FALSE(registryBefore.isEmpty());
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    EXPECT_FALSE(coordinator->admitUserOperation(BackupUserOperation::Restoration, source).compatible);
    mutate();
    ASSERT_TRUE(coordinator->modificationGroupingPending());
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_TRUE(coordinator->markMutationBackupFinished(request, MutationBackupOutcome::Unknown));
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].vaultPath, oldPath); // Immutable attempt.
    EXPECT_EQ(QSettings(settings.fileName(), QSettings::IniFormat).value("vaultRegistry/data").toByteArray(), registryBefore);
    const auto suspended = coordinator->generationalBackupSuspension(source);
    ASSERT_TRUE(suspended.suspended);
    EXPECT_EQ(suspended.reason, GenerationalBackupSuspensionReason::Unknown);
    EXPECT_EQ(suspended.latestMutationGeneration, 1u);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(oldPath).suspended);
    EXPECT_FALSE(until([&] { return mutationBatchRequests != 1; }, 80));
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchPath, source);
}

TEST_F(GenerationalAutomaticBackupTest,
    SameLineageDifferentPhysicalCopyDoesNotInheritSuspension)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Unknown));
    const QString copied = temporary.filePath("copy.pwdb");
    ASSERT_TRUE(QFile::copy(source, copied));
    VaultFileIdentity copy;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(copied, copy, error)) << error.toStdString();
    ASSERT_EQ(copy.vaultId, original.vaultId);
    ASSERT_NE(copy.inode, original.inode);
    coordinator->requestPendingMutationsForLock(source);
    coordinator->trackAuthenticatedVault(copy);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(copied).suspended);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(copied, error));
    ASSERT_TRUE(coordinator->requestGenerationalBackup(copied, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchPath, copied);
}

TEST_F(GenerationalAutomaticBackupTest,
    RelocatedContentionEndsAttemptWithoutRestartingWait)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20, 3000);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString oldPath = source;
    const quint64 request = mutationBatchRequestIds[0];
    const quint64 generation = mutationBatchGenerations[0];
    VaultOperationGuard reserved, contended;
    std::string accessError;
    ASSERT_TRUE(reserved.tryReserve(oldPath.toStdString(), accessError)) << accessError;
    ASSERT_FALSE(contended.trySnapshotAccess(oldPath.toStdString(), accessError));
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(request, oldPath, generation,
        destination + "/contended.pwdb", std::move(contended), {}, error));
    ASSERT_TRUE(coordinator->mutationContentionPending());
    coordinator->requestPendingMutationsForLock(oldPath);
    reserved.reset(); // The queued release notification has not been consumed yet.
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    EXPECT_TRUE(invalidatedGenerationalRequests.contains(request));
    EXPECT_FALSE(coordinator->mutationContentionPending());
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    const auto suspension = coordinator->generationalBackupSuspension(source);
    ASSERT_TRUE(suspension.suspended);
    EXPECT_EQ(suspension.latestMutationGeneration, generation);
    EXPECT_FALSE(until([&] { return mutationBatchRequests != 1; }, 80));
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest,
    RelocatedActiveExplicitResumeSettlesOnlyItsOriginalAttempt)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(mutationBatchRequestIds[0],
        source, mutationBatchGenerations[0]));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(mutationBatchRequestIds[0],
        MutationBackupOutcome::Unknown));
    ASSERT_TRUE(coordinator->resumeGenerationalBackup(source, error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    const quint64 resume = mutationBatchRequestIds[1];
    const QString oldPath = source;
    const QString published = temporary.filePath("simulated-resume.pwdb");
    ASSERT_TRUE(coordinator->markMutationBackupStarted(resume, oldPath,
        mutationBatchGenerations[1], published));
    const auto receipt = simulatedReceipt(1, published);
    coordinator->requestPendingMutationsForLock(oldPath);
    ASSERT_NO_FATAL_FAILURE(moveAndTrack(temporary.filePath("moved.pwdb")));
    ASSERT_TRUE(coordinator->generationalBackupSuspension(source).resumeRequested);
    EXPECT_FALSE(coordinator->resumeGenerationalBackup(source, error));
    ASSERT_TRUE(coordinator->markMutationBackupFinished(resume,
        MutationBackupOutcome::Published, receipt));
    ASSERT_EQ(mutationBatchResults.size(), 2);
    EXPECT_EQ(mutationBatchResults[1].vaultPath, oldPath);
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(until([&] { return mutationBatchRequests != 2; }, 80));
}

TEST_F(GenerationalAutomaticBackupTest, ObsoleteResultCannotSettleANewerSessionRequest)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const quint64 oldRequest = mutationBatchRequestIds[0];
    EXPECT_FALSE(coordinator->markMutationBackupStarted(
        oldRequest + 1, mutationBatchPath, mutationBatchGenerations[0]));
    EXPECT_FALSE(coordinator->markMutationBackupStarted(
        oldRequest, mutationBatchPath + QStringLiteral(".other"), mutationBatchGenerations[0]));
    EXPECT_FALSE(coordinator->markMutationBackupStarted(
        oldRequest, mutationBatchPath, mutationBatchGenerations[0] + 1));
    const QString oldPublication = temporary.filePath(QStringLiteral("simulated-old.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        oldRequest, mutationBatchPath, mutationBatchGenerations[0], oldPublication));

    coordinator->trackAuthenticatedVault(original);
    mutate();
    QElapsedTimer expired;
    expired.start();
    while (expired.elapsed() < 60) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        oldRequest + 1, MutationBackupOutcome::Published));
    EXPECT_TRUE(coordinator->mutationBackupActive());

    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        oldRequest, MutationBackupOutcome::Published,
        simulatedReceipt(0, oldPublication)));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    const quint64 currentRequest = mutationBatchRequestIds[1];
    const QString currentPublication = temporary.filePath(QStringLiteral("simulated-current.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(
        currentRequest, mutationBatchPath, mutationBatchGenerations[1], currentPublication));
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        oldRequest, MutationBackupOutcome::Published));
    EXPECT_TRUE(coordinator->mutationBackupActive());
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        currentRequest, MutationBackupOutcome::Published,
        simulatedReceipt(1, currentPublication)));
    EXPECT_FALSE(coordinator->mutationBackupActive());
}

TEST_F(GenerationalAutomaticBackupTest, RealGenerationJobPublishesWithItsRequestToken)
{
    fake("snapshot-published-file", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString published = destination + QStringLiteral("/generation-published.db");
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], published,
        std::move(access), {}, startError)) << startError.toStdString();
    EXPECT_TRUE(coordinator->mutationBackupActive());
    EXPECT_TRUE(coordinator->isActive());

    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Published);
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].vaultPath, mutationBatchPath);
    EXPECT_EQ(mutationBatchResults[0].generation, mutationBatchGenerations[0]);
    EXPECT_EQ(mutationBatchResults[0].requestId, mutationBatchRequestIds[0]);
    EXPECT_EQ(mutationBatchResults[0].kind,
        GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationBatchResults[0].sessionGeneration, 0U);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::Published);
    EXPECT_TRUE(mutationBatchResults[0].diagnostic.isEmpty());
    ASSERT_TRUE(mutationBatchResults[0].publication.has_value());
    ASSERT_EQ(mutationPublicationReceipts.size(), 1);
    EXPECT_EQ(mutationPublicationReceipts[0].requestId, mutationBatchRequestIds[0]);
    EXPECT_EQ(mutationPublicationReceipts[0].generation, mutationBatchGenerations[0]);
    EXPECT_EQ(mutationPublicationReceipts[0].vaultPath, mutationBatchPath);
    EXPECT_EQ(mutationPublicationReceipts[0].destination, published);
    EXPECT_EQ(mutationPublicationReceipts[0].kind,
        GenerationalBackupRequestKind::CrudGeneration);
    EXPECT_EQ(mutationPublicationReceipts[0].sessionGeneration, 0U);
    EXPECT_TRUE(mutationPublicationReceipts[0].evidence.permitsDeletion());
    EXPECT_FALSE(coordinator->mutationBackupActive());
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QFileInfo::exists(published));
}

TEST_F(GenerationalAutomaticBackupTest, PublicationWithoutBirthTimesRemainsConfirmedButCannotAuthorizeDeletion)
{
    fake("snapshot-no-birth-receipt", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    const QString output = destination + QStringLiteral("/no-birth.pwdb");
    QString startError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    const auto& result = mutationBatchResults.front();
    EXPECT_EQ(result.outcome, MutationBackupOutcome::Published);
    ASSERT_TRUE(result.publication.has_value());
    EXPECT_TRUE(result.publication->evidence.permitsPublication());
    EXPECT_FALSE(result.publication->evidence.permitsDeletion());
    EXPECT_FALSE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_TRUE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, PublishedGenerationRequiresACompleteReceiptForTheExactDestination)
{
    for (const QByteArray mode : {QByteArray("snapshot-published-without-receipt"),
             QByteArray("snapshot-insufficient-receipt"),
             QByteArray("snapshot-wrong-path-receipt")}) {
        if (coordinator) {
            coordinator->shutdown();
            ASSERT_TRUE(until([&] { return !coordinator->isActive(); }));
            coordinator.reset();
        }
        fake(mode, 20);
        mutationBatchRequests = 0;
        mutationBatchPath.clear();
        mutationBatchGenerations.clear();
        mutationBatchRequestIds.clear();
        mutationBatchOutcomes.clear();
        mutationBatchResults.clear();
        mutationPublicationReceipts.clear();
        mutate();
        ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
        VaultOperationGuard access;
        std::string accessError;
        ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
        const QString output = destination + QStringLiteral("/proof-")
            + QString::fromLatin1(mode) + QStringLiteral(".pwdb");
        QString startError;
        ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
            mutationBatchPath, mutationBatchGenerations[0], output,
            std::move(access), {}, startError)) << startError.toStdString();
        ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
        EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Unknown);
        ASSERT_EQ(mutationBatchResults.size(), 1);
        EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::Unknown);
        EXPECT_TRUE(mutationBatchResults[0].diagnostic.contains(
            QStringLiteral("Preuve de publication")));
        EXPECT_TRUE(mutationPublicationReceipts.isEmpty());
        EXPECT_TRUE(QFileInfo::exists(output)); // Visibility alone never upgrades the result.
    }
}

TEST_F(GenerationalAutomaticBackupTest, SimulatedPublishedOutcomeCannotSettleWithoutMatchingReceipt)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString target = temporary.filePath(QStringLiteral("simulated-proof.pwdb"));
    ASSERT_TRUE(coordinator->markMutationBackupStarted(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], target));
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published));
    auto wrong = simulatedReceipt(0, target);
    ++wrong.requestId;
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published, wrong));
    wrong = simulatedReceipt(0, target);
    wrong.destination += QStringLiteral(".other");
    EXPECT_FALSE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Published, wrong));
    EXPECT_TRUE(coordinator->mutationBackupActive());
    EXPECT_TRUE(mutationPublicationReceipts.isEmpty());
    ASSERT_TRUE(coordinator->markMutationBackupFinished(
        mutationBatchRequestIds[0], MutationBackupOutcome::Unknown));
}

TEST_F(GenerationalAutomaticBackupTest, RealGenerationJobMapsConfirmedFailureWithoutRetry)
{
    fake("failed", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString failed = destination + QStringLiteral("/generation-failed.db");
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], failed,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_FALSE(QFileInfo::exists(failed));
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
}

TEST_F(GenerationalAutomaticBackupTest, GenerationResultPreservesWorkerFailureDiagnostic)
{
    fake("enospc", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    const QString output = destination + QStringLiteral("/generation-enospc.db");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    const auto& result = mutationBatchResults[0];
    EXPECT_EQ(result.outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(result.workerOutcome, BackupOutcome::FailedBeforePublication);
    EXPECT_EQ(result.diagnostic, QStringLiteral("Écriture [errno=28]."));
    EXPECT_EQ(result.requestId, mutationBatchRequestIds[0]);
    EXPECT_EQ(result.generation, mutationBatchGenerations[0]);
    EXPECT_FALSE(result.publication.has_value());
    EXPECT_FALSE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, GenerationResultDistinguishesConfirmedCancellation)
{
    fake("cancel", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    const QString output = destination + QStringLiteral("/generation-cancelled.db");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(output + ".ready"); }, 1000));
    coordinator->cancel();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome,
        BackupOutcome::CancelledBeforePublication);
    EXPECT_TRUE(mutationBatchResults[0].diagnostic.isEmpty());
    EXPECT_FALSE(mutationBatchResults[0].publication.has_value());
}

TEST_F(GenerationalAutomaticBackupTest, GenerationResultPreservesDurabilityUnconfirmed)
{
    fake("durability-file", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    const QString output = destination + QStringLiteral("/generation-durability.db");
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Unknown);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome,
        BackupOutcome::DurabilityUnconfirmed);
    EXPECT_FALSE(mutationBatchResults[0].publication.has_value());
    EXPECT_TRUE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, RealGenerationJobMapsMissingOrCrashedResultToUnknown)
{
    for (const QByteArray mode : {QByteArray("missing"), QByteArray("crash")}) {
        if (coordinator) {
            coordinator->shutdown();
            ASSERT_TRUE(until([&] { return !coordinator->isActive(); }));
            coordinator.reset();
        }
        fake(mode, 20);
        mutationBatchRequests = 0;
        mutationBatchPath.clear();
        mutationBatchGenerations.clear();
        mutationBatchRequestIds.clear();
        mutationBatchOutcomes.clear();
        mutationBatchResults.clear();
        mutate();
        ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
        VaultOperationGuard access;
        std::string accessError;
        ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
        QString startError;
        const QString output = destination + QStringLiteral("/generation-")
            + QString::fromLatin1(mode) + QStringLiteral(".db");
        ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
            mutationBatchPath, mutationBatchGenerations[0], output,
            std::move(access), {}, startError)) << startError.toStdString();
        ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
        EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Unknown);
        ASSERT_EQ(mutationBatchResults.size(), 1);
        EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::Unknown);
        EXPECT_FALSE(mutationBatchResults[0].diagnostic.isEmpty());
        EXPECT_FALSE(mutationBatchResults[0].publication.has_value());
        EXPECT_FALSE(QFileInfo::exists(output));
        EXPECT_EQ(mutationBatchRequests, 1);
    }
}

TEST_F(GenerationalAutomaticBackupTest, RealActiveGenerationPreservesLaterCommitWithoutConcurrentWorker)
{
    fake("slow-snapshot-published-file");
    // Recreate with an injectable grouping delay while preserving the fake mode.
    coordinator->shutdown();
    coordinator.reset();
    control(QString::fromLatin1(AUTO_FAKE_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString first = destination + QStringLiteral("/generation-slow.db");
    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    QString startError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], first,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(coordinator->isActive());

    mutate();
    QElapsedTimer expired;
    expired.start();
    while (expired.elapsed() < 60) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Published);
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_EQ(mutationBatchGenerations[1], 2u);
    EXPECT_FALSE(coordinator->isActive());
}

TEST_F(GenerationalAutomaticBackupTest, TemporaryReservationContentionRetriesAfterActualRelease)
{
    fake("snapshot-published-file", 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    ASSERT_TRUE(contended.contended());
    QString startError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0],
        destination + QStringLiteral("/blocked.db"), std::move(contended), {}, startError));
    EXPECT_TRUE(coordinator->mutationContentionPending());
    EXPECT_FALSE(coordinator->mutationBackupActive());

    replacement.reset();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    EXPECT_NE(mutationBatchRequestIds[0], mutationBatchRequestIds[1]);
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0],
        destination + QStringLiteral("/stale-token.db"), {}, {}, startError));
    VaultOperationGuard access;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[1],
        mutationBatchPath, mutationBatchGenerations[1],
        destination + QStringLiteral("/after-replacement.db"),
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Published);
    EXPECT_TRUE(mutationBatchDiagnostics.isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, PersistentContentionExpiresOnceWithExplicitFailure)
{
    fake("snapshot-published-file", 20, 60);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    ASSERT_TRUE(contended.contended());
    QString startError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0],
        destination + QStringLiteral("/never-started.db"),
        std::move(contended), {}, startError));

    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 1000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome,
        BackupOutcome::FailedBeforePublication);
    EXPECT_TRUE(mutationBatchResults[0].diagnostic.contains(
        QStringLiteral("toujours indisponible")));
    ASSERT_EQ(mutationBatchDiagnostics.size(), 1);
    EXPECT_TRUE(mutationBatchDiagnostics[0].contains(QStringLiteral("toujours indisponible")));
    EXPECT_FALSE(coordinator->mutationContentionPending());
    EXPECT_FALSE(coordinator->isActive());
    replacement.reset();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1); // The expired generation is never retried.
}

TEST_F(GenerationalAutomaticBackupTest, LaterGenerationSurvivesContentionAndRunsAfterTheFirstAttempt)
{
    fake("snapshot-published-file", 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    mutate(); // A later generation exists before the incompatible reservation.
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/blocked.db",
        std::move(contended), {}, startError));

    ASSERT_TRUE(until([&] { return !coordinator->modificationGroupingPending(); }, 1000));
    replacement.reset();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    VaultOperationGuard access;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[1],
        mutationBatchPath, mutationBatchGenerations[1], destination + "/first-generation.db",
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 3; }, 1000));
    ASSERT_EQ(mutationBatchGenerations.size(), 3);
    EXPECT_EQ(mutationBatchGenerations[0], 1u);
    EXPECT_EQ(mutationBatchGenerations[1], 1u);
    EXPECT_EQ(mutationBatchGenerations[2], 2u);
    EXPECT_NE(mutationBatchRequestIds[1], mutationBatchRequestIds[2]);
}

TEST_F(GenerationalAutomaticBackupTest, CompetingReservationAfterWakeDoesNotBypassTheSingleDeadline)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    std::string accessError;
    VaultOperationGuard first;
    ASSERT_TRUE(first.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/blocked.db",
        std::move(contended), {}, startError));

    first.reset();
    VaultOperationGuard competitor;
    ASSERT_TRUE(competitor.tryReserve(source.toStdString(), accessError)) << accessError;
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    VaultOperationGuard contendedAgain;
    ASSERT_FALSE(contendedAgain.trySnapshotAccess(source.toStdString(), accessError));
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[1],
        mutationBatchPath, mutationBatchGenerations[1], destination + "/blocked-again.db",
        std::move(contendedAgain), {}, startError));
    competitor.reset();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 3; }, 1000));
    EXPECT_TRUE(coordinator->cancelMutationBackupBeforeLaunch(mutationBatchRequestIds[2],
        mutationBatchPath, mutationBatchGenerations[2]));
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
}

TEST_F(GenerationalAutomaticBackupTest, CancellationWhileWaitingPreventsAReleaseFromRetrying)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/cancelled.db",
        std::move(contended), {}, startError));
    ASSERT_TRUE(coordinator->cancelMutationBackupBeforeLaunch(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0]));
    replacement.reset();
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome,
        BackupOutcome::CancelledBeforePublication);
    EXPECT_TRUE(mutationBatchResults[0].diagnostic.contains(
        QStringLiteral("annulée avant lancement")));
}

TEST_F(GenerationalAutomaticBackupTest, PhysicalReplacementDuringContentionInvalidatesTheRetriedRequest)
{
    fake("snapshot-published-file", 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/old-principal.db",
        std::move(contended), {}, startError));
    replaceSourceWithAnotherVault(); // External actor deliberately ignores the cooperative lock.
    replacement.reset();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    VaultOperationGuard current;
    ASSERT_TRUE(current.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[1],
        mutationBatchPath, mutationBatchGenerations[1], destination + "/wrong-vault.db",
        std::move(current), {}, startError));
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_FALSE(QFileInfo::exists(destination + "/wrong-vault.db"));
}

TEST_F(GenerationalAutomaticBackupTest, WorkerFailureAfterContentionIsNeverRetriedAutomatically)
{
    fake("failed", 20, 500);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    VaultOperationGuard replacement;
    std::string accessError;
    ASSERT_TRUE(replacement.tryReserve(source.toStdString(), accessError)) << accessError;
    VaultOperationGuard contended;
    ASSERT_FALSE(contended.trySnapshotAccess(source.toStdString(), accessError));
    QString startError;
    ASSERT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], destination + "/failed.db",
        std::move(contended), {}, startError));
    replacement.reset();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 2; }, 1000));
    VaultOperationGuard access;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[1],
        mutationBatchPath, mutationBatchGenerations[1], destination + "/failed.db",
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 2);
}

TEST_F(GenerationalAutomaticBackupTest, PhysicalReplacementBeforeGenerationLaunchIsRejectedAndSettled)
{
    fake("snapshot-published-file", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QString previous = replaceSourceWithAnotherVault();
    ASSERT_TRUE(QFileInfo::exists(previous));

    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    const QString output = destination + QStringLiteral("/wrong-physical-source.db");
    QString startError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError));
    EXPECT_FALSE(startError.isEmpty());
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_FALSE(coordinator->mutationBackupActive());
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_FALSE(QFileInfo::exists(output));
    EXPECT_EQ(mutationBatchRequests, 1); // Stale generation is never retried.
}

TEST_F(GenerationalAutomaticBackupTest, ConcurrentPathSubstitutionCannotReusePinnedSnapshotCapability)
{
    fake("snapshot-published-file", 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));

    VaultOperationGuard oldAccess;
    std::string accessError;
    ASSERT_TRUE(oldAccess.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    replaceSourceWithAnotherVault(); // Models a third party ignoring cooperative locks.

    const QString output = destination + QStringLiteral("/substituted.db");
    QString startError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(oldAccess), {}, startError));
    ASSERT_EQ(mutationBatchOutcomes.size(), 1);
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Failed);
    EXPECT_FALSE(QFileInfo::exists(output));

    VaultOperationGuard currentAccess;
    ASSERT_TRUE(currentAccess.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    EXPECT_FALSE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(currentAccess), {}, startError));
    EXPECT_EQ(mutationBatchOutcomes.size(), 1); // Settled request cannot be reused.
    EXPECT_FALSE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, OrdinaryLockAndNewSessionPreserveMatchingPhysicalRequest)
{
    fake("snapshot-published-file", 1000);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    coordinator->trackAuthenticatedVault(original); // Same physical vault, new authenticated session.
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));

    VaultOperationGuard access;
    std::string accessError;
    ASSERT_TRUE(access.trySnapshotAccess(source.toStdString(), accessError)) << accessError;
    const QString output = destination + QStringLiteral("/locked-generation.db");
    QString startError;
    ASSERT_TRUE(coordinator->startMutationBackupSnapshot(mutationBatchRequestIds[0],
        mutationBatchPath, mutationBatchGenerations[0], output,
        std::move(access), {}, startError)) << startError.toStdString();
    ASSERT_TRUE(until([&] { return mutationBatchOutcomes.size() == 1; }, 5000));
    EXPECT_EQ(mutationBatchOutcomes[0], MutationBackupOutcome::Published);
    EXPECT_TRUE(QFileInfo::exists(output));
}


TEST_F(GenerationalAutomaticBackupTest, AbandonedRecoveryEvidenceDoesNotBlockSnapshot)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const QByteArray sourceBefore = encryptedRows(source);
    // Retired evidence must not affect the live snapshot or be rewritten.
    QSettings settings(VaultPreferencesStore().fileName(), QSettings::IniFormat);
    auto root = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
    auto records = root["vaults"].toArray();
    ASSERT_EQ(records.size(), 1);
    auto value = records[0].toObject();
    ASSERT_EQ(value["localId"].toString(), retiredId);
    value["replacement"] = QJsonObject{{"version", 1},
        {"operation", QUuid::createUuid().toString(QUuid::WithoutBraces)},
        {"previous", value["file"]}, {"previousDigest", QString(64, '0')},
        {"phase", "prepared"}, {"artifacts", QJsonArray{}}};
    records[0] = value;
    root["vaults"] = records;
    settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact));
    settings.sync();
    ASSERT_EQ(settings.status(), QSettings::NoError);
    const auto registryBefore = settings.value("vaultRegistry/data").toByteArray();
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared)) << error.toStdString();
    VaultOperationGuard exclusive; std::string reservationError;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), reservationError));
    prepared = {};
    EXPECT_TRUE(exclusive.tryReserve(source.toStdString(), reservationError));
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_EQ(encryptedRows(source), sourceBefore);
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), registryBefore);
}

TEST_F(GenerationalAutomaticBackupTest, MissingDestinationSuspendsWithoutCreatingFallback)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    const auto absent = temporary.filePath("absent/mount/backups");
    PreparedBackupDestination prepared;
    EXPECT_FALSE(prepareDestination(initialPreferences(absent),
        mutationBatchGenerations[0], prepared));
    ASSERT_FALSE(error.isEmpty());
    ASSERT_TRUE(coordinator->failMutationBackupPreparation(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0], error));
    EXPECT_FALSE(QFileInfo::exists(absent));
    EXPECT_FALSE(coordinator->isActive());
    ASSERT_EQ(mutationBatchResults.size(), 1);
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    mutate();
    coordinator->requestPendingMutationsForLock(source);
    QCoreApplication::processEvents();
    EXPECT_EQ(mutationBatchRequests, 1);
    EXPECT_TRUE(QDir(destination).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, UnsupportedFilesystemIsRejectedBeforeLaunchingWorker)
{
    control(QString::fromLatin1(AUTO_REAL_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    unsupported = true;
    const bool accepted = prepareDestination(initialPreferences(),
        mutationBatchGenerations[0], prepared);
    unsupported = false;
    EXPECT_FALSE(accepted);
    ASSERT_TRUE(error.contains(QStringLiteral("non prise en charge"))) << error.toStdString();
    ASSERT_TRUE(coordinator->failMutationBackupPreparation(
        mutationBatchRequestIds[0], source, mutationBatchGenerations[0], error));
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(coordinator->isActive());
    EXPECT_TRUE(QDir(destination).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty());
}

TEST_F(GenerationalAutomaticBackupTest, WorkerRechecksTheActualDestinationIdentity)
{
    VaultOperationGuard reservation;
    std::string failure;
    ASSERT_TRUE(reservation.trySnapshotAccess(source.toStdString(), failure)) << failure;
    SnapshotDirectoryIdentity identity;
    ASSERT_TRUE(VaultSnapshotService::inspectDestinationDirectory(destination.toStdString(), identity, failure));
    ++identity.inode;
    BackupJob job;
    bool done = false;
    BackupResult result;
    QObject::connect(&job, &BackupJob::finished, &job,
        [&](BackupResult value) { result = value; done = true; });
    const QString output = destination + QStringLiteral("/wrong.pwdb");
    ASSERT_TRUE(job.startSnapshotReserved(source, output, std::move(reservation), {}, identity));
    ASSERT_TRUE(until([&] { return done; }));
    EXPECT_EQ(result.outcome, BackupOutcome::FailedBeforePublication);
    EXPECT_FALSE(QFileInfo::exists(output));
}

TEST_F(GenerationalAutomaticBackupTest, UnknownLiveChildKeepsReservationAfterCoordinatorDestruction)
{
    fake("ignore", 20);
    suppressStop = true;
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    const QString output = prepared.destinationPath();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(mutationBatchRequestIds[0],
        source, mutationBatchGenerations[0], std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(output + ".ready"); }, 1000));
    coordinator->cancel();
    ASSERT_TRUE(until([&] {
        const auto state = coordinator->generationalOperationState(source);
        return state.resultObserved && state.workerOutcome == BackupOutcome::Unknown;
    }, 5000));
    ASSERT_TRUE(coordinator->isActive());
    VaultOperationGuard exclusive;
    std::string failure;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), failure));
    coordinator.reset();
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(), failure));
    suppressStop = false;
    ASSERT_TRUE(stuck);
    realAutoKill(stuck);
    ASSERT_TRUE(until([&] { return exclusive.tryReserve(source.toStdString(), failure); }));
}

TEST_F(GenerationalAutomaticBackupTest, DestinationDisappearingDuringRealCopyDoesNotRedirectPublication)
{
    const auto copy = temporary.filePath("during.pwdb");
    ASSERT_TRUE(QFile::copy(source, copy));
    source = copy;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(source, original, error)) << error.toStdString();
    control(QString::fromLatin1(AUTO_PROBE_WORKER), 20);
    mutate();
    ASSERT_TRUE(until([&] { return mutationBatchRequests == 1; }, 1000));
    PreparedBackupDestination prepared;
    ASSERT_TRUE(prepareDestination(initialPreferences(), mutationBatchGenerations[0], prepared))
        << error.toStdString();
    const QString output = prepared.destinationPath();
    ASSERT_TRUE(coordinator->startPreparedMutationBackupSnapshot(mutationBatchRequestIds[0],
        source, mutationBatchGenerations[0], std::move(prepared), error)) << error.toStdString();
    ASSERT_TRUE(until([&] { return QFileInfo::exists(source + ".checkpoint"); }));
    const QString moved = destination + QStringLiteral("-removed");
    ASSERT_TRUE(QDir().rename(destination, moved));
    touch(source + ".resume");
    ASSERT_TRUE(until([&] { return mutationBatchResults.size() == 1; }));
    EXPECT_EQ(mutationBatchResults[0].outcome, MutationBackupOutcome::Failed);
    EXPECT_EQ(mutationBatchResults[0].workerOutcome, BackupOutcome::FailedBeforePublication);
    EXPECT_TRUE(coordinator->generationalBackupSuspension(source).suspended);
    EXPECT_FALSE(QFileInfo::exists(destination));
    EXPECT_FALSE(QFileInfo::exists(output));
    EXPECT_FALSE(QFileInfo::exists(moved + output.mid(destination.size())));
}
}
int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir isolated;
    if (!isolated.isValid()) return 2;
    for (auto format : {QSettings::NativeFormat, QSettings::IniFormat}) {
        QSettings::setPath(format, QSettings::UserScope, isolated.path());
        QSettings::setPath(format, QSettings::SystemScope, isolated.path());
    }
    ::testing::InitGoogleTest(&argc, argv); return RUN_ALL_TESTS();
}
