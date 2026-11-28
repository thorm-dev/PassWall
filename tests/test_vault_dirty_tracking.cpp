#include "services/credential_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "storage/vault_operation_guard.hpp"
#include "storage/vault_storage.hpp"

#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QScopeGuard>
#include <QSettings>
#include <QStringList>
#include <QTemporaryDir>
#include <QUuid>
#include <sodium.h>
#include <sqlite3.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwall::services;
using passwall::storage::VaultOperationGuard;
using passwall::storage::VaultStorage;
using passwall::models::Credential;
namespace {
enum class CommitFault { None, Rollback, PersistedButError, Throw };
struct InjectedException {};
struct Probe {
    QString config;
    QByteArray nativeConfig;
    int opens = 0;
    int syncs = 0;
    int statusCalls = 0;
    CommitFault commit = CommitFault::None;
    std::function<void()> beforeOpen;
    std::function<void()> beforeBegin;
};
thread_local Probe* active = nullptr;
struct ProbeScope {
    explicit ProbeScope(Probe& probe) : previous(active) { active = &probe; }
    ~ProbeScope() { active = previous; }
    Probe* previous;
};
QByteArray bytes(const QString& path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    return file.readAll();
}
void writeBytes(const QString& path, const QByteArray& contents)
{
    QFile file(path);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(file.write(contents), contents.size());
}
Credential fictitious()
{
    Credential value;
    value.title = "Fictitious title";
    value.url = "https://example.invalid";
    value.username = "fictitious-user";
    value.password = "fictitious-password-only";
    value.notes = "fictitious-note-only";
    return value;
}
}

extern "C" int __real_sqlite3_open_v2(const char*, sqlite3**, int, const char*);
extern "C" int __wrap_sqlite3_open_v2(const char* path, sqlite3** db, int flags, const char* vfs)
{
    if (active) {
        ++active->opens;
        if (active->beforeOpen) active->beforeOpen();
    }
    return __real_sqlite3_open_v2(path, db, flags, vfs);
}
extern "C" int __real_sqlite3_exec(sqlite3*, const char*,
    int (*)(void*, int, char**, char**), void*, char**);
extern "C" int __wrap_sqlite3_exec(sqlite3* db, const char* sql,
    int (*callback)(void*, int, char**, char**), void* context, char** error)
{
    if (active && std::strcmp(sql, "BEGIN IMMEDIATE;") == 0 && active->beforeBegin)
        active->beforeBegin();
    if (active && std::strcmp(sql, "COMMIT;") == 0) {
        if (active->commit == CommitFault::Throw) throw InjectedException{};
        if (active->commit == CommitFault::Rollback) return SQLITE_IOERR;
        if (active->commit == CommitFault::PersistedButError) {
            const int result = __real_sqlite3_exec(db, sql, callback, context, error);
            return result == SQLITE_OK ? SQLITE_IOERR : result;
        }
    }
    return __real_sqlite3_exec(db, sql, callback, context, error);
}
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd)
{
    if (active) {
        char link[64], target[4096];
        const int count = std::snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
        const auto length = count > 0 ? ::readlink(link, target, sizeof(target)) : -1;
        if (length == active->nativeConfig.size()
            && std::memcmp(target, active->nativeConfig.constData(), length) == 0) {
            ++active->syncs;
        }
    }
    return __real_fsync(fd);
}
extern "C" QSettings::Status realStatus(const QSettings*) asm("__real__ZNK9QSettings6statusEv");
extern "C" QSettings::Status wrappedStatus(const QSettings*) asm("__wrap__ZNK9QSettings6statusEv");
extern "C" QSettings::Status wrappedStatus(const QSettings* settings)
{
    if (active && settings->fileName() == active->config)
        ++active->statusCalls;
    return realStatus(settings);
}

namespace {
class VaultDirtyTrackingTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    QString path, config, error;
    VaultFileIdentity identity;
    passwall::core::SecureBuffer key{0};
    Credential original;
    Probe probe;

    void SetUp() override
    {
        ASSERT_TRUE(directory.isValid());
        ASSERT_GE(sodium_init(), 0);
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat}) {
            QSettings::setPath(format, QSettings::UserScope, directory.filePath("settings"));
            QSettings::setPath(format, QSettings::SystemScope, directory.filePath("settings"));
        }
        config = VaultPreferencesStore().fileName();
        ASSERT_TRUE(config.startsWith(directory.path() + '/'));
        path = directory.filePath("main.db");
        makeVault(path);
        issueFictitiousKey();
        original = fictitious();
        std::string failure;
        // Synthetic schema/key fixture: capture identity before the first CRUD,
        // just as the real lifecycle returns it to an authenticated session.
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, identity, error)) << error.toStdString();
        ASSERT_TRUE(CredentialService::add(path.toStdString(), key, original, failure,
            BackupTriggerMode::Generational, &identity)) << failure;
        // Old data is an opaque adversarial fixture, not an authorization.
        QSettings settings(config, QSettings::IniFormat);
        const QJsonObject file{{"path", identity.path},
            {"vaultId", QString::fromLatin1(identity.vaultId.toHex())},
            {"device", QString::number(identity.device)}, {"inode", QString::number(identity.inode)},
            {"birthTime", identity.birthTime}};
        const QJsonObject record{{"localId", QStringLiteral("fictitious-retired-id")},
            {"file", file}, {"backupRequired", false},
            {"backup", QJsonObject{{"automatic", true}, {"directory", directory.filePath("unused")},
                {"retainedVersions", 7}}}};
        settings.setValue("vaultRegistry/data", QJsonDocument(QJsonObject{{"version", 1},
            {"vaults", QJsonArray{record}}}).toJson(QJsonDocument::Compact));
        settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
        probe.config = config;
        probe.nativeConfig = QFile::encodeName(config);
    }
    // This fixture deliberately uses synthetic metadata and a public test key,
    // not a real wrapped DEK. Reissue it only to model a fresh test session;
    // the real password-based unlock path is tested in the lifecycle suite.
    void issueFictitiousKey()
    {
        key = passwall::core::SecureBuffer(passwall::core::KeySize);
        std::fill_n(key.data(), key.size(), 0x42);
    }
    void expectInvalidatedSession()
    {
        ASSERT_TRUE(key.empty());
        Probe rejected;
        std::vector<passwall::models::CredentialSummary> values;
        std::string failure;
        {
            ProbeScope scope(rejected);
            EXPECT_FALSE(CredentialService::listSummaries(path.toStdString(), key, values, failure));
            EXPECT_FALSE(mutate(0));
        }
        EXPECT_TRUE(values.empty());
        EXPECT_EQ(rejected.opens, 0);
    }
    void makeVault(const QString& target)
    {
        std::string failure;
        ASSERT_TRUE(VaultStorage::createSchema(target.toStdString(), failure));
        VaultKeyMetadata metadata;
        metadata.vaultId.fill(0x33); // Same cryptographic ID across these fictitious copies.
        ASSERT_TRUE(VaultStorage::writeMetadata(target.toStdString(), metadata, failure));
    }
    bool mutate(int operation, const QString& target = {},
        const VaultFileIdentity* expected = nullptr, bool withoutIdentity = false)
    {
        const auto file = (target.isEmpty() ? path : target).toStdString();
        const auto* session = withoutIdentity ? nullptr : (expected ? expected : &identity);
        std::string failure;
        auto value = fictitious();
        value.id = original.id;
        value.version = original.version;
        const bool ok = operation == 0
            ? CredentialService::add(file, key, value, failure, BackupTriggerMode::Generational, session)
            : operation == 1
                ? CredentialService::update(file, key, value, failure, BackupTriggerMode::Generational, session)
                : CredentialService::remove(file, key, original.id, failure, BackupTriggerMode::Generational, session);
        error = QString::fromStdString(failure);
        return ok;
    }
    int entryCount()
    {
        std::vector<passwall::models::CredentialSummary> values;
        std::string failure;
        EXPECT_TRUE(CredentialService::listSummaries(path.toStdString(), key, values, failure));
        return int(values.size());
    }
    void rawRegistry(const std::function<void(QJsonObject&)>& change)
    {
        QSettings settings(config, QSettings::IniFormat);
        auto root = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
        change(root);
        settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact));
        settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
    }
};

TEST_F(VaultDirtyTrackingTest, GenerationalSessionIdentityAllowsAllCrudWithoutRegistryWrites)
{
    const auto expected = identity;
    const auto before = bytes(config);
    for (int operation : {0, 1, 2})
        ASSERT_TRUE(mutate(operation, {}, &expected))
            << error.toStdString();
    EXPECT_EQ(entryCount(), 1);
    EXPECT_EQ(bytes(config), before);
}

TEST_F(VaultDirtyTrackingTest, GenerationalSessionAllowsAllCrudAfterMovingRegisteredVault)
{
    const auto moved = directory.filePath("moved-authenticated.db");
    ASSERT_TRUE(QFile::rename(path, moved));
    VaultFileIdentity expected;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(moved, expected, error)) << error.toStdString();
    EXPECT_EQ(expected.device, identity.device);
    EXPECT_EQ(expected.inode, identity.inode);
    EXPECT_EQ(expected.vaultId, identity.vaultId);
    const auto configuration = bytes(config);
    const auto before = bytes(moved);
    // The previous session and callers without a session identity stay fenced.
    { ProbeScope scope(probe);
      EXPECT_FALSE(mutate(0, moved, &identity));
      EXPECT_FALSE(mutate(0, moved, nullptr, true)); }
    EXPECT_EQ(probe.opens, 0);
    EXPECT_EQ(bytes(moved), before);
    for (int operation : {0, 1, 2})
        ASSERT_TRUE(mutate(operation, moved, &expected))
            << error.toStdString();
    path = moved;
    EXPECT_EQ(entryCount(), 1);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalNewSessionAllowsCopyAtOrdinarilyRegisteredPath)
{
    const auto retained = directory.filePath("retained-authenticated.db");
    ASSERT_TRUE(QFile::rename(path, retained));
    ASSERT_TRUE(QFile::copy(retained, path));
    VaultFileIdentity expected;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, expected, error)) << error.toStdString();
    ASSERT_NE(expected.inode, identity.inode);
    EXPECT_EQ(expected.vaultId, identity.vaultId);
    const auto configuration = bytes(config), originalBefore = bytes(retained);
    { ProbeScope scope(probe);
      EXPECT_FALSE(mutate(0, {}, &identity));
      EXPECT_FALSE(mutate(0, {}, nullptr, true)); }
    EXPECT_EQ(probe.opens, 0);
    ASSERT_TRUE(mutate(0, {}, &expected)) << error.toStdString();
    EXPECT_EQ(entryCount(), 2);
    EXPECT_EQ(bytes(retained), originalBefore);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalSessionRejectsSameLineagePhysicalSubstitutionWithoutRegistry)
{
    const auto expected = identity;
    const auto moved = directory.filePath("original-retained.db");
    ASSERT_TRUE(QFile::rename(path, moved));
    ASSERT_TRUE(QFile::copy(moved, path)); // Same family and key, different physical file.
    ASSERT_TRUE(QFile::remove(config)); // Fixture only: no historical recovery evidence.
    const auto before = bytes(path), originalBefore = bytes(moved);
    for (int operation : {0, 1, 2}) {
        ProbeScope scope(probe);
        EXPECT_FALSE(mutate(operation, {}, &expected));
        EXPECT_TRUE(error.contains("session authentifiée")) << error.toStdString();
    }
    EXPECT_EQ(probe.opens, 0);
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(moved), originalBefore);
    EXPECT_FALSE(QFileInfo::exists(config));
}

TEST_F(VaultDirtyTrackingTest, GenerationalSessionRejectsDifferentLineageBeforeTransaction)
{
    auto expected = identity;
    expected.vaultId = QByteArray(16, 'x');
    const auto before = bytes(path), configuration = bytes(config);
    int transactions = 0;
    probe.beforeBegin = [&] { ++transactions; };
    for (int operation : {0, 1, 2}) {
        ProbeScope scope(probe);
        EXPECT_FALSE(mutate(operation, {}, &expected));
        EXPECT_TRUE(error.contains("Lignée de la session authentifiée")) << error.toStdString();
    }
    EXPECT_EQ(transactions, 0);
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalAdmissionIgnoresMalformedOrdinaryBackupFields)
{
    rawRegistry([](auto& root) {
        auto array = root["vaults"].toArray();
        auto item = array[0].toObject();
        item["backup"] = QJsonObject{{"automatic", "invalid"},
            {"directory", 7}, {"retainedVersions", "invalid"}};
        item["backupRequired"] = "invalid";
        item["automaticState"] = QJsonObject{{"suspended", "invalid"}};
        array[0] = item;
        root["vaults"] = array;
    });
    const QByteArray configuration = bytes(config);
    ASSERT_TRUE(mutate(0, {})) << error.toStdString();
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalAdmissionAllowsAbsentOrdinaryBackupFields)
{
    rawRegistry([](auto& root) {
        auto array = root["vaults"].toArray();
        auto item = array[0].toObject();
        item.remove("backup");
        item.remove("backupRequired");
        item.remove("automaticState");
        item.remove("automaticVersions");
        item.remove("rotation");
        array[0] = item;
        root["vaults"] = array;
    });
    const QByteArray configuration = bytes(config);
    ASSERT_TRUE(mutate(0, {})) << error.toStdString();
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalAdmissionAllowsAbsentConfigurationWithoutCreatingIt)
{
    ASSERT_TRUE(QFile::remove(config));
    ASSERT_FALSE(QFileInfo::exists(config));
    ASSERT_TRUE(mutate(0, {})) << error.toStdString();
    EXPECT_FALSE(QFileInfo::exists(config));
}

TEST_F(VaultDirtyTrackingTest, AdmittedMetadataRequiresTheExactLiveBusinessCapability)
{
    VaultKeyMetadata metadata;
    std::string failure;
    VaultOperationGuard missing;
    EXPECT_FALSE(VaultStorage::readMetadataAdmitted(
        path.toStdString(), missing, metadata, failure));
    EXPECT_FALSE(failure.empty());

    const auto other = directory.filePath("other-admission.db");
    makeVault(other);
    VaultOperationGuard wrong;
    ASSERT_TRUE(wrong.tryAccess(other.toStdString(), failure)) << failure;
    failure.clear();
    EXPECT_FALSE(VaultStorage::readMetadataAdmitted(
        path.toStdString(), wrong, metadata, failure));
    EXPECT_FALSE(failure.empty());
}

TEST_F(VaultDirtyTrackingTest, GenerationalAdmissionIgnoresAbandonedEvidenceWithAuthenticatedIdentity)
{
    rawRegistry([&](QJsonObject& root) {
        auto vaults = root["vaults"].toArray();
        bool found = false;
        for (qsizetype i = 0; i < vaults.size(); ++i) {
            auto item = vaults[i].toObject();
            if (item["localId"].toString() != QStringLiteral("fictitious-retired-id")) continue;

            const QJsonObject identity = item["file"].toObject();
            ASSERT_FALSE(identity.isEmpty());

            item["replacement"] = QJsonObject{
                {"version", 1},
                {"operation", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"previous", identity},
                {"previousDigest", QString::fromLatin1(QByteArray(32, 'p').toHex())},
                {"phase", "prepared"},
                {"artifacts", QJsonArray{}}
            };
            vaults[i] = item;
            found = true;
            break;
        }
        ASSERT_TRUE(found);
        root["vaults"] = vaults;
    });

    const auto configuration = bytes(config);
    ASSERT_TRUE(mutate(0, {}, &identity)) << error.toStdString();
    EXPECT_EQ(bytes(config), configuration);
    const auto moved = directory.filePath("formerly-fenced-moved.db");
    ASSERT_TRUE(QFile::rename(path, moved));
    auto expected = identity;
    const auto movedBefore = bytes(moved);
    EXPECT_FALSE(mutate(0, moved, &expected));
    EXPECT_EQ(bytes(moved), movedBefore);
    expected.path = moved;
    ASSERT_TRUE(mutate(0, moved, &expected)) << error.toStdString();
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalAdmissionIgnoresMalformedAbandonedEvidence)
{
    rawRegistry([](auto& root) {
        auto array = root["vaults"].toArray();
        auto item = array[0].toObject();
        item["replacement"] = QJsonObject{{"version", 1}, {"phase", "prepared"}};
        array[0] = item;
        root["vaults"] = array;
    });
    const auto configuration = bytes(config);
    ASSERT_TRUE(mutate(0, {}, &identity)) << error.toStdString();
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, GenerationalNotificationRemainsAfterConfirmedCommitOnly)
{
    int notifications = 0;
    const auto connection = QObject::connect(&CredentialService::events(),
        &CredentialEvents::committed, [&](const QString&, CredentialMutation, quint64) {
            ++notifications;
        });
    const auto disconnect = qScopeGuard([&] { QObject::disconnect(connection); });
    probe.commit = CommitFault::Rollback;
    { ProbeScope scope(probe);
      EXPECT_FALSE(mutate(0)); }
    EXPECT_GT(probe.opens, 0);
    EXPECT_EQ(notifications, 0);
    probe.commit = CommitFault::None;
    ASSERT_TRUE(mutate(0, {})) << error.toStdString();
    EXPECT_EQ(notifications, 1);
}

class DirtyCrudTest : public VaultDirtyTrackingTest, public ::testing::WithParamInterface<int> {};
TEST_P(DirtyCrudTest, HoldsBusinessAccessBeforeFirstSqliteOpenWithoutRegistryWrites)
{
    const auto configuration = bytes(config);
    bool observed = false;
    probe.beforeOpen = [&] {
        observed = true;
        VaultOperationGuard reservation; std::string failure;
        EXPECT_FALSE(reservation.tryReserve(path.toStdString(), failure));
    };
    { ProbeScope scope(probe); ASSERT_TRUE(mutate(GetParam())) << error.toStdString(); }
    EXPECT_TRUE(observed);
    EXPECT_EQ(probe.syncs, 0);
    EXPECT_EQ(probe.statusCalls, 0);
    EXPECT_EQ(bytes(config), configuration);
}
INSTANTIATE_TEST_SUITE_P(DirectServices, DirtyCrudTest, ::testing::Values(0, 1, 2));

TEST_F(VaultDirtyTrackingTest, RepeatedCrudDoesNotRewriteRetiredConfiguration)
{
    ASSERT_TRUE(mutate(0));
    const auto before = bytes(config);
    struct stat first {}, last {};
    ASSERT_EQ(::stat(QFile::encodeName(config).constData(), &first), 0);
    for (int operation : {0, 1, 2, 0}) {
        ProbeScope scope(probe);
        ASSERT_TRUE(mutate(operation));
    }
    ASSERT_EQ(::stat(QFile::encodeName(config).constData(), &last), 0);
    EXPECT_EQ(first.st_ino, last.st_ino);
    EXPECT_EQ(first.st_mtim.tv_sec, last.st_mtim.tv_sec);
    EXPECT_EQ(first.st_mtim.tv_nsec, last.st_mtim.tv_nsec);
    EXPECT_EQ(bytes(config), before);
    EXPECT_EQ(probe.syncs, 0);
    EXPECT_EQ(probe.statusCalls, 0);
}

TEST_F(VaultDirtyTrackingTest, DifferentPhysicalSessionsKeepIndependentCommits)
{
    const auto other = directory.filePath("other.db");
    makeVault(other);
    VaultFileIdentity second;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(other, second, error));
    const auto before = bytes(other), configuration = bytes(config);
    QStringList commits;
    const auto connection = QObject::connect(&CredentialService::events(), &CredentialEvents::committed,
        [&](const QString& file, CredentialMutation, quint64) { commits.push_back(file); });
    const auto disconnect = qScopeGuard([&] { QObject::disconnect(connection); });
    ASSERT_TRUE(mutate(0));
    EXPECT_EQ(bytes(other), before);
    EXPECT_FALSE(mutate(0, other));
    ASSERT_TRUE(mutate(0, other, &second));
    EXPECT_EQ(commits, (QStringList{path, other}));
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, BusyRetiredRegistryDoesNotBlockAuthenticatedCrud)
{
    const auto configuration = bytes(config);
    QLockFile lock(config + ".registry-lock");
    ASSERT_TRUE(lock.tryLock(0));
    { ProbeScope scope(probe);
      for (int operation = 0; operation < 3; ++operation) ASSERT_TRUE(mutate(operation)) << error.toStdString(); }
    EXPECT_GT(probe.opens, 0);
    EXPECT_EQ(probe.syncs, 0);
    EXPECT_EQ(probe.statusCalls, 0);
    EXPECT_EQ(bytes(config), configuration);
    EXPECT_TRUE(lock.isLocked());
}

TEST_F(VaultDirtyTrackingTest, CorruptIniDoesNotBlockCrudOrGetRewritten)
{
    const QByteArray corrupt("[broken\nvalue=unparseable\n");
    writeBytes(config, corrupt);
    { ProbeScope scope(probe); ASSERT_TRUE(mutate(0)) << error.toStdString(); }
    EXPECT_EQ(probe.statusCalls, 0);
    EXPECT_EQ(bytes(config), corrupt);
}

TEST_F(VaultDirtyTrackingTest, MalformedRetiredIntentDoesNotBlockCrudOrGetRewritten)
{
    rawRegistry([](auto& root) {
        auto array = root["vaults"].toArray();
        auto item = array[0].toObject();
        item["backupRequired"] = "not-a-boolean";
        array[0] = item; root["vaults"] = array;
    });
    const auto configuration = bytes(config);
    { ProbeScope scope(probe); ASSERT_TRUE(mutate(0)) << error.toStdString(); }
    EXPECT_EQ(probe.statusCalls, 0);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, CopyRequiresItsOwnPhysicalSession)
{
    const auto copy = directory.filePath("copy.db");
    ASSERT_TRUE(QFile::copy(path, copy));
    const auto saved = bytes(config), before = bytes(copy), mainBefore = bytes(path);
    { ProbeScope scope(probe); EXPECT_FALSE(mutate(0, copy)); }
    EXPECT_EQ(probe.opens, 0);
    EXPECT_EQ(bytes(copy), before);
    VaultFileIdentity duplicate;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(copy, duplicate, error));
    EXPECT_NE(duplicate.inode, identity.inode);
    EXPECT_EQ(duplicate.vaultId, identity.vaultId);
    ASSERT_TRUE(mutate(0, copy, &duplicate)) << error.toStdString();
    EXPECT_EQ(bytes(path), mainBefore);
    EXPECT_EQ(bytes(config), saved);
}

TEST_F(VaultDirtyTrackingTest, UnexpectedReplacementCannotInheritAuthorizationOrStartSqlite)
{
    const auto replacement = directory.filePath("replacement.db"); makeVault(replacement);
    ASSERT_TRUE(QFile::rename(path, directory.filePath("old.db")));
    ASSERT_TRUE(QFile::rename(replacement, path));
    const auto before = bytes(path), configuration = bytes(config);
    { ProbeScope scope(probe); EXPECT_FALSE(mutate(0)); }
    EXPECT_EQ(probe.opens, 0);
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, MovedFileRequiresFreshPhysicalSession)
{
    const auto moved = directory.filePath("moved.db");
    ASSERT_TRUE(QFile::rename(path, moved));
    const auto before = bytes(moved);
    { ProbeScope scope(probe); EXPECT_FALSE(mutate(0, moved, &identity)); }
    EXPECT_EQ(probe.opens, 0);
    EXPECT_EQ(bytes(moved), before);
}

TEST_F(VaultDirtyTrackingTest, ConfirmedRollbackPreservesConfigurationAndAllowsNextOperation)
{
    const auto configuration = bytes(config);
    const auto before = bytes(path);
    probe.commit = CommitFault::Rollback;
    { ProbeScope scope(probe); EXPECT_FALSE(mutate(0)); }
    EXPECT_TRUE(error.contains("ROLLBACK explicite confirmé"));
    EXPECT_EQ(bytes(path), before);
    EXPECT_TRUE(mutate(0));
    EXPECT_EQ(entryCount(), 2);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, CommitActuallyPersistedButReportedAsErrorLeavesUnpublishedId)
{
    int notifications = 0;
    const auto connection = QObject::connect(&CredentialService::events(), &CredentialEvents::committed,
        [&](const QString&, CredentialMutation, quint64) { ++notifications; });
    const auto disconnect = qScopeGuard([&] { QObject::disconnect(connection); });
    const auto configuration = bytes(config);
    auto value = fictitious(); const auto id = value.id; const auto version = value.version;
    std::string failure;
    CredentialFailure safety = CredentialFailure::None;
    probe.commit = CommitFault::PersistedButError;
    {
        ProbeScope scope(probe);
        EXPECT_FALSE(CredentialService::add(path.toStdString(), key, value, failure,
            BackupTriggerMode::Generational, &identity, &safety));
    }
    EXPECT_TRUE(value.id == id);
    EXPECT_EQ(value.version, version);
    EXPECT_NE(failure.find("résultat persistant non confirmé"), std::string::npos);
    EXPECT_EQ(safety, CredentialFailure::WriteUncertain);
    ASSERT_NO_FATAL_FAILURE(expectInvalidatedSession());
    EXPECT_EQ(bytes(config), configuration);
    EXPECT_EQ(notifications, 0);
    issueFictitiousKey();
    ASSERT_TRUE(CredentialService::authenticateAll(path.toStdString(), key, failure)) << failure;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, identity, error)) << error.toStdString();
    EXPECT_EQ(entryCount(), 2); // The injected COMMIT really persisted.
    EXPECT_EQ(bytes(config), configuration);
    EXPECT_EQ(notifications, 0);
}

TEST_F(VaultDirtyTrackingTest, ExceptionBeforeSqliteOpenPreservesFiles)
{
    const auto configuration = bytes(config);
    const auto before = bytes(path);
    probe.beforeOpen = [] { throw InjectedException{}; };
    {
        ProbeScope scope(probe);
        EXPECT_THROW(mutate(0), InjectedException);
    }
    EXPECT_EQ(bytes(path), before);
    EXPECT_TRUE(mutate(0));
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, ExceptionWithTransactionActiveRaiiRollsBack)
{
    const auto configuration = bytes(config);
    const auto before = bytes(path);
    int notifications = 0;
    const auto connection = QObject::connect(&CredentialService::events(), &CredentialEvents::committed,
        [&](const QString&, CredentialMutation, quint64) { ++notifications; });
    const auto disconnect = qScopeGuard([&] { QObject::disconnect(connection); });
    auto value = fictitious();
    std::string failure;
    CredentialFailure safety = CredentialFailure::None;
    probe.commit = CommitFault::Throw;
    {
        ProbeScope scope(probe);
        EXPECT_THROW(static_cast<void>(CredentialService::add(path.toStdString(), key, value, failure,
            BackupTriggerMode::Generational, &identity, &safety)), InjectedException);
    }
    EXPECT_EQ(safety, CredentialFailure::WriteUncertain);
    ASSERT_NO_FATAL_FAILURE(expectInvalidatedSession());
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(config), configuration);
    EXPECT_EQ(notifications, 0);
    issueFictitiousKey();
    ASSERT_TRUE(CredentialService::authenticateAll(path.toStdString(), key, failure)) << failure;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, identity, error)) << error.toStdString();
    EXPECT_EQ(entryCount(), 1);
    ASSERT_TRUE(mutate(0)) << error.toStdString();
    EXPECT_EQ(entryCount(), 2);
    EXPECT_EQ(notifications, 1);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, ChildExitBeforeFirstSqliteOpenPreservesVaultAndConfiguration)
{
    const auto before = bytes(path), configuration = bytes(config);
    const pid_t child = ::fork(); ASSERT_GE(child, 0);
    if (child == 0) {
        probe.beforeOpen = [] { ::_exit(41); };
        ProbeScope scope(probe);
        (void)mutate(0);
        ::_exit(43);
    }
    int status = 0; ASSERT_EQ(::waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status)); EXPECT_EQ(WEXITSTATUS(status), 41);
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(config), configuration);
    ASSERT_TRUE(mutate(0)) << error.toStdString();
}

TEST_F(VaultDirtyTrackingTest, ChildExitAfterCommitRetainsWriteWithoutPersistentIntent)
{
    const auto configuration = bytes(config);
    const pid_t child = ::fork(); ASSERT_GE(child, 0);
    if (child == 0) ::_exit(mutate(0) ? 0 : 44);
    int status = 0; ASSERT_EQ(::waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status)); EXPECT_EQ(WEXITSTATUS(status), 0);
    EXPECT_EQ(entryCount(), 2);
    EXPECT_EQ(bytes(config), configuration);
}

TEST_F(VaultDirtyTrackingTest, ExclusiveReservationRefusesCrudBeforeSqlite)
{
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(path.toStdString(), failure));
    const auto before = bytes(path), configuration = bytes(config);
    {
        ProbeScope scope(probe);
        for (int operation = 0; operation < 3; ++operation) EXPECT_FALSE(mutate(operation));
    }
    EXPECT_EQ(probe.opens, 0); EXPECT_EQ(probe.syncs, 0);
    EXPECT_EQ(bytes(path), before); EXPECT_EQ(bytes(config), configuration);
    reservation.reset();
    EXPECT_TRUE(mutate(0));
}

TEST_F(VaultDirtyTrackingTest, BusinessGuardSpansSqliteButRegistryLockDoesNot)
{
    bool observed = false;
    probe.beforeBegin = [&] {
        observed = true;
        VaultOperationGuard reservation; std::string failure;
        EXPECT_FALSE(reservation.tryReserve(path.toStdString(), failure));
        QLockFile registry(config + ".registry-lock");
        EXPECT_TRUE(registry.tryLock(0));
    };
    { ProbeScope scope(probe); EXPECT_TRUE(mutate(0)); }
    EXPECT_TRUE(observed);
}

TEST_F(VaultDirtyTrackingTest, CrudDoesNotFollowOrModifyConfigurationSymlink)
{
    const auto saved = directory.filePath("saved-config.ini");
    ASSERT_TRUE(QFile::rename(config, saved));
    ASSERT_TRUE(QFile::link(saved, config));
    const auto configuration = bytes(saved);
    { ProbeScope scope(probe); ASSERT_TRUE(mutate(0)) << error.toStdString(); }
    EXPECT_EQ(probe.statusCalls, 0);
    EXPECT_EQ(bytes(saved), configuration);
    EXPECT_TRUE(QFileInfo(config).isSymLink());
}

TEST_F(VaultDirtyTrackingTest, MissingSessionDoesNotModifyTheCallersCredential)
{
    const auto before = bytes(path), configuration = bytes(config);
    auto value = fictitious();
    const auto originalValue = fictitious();
    std::string failure;
    { ProbeScope scope(probe);
      EXPECT_FALSE(CredentialService::add(path.toStdString(), key, value, failure,
        BackupTriggerMode::Generational, nullptr)); }
    EXPECT_TRUE(value.id == originalValue.id && value.version == originalValue.version
        && value.title == originalValue.title && value.url == originalValue.url
        && value.username == originalValue.username && value.password == originalValue.password
        && value.notes == originalValue.notes);
    EXPECT_EQ(bytes(path), before);
    EXPECT_EQ(bytes(config), configuration);
    EXPECT_EQ(probe.opens, 0);
}

TEST_F(VaultDirtyTrackingTest, CrudNeverStoresEntrySecretsInConfiguration)
{
    { QSettings settings("PassWall", "PassWall");
      settings.setValue("security/autoLockMinutes", 15);
      settings.setValue("unrelated/future", "keep-me"); settings.sync(); }
    const auto before = bytes(config);
    ASSERT_TRUE(mutate(0));
    ASSERT_TRUE(mutate(1));
    QSettings settings(config, QSettings::IniFormat);
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 15);
    EXPECT_EQ(settings.value("unrelated/future").toString(), "keep-me");
    const auto file = bytes(config);
    EXPECT_EQ(file, before);
    EXPECT_FALSE(file.contains(QByteArray(original.password.data(), static_cast<qsizetype>(original.password.size()))));
    EXPECT_FALSE(file.contains(QByteArray(original.notes.data(), static_cast<qsizetype>(original.notes.size()))));
    EXPECT_FALSE(file.contains(QByteArray(original.username.data(), static_cast<qsizetype>(original.username.size()))));
    EXPECT_FALSE(file.contains(QByteArray(original.title.data(), static_cast<qsizetype>(original.title.size()))));
}
}

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    QTemporaryDir isolated;
    if (!isolated.isValid()) return 2;
    for (auto format : {QSettings::NativeFormat, QSettings::IniFormat}) {
        QSettings::setPath(format, QSettings::UserScope, isolated.path());
        QSettings::setPath(format, QSettings::SystemScope, isolated.path());
    }
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
