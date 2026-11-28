#include "services/vault_preferences_store.hpp"
#include "services/ui_preferences_store.hpp"
#include "services/vault_key_service.hpp"
#include "storage/vault_storage.hpp"
#include "storage/vault_operation_guard.hpp"

#include <gtest/gtest.h>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QSettings>
#include <QTemporaryDir>
#ifdef Q_OS_UNIX
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace passwall::services;
namespace {
#ifdef Q_OS_LINUX
thread_local int statusUntilFailure = 0;
#endif
QByteArray contents(const QString& path)
{
    QFile file(path);
    EXPECT_TRUE(file.open(QIODevice::ReadOnly));
    return file.readAll();
}
class VaultPreferencesStoreTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    QString config, first, error;
    void SetUp() override
    {
        ASSERT_TRUE(directory.isValid());
        for (auto format : {QSettings::IniFormat, QSettings::NativeFormat})
            for (auto scope : {QSettings::UserScope, QSettings::SystemScope})
                QSettings::setPath(format, scope, directory.filePath("settings"));
        config = VaultPreferencesStore().fileName();
        first = directory.filePath("first.db");
        std::string failure;
        ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(first.toStdString(), failure)) << failure;
        VaultKeyMetadata metadata;
        metadata.vaultId.fill(0x42);
        ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(first.toStdString(), metadata, failure)) << failure;
    }
    void TearDown() override
    {
#ifdef Q_OS_LINUX
        statusUntilFailure = 0;
#endif
    }
    void writeRaw(const QString& path, const QByteArray& data)
    {
        ASSERT_TRUE(QDir().mkpath(QFileInfo(path).absolutePath()));
        QFile file(path);
        ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        ASSERT_EQ(file.write(data), data.size());
        file.close();
    }
    void seedSettings()
    {
        QSettings settings(config, QSettings::IniFormat);
        settings.setValue("unrelated/value", "keep");
        settings.setValue("vaultRegistry/data", QByteArray("{opaque-invalid-retired-registry"));
        settings.setValue("security/autoLockMinutes", 5);
        settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
    }
};
}
#ifdef Q_OS_LINUX
extern "C" QSettings::Status realSettingsStatus(const QSettings*)
    asm("__real__ZNK9QSettings6statusEv");
extern "C" QSettings::Status wrappedSettingsStatus(const QSettings*)
    asm("__wrap__ZNK9QSettings6statusEv");
extern "C" QSettings::Status wrappedSettingsStatus(const QSettings* settings)
{
    if (statusUntilFailure > 0 && --statusUntilFailure == 0)
        return QSettings::AccessError;
    return realSettingsStatus(settings);
}
#endif
namespace {
TEST_F(VaultPreferencesStoreTest, IdentityInspectionIsReadOnlyAndCreatesNoRegistry)
{
    const auto before = contents(first);
    VaultFileIdentity identity;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, identity, error)) << error.toStdString();
    EXPECT_EQ(identity.path, first);
    EXPECT_EQ(identity.vaultId, QByteArray(16, '\x42'));
    EXPECT_NE(identity.inode, 0u);
    EXPECT_EQ(contents(first), before);
    EXPECT_FALSE(QFileInfo::exists(config));
    for (const auto* suffix : {"-journal", "-wal", "-shm"})
        EXPECT_FALSE(QFileInfo::exists(first + suffix));
}
TEST_F(VaultPreferencesStoreTest, SameLineageCopyAndMovedFileHaveDistinctPhysicalEvidence)
{
    VaultFileIdentity original, copied, moved;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, original, error));
    const auto copy = directory.filePath("copy.db");
    ASSERT_TRUE(QFile::copy(first, copy));
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(copy, copied, error));
    EXPECT_EQ(copied.vaultId, original.vaultId);
    EXPECT_NE(copied.inode, original.inode);
    const auto movedPath = directory.filePath("moved.db");
    ASSERT_TRUE(QFile::rename(first, movedPath));
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(movedPath, moved, error));
    EXPECT_EQ(moved.device, original.device);
    EXPECT_EQ(moved.inode, original.inode);
    EXPECT_EQ(moved.birthTime, original.birthTime);
    EXPECT_EQ(moved.vaultId, original.vaultId);
    EXPECT_EQ(moved.path, movedPath);
    EXPECT_FALSE(QFileInfo::exists(config));
    passwall::storage::VaultOperationGuard access;
    EXPECT_FALSE(VaultPreferencesStore().admitGenerationalMutation(movedPath, access, error, &original));
    EXPECT_FALSE(VaultPreferencesStore().admitGenerationalMutation(copy, access, error, &original));
}
TEST_F(VaultPreferencesStoreTest, SamePathReplacementCannotReusePreviouslyObservedIdentity)
{
    VaultFileIdentity original, replacement;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, original, error));
    const auto previous = directory.filePath("previous.db");
    ASSERT_TRUE(QFile::rename(first, previous));
    ASSERT_TRUE(QFile::copy(previous, first));
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, replacement, error));
    EXPECT_EQ(replacement.vaultId, original.vaultId);
    EXPECT_NE(replacement.inode, original.inode);
    const auto before = contents(first);
    passwall::storage::VaultOperationGuard access;
    EXPECT_FALSE(VaultPreferencesStore().admitGenerationalMutation(first, access, error, &original));
    EXPECT_TRUE(VaultPreferencesStore().admitGenerationalMutation(first, access, error, &replacement));
    EXPECT_EQ(contents(first), before);
    EXPECT_EQ(contents(previous), before);
    EXPECT_FALSE(QFileInfo::exists(config));
}
#ifdef Q_OS_UNIX
TEST_F(VaultPreferencesStoreTest, SymlinkAndNonCanonicalAliasesNeverReceiveIdentity)
{
    VaultFileIdentity output;
    const auto alias = directory.filePath("alias.db");
    ASSERT_TRUE(QFile::link(first, alias));
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(alias, output, error));
    EXPECT_TRUE(output.vaultId.isEmpty());
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(directory.path() + "/./first.db", output, error));
    const auto parentAlias = directory.filePath("parent-alias");
    ASSERT_TRUE(QFile::link(directory.path(), parentAlias));
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(parentAlias + "/first.db", output, error));
    EXPECT_TRUE(output.vaultId.isEmpty());
}
TEST_F(VaultPreferencesStoreTest, HardLinkedVaultIsRejected)
{
    const auto alias = QFile::encodeName(directory.filePath("hardlink.db"));
    ASSERT_EQ(::link(QFile::encodeName(first).constData(), alias.constData()), 0);
    VaultFileIdentity output;
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(first, output, error));
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(QString::fromLocal8Bit(alias), output, error));
    EXPECT_TRUE(output.vaultId.isEmpty());
}
TEST_F(VaultPreferencesStoreTest, ConfigurationDirectoryAndFileAreOwnerOnly)
{
    ASSERT_TRUE(writeUiPreference("security/autoLockMinutes", 5, error)) << error.toStdString();
    struct stat info {};
    ASSERT_EQ(::stat(QFile::encodeName(config).constData(), &info), 0);
    EXPECT_EQ(info.st_mode & 0777, 0600);
    EXPECT_EQ(info.st_uid, ::geteuid());
    ASSERT_EQ(::stat(QFile::encodeName(QFileInfo(config).absolutePath()).constData(), &info), 0);
    EXPECT_EQ(info.st_mode & 0777, 0700);
}
TEST_F(VaultPreferencesStoreTest, ConfigurationSymlinkDoesNotModifyItsTarget)
{
    seedSettings();
    const auto target = directory.filePath("untouched.ini");
    ASSERT_TRUE(QFile::rename(config, target));
    const auto before = contents(target);
    ASSERT_TRUE(QFile::link(target, config));
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 9, error));
    EXPECT_EQ(contents(target), before);
}
TEST_F(VaultPreferencesStoreTest, ConfigurationHardLinkDoesNotModifyEitherName)
{
    seedSettings();
    const auto other = directory.filePath("untouched.ini");
    ASSERT_EQ(::link(QFile::encodeName(config).constData(), QFile::encodeName(other).constData()), 0);
    const auto before = contents(other);
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 9, error));
    EXPECT_EQ(contents(config), before);
    EXPECT_EQ(contents(other), before);
}
#endif
TEST_F(VaultPreferencesStoreTest, InvalidIniDoesNotOverwriteOtherSettings)
{
    writeRaw(config, "[broken\nsecurity=preserve\n");
    const auto before = contents(config);
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 9, error));
    EXPECT_EQ(contents(config), before);
    VaultFileIdentity output;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, output, error));
    EXPECT_EQ(contents(config), before);
}
TEST_F(VaultPreferencesStoreTest, OpaqueRegistryAndUnrelatedKeysSurviveOrdinaryPreferenceWrites)
{
    seedSettings();
    QLockFile lock(config + ".registry-lock");
    ASSERT_TRUE(lock.tryLock(0));
    const auto before = contents(first);
    ASSERT_TRUE(writeUiPreference("security/autoLockMinutes", 9, error)) << error.toStdString();
    ASSERT_TRUE(writeUiPreference("vault/lastPath", first, error)) << error.toStdString();
    QSettings settings(config, QSettings::IniFormat);
    settings.sync();
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), QByteArray("{opaque-invalid-retired-registry"));
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 9);
    EXPECT_EQ(settings.value("vault/lastPath").toString(), first);
    EXPECT_EQ(contents(first), before);
    VaultFileIdentity identity;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(first, identity, error));
    passwall::storage::VaultOperationGuard access;
    EXPECT_TRUE(VaultPreferencesStore().admitGenerationalMutation(first, access, error, &identity));
}
TEST_F(VaultPreferencesStoreTest, UnknownPreferenceCannotChangeOpaqueData)
{
    seedSettings();
    const auto before = contents(config);
    EXPECT_FALSE(writeUiPreference("vaultRegistry/data", QByteArray("overwrite"), error));
    EXPECT_EQ(contents(config), before);
    EXPECT_TRUE(writeUiPreference("security/autoLockMinutes", 5, error));
}
TEST_F(VaultPreferencesStoreTest, ConfigWritePathFailureDoesNotAlterVaultAndNextOperationWorks)
{
    const auto before = contents(first);
    ASSERT_TRUE(QDir().mkpath(config));
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 5, error));
    EXPECT_EQ(contents(first), before);
    ASSERT_TRUE(QDir().rmdir(config));
    EXPECT_TRUE(writeUiPreference("security/autoLockMinutes", 5, error));
}
#ifdef Q_OS_LINUX
TEST_F(VaultPreferencesStoreTest, ReportedReadFailureRefusesPreferenceWriteAndAllowsRetry)
{
    seedSettings();
    const auto before = contents(config);
    statusUntilFailure = 2; // Private INI snapshot validation, then shared settings read.
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 9, error));
    EXPECT_FALSE(error.isEmpty());
    EXPECT_EQ(contents(config), before);
    EXPECT_TRUE(writeUiPreference("security/autoLockMinutes", 9, error));
}
TEST_F(VaultPreferencesStoreTest, ReportedPublicationFailureDoesNotClaimSuccessOrEraseVault)
{
    seedSettings();
    const auto before = contents(first);
    statusUntilFailure = 3; // Inject the status reported after the actual atomic sync.
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 9, error));
    EXPECT_FALSE(error.isEmpty());
    EXPECT_EQ(contents(first), before);
    QSettings settings(config, QSettings::IniFormat);
    settings.sync();
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 9);
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), QByteArray("{opaque-invalid-retired-registry"));
}
#endif
} // namespace
