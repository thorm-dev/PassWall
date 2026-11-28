#include "gui/main_window.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_preferences_store.hpp"
#ifdef Q_OS_LINUX
#include "services/automatic_backup_coordinator.hpp"
#include "services/credential_service.hpp"
#endif

#include <gtest/gtest.h>
#include <QApplication>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLineEdit>
#include <QLockFile>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <memory>

namespace {
using passwall::gui::MainWindow;
using namespace passwall::services;

class VaultPreferencesGuiTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    std::unique_ptr<MainWindow> window;
    QString path;
    void recreateWindow()
    {
        window.reset();
        QApplication::processEvents();
#ifdef Q_OS_LINUX
        window = MainWindow::createForGenerationalTests();
#else
        window = std::make_unique<MainWindow>();
#endif
        window->setLifecycleProtectionValidator([] { return true; }, [] {});
        window->setLifecycleProtectionAvailable(true);
    }
    void SetUp() override
    {
        ASSERT_TRUE(directory.isValid());
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory.path());
        // No personal/system fallback is consulted by these tests either.
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, directory.path());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        QSettings::setPath(QSettings::NativeFormat, QSettings::SystemScope, directory.path());
        QSettings settings("PassWall", "PassWall");
        settings.setValue("security/autoLockMinutes", 5);
        settings.setValue("unrelated/value", "keep");
        settings.sync();
        path = directory.filePath("fictitious.db");
        recreateWindow();
    }
    void TearDown() override { window.reset(); QApplication::processEvents(); }
    void click(const char* name)
    {
        auto* button = window->findChild<QPushButton*>(QString::fromLatin1(name));
        ASSERT_NE(button, nullptr);
        button->click();
    }
    void field(const char* name, const QString& value)
    {
        auto* edit = window->findChild<QLineEdit*>(QString::fromLatin1(name));
        ASSERT_NE(edit, nullptr);
        edit->setText(value);
    }
#ifdef Q_OS_LINUX
    void invalidateOrdinaryBackupPreferences()
    {
        QSettings settings("PassWall", "PassWall");
        const QJsonObject record{{"backup", QJsonObject{{"automatic", "invalid"},
            {"directory", 7}, {"retainedVersions", "invalid"}}}};
        const QJsonObject root{{"version", 1}, {"vaults", QJsonArray{record}}};
        settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact));
        settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    QByteArray obsoleteRegistryBytes()
    {
        QSettings settings("PassWall", "PassWall");
        settings.setFallbacksEnabled(false);
        settings.sync();
        EXPECT_EQ(settings.status(), QSettings::NoError);
        EXPECT_TRUE(settings.contains("vaultRegistry/data"));
        return settings.value("vaultRegistry/data").toByteArray();
    }
    void expectTrackedCommit()
    {
        auto* coordinator = window->findChild<AutomaticBackupCoordinator*>("automaticBackupCoordinator");
        ASSERT_NE(coordinator, nullptr);
        ASSERT_EQ(coordinator->triggerMode(), BackupTriggerMode::Generational);
        ASSERT_TRUE(window->acquireLease().unlocked);
        EXPECT_EQ(coordinator->mutationGeneration(), 0U);
        EXPECT_FALSE(coordinator->modificationGroupingPending());
        EXPECT_EQ(window->findChild<QMessageBox*>("vaultRegistrationWarning"), nullptr);
        passwall::core::SecureBuffer key(0);
        std::string error;
        VaultFileIdentity identity;
        ASSERT_TRUE(VaultLifecycleService::unlockVault(path.toStdString(),
            "fictitious-registry-master", key, error, &identity)) << error;
        passwall::models::Credential credential;
        credential.title = "Fictitious tracked CRUD";
        credential.username = "fictitious-user";
        credential.password = "fictitious-only-password";
        ASSERT_TRUE(CredentialService::add(path.toStdString(), key, credential,
            error, BackupTriggerMode::Generational, &identity)) << error;
        EXPECT_EQ(coordinator->mutationGeneration(), 1U);
        EXPECT_TRUE(coordinator->modificationGroupingPending());
    }
#endif
    void create()
    {
        click("createPageButton");
        field("createPathEdit", path);
        field("createPasswordEdit", "fictitious-registry-master");
        field("confirmPasswordEdit", "fictitious-registry-master");
        click("createVaultButton");
    }
};

TEST_F(VaultPreferencesGuiTest, AbsentLastPathLeavesUnlockFieldEmpty)
{
    QSettings settings("PassWall", "PassWall");
    ASSERT_FALSE(settings.contains("vault/lastPath"));
    auto* field = window->findChild<QLineEdit*>("unlockPathEdit");
    ASSERT_NE(field, nullptr);
    EXPECT_TRUE(field->text().isEmpty());

    settings.setValue("vault/lastPath", QString{});
    settings.sync();
    recreateWindow();
    EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPathEdit")->text().isEmpty());
    EXPECT_TRUE(settings.value("vault/lastPath").toString().isEmpty());
}

TEST_F(VaultPreferencesGuiTest, AvailableOrdinaryLastPathIsPrefilledWithoutVaultInspection)
{
    QFile file(path);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("not-a-sqlite-vault"), 18);
    file.close();
    QSettings settings("PassWall", "PassWall");
    settings.setValue("vault/lastPath", path);
    settings.sync();

    recreateWindow();

    EXPECT_EQ(window->findChild<QLineEdit*>("unlockPathEdit")->text(), path);
}

TEST_F(VaultPreferencesGuiTest, UnavailableLastPathIsNotPrefilledOrDeleted)
{
    passwall::core::SecureBuffer key(0);
    std::string lifecycleError;
    const QString registered = directory.filePath("registered.db");
    ASSERT_TRUE(VaultLifecycleService::createVault(
        registered.toStdString(), "fictitious-registry-master", key, lifecycleError));
    key = passwall::core::SecureBuffer(0);
    QSettings settings("PassWall", "PassWall");
    const QByteArray registry("opaque retired association");
    settings.setValue("vaultRegistry/data", registry);
    const QString missing = directory.filePath("removed.db");
    settings.setValue("vault/lastPath", missing);
    settings.sync();

    recreateWindow();

    EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPathEdit")->text().isEmpty());
    settings.sync();
    EXPECT_EQ(settings.value("vault/lastPath").toString(), missing);
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), registry);
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
}

TEST_F(VaultPreferencesGuiTest, UnreadableLastPathIsNotPrefilledOrDeleted)
{
    QFile file(path);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("fictitious"), 10);
    file.close();
    ASSERT_TRUE(QFile::setPermissions(path, QFileDevice::WriteOwner));
    QSettings settings("PassWall", "PassWall");
    settings.setValue("vault/lastPath", path);
    settings.sync();

    recreateWindow();

    EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPathEdit")->text().isEmpty());
    settings.sync();
    EXPECT_EQ(settings.value("vault/lastPath").toString(), path);
    ASSERT_TRUE(QFile::setPermissions(path,
        QFileDevice::ReadOwner | QFileDevice::WriteOwner));
}

#ifdef Q_OS_UNIX
TEST_F(VaultPreferencesGuiTest, SymlinkLastPathIsNotPrefilledOrDeleted)
{
    QFile file(path);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    file.close();
    const QString alias = directory.filePath("ambiguous-link.db");
    ASSERT_TRUE(QFile::link(path, alias));
    QSettings settings("PassWall", "PassWall");
    settings.setValue("vault/lastPath", alias);
    settings.sync();

    recreateWindow();

    EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPathEdit")->text().isEmpty());
    settings.sync();
    EXPECT_EQ(settings.value("vault/lastPath").toString(), alias);
}
#endif

TEST_F(VaultPreferencesGuiTest, BrowserSelectionDoesNotPersistBeforeAuthentication)
{
    QFile file(path);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    file.close();
    const QString previous = directory.filePath("temporarily-unavailable.db");
    QSettings settings("PassWall", "PassWall");
    settings.setValue("vault/lastPath", previous);
    settings.sync();
    recreateWindow();

    bool dialogFound = false;
    QTimer picker;
    picker.setInterval(1);
    QObject::connect(&picker, &QTimer::timeout, window.get(), [&] {
        auto* dialog = window->findChild<QFileDialog*>();
        if (!dialog)
            dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
        if (!dialog)
            return;
        dialogFound = true;
        picker.stop();
        dialog->selectFile(path);
        static_cast<QDialog*>(dialog)->accept();
    });
    QTimer watchdog;
    watchdog.setSingleShot(true);
    QObject::connect(&watchdog, &QTimer::timeout, window.get(), [&] {
        if (auto* dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget()))
            dialog->reject();
    });
    picker.start();
    watchdog.start(1000);
    click("openPageButton");
    click("unlockBrowseButton");
    picker.stop();
    watchdog.stop();

    ASSERT_TRUE(dialogFound);
    EXPECT_EQ(window->findChild<QLineEdit*>("unlockPathEdit")->text(), path);
    settings.sync();
    EXPECT_EQ(settings.value("vault/lastPath").toString(), previous);
}

TEST_F(VaultPreferencesGuiTest, SuccessfulAuthenticationPublishesLastPath)
{
    passwall::core::SecureBuffer key(0);
    std::string error;
    ASSERT_TRUE(VaultLifecycleService::createVault(
        path.toStdString(), "fictitious-registry-master", key, error));
    key = passwall::core::SecureBuffer(0);
    const QString previous = directory.filePath("temporarily-unavailable.db");
    QSettings settings("PassWall", "PassWall");
    settings.setValue("vault/lastPath", previous);
    settings.sync();
    recreateWindow();

    click("openPageButton");
    field("unlockPathEdit", path);
    field("unlockPasswordEdit", "fictitious-registry-master");
    click("unlockVaultButton");

    EXPECT_TRUE(window->acquireLease().unlocked);
    settings.sync();
    EXPECT_EQ(settings.value("vault/lastPath").toString(), path);
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
}

TEST_F(VaultPreferencesGuiTest, CreationDoesNotRegisterAndPreservesUnrelatedSettings)
{
    create();
    EXPECT_TRUE(window->acquireLease().unlocked);
    QSettings settings("PassWall", "PassWall");
    settings.sync();
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 5);
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
    EXPECT_EQ(settings.value("vault/lastPath").toString(), path);
}

TEST_F(VaultPreferencesGuiTest, SuccessfulOpenOfOriginalAndIndependentCopyDoesNotCreateRegistry)
{
    create();
    VaultFileIdentity original;
    QString error;
    ASSERT_TRUE(window->acquireLease().unlocked);
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, original, error));
    click("lockVaultButton");
    field("unlockPathEdit", path);
    field("unlockPasswordEdit", "fictitious-registry-master");
    click("unlockVaultButton");
    EXPECT_TRUE(window->acquireLease().unlocked);
    click("lockVaultButton");
    const auto copy = directory.filePath("copy.db");
    ASSERT_TRUE(QFile::copy(path, copy));
    field("unlockPathEdit", copy);
    field("unlockPasswordEdit", "fictitious-registry-master");
    click("unlockVaultButton");
    EXPECT_TRUE(window->acquireLease().unlocked);
    VaultFileIdentity observed;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(copy, observed, error));
    EXPECT_EQ(observed.vaultId, original.vaultId);
    EXPECT_NE(observed.inode, original.inode);
    QSettings settings("PassWall", "PassWall");
    settings.sync();
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
    EXPECT_EQ(settings.value("vault/lastPath").toString(), copy);
}

TEST_F(VaultPreferencesGuiTest, ObsoletePhysicalAssociationDoesNotBlockAuthenticatedSession)
{
    create();
    click("lockVaultButton");
    QSettings settings("PassWall", "PassWall");
    const QByteArray obsolete(R"({"version":1,"vaults":[{"file":{"inode":"0"}}]})");
    settings.setValue("vaultRegistry/data", obsolete);
    settings.sync();
    field("unlockPathEdit", path);
    field("unlockPasswordEdit", "fictitious-registry-master");
    // An unexpected modal error would otherwise block the test indefinitely
    // in offscreen mode. Report it as a failure, not as a successful dismissal.
    QTimer dismiss;
    QObject::connect(&dismiss, &QTimer::timeout, window.get(), [&] {
        for (auto* message : window->findChildren<QMessageBox*>()) {
            if (message->isVisible() && message->isModal()) {
                ADD_FAILURE() << "Unexpected modal error: " << message->text().toStdString();
                message->reject();
            }
        }
    });
    dismiss.start(5);
    click("unlockVaultButton");
    dismiss.stop();
    EXPECT_TRUE(QFile::exists(path));
    EXPECT_TRUE(window->acquireLease().unlocked);
    EXPECT_EQ(window->findChild<QMessageBox*>("vaultRegistrationWarning"), nullptr);
    settings.sync();
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), obsolete);
    auto* timer = window->findChild<QTimer*>("vaultInactivityTimer");
    ASSERT_NE(timer, nullptr);
    EXPECT_TRUE(timer->isActive());
    EXPECT_TRUE(window->findChild<QLineEdit*>("createPasswordEdit")->text().isEmpty());
    passwall::core::SecureBuffer key(0);
    std::string error;
    EXPECT_TRUE(VaultLifecycleService::unlockVault(path.toStdString(), "fictitious-registry-master", key, error));
}

#ifdef Q_OS_LINUX
TEST_F(VaultPreferencesGuiTest, GenerationalInactivityPreferenceIgnoresObsoleteRegistry)
{
    window.reset(); QApplication::processEvents();
    QSettings settings("PassWall", "PassWall");
    settings.setValue("security/autoLockMinutes", 0);
    const QByteArray obsolete("invalid historical registry");
    settings.setValue("vaultRegistry/data", obsolete); settings.sync();
    QLockFile occupied(settings.fileName() + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    recreateWindow(); QApplication::processEvents();
    auto* timer = window->findChild<QTimer*>("vaultInactivityTimer");
    ASSERT_NE(timer, nullptr); EXPECT_EQ(timer->interval(), 60'000);
    EXPECT_FALSE(window->acquireLease().unlocked);
    auto* notice = window->findChild<QMessageBox*>("autoLockMigrationNotice");
    ASSERT_NE(notice, nullptr); EXPECT_FALSE(notice->isModal());
    EXPECT_FALSE(notice->text().contains("Enregistrement impossible"));
    settings.sync(); EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 1);
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), obsolete);
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
    EXPECT_TRUE(occupied.isLocked());
}

TEST_F(VaultPreferencesGuiTest, GenerationalUnlockTracksCommitDespiteLegacyRegistrationFailure)
{
    create();
    ASSERT_TRUE(window->acquireLease().unlocked);
    click("lockVaultButton");
    ASSERT_NO_FATAL_FAILURE(invalidateOrdinaryBackupPreferences());
    const auto before = obsoleteRegistryBytes();
    recreateWindow();
    click("openPageButton");
    field("unlockPathEdit", path);
    field("unlockPasswordEdit", "fictitious-registry-master");
    click("unlockVaultButton");
    ASSERT_NO_FATAL_FAILURE(expectTrackedCommit());
    EXPECT_EQ(obsoleteRegistryBytes(), before);
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("vault/lastPath").toString(), path);
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("unrelated/value").toString(), "keep");
}

TEST_F(VaultPreferencesGuiTest, GenerationalCreationTracksCommitDespiteLegacyRegistrationFailure)
{
    create();
    ASSERT_TRUE(window->acquireLease().unlocked);
    click("lockVaultButton");
    ASSERT_NO_FATAL_FAILURE(invalidateOrdinaryBackupPreferences());
    const auto before = obsoleteRegistryBytes();
    path = directory.filePath("new-independent.db");
    recreateWindow();
    create();
    ASSERT_NO_FATAL_FAILURE(expectTrackedCommit());
    EXPECT_EQ(obsoleteRegistryBytes(), before);
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("vault/lastPath").toString(), path);
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("unrelated/value").toString(), "keep");
}

TEST_F(VaultPreferencesGuiTest, LifecycleReturnsIdentityOnlyForSuccessfulAuthentication)
{
    passwall::core::SecureBuffer key(0);
    std::string error;
    VaultFileIdentity created, observed;
    ASSERT_TRUE(VaultLifecycleService::createVault(path.toStdString(),
        "fictitious-registry-master", key, error, &created)) << error;
    ASSERT_EQ(created.path, path);
    ASSERT_EQ(created.vaultId.size(), 16);
    ASSERT_NE(created.device, 0U);
    ASSERT_NE(created.inode, 0U);
    ASSERT_TRUE(VaultLifecycleService::unlockVault(path.toStdString(),
        "fictitious-registry-master", key, error, &observed)) << error;
    EXPECT_TRUE(observed == created);
    EXPECT_FALSE(VaultLifecycleService::unlockVault(path.toStdString(),
        "fictitious-wrong-master", key, error, &observed));
    EXPECT_TRUE(observed == VaultFileIdentity{});
    EXPECT_TRUE(key.empty());
}
#endif

TEST_F(VaultPreferencesGuiTest, FailedAuthenticationDoesNotRegisterOrPublishSession)
{
    {
        passwall::core::SecureBuffer key(0);
        std::string error;
        ASSERT_TRUE(VaultLifecycleService::createVault(path.toStdString(), "fictitious-registry-master", key, error));
    }
    click("openPageButton");
    field("unlockPathEdit", path);
    field("unlockPasswordEdit", "fictitious-wrong-master");
    QTimer dismiss;
    QObject::connect(&dismiss, &QTimer::timeout, window.get(), [&] {
        for (auto* message : window->findChildren<QMessageBox*>()) message->accept();
    });
    dismiss.start(5);
    click("unlockVaultButton");
    EXPECT_FALSE(window->acquireLease().unlocked);
    QSettings settings("PassWall", "PassWall");
    settings.sync();
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
    EXPECT_FALSE(settings.contains("vault/lastPath"));
}

TEST_F(VaultPreferencesGuiTest, CorruptIniDoesNotBlockCreationAndIsNotRewritten)
{
    const QString settingsFile = QSettings("PassWall", "PassWall").fileName();
    const QByteArray invalid("[broken\nprivate-existing-setting=keep\n");
    {
        QFile file(settingsFile);
        ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        ASSERT_EQ(file.write(invalid), invalid.size());
    }
    QTimer dismiss;
    QObject::connect(&dismiss, &QTimer::timeout, window.get(), [&] {
        for (auto* message : window->findChildren<QMessageBox*>()) message->accept();
    });
    dismiss.start(5);
    create();
    EXPECT_TRUE(QFile::exists(path));
    EXPECT_TRUE(window->acquireLease().unlocked);
    QFile file(settingsFile);
    ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    EXPECT_EQ(file.readAll(), invalid);
    EXPECT_TRUE(window->findChild<QLineEdit*>("createPasswordEdit")->text().isEmpty());
}
} // namespace
