#include "retired_restore_evidence_test.hpp"
#include "native_request_test_helpers.hpp"
#include "gui/main_window.hpp"
#include "gui/primary_safe_edit.hpp"
#include "gui/vault_restore_dialog.hpp"
#include "gui/vault_restore_controller.hpp"
#include "services/credential_service.hpp"
#include "services/global_backup_preferences_store.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "storage/vault_operation_guard.hpp"
#include "private_dbus.hpp" // Existing bounded event-driven waitFor helper.
#include "posix_test_io.hpp"
#include <gtest/gtest.h>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDialog>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QLockFile>
#include <QProgressBar>
#include <QPushButton>
#include <QScopeGuard>
#include <QSettings>
#include <QTemporaryDir>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sodium.h>
#include <sqlite3.h>

namespace passwall::tests {
void suppressGuiStopsForRestore(bool); void releaseGuiRestoreStop();
void overrideRestoreExecutablePaths(const QString&, const QString&);
}

namespace {
using namespace passwall::services;
using passwall::core::SecureBuffer;
using passwall::gui::MainWindow;
using passwall::gui::VaultRestoreDialog;
using passwall::gui::VaultRestoreController;
using passwall::storage::VaultOperationGuard;
using passwall::tests::waitFor;
constexpr auto master = "fictitious-gui-restore-master";
QByteArray bytes(const QString& path) {
    QFile file(path); if (!file.open(QIODevice::ReadOnly)) { ADD_FAILURE(); return {}; }
    return file.readAll();
}
// Compare the complete encrypted SQL content, not SQLite's mutable file header.
auto encryptedState(const QString& path) {
    std::vector<std::vector<QByteArray>> rows;
    sqlite3* raw = nullptr;
    const auto code = sqlite3_open_v2(QFile::encodeName(path).constData(), &raw, SQLITE_OPEN_READONLY, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> database(raw, sqlite3_close_v2);
    EXPECT_EQ(code, SQLITE_OK); if (code != SQLITE_OK) return rows;
    for (const auto* sql : {"SELECT * FROM vault_metadata ORDER BY id;", "SELECT * FROM entries ORDER BY entry_id;"}) {
        sqlite3_stmt* statement = nullptr;
        const auto prepared = sqlite3_prepare_v2(raw, sql, -1, &statement, nullptr);
        std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> cleanup(statement, sqlite3_finalize);
        EXPECT_EQ(prepared, SQLITE_OK); if (prepared != SQLITE_OK) return rows;
        int step;
        while ((step = sqlite3_step(statement)) == SQLITE_ROW) {
            std::vector<QByteArray> row;
            for (int i = 0; i < sqlite3_column_count(statement); ++i)
                row.emplace_back(static_cast<const char*>(sqlite3_column_blob(statement, i)), sqlite3_column_bytes(statement, i));
            rows.push_back(std::move(row));
        }
        EXPECT_EQ(step, SQLITE_DONE);
    }
    return rows;
}
class VaultRestoreGuiTest : public ::testing::Test {
protected:
    static inline std::unique_ptr<QTemporaryDir> suite;
    QTemporaryDir directory{QStringLiteral("/tmp/passwall-restore-gui-XXXXXX")};
    std::unique_ptr<MainWindow> window;
    QPointer<VaultRestoreDialog> dialog;
    QString principal, source, precaution;
    static void settingsAt(const QString& path) {
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat})
            for (auto scope : {QSettings::UserScope, QSettings::SystemScope}) QSettings::setPath(format, scope, path);
    }
    static void SetUpTestSuite() {
        ASSERT_GE(sodium_init(), 0);
        suite = std::make_unique<QTemporaryDir>("/tmp/passwall-restore-gui-suite-XXXXXX");
        ASSERT_TRUE(suite->isValid()); settingsAt(suite->path());
        SecureBuffer key(0); std::string error;
        const auto old = suite->filePath("old.db").toStdString();
        VaultFileIdentity identity;
        ASSERT_TRUE(VaultLifecycleService::createVault(old, master, key, error, &identity));
        passwall::models::Credential entry; entry.title = "Fictitious older entry"; entry.username = "fictitious-user";
        entry.password = "fictitious-entry-password"; entry.notes = "fictitious notes";
        const auto cleanup = qScopeGuard([&] {
            for (auto* s : {&entry.password, &entry.notes}) { sodium_memzero(s->data(), s->size()); s->clear(); }
        });
        ASSERT_TRUE(CredentialService::add(old, key, entry, error, BackupTriggerMode::Generational, &identity));
        ASSERT_TRUE(QFile::copy(QString::fromStdString(old), suite->filePath("current.db")));
        entry.title = "Fictitious current entry";
        const auto current = suite->filePath("current.db").toStdString();
        ASSERT_TRUE(VaultLifecycleService::unlockVault(current, master, key, error, &identity));
        ASSERT_TRUE(CredentialService::update(current, key, entry, error,
            BackupTriggerMode::Generational, &identity));
    }
    static void TearDownTestSuite() { suite.reset(); }
    void SetUp() override {
        ASSERT_TRUE(directory.isValid()); settingsAt(directory.path());
        principal = directory.filePath("principal.db"); source = directory.filePath("external-selected.db");
        precaution = directory.filePath("exceptional-copy.db");
        ASSERT_TRUE(QFile::copy(suite->filePath("current.db"), principal));
        ASSERT_TRUE(QFile::copy(suite->filePath("old.db"), source));
        QSettings settings("PassWall", "PassWall"); settings.setValue("security/autoLockMinutes", 1);
        settings.setValue("unrelated/value", "keep"); settings.sync();
        // Opaque retired data, not a registration or an authorization. Every
        // restoration must preserve it without relying on the old decoder.
        ASSERT_NO_FATAL_FAILURE(setObsoleteBackup({}));
        newWindow();
    }
    void newWindow() {
        window = MainWindow::createForGenerationalTests();
        window->setLifecycleProtectionValidator([] { return true; }, [] {});
        window->setLifecycleProtectionAvailable(true); window->show();
    }
#ifdef PASSWALL_GUI_TESTING
    void newGenerationalWindow() {
        window = MainWindow::createForGenerationalTests();
        window->setLifecycleProtectionValidator([] { return true; }, [] {});
        window->setLifecycleProtectionAvailable(true); window->show();
    }
#endif
    void useProductionRestorePath() {
        window.reset(); QApplication::processEvents(); newGenerationalWindow();
    }
    void TearDown() override { window.reset(); QApplication::processEvents(); }
    template<class T> T* widget(const char* name) { return dialog->findChild<T*>(QString::fromLatin1(name)); }
    void open() {
        auto* action = window->findChild<QAction*>("restoreVaultAction"); ASSERT_NE(action, nullptr); action->trigger();
        for (auto* w : QApplication::topLevelWidgets())
            if (w->objectName() == "vaultRestoreDialog") dialog = qobject_cast<VaultRestoreDialog*>(w);
        ASSERT_TRUE(dialog);
        ASSERT_TRUE(waitFor([&] { return widget<QProgressBar>("restoreActivity")->isHidden(); }, 10000));
        EXPECT_EQ(widget<QComboBox>("restorePrincipalCombo"), nullptr);
    }
    void choose(const QString& target = {}) {
        chooseReadable(target.isEmpty() ? principal : target);
    }
    void chooseUnreadable(const QString& target, bool consent = true) {
        open(); ASSERT_TRUE(dialog);
        widget<QCheckBox>("restoreUnreadableModeCheck")->setChecked(true);
        widget<QLineEdit>("restoreUnreadablePrincipalEdit")->setText(target);
        widget<QLineEdit>("restoreSourceEdit")->setText(source);
        widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
        widget<QCheckBox>("restoreUnknownLineageCheck")->setChecked(consent);
    }
    void chooseReadable(const QString& target) {
        open(); ASSERT_TRUE(dialog);
        widget<QCheckBox>("restoreUnreadableModeCheck")->setChecked(false);
        widget<QLineEdit>("restoreUnreadablePrincipalEdit")->setText(target);
        widget<QLineEdit>("restoreSourceEdit")->setText(source);
        widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    }
    void writeUnreadable(const QString& target, const QByteArray& content = "fictitious unreadable principal") {
        QFile file(target); ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        ASSERT_TRUE(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner));
        ASSERT_EQ(file.write(content), content.size()); file.close();
    }
    void prepare() {
        widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
        widget<QPushButton>("restorePrepareButton")->click();
        ASSERT_TRUE(waitFor([&] { return widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled()
            || widget<QPushButton>("restoreCancelButton")->text() == "Fermer"; }, 10000));
        ASSERT_TRUE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled()) << status().toStdString();
    }
    RestoreJob* execute(const char* password = master) {
        widget<QLineEdit>("restoreMasterPasswordEdit")->setText(QString::fromUtf8(password));
        widget<QPushButton>("restorePrepareButton")->click();
        EXPECT_TRUE(widget<QLineEdit>("restoreMasterPasswordEdit")->text().isEmpty());
        return window->findChild<RestoreJob*>();
    }
    void done() {
        ASSERT_TRUE(waitFor([&] { return dialog && widget<QProgressBar>("restoreActivity")->isHidden()
            && widget<QPushButton>("restoreCancelButton")->text() == "Fermer"; }, 20000));
    }
    QString status() { return widget<QLabel>("restoreStatusLabel")->text(); }
    struct ObsoleteBackupFixture {
        bool automatic = false;
        QString directory;
        int retainedVersions = 7;
        bool operator==(const ObsoleteBackupFixture&) const = default;
    };
    void setObsoleteBackup(const ObsoleteBackupFixture& value) {
        QSettings settings("PassWall", "PassWall");
        settings.setFallbacksEnabled(false);
        const QJsonObject backup{{"automatic", value.automatic}, {"directory", value.directory},
                                 {"retainedVersions", value.retainedVersions}};
        const QJsonObject record{{"backup", backup}, {"opaque", "retired-fixture"}};
        const QJsonObject root{{"version", 1}, {"vaults", QJsonArray{record}}};
        settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact));
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    ObsoleteBackupFixture obsoleteBackup() {
        QSettings settings("PassWall", "PassWall");
        settings.setFallbacksEnabled(false);
        settings.sync();
        const auto records = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray())
            .object().value("vaults").toArray();
        EXPECT_EQ(records.size(), 1);
        if (records.size() != 1) return {};
        const auto backup = records.first().toObject().value("backup").toObject();
        return {backup.value("automatic").toBool(), backup.value("directory").toString(),
                backup.value("retainedVersions").toInt()};
    }
    void corruptOrdinaryBackupFields() {
        QSettings settings(VaultPreferencesStore().fileName(), QSettings::IniFormat);
        auto root = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
        auto records = root["vaults"].toArray(); ASSERT_EQ(records.size(), 1);
        auto record = records[0].toObject();
        record.remove("backup"); record["backupRequired"] = "invalid";
        records[0] = record; root["vaults"] = records;
        settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact));
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    void expectNoLegacyCatalogue() {
        QSettings settings(VaultPreferencesStore().fileName(), QSettings::IniFormat);
        const auto document = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray());
        ASSERT_TRUE(document.isObject());
        const auto records = document.object()["vaults"].toArray();
        ASSERT_FALSE(records.isEmpty());
        for (const auto& value : records) {
            const auto record = value.toObject();
            for (const auto* key : {"automaticVersions", "automaticOrder", "backupEpoch", "rotation", "automaticState"})
                EXPECT_FALSE(record.contains(QString::fromLatin1(key))) << key;
        }
    }
    void unlock() {
        window->findChild<QLineEdit*>("unlockPathEdit")->setText(principal);
        window->findChild<QLineEdit*>("unlockPasswordEdit")->setText(master);
        window->findChild<QPushButton*>("unlockVaultButton")->click(); ASSERT_TRUE(window->acquireLease().unlocked);
    }
    struct Hold {
        QByteArray path, variable;
        int fd = -1;
        Hold(const QString& file, const char* env, const char* phase = nullptr) : path(QFile::encodeName(file)), variable(env) {
            if (::mkfifo(path.constData(), 0600) == 0) fd = ::open(path.constData(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
            qputenv(env, phase ? QByteArray(phase) : path);
            if (phase) qputenv("PW_RESTORE_HOLD_FIFO", path);
        }
        void release() { if (fd >= 0) { EXPECT_TRUE(passwall::test_io::writeAll(fd, "x", 1)); ::close(fd); fd = -1; } }
        ~Hold() { release(); qunsetenv(variable.constData()); qunsetenv("PW_RESTORE_HOLD_FIFO"); }
    };
};

TEST(VaultRestoreDialogTest, PrimarySafeMasterFieldIsInstalled)
{
    VaultRestoreDialog dialog;
    auto* field = dialog.findChild<QLineEdit*>(QStringLiteral("restoreMasterPasswordEdit"));
    ASSERT_NE(field, nullptr);
    EXPECT_NE(dynamic_cast<passwall::gui::detail::PrimarySafeLineEdit*>(field), nullptr);
    EXPECT_EQ(field->echoMode(), QLineEdit::Password);
}
TEST_F(VaultRestoreGuiTest, SelectionAndMissingConfirmationCannotLockOrLaunch)
{
    useProductionRestorePath();
    unlock(); const auto before = bytes(principal); const auto lease = window->acquireLease(); chooseReadable(principal);
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(false);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(bytes(principal) == before);
    EXPECT_FALSE(window->findChild<RestoreJob*>()); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled());
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalRequiresConsentAndResetsItOnSelectionChanges)
{
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto original = bytes(target);
    unlock(); const auto lease = window->acquireLease();
    chooseReadable(target);
    auto* confirmation = widget<QCheckBox>("restoreConfirmationCheck");
    auto* unreadable = widget<QCheckBox>("restoreUnreadableModeCheck");
    auto* unknown = widget<QCheckBox>("restoreUnknownLineageCheck");
    EXPECT_FALSE(unknown->isVisible());
    confirmation->setChecked(false);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("Confirmez le remplacement"));
    EXPECT_TRUE(window->isLeaseCurrent(lease));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    confirmation->setChecked(true);
    widget<QLineEdit>("restoreUnreadablePrincipalEdit")->setText(directory.filePath("another.db"));
    EXPECT_FALSE(confirmation->isChecked());
    confirmation->setChecked(true);
    widget<QLineEdit>("restoreSourceEdit")->setText(directory.filePath("other-source.db"));
    EXPECT_FALSE(confirmation->isChecked());
    confirmation->setChecked(true);
    unreadable->setChecked(true);
    EXPECT_FALSE(dialog->readableMode()); EXPECT_FALSE(confirmation->isChecked());
    EXPECT_TRUE(unknown->isVisible());
    unknown->setChecked(true); confirmation->setChecked(true);
    unreadable->setChecked(false);
    EXPECT_FALSE(unreadable->isChecked()); EXPECT_FALSE(confirmation->isChecked());
    EXPECT_FALSE(unknown->isChecked()); EXPECT_FALSE(unknown->isVisible());
    EXPECT_EQ(bytes(target), original); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, GenerationalGuiOffersOnlyExplicitTransientSelection)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    open(); ASSERT_TRUE(dialog);
    EXPECT_EQ(widget<QComboBox>("restorePrincipalCombo"), nullptr);
    EXPECT_EQ(widget<QCheckBox>("restoreReadableModeCheck"), nullptr);
    EXPECT_TRUE(dialog->readableMode());
    EXPECT_FALSE(widget<QLabel>("restorePolicyLabel")->text().contains("preuve historique"));
    EXPECT_TRUE(widget<QLineEdit>("restoreUnreadablePrincipalEdit")->isVisible());
    EXPECT_TRUE(dialog->manualPrincipal().isEmpty());
    EXPECT_FALSE(widget<QPushButton>("restorePrepareButton")->isEnabled());
    auto* unknown = widget<QCheckBox>("restoreUnknownLineageCheck");
    auto* broken = widget<QCheckBox>("restoreUnreadableModeCheck");
    auto* confirmed = widget<QCheckBox>("restoreConfirmationCheck");
    EXPECT_TRUE(unknown->isHidden());
    widget<QLineEdit>("restoreUnreadablePrincipalEdit")->setText(principal);
    widget<QLineEdit>("restoreSourceEdit")->setText(source);
    confirmed->setChecked(true); broken->setChecked(true);
    EXPECT_FALSE(confirmed->isChecked()); EXPECT_FALSE(dialog->readableMode());
    EXPECT_TRUE(unknown->isVisible()); unknown->setChecked(true);
    EXPECT_FALSE(widget<QLabel>("restorePolicyLabel")->text().contains("preuve historique"));
    confirmed->setChecked(true); broken->setChecked(false);
    EXPECT_TRUE(dialog->readableMode()); EXPECT_TRUE(unknown->isHidden());
    EXPECT_FALSE(unknown->isChecked()); EXPECT_FALSE(confirmed->isChecked());
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, GenerationalGuiHasNoPersistentRecoveryAction)
{
    // The obsolete recovery UI is no longer compiled, even in historical fixtures.
    EXPECT_EQ(window->findChild<QAction*>("recoverVaultAction"), nullptr);
    EXPECT_NE(window->findChild<QAction*>("restoreVaultAction"), nullptr);
    useProductionRestorePath();
    EXPECT_EQ(window->findChild<QAction*>("recoverVaultAction"), nullptr);
    EXPECT_NE(window->findChild<QAction*>("restoreVaultAction"), nullptr);
}

TEST_F(VaultRestoreGuiTest, AuthenticationAndRestorationDoNotCreateRegistry)
{
    QSettings settings("PassWall", "PassWall");
    settings.setFallbacksEnabled(false);
    settings.remove("vaultRegistry/data"); settings.sync();
    ASSERT_EQ(settings.status(), QSettings::NoError);
    unlock();
    settings.sync(); ASSERT_FALSE(settings.contains("vaultRegistry/data"));
    const auto principalBefore = bytes(principal), sourceBefore = bytes(source);
    chooseReadable(principal); prepare();
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    ASSERT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), principalBefore);
    EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_FALSE(window->acquireLease().unlocked);
    settings.sync(); EXPECT_EQ(settings.status(), QSettings::NoError);
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
}

TEST_F(VaultRestoreGuiTest, ReadableRestorationIgnoresBusyHistoricalRegistry)
{
    useProductionRestorePath();
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config), original = bytes(principal), sourceBefore = bytes(source);
    QLockFile lock(config + ".registry-lock"); lock.setStaleLockTime(0);
    ASSERT_TRUE(lock.tryLock(0));
    chooseReadable(principal); prepare();
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_EQ(bytes(config), registry); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, UnreadableRestorationIgnoresMalformedHistoricalRegistry)
{
    useProductionRestorePath();
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto config = VaultPreferencesStore().fileName();
    {
        QSettings settings(config, QSettings::IniFormat);
        settings.setValue("vaultRegistry/data", QByteArray("not valid JSON"));
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    const auto registry = bytes(config), original = bytes(target), sourceBefore = bytes(source);
    chooseUnreadable(target); prepare();
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(encryptedState(target), encryptedState(source));
    EXPECT_EQ(bytes(config), registry); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
}

TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalRestoresThroughRealGenerationalGuiWithoutJournal)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); prepare();
    EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done();
    ASSERT_TRUE(terminal); EXPECT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(terminal->replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(encryptedState(target), encryptedState(source));
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_TRUE(status().contains(terminal->replacement.recoveryArtifact));
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalRestoresDespiteMalformedHistoricalBackupPreferences)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    ASSERT_NO_FATAL_FAILURE(corruptOrdinaryBackupFields());
    const auto original = bytes(target), sourceBefore = bytes(source), principalBefore = bytes(principal);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); prepare(); EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(terminal->replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(encryptedState(target), encryptedState(source));
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(bytes(principal), principalBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, UnreadableManualPrincipalRestoresDespiteMalformedHistoricalBackupPreferences)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    ASSERT_NO_FATAL_FAILURE(corruptOrdinaryBackupFields());
    const auto original = bytes(target), sourceBefore = bytes(source), principalBefore = bytes(principal);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); prepare(); EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(terminal->replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(encryptedState(target), encryptedState(source));
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(bytes(principal), principalBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalRejectsForeignLineageThroughWorker)
{
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    source = directory.filePath("foreign-lineage.db"); SecureBuffer key(0); std::string error;
    ASSERT_TRUE(VaultLifecycleService::createVault(source.toStdString(), master, key, error)); key = SecureBuffer(0);
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); prepare(); ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().contains("autre lignée de coffre")) << status().toStdString();
    EXPECT_FALSE(status().startsWith("Restauration confirmée"));
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, ReadableManualRegisteredPrincipalRestoresWithoutJournal)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    unlock(); const auto lease = window->acquireLease();
    const auto original = bytes(principal), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(principal); prepare();
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(terminal->replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->acquireLease().unlocked);
    dialog->reject(); QApplication::processEvents(); unlock();
    EXPECT_TRUE(window->acquireLease().unlocked);
}

TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalCannotUseUnreadableTarget)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); widget<QPushButton>("restorePrepareButton")->click(); done();
    EXPECT_TRUE(status().contains("Principal refusé avant verrouillage")) << status().toStdString();
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalChangedAfterPreparationIsNotExchanged)
{
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); prepare();
    const QByteArray changed("fictitious readable principal altered after preparation");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target, changed));
    ASSERT_NE(execute(), nullptr); done();
    EXPECT_FALSE(status().startsWith("Restauration confirmée"));
    EXPECT_EQ(bytes(target), changed); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalWrongMasterDoesNotExchange)
{
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); prepare(); ASSERT_NE(execute("fictitious-wrong-master"), nullptr); done();
    EXPECT_TRUE(status().contains("Authentification de la sauvegarde refusée")) << status().toStdString();
    EXPECT_FALSE(status().contains("abandon durable"));
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    VaultOperationGuard reservation; std::string error;
    EXPECT_TRUE(reservation.tryReserve(target.toStdString(), error)) << error;
}
TEST_F(VaultRestoreGuiTest, ReadableManualPrincipalCannotUseManagedBackupAsDestination)
{
    const auto zone = directory.filePath(QString(32, 'a') + '/' + QString(64, 'b'));
    ASSERT_TRUE(QDir().mkpath(zone));
    const auto target = QDir(zone).filePath("generation_1_2026-11-25_00-00-00.pwdb");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseReadable(target); widget<QPushButton>("restorePrepareButton")->click(); done();
    EXPECT_TRUE(status().contains("sauvegarde gérée")) << status().toStdString();
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalRequiresDistinctConsentAndResetsItOnPathChanges)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target);
    unlock(); const auto lease = window->acquireLease();
    chooseUnreadable(target, false);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("lignée inconnue"));
    EXPECT_TRUE(window->isLeaseCurrent(lease));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    widget<QCheckBox>("restoreUnknownLineageCheck")->setChecked(true);
    widget<QLineEdit>("restoreUnreadablePrincipalEdit")->setText(directory.filePath("other.db"));
    EXPECT_FALSE(widget<QCheckBox>("restoreUnknownLineageCheck")->isChecked());
    EXPECT_FALSE(widget<QCheckBox>("restoreConfirmationCheck")->isChecked());
    widget<QCheckBox>("restoreUnknownLineageCheck")->setChecked(true);
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    widget<QLineEdit>("restoreSourceEdit")->setText(directory.filePath("other-source.db"));
    EXPECT_FALSE(widget<QCheckBox>("restoreUnknownLineageCheck")->isChecked());
    EXPECT_FALSE(widget<QCheckBox>("restoreConfirmationCheck")->isChecked());
    EXPECT_EQ(bytes(target), original); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalRestoresThroughRealGenerationalGuiWithoutJournal)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config);
    chooseUnreadable(target); prepare();
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done();
    ASSERT_TRUE(terminal); EXPECT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(encryptedState(target), encryptedState(source));
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_TRUE(status().contains(terminal->replacement.recoveryArtifact));
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->acquireLease().unlocked);
    // Explicit authentication, not an automatic reopening or a persistent receipt.
    window->findChild<QLineEdit*>("unlockPathEdit")->setText(target);
    window->findChild<QLineEdit*>("unlockPasswordEdit")->setText(master);
    window->findChild<QPushButton*>("unlockVaultButton")->click();
    EXPECT_TRUE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalWrongMasterDoesNotReplaceOrResolveHistoricalIntent)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); prepare(); ASSERT_NE(execute("fictitious-wrong-master"), nullptr); done();
    EXPECT_TRUE(status().contains("Authentification de la sauvegarde refusée")) << status().toStdString();
    EXPECT_FALSE(status().contains("abandon durable"));
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    VaultOperationGuard reservation; std::string error;
    EXPECT_TRUE(reservation.tryReserve(target.toStdString(), error)) << error;
}
TEST_F(VaultRestoreGuiTest, UnreadableManualRegisteredPrincipalRestoresWithoutJournal)
{
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(principal));
    const auto original = bytes(principal), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(principal); prepare(); EXPECT_EQ(bytes(config), registry);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(terminal->replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->acquireLease().unlocked);
    dialog->reject(); QApplication::processEvents(); unlock();
    EXPECT_TRUE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalModeCannotReplaceReadableUnregisteredVault)
{
    const auto target = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(principal, target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); widget<QPushButton>("restorePrepareButton")->click(); done();
    EXPECT_TRUE(status().contains("Lignée lisible")) << status().toStdString();
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalCancellationBeforeLaunchHasNoPersistentAbandon)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); prepare();
    widget<QPushButton>("restoreCancelButton")->click(); done();
    EXPECT_TRUE(status().contains("annulée avant démarrage"));
    EXPECT_FALSE(status().contains("abandon durable"));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(target), original); EXPECT_EQ(bytes(config), registry);
    VaultOperationGuard reservation; std::string error;
    EXPECT_TRUE(reservation.tryReserve(target.toStdString(), error)) << error;
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalChangedAfterPreparationIsNotExchanged)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); prepare();
    const QByteArray changed("fictitious principal altered after preparation");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target, changed));
    ASSERT_NE(execute(), nullptr); done();
    EXPECT_FALSE(status().startsWith("Restauration confirmée"));
    EXPECT_EQ(bytes(target), changed); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, UnreadablePrincipalLateCancellationDoesNotOfferPersistentRecoveryOrRetry)
{
    const auto target = directory.filePath("unregistered-broken.db");
    ASSERT_NO_FATAL_FAILURE(writeUnreadable(target));
    const auto original = bytes(target), sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    chooseUnreadable(target); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr);
    bool exchanged = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto phase) {
        if (phase == ReplacementCheckpoint::AfterExchange) {
            exchanged = true; widget<QPushButton>("restoreCancelButton")->click();
        }
    });
    done(); EXPECT_TRUE(exchanged);
    EXPECT_TRUE(status().contains("durabilité n'est pas confirmée")) << status().toStdString();
    EXPECT_TRUE(status().contains("Aucun journal de cette restauration"));
    EXPECT_FALSE(status().contains("Annulation confirmée"));
    EXPECT_NE(bytes(target), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    dialog->reject(); QApplication::processEvents();
    chooseUnreadable(directory.filePath("another-broken.db"));
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("aucune nouvelle restauration transitoire"));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    // Switching to a readable principal cannot bypass the same volatile restriction.
    dialog->reject(); QApplication::processEvents(); choose();
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("aucune nouvelle restauration transitoire"));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(config), registry); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, UnsafeWorkerPermissionsAreRefusedBeforeLockOrPersistentPreparation)
{
    useProductionRestorePath();
    const auto fakeWorker = directory.filePath("unsafe-restore-worker");
    QFile file(fakeWorker); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("not executed"), 12); file.close();
    ASSERT_EQ(::chmod(QFile::encodeName(fakeWorker).constData(), 0775), 0);
    passwall::tests::overrideRestoreExecutablePaths(fakeWorker, {});
    const auto reset = qScopeGuard([] { passwall::tests::overrideRestoreExecutablePaths({}, {}); });
    unlock(); const auto lease = window->acquireLease(); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().contains("permissions non sûres"); }, 3000));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, ChangedApplicationInodeIsRefusedBeforeLockOrPersistentPreparation)
{
    useProductionRestorePath();
    const auto otherApplication = directory.filePath("different-passwall-app");
    QFile file(otherApplication); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("not executed"), 12); file.close();
    ASSERT_EQ(::chmod(QFile::encodeName(otherApplication).constData(), 0755), 0);
    passwall::tests::overrideRestoreExecutablePaths({}, otherApplication);
    const auto reset = qScopeGuard([] { passwall::tests::overrideRestoreExecutablePaths({}, {}); });
    unlock(); const auto lease = window->acquireLease(); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().contains("ne correspond plus"); }, 3000));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, WorkerPermissionChangeAfterPreparationIsReportedByTheInterface)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath);
    chooseReadable(principal); prepare(); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_EQ(bytes(registryPath), registryBefore);
    const auto fakeWorker = directory.filePath("late-unsafe-restore-worker");
    QFile file(fakeWorker); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("not executed"), 12); file.close();
    ASSERT_EQ(::chmod(QFile::encodeName(fakeWorker).constData(), 0775), 0);
    passwall::tests::overrideRestoreExecutablePaths(fakeWorker, {});
    const auto reset = qScopeGuard([] { passwall::tests::overrideRestoreExecutablePaths({}, {}); });
    const QPointer<RestoreJob> rejected = execute();
    ASSERT_TRUE(waitFor([&] { return status().contains("permissions non sûres")
        && widget<QPushButton>("restoreCancelButton")->text() == "Fermer"; }, 3000));
    EXPECT_TRUE(!rejected || !rejected->isActive());
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(registryPath), registryBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, ChangingAChosenPathInvalidatesTheConfirmation)
{
    useProductionRestorePath();
    chooseReadable(principal); ASSERT_TRUE(widget<QCheckBox>("restoreConfirmationCheck")->isChecked());
    widget<QLineEdit>("restoreSourceEdit")->setText(directory.filePath("another-source.db"));
    EXPECT_FALSE(widget<QCheckBox>("restoreConfirmationCheck")->isChecked());
    widget<QPushButton>("restorePrepareButton")->click(); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, SourcePickerOffersPwdbAndDbWithAllFilesChoice)
{
    useProductionRestorePath();
    open();
    auto* browse = widget<QPushButton>("restoreSourceEditBrowse");
    ASSERT_NE(browse, nullptr); browse->click(); QApplication::processEvents();
    auto* picker = dialog->findChild<QFileDialog*>(); ASSERT_NE(picker, nullptr);
    EXPECT_TRUE(picker->nameFilters().contains(
        "Sauvegardes PassWall (*.pwdb *.db)"));
    EXPECT_TRUE(picker->nameFilters().contains("Tous les fichiers (*)"));
    picker->reject();
}
TEST_F(VaultRestoreGuiTest, FullGuiChainRestoresExternalBackupPreservesPrincipalConfigurationAndStaysLocked)
{
    const auto originalSource = bytes(source); const auto originalPrincipal = bytes(principal);
    const auto originalState = encryptedState(principal);
    auto preferences = obsoleteBackup(); preferences.retainedVersions = 9;
    ASSERT_NO_FATAL_FAILURE(setObsoleteBackup(preferences));
    unlock(); const auto lease = window->acquireLease();
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    choose(); prepare();
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(config), registry);
    const auto principalAtPreparation = bytes(principal);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_TRUE(bytes(source) == originalSource); EXPECT_TRUE(bytes(principal) != originalPrincipal);
    EXPECT_FALSE(QFile::exists(precaution));
    EXPECT_TRUE(encryptedState(principal) == encryptedState(source)); EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_TRUE(obsoleteBackup() == preferences); expectNoLegacyCatalogue();
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(config), registry);
    ASSERT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    const auto artifact = terminal->replacement.recoveryArtifact;
    ASSERT_FALSE(artifact.isEmpty());
    EXPECT_EQ(bytes(artifact), principalAtPreparation);
    EXPECT_EQ(encryptedState(artifact), originalState);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), master, key, failure));
    std::vector<passwall::models::CredentialSummary> entries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, entries, failure));
    ASSERT_EQ(entries.size(), 1); EXPECT_EQ(entries[0].title, "Fictitious older entry");
    QSettings settings("PassWall", "PassWall"); EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
    EXPECT_FALSE(bytes(settings.fileName()).contains(master)); EXPECT_FALSE(status().contains(master));
    auto response = window->handleNativeRequest(passwall::test::nativeRequest(QJsonObject{{"type", "search_credentials"}, {"url", "https://example.test"}}));
    ASSERT_TRUE(response.hasPayload());
    const auto native = passwall::test::nativeResponse(response);
    EXPECT_FALSE(native["ok"].toBool()); EXPECT_FALSE(native.contains("password"));
}
TEST_F(VaultRestoreGuiTest, ExplicitOtherPrincipalDoesNotRedirectToTheCurrentlyOpenVault)
{
    useProductionRestorePath();
    const auto other = directory.filePath("other-principal.db");
    ASSERT_TRUE(QFile::copy(suite->filePath("current.db"), other));
    unlock(); const auto firstBefore = bytes(principal); chooseReadable(other); prepare(); ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().startsWith("Restauration confirmée")); EXPECT_TRUE(bytes(principal) == firstBefore);
    EXPECT_TRUE(bytes(other) != firstBefore); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, WrongMasterCannotReplaceOrPublishAnUnlockedSession)
{
    const auto before = bytes(principal); choose(); prepare(); ASSERT_NE(execute("fictitious-wrong-master"), nullptr); done();
    EXPECT_TRUE(status().contains("Authentification de la sauvegarde refusée")) << status().toStdString();
    EXPECT_TRUE(bytes(principal) == before);
    EXPECT_FALSE(window->acquireLease().unlocked); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_TRUE(widget<QLineEdit>("restoreMasterPasswordEdit")->text().isEmpty());
    EXPECT_FALSE(status().contains("fictitious-wrong-master"));
    unlock();
}
TEST_F(VaultRestoreGuiTest, InvalidSourceCannotReplacePrincipal)
{
    useProductionRestorePath();
    { QFile f(source); ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate)); ASSERT_EQ(f.write("not-a-vault"), 11); }
    unlock(); const auto lease = window->acquireLease(); const auto before = bytes(principal); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().startsWith("Sauvegarde refusée avant verrouillage"); }, 10000));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(bytes(principal) == before);
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, MissingAndNonRegularSourcesNeverCreatePersistentPreparation)
{
    useProductionRestorePath();
    const auto before = bytes(principal); chooseReadable(principal);
    widget<QLineEdit>("restoreSourceEdit")->setText(directory.filePath("missing.db"));
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().startsWith("Sauvegarde refusée avant verrouillage"); }, 10000));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_TRUE(bytes(principal) == before);

    const auto fifo = directory.filePath("selected-fifo.db");
    ASSERT_EQ(::mkfifo(QFile::encodeName(fifo).constData(), 0600), 0);
    widget<QLineEdit>("restoreSourceEdit")->setText(fifo);
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().startsWith("Sauvegarde refusée avant verrouillage"); }, 10000));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_TRUE(bytes(principal) == before);
}
TEST_F(VaultRestoreGuiTest, StructurallyIncompatibleSqliteNeverCreatesPersistentPreparation)
{
    useProductionRestorePath();
    const auto invalid = directory.filePath("structurally-invalid.db"); sqlite3* database = nullptr;
    ASSERT_EQ(sqlite3_open(QFile::encodeName(invalid).constData(), &database), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(database, "CREATE TABLE unrelated(value TEXT);", nullptr, nullptr, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_close(database), SQLITE_OK);
    ASSERT_EQ(::chmod(QFile::encodeName(invalid).constData(), 0600), 0);
    chooseReadable(principal); widget<QLineEdit>("restoreSourceEdit")->setText(invalid);
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().startsWith("Sauvegarde refusée avant verrouillage"); }, 10000));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, PrincipalItselfCannotBeSelectedAsTheBackupSource)
{
    useProductionRestorePath();
    unlock(); const auto lease = window->acquireLease(); chooseReadable(principal);
    widget<QLineEdit>("restoreSourceEdit")->setText(principal);
    widget<QCheckBox>("restoreConfirmationCheck")->setChecked(true);
    widget<QPushButton>("restorePrepareButton")->click();
    ASSERT_TRUE(waitFor([&] { return status().contains("source est le coffre principal"); }, 10000));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, SourceChangedAfterPrevalidationIsRefusedWithoutPersistentAbandon)
{
    const auto before = encryptedState(principal);
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    choose(); prepare();
    { QFile f(source); ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate)); ASSERT_EQ(f.write("changed-after-prevalidation"), 27); }
    ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().startsWith("Échec avant remplacement")) << status().toStdString();
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(config), registry);
    VaultOperationGuard reservation; std::string error;
    EXPECT_TRUE(reservation.tryReserve(principal.toStdString(), error)) << error;
    EXPECT_EQ(encryptedState(principal), before); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(VaultRestoreGuiTest, DifferentCryptographicLineageCannotReplacePrincipal)
{
    source = directory.filePath("other-lineage.db"); SecureBuffer key(0); std::string error;
    ASSERT_TRUE(VaultLifecycleService::createVault(source.toStdString(), master, key, error)); key = SecureBuffer(0);
    const auto before = bytes(principal); choose(); prepare(); ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().contains("autre lignée de coffre")) << status().toStdString();
    EXPECT_FALSE(status().startsWith("Restauration confirmée")); EXPECT_TRUE(bytes(principal) == before);
}
TEST_F(VaultRestoreGuiTest, NoPrecautionControlEvenWithHistoricalAutomaticDisabled)
{
    ASSERT_FALSE(obsoleteBackup().automatic);
    choose();
    EXPECT_EQ(widget<QLineEdit>("restorePrecautionEdit"), nullptr);
    EXPECT_TRUE(widget<QLabel>("restorePolicyLabel")->text().contains("aucun journal de restauration"));
    prepare();
    ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_FALSE(QFile::exists(precaution));
}
TEST_F(VaultRestoreGuiTest, UnrelatedExistingPrecautionFileIsNeverTouched)
{
    { QFile f(precaution); ASSERT_TRUE(f.open(QIODevice::WriteOnly)); ASSERT_EQ(f.write("keep"), 4); }
    const auto before = bytes(principal); const auto sourceBefore = bytes(source);
    choose(); prepare();
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done(); ASSERT_TRUE(terminal); ASSERT_TRUE(terminal->replacementStatusKnown);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(precaution), QByteArray("keep"));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(config), registry);
    ASSERT_EQ(terminal->replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), before);
}
TEST_F(VaultRestoreGuiTest, AutomaticPolicyDoesNotRequireExtraCopyOrAvailableAutomaticDestination)
{
    window.reset(); auto p = obsoleteBackup(); p.automatic = true; p.directory = directory.filePath("absent-device/backups");
    ASSERT_NO_FATAL_FAILURE(setObsoleteBackup(p)); newWindow();
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    choose(); prepare();
    auto* job = execute(); ASSERT_NE(job, nullptr); bool copyPhaseSeen = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto point) {
        if (point == ReplacementCheckpoint::SourceAuthenticated) {
            copyPhaseSeen = true;
            EXPECT_TRUE(status().startsWith("Sauvegarde authentifiée"));
            EXPECT_FALSE(status().contains("Copie de précaution confirmée"));
        }
    });
    done(); EXPECT_TRUE(copyPhaseSeen);
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_FALSE(QFile::exists(precaution)); EXPECT_FALSE(QFile::exists(p.directory));
    EXPECT_TRUE(obsoleteBackup() == p); EXPECT_EQ(bytes(config), registry); expectNoLegacyCatalogue();
}
#ifdef PASSWALL_GUI_TESTING
TEST_F(VaultRestoreGuiTest,
    GenerationalRestoresWithoutPrecautionDespiteHistoricalAutomaticTrue)
{
    window.reset();
    QApplication::processEvents();
    auto preferences = obsoleteBackup();
    preferences.automatic = true;
    preferences.directory = directory.filePath("unused-historical-destination");
    ASSERT_NO_FATAL_FAILURE(setObsoleteBackup(preferences));
    newGenerationalWindow();

    const auto principalBefore = bytes(principal);
    const auto sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config);
    chooseReadable(principal);
    EXPECT_EQ(widget<QLineEdit>("restorePrecautionEdit"), nullptr);
    EXPECT_TRUE(widget<QLabel>("restorePolicyLabel")->text().contains(
        "aucun journal de restauration ne sera créé"));
    prepare();
    auto* job = execute();
    ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    bool phaseSeen = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(),
        [&](auto point) {
            if (point == ReplacementCheckpoint::SourceAuthenticated) {
                phaseSeen = true;
                EXPECT_TRUE(status().startsWith(
                    "Sauvegarde authentifiée"));
            }
        });
    done();
    EXPECT_TRUE(phaseSeen);
    EXPECT_TRUE(status().startsWith("Restauration confirmée"))
        << status().toStdString();
    EXPECT_FALSE(QFile::exists(precaution));
    EXPECT_FALSE(QFile::exists(preferences.directory));
    EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_TRUE(obsoleteBackup() == preferences);
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(config), registry);
    ASSERT_TRUE(terminal); ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), principalBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
}

TEST_F(VaultRestoreGuiTest,
    GenerationalRestoresWithoutPrecautionWithGlobalPreferencesAndHistoricalAutomaticFalse)
{
    const QString globalRoot = directory.filePath("configured-generation-root");
    ASSERT_TRUE(QDir().mkpath(globalRoot));
    const auto saved = GlobalBackupPreferencesStore().save({globalRoot, 7});
    ASSERT_TRUE(saved.valid()) << saved.diagnostic.toStdString();
    ASSERT_FALSE(obsoleteBackup().automatic);

    window.reset();
    QApplication::processEvents();
    newGenerationalWindow();
    const auto principalBefore = bytes(principal);
    const auto sourceBefore = bytes(source);
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config);
    chooseReadable(principal);
    EXPECT_EQ(widget<QLineEdit>("restorePrecautionEdit"), nullptr);
    prepare();
    auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { terminal = std::move(value); });
    done();
    EXPECT_TRUE(status().startsWith("Restauration confirmée")) << status().toStdString();
    EXPECT_FALSE(QFile::exists(precaution));
    EXPECT_TRUE(QDir(globalRoot).isEmpty());
    EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(encryptedState(principal), encryptedState(source));
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(config), registry);
    ASSERT_TRUE(terminal); ASSERT_FALSE(terminal->replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(terminal->replacement.recoveryArtifact), principalBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
}
#endif
TEST_F(VaultRestoreGuiTest, SecurityLockWipesMasterBeforePositiveGlobalAcknowledgement)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath);
    chooseReadable(principal); prepare(); widget<QLineEdit>("restoreMasterPasswordEdit")->setText(master); bool acknowledged = false;
    window->requestExternalLock([&](bool clean) {
        acknowledged = clean; EXPECT_TRUE(widget<QLineEdit>("restoreMasterPasswordEdit")->text().isEmpty());
    });
    EXPECT_TRUE(widget<QLineEdit>("restoreMasterPasswordEdit")->text().isEmpty());
    ASSERT_TRUE(waitFor([&] { return acknowledged; }));
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_FALSE(window->findChild<RestoreJob*>()); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(registryPath), registryBefore);
}
TEST_F(VaultRestoreGuiTest, InactivitySettingDuringSensitiveWorkerNeitherReopensNorCancelsRestore)
{
    useProductionRestorePath();
    Hold hold(directory.filePath("policy-worker-fifo"), "PW_RESTORE_HOLD_PHASE", "0"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr);
    ASSERT_TRUE(job->isActive()) << status().toStdString();
    bool sensitive = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto phase) {
        sensitive = phase == ReplacementCheckpoint::BeforeWork;
    });
    ASSERT_TRUE(waitFor([&] { return sensitive; }));
    auto* timer = window->findChild<QTimer*>("vaultInactivityTimer"); ASSERT_NE(timer, nullptr);
    ASSERT_FALSE(timer->isActive());
    QTimer::singleShot(0, window.get(), [&] {
        auto* setting = window->findChild<QInputDialog*>("autoLockDurationDialog"); ASSERT_NE(setting, nullptr);
        setting->findChild<QComboBox*>()->setCurrentIndex(4); setting->accept();
    });
    window->findChild<QAction*>("autoLockDurationAction")->trigger();
    EXPECT_FALSE(timer->isActive()); EXPECT_FALSE(window->acquireLease().unlocked); EXPECT_TRUE(job->isActive());
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("security/autoLockMinutes").toInt(), 60);
    hold.release(); done();
    EXPECT_TRUE(status().startsWith("Restauration confirmée")); EXPECT_FALSE(timer->isActive());
    unlock(); EXPECT_TRUE(timer->isActive()); EXPECT_EQ(timer->interval(), 3'600'000);
}
TEST_F(VaultRestoreGuiTest, LatePreparationAfterSecurityLockCannotAuthorizeOrEnablePassword)
{
    useProductionRestorePath();
    chooseReadable(principal); bool settled = false, current = true;
    auto* controller = window->findChild<VaultRestoreController*>(); ASSERT_NE(controller, nullptr);
    QObject::connect(controller, &VaultRestoreController::preparationSettled, window.get(), [&](bool c) { settled = true; current = c; });
    widget<QPushButton>("restorePrepareButton")->click();
    window->requestExternalLock([](bool) {}); // Before queued completion, regardless of the background I/O speed.
    ASSERT_TRUE(waitFor([&] { return settled; }, 10000)); EXPECT_FALSE(current);
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled()); EXPECT_FALSE(window->findChild<RestoreJob*>());
}
TEST_F(VaultRestoreGuiTest, IncompatibleReservationRefusesTheRealPreparation)
{
    useProductionRestorePath();
    passwall::storage::VaultOperationGuard guard; std::string error; ASSERT_TRUE(guard.tryReserve(principal.toStdString(), error));
    chooseReadable(principal); bool settled = false;
    QObject::connect(window->findChild<VaultRestoreController*>(), &VaultRestoreController::preparationSettled,
        window.get(), [&](bool) { settled = true; });
    widget<QPushButton>("restorePrepareButton")->click(); ASSERT_TRUE(waitFor([&] { return settled; }));
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled()); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
}
TEST_F(VaultRestoreGuiTest, ChangedHistoricalBackupPreferencesDoNotInvalidatePhysicalConsent)
{
    const auto before = bytes(principal);
    choose(); auto p = obsoleteBackup(); p.retainedVersions = 12;
    ASSERT_NO_FATAL_FAILURE(setObsoleteBackup(p));
    prepare();
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(obsoleteBackup().retainedVersions, 12);
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    widget<QPushButton>("restoreCancelButton")->click(); done();
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(obsoleteBackup().retainedVersions, 12);
    EXPECT_EQ(bytes(principal), before);
}
TEST_F(VaultRestoreGuiTest, ChangedPhysicalSelectionBetweenPrevalidationAndReservationIsRefused)
{
    useProductionRestorePath();
    unlock(); chooseReadable(principal);
    const auto original = bytes(principal), sourceBytes = bytes(source);
    const auto retained = directory.filePath("original-principal.db");
    const auto config = VaultPreferencesStore().fileName(); const auto registry = bytes(config);
    bool swapped = false, settled = false;
    QObject observer; // Disconnect callbacks before the captured locals go out of scope.
    QObject::connect(window.get(), &MainWindow::vaultSessionInvalidated, &observer, [&] {
        if (swapped) return;
        swapped = true;
        EXPECT_TRUE(QFile::rename(principal, retained));
        EXPECT_TRUE(QFile::copy(source, principal));
    });
    QObject::connect(window->findChild<VaultRestoreController*>(), &VaultRestoreController::preparationSettled,
        &observer, [&](bool) { settled = true; });
    widget<QPushButton>("restorePrepareButton")->click(); ASSERT_TRUE(waitFor([&] { return settled; }, 10000));
    ASSERT_TRUE(swapped);
    EXPECT_FALSE(widget<QLineEdit>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(config), registry);
    EXPECT_EQ(bytes(principal), sourceBytes); EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(retained), original);
    VaultOperationGuard guard; std::string failure;
    EXPECT_TRUE(guard.tryReserve(principal.toStdString(), failure)) << failure;
}
TEST_F(VaultRestoreGuiTest, CancellationBeforeEngagementUsesTheRealJobAndKeepsPrincipal)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath);
    const auto before = bytes(principal); chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr);
    bool observed = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto p) {
        if (p == ReplacementCheckpoint::BeforeArm) { observed = true; widget<QPushButton>("restoreCancelButton")->click(); }
    });
    done(); EXPECT_TRUE(observed); EXPECT_TRUE(status().contains("Annulation confirmée avant engagement")) << status().toStdString();
    EXPECT_TRUE(bytes(principal) == before); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_EQ(bytes(registryPath), registryBefore);
    VaultOperationGuard guard; std::string error;
    EXPECT_TRUE(guard.tryReserve(principal.toStdString(), error)) << error;
}
TEST_F(VaultRestoreGuiTest, LateCancellationNeverClaimsThatAnExchangedPrincipalWasNotReplaced)
{
    useProductionRestorePath();
    const auto before = bytes(principal); chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr);
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto p) {
        if (p == ReplacementCheckpoint::AfterExchange) widget<QPushButton>("restoreCancelButton")->click();
    });
    done(); EXPECT_TRUE(status().contains("durabilité n'est pas confirmée"));
    EXPECT_TRUE(bytes(principal) != before); EXPECT_FALSE(status().contains("Annulation confirmée"));
}
TEST_F(VaultRestoreGuiTest, ReceivedBusinessResultIsNotSuccessUntilActualProcessTermination)
{
    useProductionRestorePath();
    Hold hold(directory.filePath("result-fifo"), "PW_RESTORE_HOLD_RESULT"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr); bool received = false;
    QObject::connect(job, &RestoreJob::resultReceived, window.get(), [&](auto) { received = true; });
    ASSERT_TRUE(waitFor([&] { return received; }, 15000)); EXPECT_TRUE(job->isActive());
    EXPECT_TRUE(status().contains("Attente de la terminaison")); EXPECT_FALSE(status().startsWith("Restauration confirmée"));
    VaultOperationGuard guard; std::string error;
    EXPECT_FALSE(guard.tryReserve(principal.toStdString(), error));
    EXPECT_FALSE(widget<QProgressBar>("restoreActivity")->isHidden()); hold.release(); done();
    error.clear(); EXPECT_TRUE(guard.tryReserve(principal.toStdString(), error)) << error;
    EXPECT_TRUE(status().startsWith("Restauration confirmée"));
}
TEST_F(VaultRestoreGuiTest, ClosingTransientDialogRetainsReservationUntilActualTerminationWithoutJournal)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath), original = bytes(principal), sourceBefore = bytes(source);
    Hold hold(directory.filePath("transient-close-fifo"), "PW_RESTORE_HOLD_PHASE", "0"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); EXPECT_EQ(bytes(registryPath), registryBefore);
    auto* job = execute(); ASSERT_NE(job, nullptr);
    bool phaseSeen = false, terminated = false;
    std::optional<RestoreResult> result;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto) { phaseSeen = true; });
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto value) { result = std::move(value); });
    QObject::connect(job, &RestoreJob::processTerminated, window.get(), [&] { terminated = true; });
    ASSERT_TRUE(waitFor([&] { return phaseSeen; })); dialog->reject();
    EXPECT_TRUE(job->isActive()); VaultOperationGuard access; std::string error;
    EXPECT_FALSE(access.tryReserve(principal.toStdString(), error));
    EXPECT_EQ(bytes(registryPath), registryBefore);
    hold.release(); ASSERT_TRUE(waitFor([&] { return terminated; }, 10000));
    ASSERT_TRUE(result); ASSERT_TRUE(result->replacementStatusKnown);
    EXPECT_EQ(result->outcome, RestoreOutcome::EngineResult);
    EXPECT_EQ(result->replacement.outcome, ReplacementOutcome::CancelledBeforeEngagement);
    EXPECT_FALSE(result->replacement.operationId.isEmpty());
    EXPECT_EQ(bytes(principal), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(registryPath), registryBefore);
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_FALSE(window->acquireLease().unlocked);
    error.clear(); ASSERT_TRUE(access.tryReserve(principal.toStdString(), error)) << error;
    access.reset(); error.clear();
    EXPECT_TRUE(access.tryReserve(principal.toStdString(), error)) << error;
}
TEST_F(VaultRestoreGuiTest, DestroyingMainWindowDoesNotWaitForTheHeldChildOrReleaseItsReservation)
{
    useProductionRestorePath();
    Hold hold(directory.filePath("phase-fifo"), "PW_RESTORE_HOLD_PHASE", "0"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr); bool seen = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto) { seen = true; });
    ASSERT_TRUE(waitFor([&] { return seen; }));
    QElapsedTimer time; time.start(); window.reset(); EXPECT_LT(time.elapsed(), 1000);
    passwall::storage::VaultOperationGuard access; std::string error;
    EXPECT_FALSE(access.tryReserve(principal.toStdString(), error)); hold.release();
    ASSERT_TRUE(waitFor([&] { return access.tryReserve(principal.toStdString(), error); }, 10000));
}
TEST_F(VaultRestoreGuiTest, RepeatedMenuRequestsCannotStartAnotherConcurrentRestoration)
{
    useProductionRestorePath();
    Hold hold(directory.filePath("phase-fifo"), "PW_RESTORE_HOLD_PHASE", "0"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr); bool seen = false;
    QObject::connect(job, &RestoreJob::phaseChanged, window.get(), [&](auto) { seen = true; });
    ASSERT_TRUE(waitFor([&] { return seen; })); const auto original = dialog;
    window->findChild<QAction*>("restoreVaultAction")->trigger(); EXPECT_TRUE(dialog == original);
    widget<QPushButton>("restorePrepareButton")->click(); EXPECT_EQ(window->findChildren<RestoreJob*>().size(), 1);
    widget<QPushButton>("restoreCancelButton")->click(); hold.release(); done();
}
TEST_F(VaultRestoreGuiTest, UnknownSupervisionCannotBeUpgradedByALateBusinessNotification)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath);
    const auto reset = qScopeGuard([] { passwall::tests::releaseGuiRestoreStop(); });
    passwall::tests::suppressGuiStopsForRestore(true);
    Hold hold(directory.filePath("result-fifo"), "PW_RESTORE_HOLD_RESULT"); ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare(); auto* job = execute(); ASSERT_NE(job, nullptr);
    std::optional<RestoreResult> business; bool unknown = false;
    QObject::connect(job, &RestoreJob::resultReceived, window.get(), [&](auto r) { business = r; });
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto r) { unknown = r.outcome == RestoreOutcome::Unknown; });
    ASSERT_TRUE(waitFor([&] { return business.has_value(); }, 15000));
    widget<QPushButton>("restoreCancelButton")->click(); ASSERT_TRUE(waitFor([&] { return unknown; }, 7000));
    EXPECT_TRUE(job->isActive()); EXPECT_TRUE(status().startsWith("Résultat incertain"));
    VaultOperationGuard guard; std::string error;
    EXPECT_FALSE(guard.tryReserve(principal.toStdString(), error));
    EXPECT_EQ(bytes(registryPath), registryBefore);
    // Consumer-order fault only; real worker/result/Unknown above. Never an authority issuer.
    emit job->resultReceived(*business);
    EXPECT_TRUE(status().startsWith("Résultat incertain"));
    hold.release(); done(); EXPECT_TRUE(status().startsWith("Résultat incertain"));
    EXPECT_FALSE(window->acquireLease().unlocked);
    error.clear(); EXPECT_TRUE(guard.tryReserve(principal.toStdString(), error)) << error;
    guard.reset();
    dialog->reject(); QApplication::processEvents(); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("aucune nouvelle restauration transitoire")) << status().toStdString();
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    EXPECT_EQ(bytes(registryPath), registryBefore);
}
TEST_F(VaultRestoreGuiTest, TransientWrongPasswordWaitsForTerminationWithoutPersistentAbandon)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath), original = bytes(principal), sourceBefore = bytes(source);
    Hold hold(directory.filePath("transient-wrong-master-result-fifo"), "PW_RESTORE_HOLD_RESULT");
    ASSERT_GE(hold.fd, 0);
    chooseReadable(principal); prepare();
    EXPECT_EQ(bytes(registryPath), registryBefore);
    auto* job = execute("fictitious-wrong-master"); ASSERT_NE(job, nullptr);
    bool received = false, terminated = false;
    std::optional<RestoreResult> terminal;
    QObject::connect(job, &RestoreJob::resultReceived, window.get(), [&](const auto& result) {
        received = result.outcome == RestoreOutcome::SourceAuthenticationFailed;
    });
    QObject::connect(job, &RestoreJob::finished, window.get(), [&](auto result) { terminal = std::move(result); });
    QObject::connect(job, &RestoreJob::processTerminated, window.get(), [&] { terminated = true; });
    ASSERT_TRUE(waitFor([&] { return received; }, 15000));
    ASSERT_TRUE(job->isActive()); EXPECT_FALSE(terminated);
    EXPECT_TRUE(status().contains("Attente de la terminaison effective"));
    VaultOperationGuard guard; std::string error;
    EXPECT_FALSE(guard.tryReserve(principal.toStdString(), error));
    EXPECT_EQ(bytes(registryPath), registryBefore);
    hold.release(); done();
    EXPECT_TRUE(terminated); ASSERT_TRUE(terminal);
    EXPECT_EQ(terminal->outcome, RestoreOutcome::SourceAuthenticationFailed);
    EXPECT_TRUE(terminal->replacementStatusKnown);
    EXPECT_EQ(terminal->replacement.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(status().contains("Authentification de la sauvegarde refusée"));
    EXPECT_FALSE(status().contains("fictitious-wrong-master"));
    EXPECT_EQ(bytes(registryPath), registryBefore);
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(principal), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_FALSE(window->acquireLease().unlocked);
    error.clear(); ASSERT_TRUE(guard.tryReserve(principal.toStdString(), error)) << error;
    guard.reset();
    // A confirmed non-engagement is not an uncertain result: a new explicit
    // preparation may be admitted, but it must still require authentication.
    dialog->reject(); QApplication::processEvents();
    chooseReadable(principal); prepare();
    EXPECT_EQ(bytes(registryPath), registryBefore);
    widget<QPushButton>("restoreCancelButton")->click(); done();
    EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName()));
    EXPECT_EQ(bytes(registryPath), registryBefore);
}
TEST_F(VaultRestoreGuiTest, CancellingPasswordEntryReleasesTransientPreparationAndNeverOpensTheVault)
{
    useProductionRestorePath();
    const auto registryPath = VaultPreferencesStore().fileName();
    const auto registryBefore = bytes(registryPath);
    const auto before = encryptedState(principal); chooseReadable(principal); prepare();
    widget<QLineEdit>("restoreMasterPasswordEdit")->setText(master);
    widget<QPushButton>("restoreCancelButton")->click(); done();
    EXPECT_TRUE(status().contains("annulée avant démarrage")) << status().toStdString(); EXPECT_TRUE(passwall::tests::noRetiredRestoreEvidence(VaultPreferencesStore().fileName())); EXPECT_EQ(bytes(registryPath), registryBefore);
    EXPECT_EQ(encryptedState(principal), before); EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(window->findChild<RestoreJob*>()); unlock();
}
// Real worker interruption on the production restoration path. No recovery
// journal or action is needed to preserve both sides of the atomic exchange.
TEST_F(VaultRestoreGuiTest, TransientWorkerCrashBeforeExchangeRetainsPrincipalAndCandidate)
{
    useProductionRestorePath();
    qputenv("PW_RESTORE_CRASH_PHASE", QByteArray::number(int(ReplacementCheckpoint::BeforeExchange)));
    const auto reset = qScopeGuard([] { qunsetenv("PW_RESTORE_CRASH_PHASE"); });
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config), original = bytes(principal), sourceBefore = bytes(source);
    const auto sourceState = encryptedState(source);
    chooseReadable(principal); prepare(); ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().startsWith("Résultat incertain")) << status().toStdString();
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(principal), original); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry);
    const auto candidates = QDir(directory.path()).entryList({".passwall-restore-*"}, QDir::Dirs | QDir::Hidden | QDir::NoDotAndDotDot);
    ASSERT_EQ(candidates.size(), 1);
    const auto artifact = directory.filePath(candidates.front() + "/candidate.db");
    ASSERT_TRUE(QFile::exists(artifact)); EXPECT_EQ(encryptedState(artifact), sourceState);
    const auto candidate = bytes(artifact);
    dialog->reject(); QApplication::processEvents(); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("aucune nouvelle restauration transitoire"));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    qunsetenv("PW_RESTORE_CRASH_PHASE");
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    EXPECT_EQ(window->findChild<QAction*>("recoverVaultAction"), nullptr);
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(principal), original); EXPECT_EQ(bytes(artifact), candidate);
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(bytes(config), registry);
    unlock();
}
TEST_F(VaultRestoreGuiTest, TransientWorkerCrashAfterExchangeRetainsOldPrincipalWithoutAutomaticExchange)
{
    useProductionRestorePath();
    qputenv("PW_RESTORE_CRASH_PHASE", QByteArray::number(int(ReplacementCheckpoint::AfterExchange)));
    const auto reset = qScopeGuard([] { qunsetenv("PW_RESTORE_CRASH_PHASE"); });
    const auto config = VaultPreferencesStore().fileName();
    const auto registry = bytes(config), original = bytes(principal), sourceBefore = bytes(source);
    const auto sourceState = encryptedState(source);
    chooseReadable(principal); prepare(); ASSERT_NE(execute(), nullptr); done();
    EXPECT_TRUE(status().startsWith("Résultat incertain")) << status().toStdString();
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(encryptedState(principal), sourceState); EXPECT_EQ(bytes(source), sourceBefore);
    EXPECT_EQ(bytes(config), registry);
    const auto candidates = QDir(directory.path()).entryList({".passwall-restore-*"}, QDir::Dirs | QDir::Hidden | QDir::NoDotAndDotDot);
    ASSERT_EQ(candidates.size(), 1);
    const auto artifact = directory.filePath(candidates.front() + "/candidate.db");
    ASSERT_TRUE(QFile::exists(artifact)); EXPECT_EQ(bytes(artifact), original);
    const auto restored = bytes(principal);
    dialog->reject(); QApplication::processEvents(); chooseReadable(principal);
    widget<QPushButton>("restorePrepareButton")->click();
    EXPECT_TRUE(status().contains("aucune nouvelle restauration transitoire"));
    EXPECT_FALSE(window->findChild<RestoreJob*>());
    qunsetenv("PW_RESTORE_CRASH_PHASE");
    window.reset(); QApplication::processEvents(); newGenerationalWindow();
    EXPECT_EQ(window->findChild<QAction*>("recoverVaultAction"), nullptr);
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(bytes(principal), restored); EXPECT_EQ(bytes(artifact), original);
    EXPECT_EQ(bytes(source), sourceBefore); EXPECT_EQ(bytes(config), registry);
    unlock();
}
TEST(VaultRestoreDialogTest, Utf8PasswordIsExactAndGuiFieldIsClearedBeforeReturningOwnership)
{
    VaultRestoreDialog dialog; const QString value = QStringLiteral("  fictif-é-密碼  ");
    dialog.findChild<QLineEdit*>("restoreMasterPasswordEdit")->setText(value);
    const auto expected = value.toUtf8(); auto owned = dialog.takePassword();
    EXPECT_TRUE(owned.size() == std::size_t(expected.size()) && std::memcmp(owned.data(), expected.constData(), owned.size()) == 0);
    EXPECT_FALSE(dialog.hasPassword());
}
class VaultRestoreResultTest : public ::testing::TestWithParam<ReplacementOutcome> {};
TEST_P(VaultRestoreResultTest, EachOutcomeHasConservativePresentationAndNeverSucceedsBeforeTermination)
{
    RestoreResult r; r.outcome = RestoreOutcome::EngineResult; r.replacementStatusKnown = true;
    r.replacement.outcome = GetParam(); r.replacement.finalization.state = ReplacementFinalizationState::Resolved;
    EXPECT_FALSE(VaultRestoreDialog::resultMessage(r, false, true).startsWith("Restauration confirmée"));
    EXPECT_FALSE(VaultRestoreDialog::resultMessage(r, true, false).startsWith("Restauration confirmée"));
    EXPECT_EQ(VaultRestoreDialog::resultMessage(r, true, true).startsWith("Restauration confirmée"), GetParam() == ReplacementOutcome::Replaced);
    r.outcome = RestoreOutcome::Unknown;
    EXPECT_TRUE(VaultRestoreDialog::resultMessage(r, true, true).startsWith("Résultat incertain"));
}
INSTANTIATE_TEST_SUITE_P(Outcomes, VaultRestoreResultTest, ::testing::Values(ReplacementOutcome::NotReplaced,
    ReplacementOutcome::CancelledBeforeEngagement, ReplacementOutcome::EngagedRecoveryRequired,
    ReplacementOutcome::ReplacedDurabilityUnconfirmed, ReplacementOutcome::ReplacedFinalizationPending, ReplacementOutcome::Replaced));
} // namespace
