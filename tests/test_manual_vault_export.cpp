#include "gui/main_window.hpp"
#include "gui/credential_editor_context.hpp"
#include "gui/global_backup_preferences_controller.hpp"
#include "services/backup_job.hpp"
#include "services/automatic_backup_coordinator.hpp"
#include "services/global_backup_preferences_store.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/credential_service.hpp"
#include "storage/vault_operation_guard.hpp"
#include "storage/vault_storage.hpp"
#include "services/vault_file_identity.hpp"

#include <gtest/gtest.h>
#include <sodium.h>
#include <QApplication>
#include <QDialogButtonBox>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QProgressBar>
#include <QProcess>
#include <QPushButton>
#include <QScopeGuard>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTemporaryDir>
#include <QTextEdit>
#include <QThread>
#include <QTimer>
#include <QVector>
#include <functional>
#include <memory>

namespace {
using passwall::gui::MainWindow;
using passwall::services::BackupJob;
struct LaunchProbe {
    QString executable, fakeMode, source, destination;
    int starts = 0;
    std::function<void()> beforeStart;
};
thread_local LaunchProbe* activeExportProbe = nullptr;
thread_local QString settingsWorkerOverride;
thread_local bool suppressExportStops = false;
thread_local QPointer<QProcess> suppressedExportProcess;
bool until(const std::function<bool()>& predicate, int limit = 7000)
{
    QElapsedTimer timer; timer.start();
    while (!predicate() && timer.elapsed() < limit) {
        QApplication::processEvents(QEventLoop::AllEvents, 5);
        QThread::msleep(1);
    }
    return predicate();
}
} // namespace

extern "C" void realExportKill(QProcess*) asm("__real__ZN8QProcess4killEv");
extern "C" void wrappedExportKill(QProcess*) asm("__wrap__ZN8QProcess4killEv");
extern "C" void wrappedExportKill(QProcess* process)
{
    if (suppressExportStops) suppressedExportProcess = process;
    else realExportKill(process);
}
extern "C" void realExportTerminate(QProcess*) asm("__real__ZN8QProcess9terminateEv");
extern "C" void wrappedExportTerminate(QProcess*) asm("__wrap__ZN8QProcess9terminateEv");
extern "C" void wrappedExportTerminate(QProcess* process)
{
    if (suppressExportStops) suppressedExportProcess = process;
    else realExportTerminate(process);
}

// Reuse the same isolated Qt stop wrappers for the restore supervisor tests.
// This models an unconfirmed stop, not an actual unkillable kernel process.
namespace passwall::tests {
void setBackupSettingsTestWorker(QString path) { settingsWorkerOverride = std::move(path); }
void suppressGuiStopsForRestore(bool value) { suppressExportStops = value; }
bool guiRestoreStopWasRequested() { return !suppressedExportProcess.isNull(); }
void releaseGuiRestoreStop() {
    suppressExportStops = false;
    if (suppressedExportProcess) realExportKill(suppressedExportProcess);
    suppressedExportProcess.clear();
}
}

// Test-only linker instrumentation. No factory, executable override or fake
// locking implementation is exposed in the production MainWindow API.
extern "C" QString realWorkerPath() asm("__real__ZN8passwall8services9BackupJob17siblingWorkerPathEv");
extern "C" QString wrappedWorkerPath() asm("__wrap__ZN8passwall8services9BackupJob17siblingWorkerPathEv");
extern "C" QString wrappedWorkerPath()
{
    if (!activeExportProbe && !settingsWorkerOverride.isEmpty()) return settingsWorkerOverride;
    return activeExportProbe && !activeExportProbe->executable.isEmpty()
        ? activeExportProbe->executable : realWorkerPath();
}
// Probe the actual production export boundary, after exclusive admission.
using passwall::storage::VaultOperationGuard;
using passwall::services::SnapshotDirectoryIdentity;
extern "C" bool realReservedBackupStart(BackupJob*, const QString&, const QString&,
    VaultOperationGuard, BackupJob::Finalizer, std::optional<SnapshotDirectoryIdentity>)
    asm("__real__ZN8passwall8services9BackupJob13startReservedERK7QStringS4_NS_7storage19VaultOperationGuardESt8functionIFvRNS0_12BackupResultERKS6_EESt8optionalINS0_25SnapshotDirectoryIdentityEE");
extern "C" bool wrappedReservedBackupStart(BackupJob*, const QString&, const QString&,
    VaultOperationGuard, BackupJob::Finalizer, std::optional<SnapshotDirectoryIdentity>)
    asm("__wrap__ZN8passwall8services9BackupJob13startReservedERK7QStringS4_NS_7storage19VaultOperationGuardESt8functionIFvRNS0_12BackupResultERKS6_EESt8optionalINS0_25SnapshotDirectoryIdentityEE");
extern "C" bool wrappedReservedBackupStart(BackupJob* job, const QString& source,
    const QString& destination, VaultOperationGuard reservation, BackupJob::Finalizer finalize,
    std::optional<SnapshotDirectoryIdentity> directory)
{
    if (activeExportProbe) {
        auto& probe = *activeExportProbe;
        ++probe.starts; probe.source = source; probe.destination = destination;
        std::string error;
        EXPECT_TRUE(reservation.matchesReservation(source.toStdString(), error)) << error;
        if (probe.beforeStart) probe.beforeStart();
        if (!probe.fakeMode.isEmpty()) {
            // Keep the real reserved source; select only the fake peer's behavior.
            QFile mode(source + ".fake-mode");
            if (!mode.open(QIODevice::WriteOnly) || mode.write(probe.fakeMode.toUtf8()) < 0)
                return false;
        }
    }
    return realReservedBackupStart(job, source, destination, std::move(reservation),
        std::move(finalize), directory);
}

namespace {
class ManualVaultExportTest : public ::testing::Test {
protected:
    static inline std::unique_ptr<QTemporaryDir> suite;
    static inline passwall::models::EntryId entryId{};
    QTemporaryDir directory{QStringLiteral("/tmp/passwall-manual-export-case-XXXXXX")};
    std::unique_ptr<MainWindow> window;
    QString source, destination;
    LaunchProbe probe;

    static void SetUpTestSuite()
    {
        ASSERT_GE(sodium_init(), 0);
        suite = std::make_unique<QTemporaryDir>(QStringLiteral("/tmp/passwall-manual-export-suite-XXXXXX"));
        ASSERT_TRUE(suite->isValid());
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, suite->path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, suite->path());
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
        passwall::core::SecureBuffer key(0);
        std::string error;
        const auto path = suite->filePath("template.pwdb").toStdString();
        passwall::services::VaultFileIdentity identity;
        ASSERT_TRUE(passwall::services::VaultLifecycleService::createVault(
            path, "fictitious-export-master", key, error, &identity));
        passwall::models::Credential credential;
        const auto wipe = qScopeGuard([&] { passwall::gui::detail::wipeCredential(credential); });
        credential.title = "Fictitious export entry";
        credential.username = "fictitious-user";
        credential.password = "fictitious-export-password";
        credential.notes = "Fictitious notes";
        ASSERT_TRUE(passwall::services::CredentialService::add(path, key, credential, error,
            passwall::services::BackupTriggerMode::Generational, &identity));
        entryId = credential.id;
    }
    static void TearDownTestSuite() { suite.reset(); }
    void SetUp() override
    {
        ASSERT_TRUE(directory.isValid());
        source = directory.filePath("source.pwdb");
        destination = directory.filePath("backup.pwdb");
        ASSERT_TRUE(QFile::copy(suite->filePath("template.pwdb"), source));
        QSettings settings("PassWall", "PassWall");
        settings.clear(); settings.setValue("security/autoLockMinutes", 1);
        window = MainWindow::createForGenerationalTests();
        window->setLifecycleProtectionValidator([] { return true; }, [] {});
        window->setLifecycleProtectionAvailable(true);
        window->show();
        activeExportProbe = &probe;
        bounded([&] { unlock(source); });
        ASSERT_TRUE(window->acquireLease().unlocked);
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
        ASSERT_FALSE(settings.contains("vaultRegistry/data"));
        ASSERT_TRUE(button("exportVaultButton")->isEnabled());
    }
    void TearDown() override
    {
        probe.beforeStart = {};
        window.reset();
        activeExportProbe = nullptr;
        QApplication::processEvents();
        QApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
    QPushButton* button(const char* name) const
    {
        return window->findChild<QPushButton*>(QString::fromLatin1(name));
    }
    QTimer* inactivity() const { return window->findChild<QTimer*>("vaultInactivityTimer"); }
    void unlock(const QString& path)
    {
        button("openPageButton")->click();
        window->findChild<QLineEdit*>("unlockPathEdit")->setText(path);
        window->findChild<QLineEdit*>("unlockPasswordEdit")->setText("fictitious-export-master");
        button("unlockVaultButton")->click();
    }
    void prepareGenerationalAutomatic(bool commit)
    {
        using namespace passwall::services;
        window.reset();
        QApplication::processEvents();
        const auto folder = directory.filePath("automatic");
        ASSERT_TRUE(QDir().mkpath(folder));
        ASSERT_TRUE(QFile::setPermissions(folder,
            QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        ASSERT_TRUE(GlobalBackupPreferencesStore().save({folder, 7}).valid());
        window = MainWindow::createForGenerationalTests();
        window->setLifecycleProtectionValidator([] { return true; }, [] {});
        window->setLifecycleProtectionAvailable(true);
        auto* automatic = window->findChild<AutomaticBackupCoordinator*>(
            QStringLiteral("automaticBackupCoordinator"));
        auto* preferences = window->findChild<
            passwall::gui::GlobalBackupPreferencesController*>();
        ASSERT_NE(automatic, nullptr);
        ASSERT_NE(preferences, nullptr);
        ASSERT_EQ(automatic->triggerMode(), BackupTriggerMode::Generational);
        bool preferencesReady = false;
        QObject observer;
        QObject::connect(preferences,
            &passwall::gui::GlobalBackupPreferencesController::readSettled,
            &observer, [&](GlobalBackupPreferencesStatus status) {
                EXPECT_EQ(status, GlobalBackupPreferencesStatus::Valid);
                preferencesReady = status == GlobalBackupPreferencesStatus::Valid;
            });
        window->show();
        ASSERT_TRUE(until([&] { return preferencesReady; }, 10000));
        bounded([&] { unlock(source); });
        ASSERT_TRUE(window->acquireLease().unlocked);
        ASSERT_FALSE(automatic->isActive());
        ASSERT_FALSE(automatic->modificationGroupingPending());
        ASSERT_EQ(automatic->mutationGeneration(), 0U);
        if (!commit) return;

        // Exercise the real committed-mutation boundary, not a fabricated
        // legacy request. No event loop is pumped between the synchronous
        // commit and the immediate lock in each caller.
        passwall::core::SecureBuffer key(0);
        std::string error;
        VaultFileIdentity identity;
        ASSERT_TRUE(VaultLifecycleService::unlockVault(source.toStdString(),
            "fictitious-export-master", key, error, &identity)) << error;
        passwall::models::Credential credential;
        const auto wipe = qScopeGuard([&] {
            passwall::gui::detail::wipeCredential(credential);
        });
        credential.title = "Fictitious committed entry before lock";
        credential.username = "fictitious-user";
        credential.password = "fictitious-only-password";
        ASSERT_TRUE(CredentialService::add(source.toStdString(), key,
            credential, error, BackupTriggerMode::Generational, &identity)) << error;
        ASSERT_TRUE(automatic->modificationGroupingPending());
        ASSERT_FALSE(automatic->isActive());
        ASSERT_EQ(automatic->mutationGeneration(), 1U);
    }
    void expectConfirmedGeneration(
        const QVector<passwall::services::MutationBackupResult>& results)
    {
        using namespace passwall::services;
        ASSERT_EQ(results.size(), 1);
        const auto& result = results.front();
        EXPECT_EQ(result.outcome, MutationBackupOutcome::Published)
            << result.diagnostic.toStdString();
        EXPECT_EQ(result.workerOutcome, BackupOutcome::Published);
        EXPECT_EQ(result.kind, GenerationalBackupRequestKind::CrudGeneration);
        EXPECT_EQ(result.generation, 1U);
        EXPECT_EQ(result.vaultPath, source);
        EXPECT_TRUE(result.workerTerminated);
        ASSERT_TRUE(result.publication.has_value());
        EXPECT_TRUE(QFileInfo::exists(result.publication->destination));
        EXPECT_FALSE(window->acquireLease().unlocked);
        EXPECT_FALSE(inactivity()->isActive());
    }
    void bounded(const std::function<void()>& action)
    {
        QTimer deadline;
        deadline.setSingleShot(true);
        QObject::connect(&deadline, &QTimer::timeout, &deadline, [] {
            ADD_FAILURE() << "Unexpected modal interaction in manual export test.";
            for (auto* widget : QApplication::topLevelWidgets())
                if (auto* dialog = qobject_cast<QDialog*>(widget)) dialog->reject();
        });
        deadline.start(5000); action();
    }
    // Exercise the real button/slot, real Qt dialogs and real cleanup barrier.
    void exportThroughDialogs(bool confirm = true,
        std::function<void(QFileDialog&)> selectionAction = {},
        std::function<void(QMessageBox&)> confirmationAction = {})
    {
        bool selected = false, confirmed = false;
        QTimer inspector;
        QObject::connect(&inspector, &QTimer::timeout, &inspector, [&] {
            if (auto* selection = window->findChild<QFileDialog*>("vaultExportDestinationDialog");
                selection && selection->isVisible() && !selected) {
                selected = true;
                EXPECT_TRUE(inactivity()->isActive());
                EXPECT_FALSE(QFile::exists(destination));
                if (selectionAction) selectionAction(*selection);
                else {
                    selection->selectFile(destination);
                    static_cast<QDialog*>(selection)->accept();
                }
            }
            if (auto* confirmation = window->findChild<QMessageBox*>("vaultExportConfirmationDialog");
                confirmation && confirmation->isVisible() && !confirmed) {
                confirmed = true;
                if (confirmationAction) confirmationAction(*confirmation);
                else if (confirm) confirmation->findChild<QPushButton*>("vaultExportConfirmButton")->click();
                else confirmation->reject();
            }
        });
        inspector.start(1);
        bounded([&] { button("exportVaultButton")->click(); });
    }
    QDialog* progress() const
    {
        for (auto* widget : QApplication::topLevelWidgets())
            if (widget->objectName() == "vaultExportProgressDialog") return qobject_cast<QDialog*>(widget);
        return nullptr;
    }
    QString status() const
    {
        return progress() ? progress()->findChild<QLabel*>("vaultExportStatusLabel")->text() : QString();
    }
    void waitForResult()
    {
        ASSERT_TRUE(until([&] {
            return progress() && progress()->findChild<QProgressBar*>("vaultExportActivity")->isHidden();
        }));
    }
    void fake(const char* mode)
    {
        probe.executable = QString::fromLatin1(EXPORT_FAKE_WORKER);
        probe.fakeMode = QString::fromLatin1(mode);
    }
    void waitForFake()
    {
        ASSERT_TRUE(until([&] { return QFile::exists(destination + ".ready"); }));
        ASSERT_NE(progress(), nullptr);
    }
    void expectNoLaunch()
    {
        QApplication::processEvents();
        EXPECT_EQ(probe.starts, 0);
        EXPECT_FALSE(QFile::exists(destination));
        EXPECT_EQ(progress(), nullptr);
    }
};

TEST_F(ManualVaultExportTest, LockedVaultCannotExportEvenWithAProgrammaticSignal)
{
    button("lockVaultButton")->click();
    EXPECT_FALSE(button("exportVaultButton")->isEnabled());
    QMetaObject::invokeMethod(button("exportVaultButton"), "clicked", Qt::DirectConnection);
    expectNoLaunch();
}
TEST_F(ManualVaultExportTest, DestinationCancellationLeavesOriginalSessionAndTimerActive)
{
    const auto lease = window->acquireLease();
    exportThroughDialogs(true, [](QFileDialog& dialog) { dialog.reject(); });
    expectNoLaunch(); EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(inactivity()->isActive());
}
TEST_F(ManualVaultExportTest, InactivityDuringDestinationSelectionInvalidatesAuthorization)
{
    exportThroughDialogs(true, [&](QFileDialog&) {
        QMetaObject::invokeMethod(inactivity(), "timeout", Qt::DirectConnection);
    });
    expectNoLaunch(); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, NewVaultDuringSelectionCannotReuseTheOldAuthorization)
{
    const auto other = directory.filePath("other.pwdb");
    ASSERT_TRUE(QFile::copy(source, other));
    exportThroughDialogs(true, [&](QFileDialog& dialog) {
        button("lockVaultButton")->click(); unlock(other);
        dialog.selectFile(destination); static_cast<QDialog*>(&dialog)->accept();
    });
    expectNoLaunch(); EXPECT_TRUE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, ConfirmationRefusalDoesNotLockOrLaunch)
{
    const auto lease = window->acquireLease();
    exportThroughDialogs(false); expectNoLaunch(); EXPECT_TRUE(window->isLeaseCurrent(lease));
}
TEST_F(ManualVaultExportTest, InactivityDuringConfirmationNeverStartsTheWorker)
{
    exportThroughDialogs(true, {}, [&](QMessageBox&) {
        QMetaObject::invokeMethod(inactivity(), "timeout", Qt::DirectConnection);
    });
    expectNoLaunch(); EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, ReauthenticationOfSameVaultDuringConfirmationIsNotAuthorization)
{
    exportThroughDialogs(true, {}, [&](QMessageBox& confirmation) {
        button("lockVaultButton")->click(); unlock(source);
        confirmation.findChild<QPushButton*>("vaultExportConfirmButton")->click();
    });
    expectNoLaunch(); EXPECT_TRUE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, RealCleanupPrecedesLaunchAndSnapshotReopensWithOriginalPassword)
{
    const auto oldLease = window->acquireLease();
    bool invalidated = false, verified = false;
    // The fixture destroys the window AFTER this test body's locals. Do not
    // retain a callback into their stack when the destructor locks again.
    QObject observer;
    QObject::connect(window.get(), &MainWindow::vaultSessionInvalidated, &observer, [&] { invalidated = true; });
    probe.beforeStart = [&] {
        verified = true;
        EXPECT_TRUE(invalidated);
        EXPECT_FALSE(window->isLeaseCurrent(oldLease));
        EXPECT_FALSE(window->acquireLease().unlocked);
        EXPECT_FALSE(inactivity()->isActive());
        EXPECT_EQ(window->findChild<QListWidget*>("credentialsList")->count(), 0);
        EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPasswordEdit")->text().isEmpty());
        EXPECT_FALSE(QFile::exists(destination));
    };
    exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(verified); EXPECT_EQ(probe.starts, 1);
    EXPECT_EQ(probe.source, source); EXPECT_EQ(probe.destination, destination);
    EXPECT_TRUE(status().contains("réussie"));
    EXPECT_FALSE(window->acquireLease().unlocked);
    passwall::core::SecureBuffer key(0);
    std::string error;
    ASSERT_TRUE(passwall::services::VaultLifecycleService::unlockVault(
        destination.toStdString(), "fictitious-export-master", key, error));
    passwall::models::Credential credential;
    const auto wipe = qScopeGuard([&] { passwall::gui::detail::wipeCredential(credential); });
    ASSERT_TRUE(passwall::services::CredentialService::get(destination.toStdString(), key, entryId, credential, error));
    EXPECT_TRUE(credential.password == "fictitious-export-password");
    EXPECT_TRUE(credential.notes == "Fictitious notes");
}
TEST_F(ManualVaultExportTest, ManagedConsultationHasNoMutationSessionOrRegistryEntryAndCreatesIndependentCopy)
{
    using namespace passwall::services;
    prepareGenerationalAutomatic(false);
    ASSERT_TRUE(window->acquireLease().unlocked);
    const auto ordinary = source;
    const auto managed = directory.filePath("old-root/" + QString(32, QLatin1Char('a'))
        + '/' + QString(64, QLatin1Char('b')));
    ASSERT_TRUE(QDir().mkpath(managed));
    source = managed + "/generation_1_20260101T000000Z.pwdb";
    ASSERT_TRUE(QFile::copy(ordinary, source));
    QFile original(source);
    ASSERT_TRUE(original.open(QIODevice::ReadOnly));
    const auto before = original.readAll(); original.close();
    QString diagnostic;
    QSettings settings("PassWall", "PassWall");
    settings.setFallbacksEnabled(false); settings.sync();
    ASSERT_EQ(settings.status(), QSettings::NoError);
    ASSERT_FALSE(settings.contains("vaultRegistry/data"));
    button("lockVaultButton")->click();
    bounded([&] { unlock(source); });
    ASSERT_TRUE(window->acquireLease().unlocked);
    ASSERT_TRUE(inactivity()->isActive());
    EXPECT_TRUE(window->findChild<QLabel*>("vaultTitle")->text().contains("lecture seule"));
    EXPECT_FALSE(button("addCredentialButton")->isEnabled());
    EXPECT_FALSE(button("deleteCredentialButton")->isEnabled());
    EXPECT_EQ(button("editCredentialButton")->text(), QString("Consulter"));
    EXPECT_EQ(button("exportVaultButton")->text(), QString("Créer une copie de travail"));
    settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    EXPECT_FALSE(automatic->modificationGroupingPending());
    EXPECT_EQ(automatic->mutationGeneration(), 0U);
    EXPECT_FALSE(automatic->requestGenerationalBackup(source, diagnostic));
    EXPECT_FALSE(automatic->resumeGenerationalBackup(source, diagnostic));

    auto* list = window->findChild<QListWidget*>("credentialsList");
    ASSERT_EQ(list->count(), 1);
    list->setCurrentRow(0);
    bool consulted = false;
    QTimer inspector;
    QObject::connect(&inspector, &QTimer::timeout, &inspector, [&] {
        auto* dialog = window->findChild<QDialog*>("credentialEditorDialog");
        if (!dialog || !dialog->isVisible()) return;
        inspector.stop();
        consulted = true;
        for (const char* name : {"credentialTitleEdit", "credentialUrlEdit",
                "credentialUsernameEdit", "credentialPasswordEdit"}) {
            auto* field = dialog->findChild<QLineEdit*>(name);
            EXPECT_TRUE(field && field->isReadOnly());
        }
        auto* notes = dialog->findChild<QTextEdit*>("credentialNotesEdit");
        EXPECT_TRUE(notes && notes->isReadOnly());
        auto* generate = dialog->findChild<QPushButton*>("credentialGeneratePasswordButton");
        EXPECT_TRUE(generate && !generate->isEnabled() && generate->isHidden());
        auto* buttons = dialog->findChild<QDialogButtonBox*>();
        EXPECT_TRUE(buttons && !buttons->button(QDialogButtonBox::Save));
        // Even programmatic acceptance cannot write back to the backup.
        if (auto* title = dialog->findChild<QLineEdit*>("credentialTitleEdit")) title->setText("must not commit");
        dialog->accept();
    });
    inspector.start(1);
    bounded([&] { button("editCredentialButton")->click(); });
    inspector.stop();
    EXPECT_TRUE(consulted);
    EXPECT_TRUE(window->acquireLease().unlocked);
    // A programmatic signal must also fail without creating an editor or confirmation.
    bounded([&] {
        EXPECT_TRUE(QMetaObject::invokeMethod(button("addCredentialButton"), "clicked", Qt::DirectConnection));
        EXPECT_TRUE(QMetaObject::invokeMethod(button("deleteCredentialButton"), "clicked", Qt::DirectConnection));
    });
    EXPECT_EQ(list->count(), 1);
    EXPECT_FALSE(automatic->modificationGroupingPending());
    EXPECT_EQ(automatic->mutationGeneration(), 0U);
    // The editor's scope guard queues updateExportAction() for the next
    // event-loop turn, after the modal dialog and its access guard are gone.
    // Wait for that real UI transition instead of checking the stale state.
    const auto consultationLease = window->acquireLease();
    ASSERT_TRUE(consultationLease.unlocked);
    ASSERT_TRUE(until([&] { return button("exportVaultButton")->isEnabled(); }, 1000));
    ASSERT_TRUE(window->isLeaseCurrent(consultationLease));
    ASSERT_TRUE(inactivity()->isActive());
    exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(status().contains("réussie"));
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(inactivity()->isActive());
    EXPECT_FALSE(automatic->modificationGroupingPending());
    EXPECT_FALSE(automatic->isActive());
    ASSERT_TRUE(original.open(QIODevice::ReadOnly)); EXPECT_EQ(original.readAll(), before); original.close();
    for (const auto* suffix : {"-journal", "-wal", "-shm"}) EXPECT_FALSE(QFile::exists(source + suffix));
    std::string error;
    VaultKeyMetadata originalMetadata, copyMetadata;
    ASSERT_TRUE(passwall::storage::VaultStorage::readMetadata(source.toStdString(), originalMetadata, error)) << error;
    ASSERT_TRUE(passwall::storage::VaultStorage::readMetadata(destination.toStdString(), copyMetadata, error)) << error;
    EXPECT_EQ(copyMetadata.vaultId, originalMetadata.vaultId);
    passwall::core::SecureBuffer key(0);
    VaultFileIdentity identity;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(destination.toStdString(), "fictitious-export-master", key, error, &identity)) << error;
    passwall::models::Credential credential;
    const auto wipe = qScopeGuard([&] { passwall::gui::detail::wipeCredential(credential); });
    ASSERT_TRUE(CredentialService::get(destination.toStdString(), key, entryId, credential, error)) << error;
    EXPECT_EQ(credential.title, "Fictitious export entry");
    credential.title = "Independent working copy";
    EXPECT_TRUE(CredentialService::update(destination.toStdString(), key, credential, error,
        BackupTriggerMode::Generational, &identity)) << error;
    ASSERT_TRUE(original.open(QIODevice::ReadOnly)); EXPECT_EQ(original.readAll(), before); original.close();
}

TEST_F(ManualVaultExportTest, ManagedCopyRefusesPhysicalReplacementDuringConfirmation)
{
    prepareGenerationalAutomatic(false);
    ASSERT_TRUE(window->acquireLease().unlocked);
    const auto ordinary = source;
    const auto managed = directory.filePath(QString(32, QLatin1Char('a')) + '/' + QString(64, QLatin1Char('b')));
    ASSERT_TRUE(QDir().mkpath(managed));
    source = managed + "/generation_1.pwdb";
    ASSERT_TRUE(QFile::copy(ordinary, source));
    button("lockVaultButton")->click();
    bounded([&] { unlock(source); });
    ASSERT_TRUE(window->acquireLease().unlocked);
    const auto previous = source + ".previous";
    exportThroughDialogs(true, {}, [&](QMessageBox& confirmation) {
        EXPECT_TRUE(QFile::rename(source, previous));
        EXPECT_TRUE(QFile::copy(ordinary, source)); // Same vault_id, different inode.
        confirmation.findChild<QPushButton*>("vaultExportConfirmButton")->click();
    });
    waitForResult();
    EXPECT_FALSE(status().contains("réussie"));
    EXPECT_FALSE(QFile::exists(destination));
    EXPECT_TRUE(QFile::exists(source));
    EXPECT_TRUE(QFile::exists(previous));
    EXPECT_FALSE(window->acquireLease().unlocked);
}

TEST_F(ManualVaultExportTest, ManagedDestinationIsRefusedBeforeLockAndWorkerLaunch)
{
    const auto folder = directory.filePath(QString(32, QLatin1Char('a')) + '/' + QString(64, QLatin1Char('b')));
    ASSERT_TRUE(QDir().mkpath(folder));
    destination = folder + "/working.pwdb";
    const auto lease = window->acquireLease();
    exportThroughDialogs();
    expectNoLaunch();
    EXPECT_TRUE(window->isLeaseCurrent(lease));
    EXPECT_TRUE(inactivity()->isActive());
    EXPECT_TRUE(window->statusBar()->currentMessage().contains("lecture seule"));
}

TEST_F(ManualVaultExportTest, InconsistentCleanupCannotLaunchAnExport)
{
    auto* pages = window->findChild<QStackedWidget*>("stackedWidget");
    bool injected = false;
    QObject::connect(pages, &QStackedWidget::currentChanged, window.get(), [&](int) {
        if (!injected && pages->currentWidget()->objectName() == "pageWelcome") {
            injected = true;
            window->findChild<QLineEdit*>("credentialSearchEdit")->setText("fictitious-incomplete-cleanup");
        }
    });
    exportThroughDialogs();
    ASSERT_TRUE(until([&] { return window->statusBar()->currentMessage().contains("non confirmé"); }));
    EXPECT_TRUE(injected); expectNoLaunch();
}
TEST_F(ManualVaultExportTest, UnsavedEditorIsNeitherDiscardedNorExported)
{
    const auto lease = window->acquireLease();
    auto* list = window->findChild<QListWidget*>("credentialsList"); list->setCurrentRow(0);
    bool checked = false;
    QTimer::singleShot(0, window.get(), [&] {
        auto* editor = window->findChild<QDialog*>("credentialEditorDialog");
        ASSERT_NE(editor, nullptr);
        auto* notes = editor->findChild<QTextEdit*>("credentialNotesEdit");
        notes->setPlainText("Fictitious unsaved changes");
        QMetaObject::invokeMethod(button("exportVaultButton"), "clicked", Qt::DirectConnection);
        checked = true;
        EXPECT_TRUE(editor->isVisible()); EXPECT_TRUE(window->isLeaseCurrent(lease));
        EXPECT_TRUE(notes->toPlainText() == "Fictitious unsaved changes");
        EXPECT_EQ(window->findChild<QFileDialog*>("vaultExportDestinationDialog"), nullptr);
        editor->reject();
    });
    bounded([&] { button("editCredentialButton")->click(); });
    EXPECT_TRUE(checked); expectNoLaunch();
}
TEST_F(ManualVaultExportTest, OpenEditorRefusesBusinessReservationWithoutDiscardingFields)
{
    auto* list = window->findChild<QListWidget*>("credentialsList"); list->setCurrentRow(0);
    bool checked = false;
    QTimer::singleShot(0, window.get(), [&] {
        auto* editor = window->findChild<QDialog*>("credentialEditorDialog");
        ASSERT_NE(editor, nullptr);
        auto* notes = editor->findChild<QTextEdit*>("credentialNotesEdit");
        notes->setPlainText("Fictitious unsaved editing");
        passwall::storage::VaultOperationGuard reservation;
        std::string error;
        EXPECT_FALSE(reservation.tryReserve(source.toStdString(), error));
        EXPECT_TRUE(notes->toPlainText() == "Fictitious unsaved editing");
        checked = true;
        editor->reject();
    });
    bounded([&] { button("editCredentialButton")->click(); });
    EXPECT_TRUE(checked);
    passwall::storage::VaultOperationGuard reservation;
    std::string error;
    EXPECT_TRUE(reservation.tryReserve(source.toStdString(), error));
}

TEST_F(ManualVaultExportTest, DifferentVaultCanOpenWhileSourceRemainsReserved)
{
    const auto other = directory.filePath("other.pwdb");
    ASSERT_TRUE(QFile::copy(source, other));
    fake("cancel"); exportThroughDialogs(); waitForFake();
    bounded([&] { unlock(other); });
    EXPECT_TRUE(window->acquireLease().unlocked);
    EXPECT_TRUE(progress()->isVisible());
    progress()->reject(); waitForResult();
    EXPECT_TRUE(status().contains("annulée"));
    EXPECT_TRUE(window->acquireLease().unlocked);
}

TEST_F(ManualVaultExportTest, OtherVaultInactivityDoesNotCancelExportOrReleaseItsReservation)
{
    const auto other = directory.filePath("other-inactivity.pwdb");
    ASSERT_TRUE(QFile::copy(source, other));
    fake("cancel"); exportThroughDialogs(); waitForFake();
    bounded([&] { unlock(other); });
    const auto lease = window->acquireLease(); ASSERT_TRUE(lease.unlocked);
    inactivity()->start(1); // Real Qt expiration; the source export remains keyless and independent.
    ASSERT_TRUE(until([&] { return !window->acquireLease().unlocked; }));
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_FALSE(inactivity()->isActive());
    ASSERT_NE(progress(), nullptr); EXPECT_TRUE(progress()->isVisible());
    EXPECT_FALSE(progress()->findChild<QProgressBar*>("vaultExportActivity")->isHidden());
    passwall::storage::VaultOperationGuard access; std::string error;
    EXPECT_FALSE(access.tryAccess(source.toStdString(), error));
    progress()->reject(); waitForResult(); EXPECT_TRUE(status().contains("annulée"));
    EXPECT_TRUE(access.tryAccess(source.toStdString(), error));
}

TEST_F(ManualVaultExportTest, ExistingDestinationIsPreservedAndClearlyRefused)
{
    QFile file(destination); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    const QByteArray marker("preexisting-fictitious-backup");
    ASSERT_EQ(file.write(marker), marker.size()); file.close();
    // The selector's no-premature-file assertion is deliberately overridden here.
    QString selected = destination; destination = directory.filePath("unused.pwdb");
    exportThroughDialogs(true, [&](QFileDialog& dialog) {
        dialog.selectFile(selected); static_cast<QDialog*>(&dialog)->accept();
    });
    waitForResult(); EXPECT_TRUE(status().contains("échouée")); EXPECT_TRUE(status().contains("existe déjà"));
    ASSERT_TRUE(file.open(QIODevice::ReadOnly)); EXPECT_EQ(file.readAll(), "preexisting-fictitious-backup");
}
TEST_F(ManualVaultExportTest, SymlinkDestinationNeverOverwritesItsTargetOrFallsBack)
{
    const auto link = directory.filePath("link.pwdb");
    ASSERT_TRUE(QFile::link(source, link));
    exportThroughDialogs(true, [&](QFileDialog& dialog) {
        dialog.selectFile(link); static_cast<QDialog*>(&dialog)->accept();
    });
    waitForResult(); EXPECT_TRUE(status().contains("échouée"));
    EXPECT_FALSE(QFile::exists(destination));
    EXPECT_TRUE(QFileInfo(link).isSymLink()); EXPECT_TRUE(QFile::exists(source));
}
TEST_F(ManualVaultExportTest, MissingWorkerIsAnExplicitFailureWithoutReopeningTheVault)
{
    probe.executable = directory.filePath("missing-worker");
    exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(status().contains("échouée")); EXPECT_TRUE(status().contains("démarrer"));
    EXPECT_FALSE(window->acquireLease().unlocked); EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(ManualVaultExportTest, NormalWorkerFailureIsNotReportedAsSuccess)
{
    fake("failed"); exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(status().contains("échouée")); EXPECT_FALSE(status().contains("réussie"));
}
TEST_F(ManualVaultExportTest, CooperativeCancellationIsRequestedBeforeItIsConfirmed)
{
    fake("cancel"); exportThroughDialogs(); waitForFake();
    auto* cancel = progress()->findChild<QPushButton*>("vaultExportCancelButton"); cancel->click();
    EXPECT_TRUE(status().contains("Annulation demandée")); EXPECT_FALSE(cancel->isEnabled());
    waitForResult(); EXPECT_TRUE(status().contains("annulée avant publication"));
    EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, CrashIsUnknownNotSuccessOrConfirmedCancellation)
{
    fake("crash"); exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(status().contains("Résultat incertain")); EXPECT_TRUE(status().contains("peut avoir été créé"));
    EXPECT_FALSE(status().contains("réussie")); EXPECT_FALSE(status().contains("annulée avant publication"));
}
TEST_F(ManualVaultExportTest, UnconfirmedDurabilityIsDistinctFromSuccess)
{
    fake("durability"); exportThroughDialogs(); waitForResult();
    EXPECT_TRUE(status().contains("fichier a été publié")); EXPECT_TRUE(status().contains("durabilité n'est pas confirmée"));
    EXPECT_FALSE(status().contains("réussie"));
}
TEST_F(ManualVaultExportTest, ProgressIsModelessResponsiveAndUnaffectedByAnotherVaultLock)
{
    fake("cancel"); exportThroughDialogs(); waitForFake();
    ASSERT_FALSE(progress()->isModal());
    auto* activity = progress()->findChild<QProgressBar*>("vaultExportActivity");
    EXPECT_EQ(activity->minimum(), 0); EXPECT_EQ(activity->maximum(), 0);
    int beats = 0; QTimer heartbeat;
    QObject::connect(&heartbeat, &QTimer::timeout, &heartbeat, [&] { ++beats; }); heartbeat.start(5);
    ASSERT_TRUE(until([&] { return beats >= 5; }));
    button("lockVaultButton")->click();
    EXPECT_TRUE(progress()->isVisible()); EXPECT_FALSE(activity->isHidden());
    EXPECT_TRUE(progress()->findChild<QPushButton*>("vaultExportCancelButton")->isEnabled());
    progress()->close(); // Window-manager close means cancellation, not disappearance.
    waitForResult(); EXPECT_TRUE(status().contains("annulée"));
}
TEST_F(ManualVaultExportTest, RepeatedInvocationCannotCreateConcurrentExports)
{
    fake("cancel");
    exportThroughDialogs(true, [&](QFileDialog& dialog) {
        QMetaObject::invokeMethod(button("exportVaultButton"), "clicked", Qt::DirectConnection);
        EXPECT_EQ(window->findChildren<QFileDialog*>("vaultExportDestinationDialog").size(), 1);
        dialog.selectFile(destination); static_cast<QDialog*>(&dialog)->accept();
    });
    waitForFake();
    QMetaObject::invokeMethod(button("exportVaultButton"), "clicked", Qt::DirectConnection);
    EXPECT_EQ(probe.starts, 1); EXPECT_FALSE(button("exportVaultButton")->isEnabled());
    progress()->reject(); waitForResult();
}
TEST_F(ManualVaultExportTest, ReservedVaultCannotReopenAndCloseStillRequestsCancellation)
{
    fake("cancel"); exportThroughDialogs(); waitForFake();
    bool refused = false;
    QTimer dismiss;
    QObject::connect(&dismiss, &QTimer::timeout, window.get(), [&] {
        for (auto* message : window->findChildren<QMessageBox*>()) {
            refused = true;
            EXPECT_TRUE(message->text().contains("réservé"));
            message->accept();
        }
    });
    dismiss.start(5);
    bounded([&] { unlock(source); });
    dismiss.stop();
    EXPECT_TRUE(refused);
    EXPECT_FALSE(window->acquireLease().unlocked);
    QElapsedTimer timer; timer.start();
    EXPECT_FALSE(window->close());
    EXPECT_LT(timer.elapsed(), 200);
    EXPECT_TRUE(window->isVisible()); EXPECT_FALSE(window->acquireLease().unlocked);
    ASSERT_TRUE(until([&] { return !window->isVisible(); }));
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(ManualVaultExportTest, CloseWithUnknownOutcomeKeepsAnExplicitNonmodalNotice)
{
    fake("ignore"); exportThroughDialogs(); waitForFake();
    QElapsedTimer timer; timer.start(); EXPECT_FALSE(window->close()); EXPECT_LT(timer.elapsed(), 200);
    waitForResult(); EXPECT_TRUE(window->isVisible()); EXPECT_TRUE(status().contains("Résultat incertain"));
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(progress()->findChild<QPushButton*>("vaultExportCancelButton")->text(), "Fermer PassWall");
    EXPECT_FALSE(window->close()); // Repeated close cannot bypass the uncertain outcome notice.
    EXPECT_TRUE(window->isVisible()); EXPECT_TRUE(status().contains("Résultat incertain"));
    progress()->findChild<QPushButton*>("vaultExportCancelButton")->click();
    ASSERT_TRUE(until([&] { return !window->isVisible(); }));
}
TEST_F(ManualVaultExportTest, UnknownLiveWorkerRemainsReservedAfterBoundedWindowClose)
{
    const auto restore = qScopeGuard([] {
        suppressExportStops = false;
        if (suppressedExportProcess) realExportKill(suppressedExportProcess);
        suppressedExportProcess.clear();
    });
    suppressExportStops = true;
    fake("ignore"); exportThroughDialogs(); waitForFake();
    EXPECT_FALSE(window->close());
    waitForResult();
    EXPECT_TRUE(status().contains("Résultat incertain"));
    auto* job = window->findChild<BackupJob*>();
    ASSERT_NE(job, nullptr); EXPECT_TRUE(job->isActive());
    passwall::storage::VaultOperationGuard access;
    std::string error;
    EXPECT_FALSE(access.tryAccess(source.toStdString(), error));
    progress()->findChild<QPushButton*>("vaultExportCancelButton")->click();
    ASSERT_TRUE(until([&] { return !window->isVisible(); }));
    window.reset(); // No QProcess destruction/wait; independent supervisor owns it.
    EXPECT_FALSE(access.tryAccess(source.toStdString(), error));
    ASSERT_TRUE(suppressedExportProcess);
    suppressExportStops = false; realExportKill(suppressedExportProcess);
    ASSERT_TRUE(until([&] { return access.tryAccess(source.toStdString(), error); }));
}

TEST_F(ManualVaultExportTest, CloseBeforeQueuedCleanupAcknowledgementPreventsLaunch)
{
    exportThroughDialogs();
    EXPECT_FALSE(window->close());
    ASSERT_TRUE(until([&] { return !window->isVisible(); }));
    expectNoLaunch();
}
TEST_F(ManualVaultExportTest, CancellationLosingThePublicationRaceShowsPublicationNotCancellation)
{
    fake("late"); exportThroughDialogs(); waitForFake();
    progress()->reject(); waitForResult();
    EXPECT_TRUE(status().contains("réussie"));
    EXPECT_FALSE(status().contains("annulée avant publication"));
    EXPECT_FALSE(window->acquireLease().unlocked);
}
TEST_F(ManualVaultExportTest, MigratedMandatoryInactivityPolicyIsPreservedByExportDialogs)
{
    window.reset();
    QSettings("PassWall", "PassWall").setValue("security/autoLockMinutes", 0);
    window = MainWindow::createForGenerationalTests();
    window->setLifecycleProtectionValidator([] { return true; }, [] {});
    window->setLifecycleProtectionAvailable(true); window->show();
    bounded([&] { unlock(source); });
    const auto lease = window->acquireLease();
    ASSERT_TRUE(lease.unlocked); ASSERT_TRUE(inactivity()->isActive());
    EXPECT_EQ(inactivity()->interval(), 60'000);
    exportThroughDialogs(false);
    expectNoLaunch(); EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_TRUE(inactivity()->isActive());
    EXPECT_EQ(inactivity()->interval(), 60'000);
    EXPECT_EQ(QSettings("PassWall", "PassWall").value("security/autoLockMinutes").toInt(), 1);
}
TEST_F(ManualVaultExportTest, RelativeSourceIsCapturedAbsolutelyWithoutChangingItsAuthorization)
{
    button("lockVaultButton")->click();
    const auto previousDirectory = QDir::currentPath();
    const auto restoreDirectory = qScopeGuard([&] { QDir::setCurrent(previousDirectory); });
    ASSERT_TRUE(QDir::setCurrent(directory.path()));
    bounded([&] { unlock(QStringLiteral("source.pwdb")); });
    ASSERT_TRUE(window->acquireLease().unlocked);
    exportThroughDialogs(); waitForResult();
    EXPECT_EQ(probe.source, source);
    EXPECT_TRUE(status().contains("réussie")); EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(ManualVaultExportTest, GenerationalLockWithoutCommitDoesNotEnqueueAnAutomaticBackup)
{
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareGenerationalAutomatic(false));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    QObject observer;
    int offers = 0;
    int results = 0;
    QObject::connect(automatic, &AutomaticBackupCoordinator::generationalBackupRequested,
        &observer, [&](GenerationalBackupRequestOffer) { ++offers; });
    QObject::connect(automatic, &AutomaticBackupCoordinator::mutationBatchSettled,
        &observer, [&](MutationBackupResult) { ++results; });
    button("lockVaultButton")->click();
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(inactivity()->isActive());
    EXPECT_FALSE(until([&] { return offers != 0 || results != 0; }, 300));
    EXPECT_FALSE(automatic->isActive());
    EXPECT_TRUE(QDir(directory.filePath("automatic")).isEmpty());
}
TEST_F(ManualVaultExportTest, GenerationalBackupStartsAfterManualLockHasClearedTheSession)
{
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareGenerationalAutomatic(true));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    QVector<MutationBackupResult> results;
    int starts = 0;
    QObject observer;
    QObject::connect(automatic, &AutomaticBackupCoordinator::activityChanged,
        &observer, [&](bool active) {
            if (!active) return;
            ++starts;
            EXPECT_FALSE(window->acquireLease().unlocked);
            EXPECT_FALSE(inactivity()->isActive());
            EXPECT_TRUE(window->findChild<QLineEdit*>("unlockPasswordEdit")->text().isEmpty());
        });
    QObject::connect(automatic, &AutomaticBackupCoordinator::mutationBatchSettled,
        &observer, [&](MutationBackupResult result) { results.push_back(std::move(result)); });
    button("lockVaultButton")->click();
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(automatic->isActive());
    ASSERT_TRUE(until([&] { return !results.isEmpty(); }, 10000));
    EXPECT_EQ(starts, 1);
    expectConfirmedGeneration(results);
}
TEST_F(ManualVaultExportTest, GenerationalBackupFollowsInactivityCleanupWithoutRearmingTheTimer)
{
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareGenerationalAutomatic(true));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    QVector<MutationBackupResult> results;
    QObject observer;
    QObject::connect(automatic, &AutomaticBackupCoordinator::mutationBatchSettled,
        &observer, [&](MutationBackupResult result) { results.push_back(std::move(result)); });
    ASSERT_TRUE(QMetaObject::invokeMethod(inactivity(), "timeout", Qt::DirectConnection));
    EXPECT_FALSE(window->acquireLease().unlocked);
    ASSERT_TRUE(until([&] { return !results.isEmpty(); }, 10000));
    expectConfirmedGeneration(results);
}
TEST_F(ManualVaultExportTest, GenerationalBackupDoesNotRunBeforeTheExternalCleanupAcknowledgement)
{
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareGenerationalAutomatic(true));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    QVector<MutationBackupResult> results;
    auto acknowledged = std::make_shared<bool>(false);
    int starts = 0;
    QObject observer;
    QObject::connect(automatic, &AutomaticBackupCoordinator::activityChanged,
        &observer, [&](bool active) {
            if (active) {
                ++starts;
                EXPECT_TRUE(*acknowledged);
                EXPECT_FALSE(window->acquireLease().unlocked);
            }
        });
    QObject::connect(automatic, &AutomaticBackupCoordinator::mutationBatchSettled,
        &observer, [&](MutationBackupResult result) { results.push_back(std::move(result)); });
    window->requestExternalLock([acknowledged](bool cleaned) {
        EXPECT_TRUE(cleaned); *acknowledged = true;
    });
    EXPECT_FALSE(*acknowledged);
    EXPECT_FALSE(automatic->isActive());
    ASSERT_TRUE(until([&] { return !results.isEmpty(); }, 10000));
    EXPECT_TRUE(*acknowledged);
    EXPECT_EQ(starts, 1);
    expectConfirmedGeneration(results);
}
TEST_F(ManualVaultExportTest, GenerationalBackupAfterSystemTransitionNeverReopensTheVault)
{
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareGenerationalAutomatic(true));
    auto* automatic = window->findChild<AutomaticBackupCoordinator*>();
    ASSERT_NE(automatic, nullptr);
    QVector<MutationBackupResult> results;
    bool secretsCleared = false;
    int starts = 0;
    QObject observer;
    QObject::connect(window.get(), &MainWindow::lifecycleSecretsCleared,
        &observer, [&] { secretsCleared = true; });
    QObject::connect(automatic, &AutomaticBackupCoordinator::activityChanged,
        &observer, [&](bool active) {
            if (!active) return;
            ++starts;
            EXPECT_TRUE(secretsCleared);
            EXPECT_FALSE(window->acquireLease().unlocked);
            EXPECT_FALSE(inactivity()->isActive());
        });
    QObject::connect(automatic, &AutomaticBackupCoordinator::mutationBatchSettled,
        &observer, [&](MutationBackupResult result) { results.push_back(std::move(result)); });
    window->setLifecycleProtectionAvailable(false);
    EXPECT_TRUE(secretsCleared);
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(automatic->isActive());
    // No secret is needed for an already committed generation. A simulated
    // lifecycle transition is not a reason to reauthenticate or to reopen
    // the vault; the copy may complete independently of system availability.
    ASSERT_TRUE(until([&] { return !results.isEmpty(); }, 10000));
    EXPECT_EQ(starts, 1);
    expectConfirmedGeneration(results);
    window->setLifecycleProtectionAvailable(true);
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_FALSE(inactivity()->isActive());
    EXPECT_FALSE(until([&] { return results.size() != 1 || starts != 1; }, 300));
}
} // namespace
