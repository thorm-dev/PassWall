#include "gui/main_window.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "native_request_test_helpers.hpp"

#include <gtest/gtest.h>
#include <sodium.h>
#include <sqlite3.h>
#include <QAction>
#include <QAbstractItemModel>
#include <QScopeGuard>
#include <QAbstractButton>
#include <QJsonArray>
#include <QApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QByteArray>
#include <QEventLoop>
#include <QTextEdit>
#include <memory>
#include <vector>
#include <cstring>
#ifdef Q_OS_LINUX
#include <sys/stat.h>
#include "services/automatic_backup_coordinator.hpp"
#include "gui/generational_backup_status_controller.hpp"
#include "services/generational_backup_rotation_controller.hpp"
#include <QElapsedTimer>
#include <QThread>
#include <QLabel>
#include <QCheckBox>
#include <QFileDialog>
#include <QProgressBar>
#include <QPointer>
#include "services/restore_job.hpp"
#include "services/managed_backup_zone.hpp"
#endif

#ifdef Q_OS_LINUX
// The existing instrumented worker accepts this exact test executable only.
// Linker wrappers are absent from passwall_app; no production trust change.
extern "C" QString v2GuiRestoreWorkerPath() asm("__wrap__ZN8passwall8services10RestoreJob17siblingWorkerPathEv");
extern "C" QString v2GuiRestoreWorkerPath() { return QString::fromUtf8(V2_GUI_RESTORE_WORKER); }
extern "C" QString v2GuiRestoreApplicationPath() asm("__wrap__ZN8passwall8services10RestoreJob22siblingApplicationPathEv");
extern "C" QString v2GuiRestoreApplicationPath() { return QCoreApplication::applicationFilePath(); }
#endif

namespace {
using passwall::gui::MainWindow;
using passwall::services::VaultV2Session;
using passwall::services::CredentialMutation;
using passwall::native::VaultAccessResult;
using passwall::models::Credential;
using passwall::models::EntryId;
constexpr auto Master = "fictitious master for GUI V2 tests";

// Only fictitious data. This fixture uses the actual production MainWindow
// composition, not the historical V1 GUI fixture or a fake session.
class VaultV2GuiTest : public testing::Test {
protected:
    QTemporaryDir directory;
    std::unique_ptr<MainWindow> window;
    QString path;
    bool lifecycle = true;
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        QSettings settings("PassWall", "PassWall");
        settings.clear(); settings.sync();
#ifdef Q_OS_LINUX
        const auto preferencesFile = passwall::services::GlobalBackupPreferencesStore().fileName();
        if (QFile::exists(preferencesFile)) ASSERT_TRUE(QFile::remove(preferencesFile));
#endif
        path = directory.filePath("vault.pwdb");
        window = std::make_unique<MainWindow>();
        window->setLifecycleProtectionValidator([this] { return lifecycle; }, [this] { lifecycle = false; });
        window->setLifecycleProtectionAvailable(true);
        window->show();
    }
    void TearDown() override {
#ifdef Q_OS_LINUX
        if (restoreFacade && !restoreTerminated) {
            restoreFacade->cancel();
            EXPECT_TRUE(until([&] { return restoreTerminated; }));
        }
#endif
        window.reset();
    }
#ifdef Q_OS_LINUX
    passwall::services::AutomaticBackupCoordinator* coordinator() {
        return window->findChild<passwall::services::AutomaticBackupCoordinator*>();
    }
    passwall::gui::GenerationalBackupStatusController* backupStatus() {
        return window->findChild<passwall::gui::GenerationalBackupStatusController*>();
    }
    template<class Predicate> bool until(Predicate predicate) {
        QElapsedTimer elapsed; elapsed.start();
        while (!predicate() && elapsed.elapsed() < 25000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents,20);
            QThread::msleep(5);
        }
        return predicate();
    }
    QDialog* topDialog(const QString& name) {
        for (auto* widget : QApplication::topLevelWidgets())
            if (widget->objectName() == name && widget->isVisible())
                return qobject_cast<QDialog*>(widget);
        return nullptr;
    }
    QByteArray bytes(const QString& file) {
        QFile f(file); if (!f.open(QIODevice::ReadOnly)) { ADD_FAILURE(); return {}; }
        return f.readAll();
    }
    void exportThroughDialogs(const QString& destination, bool confirm=true) {
        ASSERT_TRUE(button("exportVaultButton")->isEnabled());
        QTimer driver; QElapsedTimer elapsed; elapsed.start();
        bool selected=false, confirmed=false;
        QObject::connect(&driver,&QTimer::timeout,window.get(),[&] {
            if (auto* selection=window->findChild<QFileDialog*>("vaultExportDestinationDialog");
                selection && selection->isVisible()) {
                if (elapsed.elapsed()>5000) { selection->reject(); return; }
                if (!selected) {
                    selected=true; selection->selectFile(destination);
                    static_cast<QDialog*>(selection)->accept();
                }
            }
            if (auto* message=window->findChild<QMessageBox*>("vaultExportConfirmationDialog");
                message && message->isVisible()) {
                if (elapsed.elapsed()>5000) { message->reject(); return; }
                if (!confirmed) {
                    confirmed=true;
                    if (confirm) message->findChild<QPushButton*>("vaultExportConfirmButton")->click();
                    else message->reject();
                }
            }
        });
        driver.start(1); button("exportVaultButton")->click(); driver.stop();
        EXPECT_TRUE(selected); EXPECT_TRUE(confirmed);
    }
    void waitExportSuccess() {
        ASSERT_TRUE(until([&] {
            auto* dialog=topDialog("vaultExportProgressDialog");
            return dialog && dialog->findChild<QProgressBar*>("vaultExportActivity")->isHidden();
        }));
        auto* dialog=topDialog("vaultExportProgressDialog");
        ASSERT_NE(dialog,nullptr);
        EXPECT_TRUE(dialog->findChild<QLabel*>("vaultExportStatusLabel")->text().contains("réussie"));
        EXPECT_FALSE(window->acquireLease().unlocked);
        dialog->findChild<QPushButton*>("vaultExportCancelButton")->click();
    }
    std::optional<passwall::services::RestoreResult> restoreResult;
    bool restoreTerminated=false;
    QPointer<passwall::services::RestoreJob> restoreFacade;
    void prepareRestoreWorker() {
        using namespace passwall::services;
        auto job=std::make_unique<RestoreJob>(QString::fromUtf8(V2_GUI_RESTORE_WORKER));
        ASSERT_TRUE(job->preinitialize()) << job->startError().toStdString();
        QObject::connect(job.get(),&RestoreJob::finished,window.get(),[this](RestoreResult r){restoreResult=std::move(r);});
        QObject::connect(job.get(),&RestoreJob::processTerminated,window.get(),[this]{restoreTerminated=true;});
        restoreFacade=job.get();
        window->adoptPreparedRestoreJob(std::move(job));
        QString error; ASSERT_TRUE(window->restoreWorkerAvailable(error)) << error.toStdString();
    }
    void chooseRestore(const QString& source) {
        auto* action=window->findChild<QAction*>("restoreVaultAction");
        ASSERT_NE(action,nullptr); ASSERT_TRUE(action->isEnabled()); action->trigger();
        auto* dialog=topDialog("vaultRestoreDialog"); ASSERT_NE(dialog,nullptr);
        dialog->findChild<QLineEdit*>("restoreUnreadablePrincipalEdit")->setText(path);
        dialog->findChild<QLineEdit*>("restoreSourceEdit")->setText(source);
        dialog->findChild<QCheckBox*>("restoreConfirmationCheck")->setChecked(true);
        dialog->findChild<QPushButton*>("restorePrepareButton")->click();
    }
    void waitRestorePassword() {
        ASSERT_TRUE(until([&] {
            auto* dialog=topDialog("vaultRestoreDialog");
            return dialog && (dialog->findChild<QLineEdit*>("restoreMasterPasswordEdit")->isEnabled()
                || dialog->findChild<QProgressBar*>("restoreActivity")->isHidden());
        }));
        auto* dialog=topDialog("vaultRestoreDialog"); ASSERT_NE(dialog,nullptr);
        ASSERT_TRUE(dialog->findChild<QLineEdit*>("restoreMasterPasswordEdit")->isEnabled())
            << dialog->findChild<QLabel*>("restoreStatusLabel")->text().toStdString();
        EXPECT_FALSE(window->acquireLease().unlocked);
    }
    void executeRestore() {
        auto* dialog=topDialog("vaultRestoreDialog"); ASSERT_NE(dialog,nullptr);
        auto* master=dialog->findChild<QLineEdit*>("restoreMasterPasswordEdit");
        ASSERT_TRUE(master->isEnabled()); master->setText(QString::fromLatin1(Master));
        dialog->findChild<QPushButton*>("restorePrepareButton")->click();
        EXPECT_TRUE(master->text().isEmpty());
        ASSERT_TRUE(until([&] { return restoreTerminated; }));
        ASSERT_TRUE(restoreResult);
        EXPECT_FALSE(window->acquireLease().unlocked);
        EXPECT_TRUE(master->text().isEmpty());
    }
    void configureBackups() {
        using namespace passwall::services;
        const auto root = directory.filePath("backups");
        ASSERT_TRUE(QDir().mkpath(root));
        ASSERT_TRUE(QFile::setPermissions(root,QFile::ReadOwner|QFile::WriteOwner|QFile::ExeOwner));
        ASSERT_TRUE(GlobalBackupPreferencesStore().save({root,7}).valid());
        ASSERT_NE(backupStatus(), nullptr);
        auto* action = window->findChild<QAction*>("globalBackupPreferencesAction");
        ASSERT_NE(action,nullptr);
        action->trigger();
        ASSERT_TRUE(until([&] {
            const auto* reload = button("globalBackupReloadButton");
            return reload && reload->isEnabled();
        }));
        // Refresh even when the initial dialog already read absent settings.
        button("globalBackupReloadButton")->click();
        ASSERT_TRUE(until([&] {
            const auto* reload = button("globalBackupReloadButton");
            return reload && reload->isEnabled()
                && backupStatus()->configurationStatus().contains(QStringLiteral("Configuration enregistrée"));
        }));
        ASSERT_NE(button("globalBackupCloseButton"),nullptr);
        button("globalBackupCloseButton")->click();
    }
    void checkPublished(const passwall::services::MutationBackupResult& result, quint64 generation) {
        using namespace passwall::services;
        ASSERT_EQ(result.outcome,MutationBackupOutcome::Published) << result.diagnostic.toStdString();
        ASSERT_TRUE(result.workerTerminated);
        ASSERT_TRUE(result.coveredV2Generation);
        EXPECT_EQ(*result.coveredV2Generation,generation);
        ASSERT_TRUE(result.publication);
        ASSERT_TRUE(result.publication->v2Proof);
        EXPECT_EQ(result.publication->v2Proof->coveredGeneration,generation);
        EXPECT_TRUE(QFile::exists(result.publication->destination));
        VaultV2Session copied; std::string error;
        ASSERT_TRUE(copied.unlock(result.publication->destination.toStdString(),Master,error)) << error;
        ASSERT_TRUE(copied.evidence());
        EXPECT_EQ(copied.evidence()->reference,result.publication->v2Proof->reference);
    }
#endif
    QLineEdit* field(const char* name) { return window->findChild<QLineEdit*>(QString::fromLatin1(name)); }
    QPushButton* button(const char* name) { return window->findChild<QPushButton*>(QString::fromLatin1(name)); }
    QListWidget* list() { return window->findChild<QListWidget*>("credentialsList"); }
    void dismissWarnings() {
        for (auto* widget : QApplication::topLevelWidgets())
            if (auto* dialog = qobject_cast<QMessageBox*>(widget); dialog && dialog->isVisible())
                dialog->reject();
    }
    void create() {
        field("createPathEdit")->setText(path);
        field("createPasswordEdit")->setText(QString::fromLatin1(Master));
        field("confirmPasswordEdit")->setText(QString::fromLatin1(Master));
        QTimer watchdog; QObject::connect(&watchdog,&QTimer::timeout,window.get(),[this]{ dismissWarnings(); });
        watchdog.start(50);
        button("createVaultButton")->click();
        ASSERT_TRUE(window->acquireLease().unlocked);
        EXPECT_TRUE(field("createPasswordEdit")->text().isEmpty());
        EXPECT_TRUE(field("confirmPasswordEdit")->text().isEmpty());
    }
    void unlock(bool expected = true) {
        field("unlockPathEdit")->setText(path);
        field("unlockPasswordEdit")->setText(QString::fromLatin1(Master));
        QTimer watchdog; QObject::connect(&watchdog,&QTimer::timeout,window.get(),[this]{ dismissWarnings(); });
        watchdog.start(50);
        button("unlockVaultButton")->click();
        ASSERT_EQ(window->acquireLease().unlocked,expected);
        EXPECT_TRUE(field("unlockPasswordEdit")->text().isEmpty());
    }
    void lock() { button("lockVaultButton")->click(); ASSERT_FALSE(window->acquireLease().unlocked); }
    void edit(bool add, const QString& password = "fictitious secret") {
        bool edited = false;
        QTimer driver;
        QObject::connect(&driver,&QTimer::timeout,window.get(),[&] {
            if (auto* dialog = window->findChild<QDialog*>("credentialEditorDialog"); dialog && dialog->isVisible()) {
                driver.stop();
                dialog->findChild<QLineEdit*>("credentialTitleEdit")->setText("Test V2");
                dialog->findChild<QLineEdit*>("credentialUrlEdit")->setText("https://example.test/login");
                dialog->findChild<QLineEdit*>("credentialUsernameEdit")->setText("alice");
                dialog->findChild<QLineEdit*>("credentialPasswordEdit")->setText(password);
                dialog->findChild<QTextEdit*>("credentialNotesEdit")->setPlainText("private note");
                edited = true;
                dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
            } else dismissWarnings();
        });
        driver.start(10);
        QTimer watchdog; QObject::connect(&watchdog,&QTimer::timeout,window.get(),[this]{ dismissWarnings(); });
        watchdog.start(50);
        button(add ? "addCredentialButton" : "editCredentialButton")->click();
        EXPECT_TRUE(edited);
    }
    EntryId firstId() {
        EntryId id{};
        if (list()->count() == 0) { ADD_FAILURE() << "No GUI row"; return id; }
        const auto bytes = list()->item(0)->data(Qt::UserRole).toByteArray();
        EXPECT_EQ(bytes.size(),qsizetype(id.size()));
        if (bytes.size() == qsizetype(id.size())) std::memcpy(id.data(),bytes.constData(),id.size());
        return id;
    }
    QJsonObject nativeGet(const EntryId& id,const QString& origin) {
        const auto hex = QByteArray(reinterpret_cast<const char*>(id.data()),qsizetype(id.size())).toHex();
        QJsonObject request{{"type","get_credential"},{"url",origin},{"id",QString::fromLatin1(hex)}};
        return passwall::test::nativeResponse(window->handleNativeRequest(passwall::test::nativeRequest(request)));
    }
    void seed(std::size_t count = 1) {
        VaultV2Session session; std::string error;
        ASSERT_TRUE(session.create(path.toStdString(),Master,error)) << error;
        for (std::size_t i = 0; i < count; ++i) {
            Credential c;
            const auto title = "Item " + std::to_string(i);
            c.assignFields({title,"https://example.test/login","alice","fictitious secret","private note"});
            ASSERT_TRUE(session.add(c,error)) << error;
        }
        session.lock();
    }
};

TEST_F(VaultV2GuiTest, CreateEditDeleteAndCommitEvidence) {
    struct Notice { CredentialMutation mutation; quint64 generation; VaultV2Session::Evidence evidence; };
    std::vector<Notice> notices;
    QObject receiver;
    const auto connection = QObject::connect(window.get(),&MainWindow::vaultV2Committed,&receiver,
        [&](const QString& notifiedPath, CredentialMutation mutation, quint64 generation, VaultV2Session::Evidence evidence) {
            EXPECT_EQ(notifiedPath,path); notices.push_back({mutation,generation,evidence});
        });
    ASSERT_NO_FATAL_FAILURE(create());
    EXPECT_TRUE(notices.empty());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    ASSERT_EQ(list()->count(),1);
    ASSERT_EQ(notices.size(),1u);
    EXPECT_EQ(notices[0].mutation,CredentialMutation::Added);
    EXPECT_EQ(notices[0].generation,1u);
    list()->setCurrentRow(0);
    const auto id = firstId();
    ASSERT_NO_FATAL_FAILURE(edit(false,"changed exact secret"));
    ASSERT_EQ(notices.size(),2u);
    EXPECT_EQ(notices[1].mutation,CredentialMutation::Updated);
    EXPECT_EQ(notices[1].generation,2u);
    EXPECT_EQ(notices[0].evidence.reference.vaultId,notices[1].evidence.reference.vaultId);
    EXPECT_NE(notices[0].evidence.reference.stateId,notices[1].evidence.reference.stateId);
    EXPECT_NE(notices[0].evidence.reference.mac,notices[1].evidence.reference.mac);
    EXPECT_EQ(nativeGet(id,"https://example.test/")["password"].toString(),QStringLiteral("changed exact secret"));
    list()->setCurrentRow(0);
    QTimer driver; QObject::connect(&driver,&QTimer::timeout,window.get(),[&] {
        if (auto* dialog = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            if (auto* yes = dialog->button(QMessageBox::Yes)) yes->click(); else dialog->reject();
        }
    });
    driver.start(10); button("deleteCredentialButton")->click(); driver.stop();
    ASSERT_EQ(notices.size(),3u);
    EXPECT_EQ(notices[2].mutation,CredentialMutation::Removed);
    EXPECT_EQ(notices[2].generation,3u);
    EXPECT_EQ(list()->count(),0);
    EXPECT_NE(notices[1].evidence.reference.stateId,notices[2].evidence.reference.stateId);
    ASSERT_NO_FATAL_FAILURE(lock());
    ASSERT_NO_FATAL_FAILURE(unlock());
    EXPECT_EQ(list()->count(),0);
    EXPECT_EQ(notices.size(),3u);
    QObject::disconnect(connection);
}

TEST_F(VaultV2GuiTest, NativeSelectionAndPaginationUseV2Session) {
    ASSERT_NO_FATAL_FAILURE(seed(33));
    ASSERT_NO_FATAL_FAILURE(unlock());
    ASSERT_EQ(list()->count(),32);
    EXPECT_TRUE(button("nextCredentialPage")->isEnabled());
    button("nextCredentialPage")->click();
    ASSERT_EQ(list()->count(),1);
    const auto id = firstId();
    const auto json = nativeGet(id,"https://example.test/account");
    EXPECT_TRUE(json["ok"].toBool());
    EXPECT_EQ(json["username"].toString(),QStringLiteral("alice"));
    EXPECT_EQ(json["password"].toString(),QStringLiteral("fictitious secret"));
    EXPECT_FALSE(json.contains("notes"));
    const auto denied = nativeGet(id,"https://other.test/account");
    EXPECT_EQ(denied["error"].toString(),QStringLiteral("credential_not_found"));
    EXPECT_FALSE(denied.contains("password"));
    const QJsonObject request{{"type","search_credentials"},{"url","https://example.test/"}};
    const auto search = passwall::test::nativeResponse(window->handleNativeRequest(passwall::test::nativeRequest(request)));
    EXPECT_TRUE(search["ok"].toBool());
    EXPECT_EQ(search["credentials"].toArray().size(),33);
    EXPECT_FALSE(search.contains("password"));
}

TEST_F(VaultV2GuiTest, TamperingRevokesGuiAndNativeLeaseWithoutPartialResult) {
    ASSERT_NO_FATAL_FAILURE(seed());
    ASSERT_NO_FATAL_FAILURE(unlock());
    const auto id = firstId(); const auto oldLease = window->acquireLease();
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(path.toStdString().c_str(),&db,SQLITE_OPEN_READWRITE,nullptr),SQLITE_OK);
    const auto rc = sqlite3_exec(db,"UPDATE vault_metadata SET global_mac=zeroblob(32);",nullptr,nullptr,nullptr);
    const auto close = sqlite3_close(db);
    ASSERT_EQ(rc,SQLITE_OK); ASSERT_EQ(close,SQLITE_OK);
    const auto json = nativeGet(id,"https://example.test/");
    EXPECT_FALSE(json["ok"].toBool()); EXPECT_FALSE(json.contains("password"));
    EXPECT_FALSE(window->isLeaseCurrent(oldLease)); EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(list()->count(),0);
    EXPECT_TRUE(field("credentialSearchEdit")->text().isEmpty());
}

TEST_F(VaultV2GuiTest, ExternalLockDuringSelectionWaitsForTransactionAndRejectsResult) {
    ASSERT_NO_FATAL_FAILURE(seed());
    ASSERT_NO_FATAL_FAILURE(unlock());
    const auto lease = window->acquireLease(); const auto id = firstId();
    bool acknowledged = false, cleaned = false;
    Credential result;
    const auto status = window->loadCredentialIf(lease,id,[&](const auto&) {
        window->requestExternalLock([&](bool ok){ acknowledged = true; cleaned = ok; });
        QCoreApplication::processEvents(QEventLoop::AllEvents);
        EXPECT_FALSE(acknowledged);
        return true;
    },result);
    EXPECT_NE(status,VaultAccessResult::Success); EXPECT_TRUE(result.password.empty());
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_FALSE(window->acquireLease().unlocked);
    QCoreApplication::processEvents(QEventLoop::AllEvents);
    EXPECT_TRUE(acknowledged); EXPECT_TRUE(cleaned);
}

TEST_F(VaultV2GuiTest, LockFromCommitObserverDoesNotUndoCommitOrRefreshOldSession) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto oldLease = window->acquireLease();
    unsigned observed = 0;
    QObject receiver;
    const auto connection = QObject::connect(window.get(),&MainWindow::vaultV2Committed,&receiver,
        [&](const QString&, CredentialMutation, quint64 generation, VaultV2Session::Evidence) {
            EXPECT_EQ(generation,1u); ++observed;
            button("lockVaultButton")->click();
        });
    ASSERT_NO_FATAL_FAILURE(edit(true));
    EXPECT_EQ(observed,1u);
    EXPECT_FALSE(window->isLeaseCurrent(oldLease)); EXPECT_EQ(list()->count(),0);
    QObject::disconnect(connection);
    ASSERT_NO_FATAL_FAILURE(unlock());
    ASSERT_EQ(list()->count(),1);
    EXPECT_EQ(nativeGet(firstId(),"https://example.test/")["password"].toString(),QStringLiteral("fictitious secret"));
}

TEST_F(VaultV2GuiTest, ReentrantLockDuringPagePublicationDiscardsEntirePage) {
    ASSERT_NO_FATAL_FAILURE(seed(3));
    QObject receiver;
    bool locked = false;
    const auto connection = QObject::connect(list()->model(),&QAbstractItemModel::rowsInserted,&receiver,
        [&](const QModelIndex&, int, int) {
            if (!locked) { locked = true; button("lockVaultButton")->click(); }
        });
    ASSERT_NO_FATAL_FAILURE(unlock(false));
    EXPECT_TRUE(locked); EXPECT_EQ(list()->count(),0);
    EXPECT_FALSE(window->acquireLease().unlocked);
    QObject::disconnect(connection);
}

TEST_F(VaultV2GuiTest, V1IsRefusedWithoutModifyingFile) {
    passwall::core::SecureBuffer key(0); std::string error;
    ASSERT_TRUE(passwall::services::VaultLifecycleService::createVault(path.toStdString(),Master,key,error)) << error;
    key = passwall::core::SecureBuffer(0);
    auto read = [&] { QFile f(path); EXPECT_TRUE(f.open(QIODevice::ReadOnly)); return f.readAll(); };
    const auto original = read();
    ASSERT_NO_FATAL_FAILURE(unlock(false));
    EXPECT_EQ(read(),original); EXPECT_EQ(list()->count(),0);
}

#ifdef Q_OS_LINUX
TEST_F(VaultV2GuiTest, ManagedV2CopyIsAuthenticatedButNeverMutated) {
    ASSERT_NO_FATAL_FAILURE(seed());
    const auto zone = directory.filePath(QString(32, QChar('a')) + "/" + QString(64, QChar('b')));
    ASSERT_TRUE(QDir().mkpath(zone));
    const auto managed = QDir(zone).filePath("copy.pwdb");
    ASSERT_TRUE(QFile::copy(path, managed));
    ASSERT_EQ(::chmod(QFile::encodeName(managed).constData(), 0400), 0);
    path = managed;
    auto read = [&] { QFile f(path); EXPECT_TRUE(f.open(QIODevice::ReadOnly)); return f.readAll(); };
    const auto original = read();
    ASSERT_NO_FATAL_FAILURE(unlock());
    ASSERT_EQ(list()->count(), 1);
    EXPECT_FALSE(button("addCredentialButton")->isEnabled());
    EXPECT_FALSE(button("deleteCredentialButton")->isEnabled());
    EXPECT_TRUE(button("exportVaultButton")->isEnabled());
    EXPECT_TRUE(nativeGet(firstId(), "https://example.test/")["ok"].toBool());
    const auto destination=directory.filePath("working-copy.pwdb");
    ASSERT_NO_FATAL_FAILURE(exportThroughDialogs(destination));
    ASSERT_NO_FATAL_FAILURE(waitExportSuccess());
    VaultV2Session copied; std::string error;
    ASSERT_TRUE(copied.unlock(destination.toStdString(),Master,error)) << error;
    EXPECT_FALSE(passwall::services::isManagedBackupZone(destination));
    copied.lock();
    EXPECT_EQ(read(), original);
    EXPECT_FALSE(QFile::exists(path + "-journal"));
    EXPECT_FALSE(QFile::exists(path + "-wal"));
    EXPECT_FALSE(QFile::exists(path + "-shm"));
}

TEST_F(VaultV2GuiTest, ManualOperationsRequireV2AndRestoreRequiresPreparedWorker) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(button("exportVaultButton")->isEnabled());
    auto* action = window->findChild<QAction*>("restoreVaultAction");
    ASSERT_NE(action,nullptr); EXPECT_TRUE(action->isEnabled());
    EXPECT_NE(window->findChild<QAction*>("globalBackupPreferencesAction"),nullptr);
    ASSERT_NE(coordinator(),nullptr);
    EXPECT_TRUE(coordinator()->requiresV2Publication());
    EXPECT_EQ(coordinator()->mutationGeneration(),0u);
    QString error; EXPECT_FALSE(window->restoreWorkerAvailable(error)); EXPECT_FALSE(error.isEmpty());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    EXPECT_NE(coordinator()->mutationGeneration(),0u);
    EXPECT_FALSE(button("exportVaultButton")->isEnabled());
    EXPECT_FALSE(window->restoreWorkerAvailable(error));
    ASSERT_NO_FATAL_FAILURE(lock());
}

TEST_F(VaultV2GuiTest, ManualExportPublishesExactAuthenticatedStateAfterLock) {
    ASSERT_NO_FATAL_FAILURE(seed());
    VaultV2Session original; std::string error;
    ASSERT_TRUE(original.unlock(path.toStdString(),Master,error)) << error;
    ASSERT_TRUE(original.evidence()); const auto expected=original.evidence()->reference; original.lock();
    const auto before=bytes(path); const auto destination=directory.filePath("export.pwdb");
    ASSERT_NO_FATAL_FAILURE(unlock()); const auto lease=window->acquireLease();
    ASSERT_NO_FATAL_FAILURE(exportThroughDialogs(destination));
    ASSERT_NO_FATAL_FAILURE(waitExportSuccess());
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_EQ(bytes(path),before);
    VaultV2Session exported;
    ASSERT_TRUE(exported.unlock(destination.toStdString(),Master,error)) << error;
    ASSERT_TRUE(exported.evidence()); EXPECT_EQ(exported.evidence()->reference,expected);
    EXPECT_EQ(coordinator()->mutationGeneration(),0u);
}
TEST_F(VaultV2GuiTest, ManualExportConfirmationRefusalLeavesSessionIntact) {
    ASSERT_NO_FATAL_FAILURE(seed());
    ASSERT_NO_FATAL_FAILURE(unlock()); const auto lease=window->acquireLease();
    const auto destination=directory.filePath("cancelled.pwdb");
    ASSERT_NO_FATAL_FAILURE(exportThroughDialogs(destination,false));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_FALSE(QFile::exists(destination));
    EXPECT_EQ(topDialog("vaultExportProgressDialog"),nullptr);
}
TEST_F(VaultV2GuiTest, ManualExportInvalidDirectoryIsRefusedBeforeLock) {
    ASSERT_NO_FATAL_FAILURE(seed());
    ASSERT_NO_FATAL_FAILURE(unlock()); const auto lease=window->acquireLease();
    const auto unsafe=directory.filePath("unsafe"); ASSERT_TRUE(QDir().mkpath(unsafe));
    ASSERT_EQ(::chmod(QFile::encodeName(unsafe).constData(),0777),0);
    const auto destination=QDir(unsafe).filePath("refused.pwdb");
    ASSERT_NO_FATAL_FAILURE(exportThroughDialogs(destination));
    ASSERT_TRUE(until([&]{return button("exportVaultButton")->isEnabled();}));
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_FALSE(QFile::exists(destination));
    EXPECT_EQ(topDialog("vaultExportProgressDialog"),nullptr);
}
TEST_F(VaultV2GuiTest, RestoreOlderV2StateThroughPreparedWorkerKeepsOldPrincipal) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareRestoreWorker());
    ASSERT_NO_FATAL_FAILURE(seed());
    const auto source=directory.filePath("older.pwdb"); ASSERT_TRUE(QFile::copy(path,source));
    VaultV2Session newer; std::string error;
    ASSERT_TRUE(newer.unlock(path.toStdString(),Master,error)) << error;
    Credential added; added.assignFields({"newer","https://example.test","alice","fictitious secret",""});
    ASSERT_TRUE(newer.add(added,error)) << error; newer.lock();
    const auto oldPrincipal=bytes(path), oldSource=bytes(source);
    ASSERT_NO_FATAL_FAILURE(unlock()); ASSERT_EQ(list()->count(),2);
    const auto lease=window->acquireLease();
    ASSERT_NO_FATAL_FAILURE(chooseRestore(source));
    ASSERT_NO_FATAL_FAILURE(waitRestorePassword());
    ASSERT_NO_FATAL_FAILURE(executeRestore());
    ASSERT_EQ(restoreResult->outcome,RestoreOutcome::EngineResult);
    ASSERT_TRUE(restoreResult->replacementStatusKnown);
    ASSERT_EQ(restoreResult->replacement.outcome,ReplacementOutcome::Replaced);
    EXPECT_EQ(restoreResult->replacement.finalization.state,ReplacementFinalizationState::Resolved);
    EXPECT_EQ(bytes(restoreResult->replacement.recoveryArtifact),oldPrincipal);
    EXPECT_EQ(bytes(source),oldSource); EXPECT_FALSE(window->isLeaseCurrent(lease));
    QString diagnostic; EXPECT_FALSE(window->restoreWorkerAvailable(diagnostic));
    EXPECT_TRUE(topDialog("vaultRestoreDialog")->findChild<QLabel*>("restoreStatusLabel")->text().contains("Restauration confirmée"));
    topDialog("vaultRestoreDialog")->findChild<QPushButton*>("restoreCancelButton")->click();
    ASSERT_NO_FATAL_FAILURE(unlock()); EXPECT_EQ(list()->count(),1);
}
TEST_F(VaultV2GuiTest, RestoreRejectsStructurallyValidButUnauthenticSource) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(prepareRestoreWorker());
    ASSERT_NO_FATAL_FAILURE(seed());
    const auto source=directory.filePath("altered.pwdb"); ASSERT_TRUE(QFile::copy(path,source));
    sqlite3* db=nullptr;
    ASSERT_EQ(sqlite3_open_v2(source.toStdString().c_str(),&db,SQLITE_OPEN_READWRITE,nullptr),SQLITE_OK);
    const auto rc=sqlite3_exec(db,"UPDATE vault_metadata SET signature=zeroblob(64);",nullptr,nullptr,nullptr);
    ASSERT_EQ(sqlite3_close(db),SQLITE_OK); ASSERT_EQ(rc,SQLITE_OK);
    const auto before=bytes(path), altered=bytes(source);
    ASSERT_NO_FATAL_FAILURE(unlock());
    ASSERT_NO_FATAL_FAILURE(chooseRestore(source));
    ASSERT_NO_FATAL_FAILURE(waitRestorePassword());
    ASSERT_NO_FATAL_FAILURE(executeRestore());
    ASSERT_TRUE(restoreResult->replacementStatusKnown);
    EXPECT_EQ(restoreResult->replacement.outcome,ReplacementOutcome::NotReplaced);
    EXPECT_EQ(bytes(path),before); EXPECT_EQ(bytes(source),altered);
    EXPECT_FALSE(topDialog("vaultRestoreDialog")->findChild<QLabel*>("restoreStatusLabel")->text().contains("Restauration confirmée"));
}
TEST_F(VaultV2GuiTest, RestoreRejectsV1SourceBeforeLockAndDoesNotConsumeWorker) {
    ASSERT_NO_FATAL_FAILURE(prepareRestoreWorker());
    ASSERT_NO_FATAL_FAILURE(seed());
    const auto source=directory.filePath("legacy.pwdb");
    passwall::core::SecureBuffer key(0); std::string error;
    ASSERT_TRUE(passwall::services::VaultLifecycleService::createVault(source.toStdString(),Master,key,error)) << error;
    key=passwall::core::SecureBuffer(0);
    const auto before=bytes(path), legacy=bytes(source);
    ASSERT_NO_FATAL_FAILURE(unlock()); const auto lease=window->acquireLease();
    ASSERT_NO_FATAL_FAILURE(chooseRestore(source));
    ASSERT_TRUE(until([&]{return topDialog("vaultRestoreDialog")->findChild<QProgressBar*>("restoreActivity")->isHidden();}));
    EXPECT_FALSE(topDialog("vaultRestoreDialog")->findChild<QLineEdit*>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_TRUE(window->isLeaseCurrent(lease)); EXPECT_EQ(bytes(path),before); EXPECT_EQ(bytes(source),legacy);
    QString diagnostic; EXPECT_TRUE(window->restoreWorkerAvailable(diagnostic));
    EXPECT_FALSE(restoreTerminated); EXPECT_FALSE(restoreResult);
}
TEST_F(VaultV2GuiTest, PendingAutomaticBackupDefersRestoreBeforeLock) {
    ASSERT_NO_FATAL_FAILURE(prepareRestoreWorker());
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    ASSERT_NO_FATAL_FAILURE(create());
    const auto source=directory.filePath("older.pwdb"); ASSERT_TRUE(QFile::copy(path,source));
    ASSERT_NO_FATAL_FAILURE(edit(true));
    ASSERT_TRUE(coordinator()->modificationGroupingPending());
    const auto lease=window->acquireLease();
    ASSERT_NO_FATAL_FAILURE(chooseRestore(source));
    ASSERT_TRUE(until([&]{return topDialog("vaultRestoreDialog")->findChild<QProgressBar*>("restoreActivity")->isHidden();}));
    EXPECT_FALSE(topDialog("vaultRestoreDialog")->findChild<QLineEdit*>("restoreMasterPasswordEdit")->isEnabled());
    EXPECT_TRUE(window->isLeaseCurrent(lease));
    EXPECT_FALSE(restoreTerminated); EXPECT_FALSE(restoreResult);
    QString diagnostic; EXPECT_TRUE(window->restoreWorkerAvailable(diagnostic));
}

TEST_F(VaultV2GuiTest, AutomaticV2CommitPublishesAfterOrdinaryLock) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NE(coordinator(),nullptr);
    QVector<MutationBackupResult> results;
    QObject receiver;
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::mutationBatchSettled,&receiver,
        [&](MutationBackupResult result){ results.push_back(std::move(result)); });
    EXPECT_EQ(coordinator()->mutationGeneration(),0u);
    EXPECT_FALSE(coordinator()->modificationGroupingPending());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    EXPECT_TRUE(coordinator()->modificationGroupingPending());
    ASSERT_NO_FATAL_FAILURE(lock());
    ASSERT_TRUE(until([&]{return !results.isEmpty();}));
    ASSERT_EQ(results.size(),1);
    ASSERT_NO_FATAL_FAILURE(checkPublished(results.first(),1));
    EXPECT_FALSE(window->acquireLease().unlocked);
    auto* rotation = window->findChild<GenerationalBackupRotationController*>();
    ASSERT_NE(rotation,nullptr);
    EXPECT_TRUE(until([&]{return rotation->idle();}));
}

TEST_F(VaultV2GuiTest, NormalCloseDrainsPendingV2CommitBeforeClosing) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    ASSERT_TRUE(coordinator()->modificationGroupingPending());
    QVector<MutationBackupResult> results;
    QObject receiver;
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::mutationBatchSettled,&receiver,
        [&](MutationBackupResult result){ results.push_back(std::move(result)); });
    window->close();
    EXPECT_FALSE(window->acquireLease().unlocked);
    ASSERT_TRUE(until([&]{return !results.isEmpty() && !window->isVisible();}));
    ASSERT_EQ(results.size(),1);
    ASSERT_NO_FATAL_FAILURE(checkPublished(results.first(),1));
    EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(coordinator()->generationalShutdownDrainState().status,
        GenerationalShutdownDrainStatus::Completed);
}

TEST_F(VaultV2GuiTest, NativeLockDuringVerifiedReadRetainsPendingCommit) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    QVector<MutationBackupResult> results;
    QObject receiver;
    bool offerDuringRead = false;
    bool reading = false;
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::generationalBackupRequested,&receiver,
        [&](GenerationalBackupRequestOffer){ if (reading) offerDuringRead = true; });
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::mutationBatchSettled,&receiver,
        [&](MutationBackupResult result){ results.push_back(std::move(result)); });
    const auto lease = window->acquireLease();
    const auto id = firstId();
    Credential result;
    bool acknowledged = false;
    reading = true;
    const auto status = window->loadCredentialIf(lease,id,[&](const auto&) {
        window->requestExternalLock([&](bool ok){ acknowledged = ok; });
        QCoreApplication::processEvents(QEventLoop::AllEvents,20);
        EXPECT_FALSE(acknowledged);
        EXPECT_FALSE(window->acquireLease().unlocked);
        return true;
    },result);
    reading = false;
    EXPECT_NE(status,VaultAccessResult::Success);
    EXPECT_TRUE(result.password.empty());
    EXPECT_FALSE(offerDuringRead);
    ASSERT_TRUE(until([&]{return acknowledged && !results.isEmpty();}));
    ASSERT_NO_FATAL_FAILURE(checkPublished(results.first(),1));
    auto* rotation = window->findChild<GenerationalBackupRotationController*>();
    ASSERT_NE(rotation,nullptr);
    EXPECT_TRUE(until([&]{return rotation->idle();}));
}

TEST_F(VaultV2GuiTest, S03RevokesPendingAutomaticAuthority) {
    using namespace passwall::services;
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    const auto id = firstId();
    QVector<MutationBackupResult> results;
    QObject receiver;
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::mutationBatchSettled,&receiver,
        [&](MutationBackupResult result){ results.push_back(std::move(result)); });
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(path.toStdString().c_str(),&db,SQLITE_OPEN_READWRITE,nullptr),SQLITE_OK);
    const auto rc = sqlite3_exec(db,"UPDATE vault_metadata SET global_mac=zeroblob(32);",nullptr,nullptr,nullptr);
    const auto closed = sqlite3_close(db);
    ASSERT_EQ(rc,SQLITE_OK);
    ASSERT_EQ(closed,SQLITE_OK);
    EXPECT_FALSE(nativeGet(id,"https://example.test/")["ok"].toBool());
    EXPECT_FALSE(window->acquireLease().unlocked);
    const auto suspended = coordinator()->generationalBackupSuspension(path);
    EXPECT_TRUE(suspended.suspended);
    EXPECT_TRUE(suspended.requiresContinuityRecovery);
    EXPECT_FALSE(coordinator()->modificationGroupingPending());
    EXPECT_FALSE(coordinator()->mutationBackupActive());
    QCoreApplication::processEvents(QEventLoop::AllEvents,20);
    EXPECT_TRUE(results.isEmpty());
}

TEST_F(VaultV2GuiTest, RecoveryConsentRejectsCancellationAndPreservesHistoricalGap) {
    using namespace passwall::services;
    // Leave the configuration absent while establishing the old need so no
    // background worker can race the intentional same-inode replay.
    ASSERT_NO_FATAL_FAILURE(create());
    QFile original(path);
    ASSERT_TRUE(original.open(QIODevice::ReadOnly));
    const auto oldBytes = original.readAll();
    original.close();
    ASSERT_FALSE(oldBytes.isEmpty());
    ASSERT_NO_FATAL_FAILURE(edit(true));
    ASSERT_NO_FATAL_FAILURE(lock());
    ASSERT_TRUE(original.open(QIODevice::WriteOnly|QIODevice::Truncate));
    ASSERT_EQ(original.write(oldBytes),oldBytes.size());
    ASSERT_TRUE(original.flush());
    original.close();
    ASSERT_NO_FATAL_FAILURE(unlock());
    ASSERT_TRUE(coordinator()->generationalBackupSuspension(path).requiresContinuityRecovery);
    ASSERT_NO_FATAL_FAILURE(configureBackups());
    auto* status = backupStatus();
    ASSERT_NE(status,nullptr);
    status->open();
    auto* retry = window->findChild<QPushButton*>("generationalBackupRetryButton");
    ASSERT_NE(retry,nullptr);
    ASSERT_TRUE(retry->isEnabled());
    QTimer driver;
    bool accept = false;
    int confirmations = 0;
    QObject::connect(&driver,&QTimer::timeout,window.get(),[&] {
        if (auto* dialog = window->findChild<QMessageBox*>("v2BackupRecoveryConfirmation")) {
            ++confirmations;
            dialog->button(accept ? QMessageBox::Yes : QMessageBox::No)->click();
        }
    });
    QVector<MutationBackupResult> results;
    QObject receiver;
    QObject::connect(coordinator(),&AutomaticBackupCoordinator::mutationBatchSettled,&receiver,
        [&](MutationBackupResult result){ results.push_back(std::move(result)); });
    driver.start(10);
    retry->click();
    driver.stop();
    EXPECT_EQ(confirmations,1);
    EXPECT_FALSE(coordinator()->generationalBackupSuspension(path).resumeRequested);
    EXPECT_TRUE(results.isEmpty());
    accept = true;
    driver.start(10);
    retry->click();
    driver.stop();
    EXPECT_EQ(confirmations,2);
    ASSERT_TRUE(until([&]{return !results.isEmpty();}));
    ASSERT_NO_FATAL_FAILURE(checkPublished(results.first(),1));
    ASSERT_TRUE(results.first().priorV2Coverage);
    EXPECT_TRUE(results.first().priorV2Coverage->baselinePublished);
    EXPECT_FALSE(coordinator()->generationalBackupSuspension(path).suspended);
    auto* detail = window->findChild<QLabel*>("generationalBackupDetailLabel");
    ASSERT_NE(detail,nullptr);
    EXPECT_TRUE(detail->text().contains(QStringLiteral("couverture des anciens commits reste indéterminée")));
    auto* rotation = window->findChild<GenerationalBackupRotationController*>();
    ASSERT_NE(rotation,nullptr);
    EXPECT_TRUE(until([&]{return rotation->idle();}));
}
#endif

TEST_F(VaultV2GuiTest, LifecycleLossRevokesV2AndClearsPage) {
    ASSERT_NO_FATAL_FAILURE(seed());
    ASSERT_NO_FATAL_FAILURE(unlock());
    const auto lease = window->acquireLease();
    ASSERT_EQ(list()->count(),1);
    lifecycle = false; window->setLifecycleProtectionAvailable(false);
    EXPECT_FALSE(window->isLeaseCurrent(lease)); EXPECT_FALSE(window->acquireLease().unlocked);
    EXPECT_EQ(list()->count(),0);
    Credential result;
    EXPECT_NE(window->loadCredential(lease,{},result),VaultAccessResult::Success);
    EXPECT_TRUE(result.password.empty());
}
} // namespace

int main(int argc,char** argv) {
    QTemporaryDir settings;
    if (!settings.isValid() || sodium_init() < 0) return 1;
    if (!qputenv("XDG_CONFIG_HOME",QFile::encodeName(settings.path()))) return 1;
    QSettings::setPath(QSettings::NativeFormat,QSettings::UserScope,settings.path());
    QSettings::setPath(QSettings::NativeFormat,QSettings::SystemScope,settings.path());
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
    QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,settings.path());
    qputenv("QT_QPA_PLATFORM",QByteArrayLiteral("offscreen"));
    qunsetenv("QT_QPA_PLATFORMTHEME");
    qputenv("QT_STYLE_OVERRIDE",QByteArrayLiteral("Fusion"));
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc,argv); app.setQuitOnLastWindowClosed(false);
    testing::InitGoogleTest(&argc,argv);
    return RUN_ALL_TESTS();
}
