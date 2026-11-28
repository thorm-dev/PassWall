#include "services/managed_backup_zone.hpp"
#include "gui/main_window.hpp"
#include "native/native_bridge_server.hpp"
#include "generational_backup_status_controller.hpp"
#include "gui/vault_export_dialog.hpp"
#include "services/backup_job.hpp"
#include "services/vault_snapshot_service.hpp"
#include "services/automatic_backup_coordinator.hpp"
#include "services/generational_backup_rotation_controller.hpp"
#include "ui_main_window.h"

#include <QCloseEvent>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QMessageBox>
#include <QMenuBar>
#include <QPushButton>
#include <QScopeGuard>
#include <QStatusBar>
#include <QThread>
#include <filesystem>

namespace passwall::gui {
namespace {
QString absoluteSourcePath(const QString& path)
{
    // Preserve symlinks and dot components for the engine's strict checks.
    // QFileInfo::canonicalFilePath/cleanPath would silently reinterpret them.
    if (path.isEmpty() || QDir::isAbsolutePath(path)) return path;
    return QDir::currentPath() + QLatin1Char('/') + path;
}
}
bool MainWindow::hasOpenCredentialEditor() const
{
    // CRUD commits synchronously; only modal editors hold unsaved credentials.
    // Refuse even an unchanged editor rather than silently discard its fields.
    return !findChildren<QDialog*>(QStringLiteral("credentialEditorDialog")).isEmpty();
}
void MainWindow::updateExportAction()
{
    // Presentation only: do not poll/invalidate lifecycle protection while
    // updating a widget. Every real export boundary validates it explicitly.
    const bool automaticOperationCompatible = automaticBackup_
        && automaticBackup_->admitUserOperation(
            services::BackupUserOperation::ManualExport, vaultPath_).compatible;
    ui_->exportVaultButton->setEnabled(!exportInProgress_ && !exportCloseRequested_
        && automaticOperationCompatible
        && !hasOpenCredentialEditor() && lifecycleProtectionAvailable_
        && !externalLockBlocksAccess() && !vaultLockInProgress_
        && !vaultPath_.isEmpty() && businessSessionUnlocked() && sessionGeneration_ != 0);
}
bool MainWindow::exportAuthorizationCurrent(native::VaultLease lease, const QString& source)
{
    return !exportCloseRequested_ && !vaultLockInProgress_ && ensureLifecycleProtection()
        && isLeaseCurrent(lease) && absoluteSourcePath(vaultPath_) == source && !hasOpenCredentialEditor();
}
void MainWindow::exportVault()
{
    if (exportInProgress_ || exportCloseRequested_ || !ensureLifecycleProtection()) return;
    if (hasOpenCredentialEditor()) {
        statusBar()->showMessage(tr("Terminez ou annulez l'édition en cours avant d'exporter le coffre."));
        return;
    }
    const auto lease = acquireLease();
    const QString source = absoluteSourcePath(vaultPath_); // Non-secret authorization context only.
    if (!lease.unlocked || source.isEmpty()) return;
    if (automaticBackup_) {
        const auto admission = automaticBackup_->admitUserOperation(
            services::BackupUserOperation::ManualExport, source);
        if (!admission.compatible) {
            statusBar()->showMessage(admission.diagnostic);
            return;
        }
    }
    const QPointer<MainWindow> guarded(this);
    exportInProgress_ = true;
    bool handedOff = false;
    const auto reset = qScopeGuard([guarded, &handedOff] {
        if (guarded && !handedOff) {
            guarded->exportInProgress_ = false;
            guarded->exportLockPending_ = false;
            guarded->updateExportAction();
        }
    });
    updateExportAction();
    const bool workingCopy = services::isManagedBackupZone(source);
    const QString actionTitle = workingCopy ? tr("Créer une copie de travail") : tr("Exporter le coffre");
    QString destination;
    {
        QFileDialog selection(this, actionTitle, QFileInfo(source).absolutePath(),
            tr("Coffres PassWall (*.pwdb);;Tous les fichiers (*)"));
        selection.setObjectName(QStringLiteral("vaultExportDestinationDialog"));
        selection.setAcceptMode(QFileDialog::AcceptSave);
        selection.setFileMode(QFileDialog::AnyFile);
        selection.setDefaultSuffix(QStringLiteral("pwdb"));
        selection.setOption(QFileDialog::DontConfirmOverwrite);
        selection.setOption(QFileDialog::DontResolveSymlinks);
        // No probe/open/write/canonicalization by PassWall here. All definitive
        // destination checks and publication remain in VaultSnapshotService.
        if (selection.exec() != QDialog::Accepted || !guarded) return;
        const auto files = selection.selectedFiles();
        if (files.size() != 1) return;
        destination = files.front();
    }
    if (!guarded || destination.isEmpty() || !exportAuthorizationCurrent(lease, source)) return;
    std::string destinationError;
    if (!services::checkIndependentVaultDestination(destination.toStdString(), destinationError)) {
        statusBar()->showMessage(QString::fromStdString(destinationError));
        return;
    }
    {
        QMessageBox confirmation(QMessageBox::Question, actionTitle,
            workingCopy ? tr("PassWall va verrouiller la sauvegarde consultée avant de créer une copie de travail. "
                "La copie ne sera pas ouverte automatiquement et la sauvegarde source sera conservée.")
                : tr("Pour protéger vos données, PassWall va verrouiller votre coffre avant de créer la sauvegarde. "
                     "Vous devrez le déverrouiller à nouveau pour accéder à vos identifiants."),
            QMessageBox::NoButton, this);
        confirmation.setObjectName(QStringLiteral("vaultExportConfirmationDialog"));
        confirmation.setTextFormat(Qt::PlainText);
        auto* cancel = confirmation.addButton(tr("Annuler"), QMessageBox::RejectRole);
        auto* save = confirmation.addButton(workingCopy ? tr("Verrouiller et copier")
            : tr("Verrouiller et sauvegarder"), QMessageBox::AcceptRole);
        save->setObjectName(QStringLiteral("vaultExportConfirmButton"));
        confirmation.setDefaultButton(cancel);
        confirmation.setEscapeButton(cancel);
        confirmation.exec();
        if (!guarded || confirmation.clickedButton() != save) return;
    }
    // The dialogs may run nested Qt loops. Same path is insufficient: require
    // the original generation, current lifecycle protection and no editor.
    if (!exportAuthorizationCurrent(lease, source)) return;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
    handedOff = true;
    admitVaultExport(lease, source, destination, nullptr);
#else
    // Preserve the original spelling (including ambiguous components) for the
    // strict directory policy. QFileInfo::absolutePath could normalize it.
    if (!QDir::isAbsolutePath(destination)) return;
    struct Preparation {
        services::PreparedManualExportDestination result;
        QString error;
        bool ok = false;
    };
    try {
        auto prepared = std::make_shared<Preparation>();
        prepared->result.path = destination;
        auto delivery = std::make_unique<QObject>();
        auto task = std::unique_ptr<QThread>(QThread::create([prepared, destination] {
            try {
                std::string error;
                const auto parent = std::filesystem::path(destination.toStdString()).parent_path();
                prepared->ok = services::VaultSnapshotService::inspectDestinationDirectory(
                    parent.string(), prepared->result.directory, error);
                prepared->error = QString::fromStdString(error);
            } catch (...) {
                prepared->ok = false;
                prepared->error = QStringLiteral("Préparation de la destination interrompue.");
            }
        }));
        connect(task.get(), &QThread::finished, delivery.get(),
            [guarded, prepared, lease, source, destination,
             task = task.get(), delivery = delivery.get()] {
                task->deleteLater(); delivery->deleteLater();
                if (!guarded) return;
                try {
                    if (prepared->ok) {
                        guarded->admitVaultExport(lease, source, destination, &prepared->result);
                        return;
                    }
                    if (guarded->exportAuthorizationCurrent(lease, source))
                        guarded->statusBar()->showMessage(prepared->error);
                } catch (...) { /* No authorization survives a failed preparation. */ }
                if (!guarded) return;
                guarded->exportInProgress_ = false;
                guarded->exportLockPending_ = false;
                guarded->updateExportAction();
            }, Qt::QueuedConnection);
        handedOff = true;
        (void)delivery.release();
        task.release()->start();
    } catch (...) {
        statusBar()->showMessage(tr("Impossible de préparer la destination de l'export."));
    }
#endif
}
void MainWindow::admitVaultExport(native::VaultLease lease, const QString& source,
    const QString& destination, const services::PreparedManualExportDestination* prepared)
{
    const QPointer<MainWindow> guarded(this);
    bool handedOff = false;
    const auto reset = qScopeGuard([guarded, &handedOff] {
        if (guarded && !handedOff) {
            guarded->exportInProgress_ = false;
            guarded->exportLockPending_ = false;
            guarded->updateExportAction();
        }
    });
    if (!exportAuthorizationCurrent(lease, source) || businessOperationInProgress()) return;
    QString admissionError;
    std::shared_ptr<services::ManualBackupOperationAdmission> manualAdmission;
    if (!automaticBackup_ || automaticBackup_->triggerMode() != services::BackupTriggerMode::Generational) {
        statusBar()->showMessage(tr("Coordinateur de sauvegarde indisponible."));
        return;
    }
    {
        auto admission = automaticBackup_->acquireUserOperation(
            services::BackupUserOperation::ManualExport, source,
            admissionError, prepared ? std::optional(*prepared) : std::nullopt);
        if (!admission.valid()) {
            statusBar()->showMessage(admissionError.isEmpty()
                ? tr("Export différé : une sauvegarde automatique a pris la priorité.")
                : admissionError);
            return;
        }
        try {
            manualAdmission = std::make_shared<
                services::ManualBackupOperationAdmission>(std::move(admission));
        } catch (...) {
            statusBar()->showMessage(
                tr("Impossible de conserver l'admission de l'export."));
            return;
        }
    }
    exportLockPending_ = true;
    requestExternalLock([guarded, source, destination,
                         manualAdmission = std::move(manualAdmission)](bool cleaned) mutable {
        if (!guarded) return;
        guarded->exportLockPending_ = false;
        if (!cleaned || guarded->exportCloseRequested_) {
            guarded->exportInProgress_ = false;
            guarded->updateExportAction();
            if (guarded->exportCloseRequested_) guarded->queueExportClose();
            else guarded->statusBar()->showMessage(guarded->tr("Verrouillage non confirmé : sauvegarde non démarrée."));
            return;
        }
        // The existing acknowledgement runs only after the OUTER lock returned,
        // and blocks fresh sessions through the end of this callback.
        guarded->startVaultExport(source, destination,
            std::move(manualAdmission));
    });
    handedOff = true;
}
void MainWindow::startVaultExport(const QString& source, const QString& destination,
    std::shared_ptr<services::ManualBackupOperationAdmission> admission)
{
    if (!isFullyLocked() || exportCloseRequested_ || backupJob_) {
        exportInProgress_ = false;
        updateExportAction();
        statusBar()->showMessage(tr("Verrouillage non confirmé : sauvegarde non démarrée."));
        return;
    }
    auto* dialog = new VaultExportDialog;
    exportUncertain_ = false;
    exportDialog_ = dialog;
    connect(dialog, &VaultExportDialog::cancellationRequested, this, &MainWindow::cancelVaultExport);
    connect(dialog, &QDialog::finished, this, [this, dialog] {
        if (exportDialog_ != dialog) return;
        exportDialog_.clear();
        if (exportCloseRequested_ && exportUncertain_ && backupJob_) {
            // Explicit acknowledgement permits closing the facade, NOT freeing
            // the supervisor/child's reservation or claiming that it stopped.
            backupJob_->cancel();
            backupJob_->deleteLater();
            backupJob_.clear();
        }
        exportInProgress_ = backupJob_ && backupJob_->isActive();
        updateExportAction();
        if (exportCloseRequested_) queueExportClose();
    });
    // No override in production: an explicit controlled sibling, never PATH.
    auto* job = new services::BackupJob(services::BackupJob::siblingWorkerPath(), this);
    backupJob_ = job;
    connect(job, &services::BackupJob::processTerminated, this, [this, job] {
        if (backupJob_ != job) return;
        backupJob_.clear();
        job->deleteLater();
        if (!exportDialog_) exportInProgress_ = false;
        updateExportAction();
        if (exportCloseRequested_ && !exportDialog_) queueExportClose();
    });
    connect(job, &services::BackupJob::finished, this, [this, job, dialog = QPointer(dialog)](services::BackupResult result) {
        if (backupJob_ != job) return;
        exportUncertain_ = result.outcome == services::BackupOutcome::Unknown
            || result.outcome == services::BackupOutcome::DurabilityUnconfirmed;
        if (!job->isActive()) {
            backupJob_.clear();
            job->deleteLater();
        }
        if (dialog) dialog->showResult(result, exportCloseRequested_);
        if (exportCloseRequested_) {
            if (result.outcome == services::BackupOutcome::Unknown ||
                result.outcome == services::BackupOutcome::DurabilityUnconfirmed) {
                // Keep a nonmodal notice for explicit acknowledgement. Never
                // disguise an uncertain close as a confirmed cancellation.
                if (dialog) dialog->show();
                else queueExportClose();
            } else {
                if (dialog) dialog->accept();
                queueExportClose();
            }
        }
    });
    // No GUI event processing between confirmation of cleanup and start().
    // Its deferred child launch happens only after this callback returns.
    QString admittedStartError;
    const bool started = admission && admission->generational()
        && admission->startExport(*job, source, destination, admittedStartError);
    if (!admission) admittedStartError = tr("Admission exclusive absente.");
    if (!started) {
        backupJob_.clear();
        job->deleteLater();
        dialog->showResult({services::BackupOutcome::FailedBeforePublication,
            admittedStartError.isEmpty() ? job->startError()
                                         : admittedStartError}, false);
    }
    dialog->show(); // Modeless, no nested loop during backup.
}
void MainWindow::cancelVaultExport()
{
    if (backupJob_) {
        if (exportDialog_) exportDialog_->cancellationPending();
        backupJob_->cancel();
    }
}
void MainWindow::queueExportClose()
{
    QTimer::singleShot(0, this, [this] { close(); });
}
void MainWindow::queueGenerationalDrainClose()
{
    if (generationalDrainCloseQueued_)
        return;
    generationalDrainCloseQueued_ = true;
    QTimer::singleShot(0, this, [this] {
        generationalDrainCloseQueued_ = false;
        close();
    });
}
void MainWindow::handleGenerationalDrainTerminal()
{
    if (!generationalCloseDrainRequested_ || !automaticBackup_)
        return;
    const auto state = automaticBackup_->generationalShutdownDrainState();
    if (state.status != services::GenerationalShutdownDrainStatus::Completed
        && state.status
            != services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension)
        return;
    if (generationalRotationController_
        && !generationalRotationController_->idle())
        return;
    if (state.status == services::GenerationalShutdownDrainStatus::Completed
        || generationalCloseFailureAccepted_) {
        queueGenerationalDrainClose();
        return;
    }
    // A direct drain signal may be emitted inside the first closeEvent(),
    // before the first close has finished suspending access.
    // Defer presentation until that stack has returned.
    QTimer::singleShot(0, this, [this] {
        if (!generationalCloseDrainRequested_ || !automaticBackup_)
            return;
        const auto current =
            automaticBackup_->generationalShutdownDrainState();
        if (current.status
                == services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension
            && (!generationalRotationController_
                || generationalRotationController_->idle())
            && !generationalCloseFailureAccepted_)
            showGenerationalCloseFailureNotice();
    });
}
void MainWindow::showGenerationalCloseFailureNotice()
{
    if (generationalCloseFailureNotice_) {
        generationalCloseFailureNotice_->show();
        generationalCloseFailureNotice_->raise();
        generationalCloseFailureNotice_->activateWindow();
        return;
    }
    if (!automaticBackup_ || !generationalCloseDrainRequested_)
        return;
    const auto drain = automaticBackup_->generationalShutdownDrainState();
    if (drain.status
            != services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension
        || (generationalRotationController_
            && !generationalRotationController_->idle()))
        return;

    const QString resultStatus = generationalBackupStatusController_
        ? generationalBackupStatusController_->lastBackupResultStatus()
        : QString{};
    const QString resultDetail = generationalBackupStatusController_
        ? generationalBackupStatusController_->lastBackupResultDetail()
        : QString{};
    QString message = tr(
        "La sauvegarde requise pour la fermeture n'est pas confirmée.");
    if (!drain.diagnostic.isEmpty())
        message += QStringLiteral("\n\n") + drain.diagnostic.left(2048);
    if (!resultStatus.isEmpty()) {
        message += tr("\n\nDernier résultat terminal observé : %1")
            .arg(resultStatus.left(2048));
        if (!resultDetail.isEmpty())
            message += QStringLiteral("\n") + resultDetail.left(2048);
    }
    message += tr(
        "\n\nVous pouvez quitter, ou rester dans PassWall pour corriger "
        "le problème et demander explicitement une nouvelle tentative. "
        "Si le coffre est verrouillé, déverrouillez-le d'abord.");

    auto* notice = new QMessageBox(QMessageBox::Warning,
        tr("Sauvegarde non confirmée"), message,
        QMessageBox::NoButton, this);
    notice->setObjectName(QStringLiteral("generationalCloseFailureNotice"));
    notice->setTextFormat(Qt::PlainText);
    notice->setModal(false);
    notice->setAttribute(Qt::WA_DeleteOnClose);
    auto* stay = notice->addButton(
        tr("Rester dans PassWall"), QMessageBox::RejectRole);
    stay->setObjectName(QStringLiteral("generationalCloseFailureStayButton"));
    auto* leave = notice->addButton(tr("Quitter"), QMessageBox::AcceptRole);
    leave->setObjectName(QStringLiteral("generationalCloseFailureQuitButton"));
    notice->setDefaultButton(stay);
    notice->setEscapeButton(stay);
    generationalCloseFailureNotice_ = notice;
    connect(notice, &QDialog::finished, this, [this, notice, leave] {
        const bool leaveRequested = notice->clickedButton() == leave;
        if (generationalCloseFailureNotice_ == notice)
            generationalCloseFailureNotice_.clear();
        if (leaveRequested) {
            generationalCloseFailureAccepted_ = true;
            queueGenerationalDrainClose();
        } else {
            continueAfterGenerationalCloseFailure();
        }
    });
    notice->show();
}
void MainWindow::continueAfterGenerationalCloseFailure()
{
    if (!automaticBackup_ || !generationalCloseDrainRequested_)
        return;
    QString error;
    const bool coordinatorContinued =
        automaticBackup_->continueAfterGenerationalShutdownFailure(error);
    const bool rotationContinued = !generationalRotationController_
        || generationalRotationController_->continueAfterShutdownDrain();
    if (!coordinatorContinued || !rotationContinued) {
        // Restore the close-drain intent if one side unexpectedly refused the
        // transition. Fail closed; no retry is inferred.
        lockVault();
        QString ignored;
        static_cast<void>(automaticBackup_->beginGenerationalShutdownDrain(
            ignored));
        if (generationalRotationController_)
            generationalRotationController_->beginShutdownDrain();
        QTimer::singleShot(0, this,
            &MainWindow::showGenerationalCloseFailureNotice);
        return;
    }
    // Never rearm inactivity or restore an authentication lost during the drain.
    // Check the existing timer before permitting new accesses again.
    if (!vaultPath_.isEmpty() && businessSessionUnlocked()
        && (!inactivityTimer_.isActive() || inactivityTimer_.remainingTime() <= 0
            || !ensureLifecycleProtection()))
        lockVault();
    generationalCloseDrainRequested_ = false;
    generationalCloseFailureAccepted_ = false;
    exportCloseRequested_ = false;
    ui_->centralwidget->setEnabled(true);
    menuBar()->setEnabled(true);
    statusBar()->setEnabled(true);
    if (acquireLease().unlocked && authenticatedBackupVault_
        && generationalBackupStatusController_)
        generationalBackupStatusController_->setAuthenticatedVault(
            *authenticatedBackupVault_);
    updateSessionAccessUi();
}
void MainWindow::closeEvent(QCloseEvent* event)
{
    const bool firstClose = !exportCloseRequested_;
    exportCloseRequested_ = true; // Fail-closed while asynchronous close runs.
    // Revoke old responses before any worker cancellation, UI event or drain
    // signal. Retain the key and its original deadline if the drain needs it.
    if (firstClose && (!vaultPath_.isEmpty() || businessSessionUnlocked())) {
        static_cast<void>(advanceSessionGeneration());
        native::NativeBridgeServer::invalidateCurrentSession(sessionGeneration_);
    }
    // The independent restore supervisor outlives this facade/window. Closing
    // requests cancellation, never waits in a QProcess destructor or reports a
    // positive cleanup acknowledgement while an unconfirmed child holds secrets.
    if (restoreJob_) restoreJob_->cancel();
    // Manual exports own a separate worker/reservation from the automatic
    // drain. Settle or acknowledge them first, without cancelling a scheduled
    // automatic generation. In particular, never accept a window close merely
    // because the automatic coordinator has no work.
    if (exportUncertain_ && exportDialog_) {
        event->ignore();
        ui_->centralwidget->setEnabled(false);
        lockVault();
        exportDialog_->show();
        exportDialog_->raise();
        return;
    }
    if (backupJob_ && exportUncertain_ && !exportDialog_) {
        // Explicit acknowledgement already occurred; the independent
        // supervisor retains the live reservation until actual termination.
        backupJob_->cancel();
        backupJob_->deleteLater();
        backupJob_.clear();
    }
    if (backupJob_ || exportLockPending_ || vaultLockInProgress_) {
        event->ignore();
        ui_->centralwidget->setEnabled(false);
        cancelVaultExport();
        if (vaultLockInProgress_) {
            const QPointer<MainWindow> guarded(this);
            requestExternalLock([guarded](bool) { if (guarded) guarded->queueExportClose(); });
        } else {
            lockVault();
        }
        return;
    }
    const bool generational = automaticBackup_
        && automaticBackup_->triggerMode()
            == services::BackupTriggerMode::Generational;
    if (generational) {
        if (generationalCloseFailureNotice_
            && !generationalCloseFailureAccepted_) {
            event->ignore();
            generationalCloseFailureNotice_->show();
            generationalCloseFailureNotice_->raise();
            generationalCloseFailureNotice_->activateWindow();
            return;
        }
        if (generationalRotationController_)
            generationalRotationController_->beginShutdownDrain();
        const bool firstDrainClose = !generationalCloseDrainRequested_;
        const auto drainState =
            automaticBackup_->generationalShutdownDrainState();
        const bool terminal = drainState.status
                == services::GenerationalShutdownDrainStatus::Completed
            || drainState.status
                == services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
        const bool rotationTerminal = !generationalRotationController_
            || generationalRotationController_->idle();
        if (!generationalCloseDrainRequested_ || !terminal
            || !rotationTerminal) {
            event->ignore();
            ui_->centralwidget->setEnabled(false);
            menuBar()->setEnabled(false);
            statusBar()->setEnabled(false);
            if (!generationalCloseDrainRequested_) {
                generationalCloseDrainRequested_ = true;
                QString drainError;
                if (!automaticBackup_->beginGenerationalShutdownDrain(
                        drainError)) {
                    // No progressive state can be supervised. Fall back to
                    // the pre-existing fail-closed shutdown path; do not
                    // claim that an unstarted generation was saved.
                    lockVault();
                    automaticBackup_->shutdown();
                    if (!automaticBackup_->canClose())
                        return;
                    queueGenerationalDrainClose();
                    return;
                }
            }
            // The close flag blocks new leases. Keep the existing key and
            // inactivity deadline only while a backup/rotation needs draining.
            // Revoke earlier authorizations and close unsaved editors, without
            // treating a pending close as an actual vault lock.
            if (firstDrainClose) {
                const auto current = automaticBackup_->generationalShutdownDrainState();
                const bool nothingToDrain = current.status
                        == services::GenerationalShutdownDrainStatus::Completed
                    && (!generationalRotationController_
                        || generationalRotationController_->idle());
                if (nothingToDrain || vaultPath_.isEmpty() || !businessSessionUnlocked()
                    || !inactivityTimer_.isActive() || inactivityTimer_.remainingTime() <= 0
                    || !ensureLifecycleProtection() || sessionGeneration_ == 0) {
                    lockVault();
                } else {
                    if (generationalBackupStatusController_)
                        generationalBackupStatusController_->invalidateAuthenticatedSession();
                    emit vaultEditorsMustClose();
                    std::vector<QPointer<QDialog>> dialogs;
                    for (auto* dialog : findChildren<QDialog*>())
                        dialogs.emplace_back(dialog);
                    for (const auto& dialog : dialogs) {
                        if (dialog && dialog->isVisible()) dialog->reject();
                    }
                }
            }
            const auto current =
                automaticBackup_->generationalShutdownDrainState();
            const bool currentTerminal = current.status
                    == services::GenerationalShutdownDrainStatus::Completed
                || current.status
                    == services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension;
            if (currentTerminal && (!generationalRotationController_
                    || generationalRotationController_->idle()))
                handleGenerationalDrainTerminal();
            return;
        }
        if (drainState.status
                == services::GenerationalShutdownDrainStatus::CompletedWithFailureOrSuspension
            && !generationalCloseFailureAccepted_) {
            event->ignore();
            ui_->centralwidget->setEnabled(false);
            handleGenerationalDrainTerminal();
            return;
        }
        // A terminal drain has no active worker.  Do not call shutdown(): its
        // immediate semantics are intentionally distinct from the drain.
        externalLockClosing_ = true;
        lockVault();
        if (exportDialog_) exportDialog_->accept();
        QMainWindow::closeEvent(event);
        return;
    }
    // Unsupported coordinator composition: still lock and never claim a backup.
    externalLockClosing_ = true;
    lockVault();
    if (exportDialog_) exportDialog_->accept();
    QMainWindow::closeEvent(event);
}
} // namespace passwall::gui
