#include "gui/vault_restore_controller.hpp"
#include "gui/vault_restore_dialog.hpp"
#include "gui/main_window.hpp"
#include "services/automatic_backup_coordinator.hpp"
#include "services/vault_snapshot_service.hpp"
#include <QFileInfo>
#include <QStatusBar>
#include <QThread>

namespace passwall::gui {
VaultRestoreController::VaultRestoreController(MainWindow& owner)
    : QObject(&owner), owner_(owner)
{}
VaultRestoreController::~VaultRestoreController() {
    if (job_) job_->cancel();
    delete dialog_.data(); // Wipes the GUI field, never waits for a child.
}
bool VaultRestoreController::hasSensitiveInput() const { return dialog_ && dialog_->hasPassword(); }
void VaultRestoreController::open() {
    if (dialog_) { dialog_->show(); dialog_->raise(); dialog_->activateWindow(); return; }
    dialog_ = new VaultRestoreDialog;
    connect(dialog_, &VaultRestoreDialog::preparationRequested, this, [this] { prepare(); });
    connect(dialog_, &VaultRestoreDialog::executionRequested, this, [this] { execute(); });
    connect(dialog_, &VaultRestoreDialog::cancellationRequested, this, [this] { cancel(); });
    connect(dialog_, &VaultRestoreDialog::closingRequested, this, [this] { cancel(); });
    connect(dialog_, &QDialog::finished, this, [this] { dialog_.clear(); });
    dialog_->show();
    if (job_ && job_->isActive()) {
        if (result_) displayResult(false);
        else dialog_->running(tr("Restauration toujours en cours ; attente de terminaison."));
        return;
    }
    if (stage_ == Stage::Preparing) { dialog_->preparing(); return; }
    result_.reset(); cancelled_ = engaged_ = cleanup_ = finalReported_ = false; load();
}
void VaultRestoreController::load() {
    stage_ = Stage::Loading; operationId_.clear();
    startDiagnostic_.clear();
    ++generation_;
    // Opening the manual selection is not an admission. Physical identity,
    // consent, reservation and delegation remain independent requirements.
    stage_ = Stage::Choosing;
    if (dialog_) dialog_->resetSelection();
}
void VaultRestoreController::fail(const QString& message) {
    stage_ = Stage::Result; authority_.reset();
    if (dialog_) dialog_->showError(message);
    else owner_.statusBar()->showMessage(message);
    owner_.updateSessionAccessUi(); owner_.updateExportAction();
}
void VaultRestoreController::prepare() {
    if (stage_ != Stage::Choosing || !dialog_) return;
    const bool unreadable = dialog_->unreadableMode();
    const bool readable = dialog_->readableMode();
    if (unreadable && readable) {
        dialog_->validationError(tr("Choisissez un seul parcours de restauration.")); return;
    }
    if (!unreadable && !readable) {
        fail(tr("Sélection explicite du principal requise.")); return;
    }
    if (!dialog_->confirmed() || dialog_->source().isEmpty()) {
        // Keep the form usable after a missing confirmation or source.
        dialog_->validationError(tr("Confirmez le remplacement et choisissez la sauvegarde.")); return;
    }
    if (readable && dialog_->manualPrincipal().isEmpty()) {
        dialog_->validationError(tr("Choisissez le principal de lignée lisible.")); return;
    }
    if (unreadable && (!dialog_->unknownLineageConfirmed() || dialog_->manualPrincipal().isEmpty())) {
        dialog_->validationError(tr("Choisissez le principal illisible et confirmez explicitement la lignée inconnue.")); return;
    }
    // Uncertainty is scoped to the application lifetime, not a mutable path.
    if (transientUncertain_) {
        fail(tr("Une restauration transitoire reste incertaine. Conservez les fichiers et vérifiez le principal par une ouverture explicite ; aucune nouvelle restauration transitoire dans cette session de PassWall.")); return;
    }
    QString executableError;
    if (!owner_.restoreWorkerAvailable(executableError)) {
        fail(tr("Restauration indisponible avant préparation : %1").arg(executableError)); return;
    }
    if (owner_.externalLockBlocksAccess() || owner_.businessOperationInProgress() || owner_.vaultLockInProgress_ || owner_.exportInProgress_
        || owner_.exportCloseRequested_ || owner_.hasOpenCredentialEditor()
        || !owner_.ensureLifecycleProtection()) {
        fail(tr("Une édition, une opération incompatible ou une protection indisponible empêche la restauration.")); return;
    }
    unknownLineageConfirmed_ = unreadable && dialog_->unknownLineageConfirmed();
    replacementConfirmed_ = dialog_->confirmed();
    physicalSelection_.reset(); readableSelection_.reset();
    principalPath_ = dialog_->manualPrincipal();
    source_ = dialog_->source();
    cancelled_ = false; stage_ = Stage::Prevalidating; dialog_->prevalidating();
    const auto serial = ++generation_;
    const auto securityGeneration = owner_.replacementGeneration_;
    struct Prevalidation {
        bool ok = false;
        services::SnapshotSourceIdentity identity;
        std::optional<services::VaultPhysicalFileIdentity> principal;
        std::optional<services::VaultFileIdentity> readablePrincipal;
        QString error;
    };
    auto result = std::make_shared<Prevalidation>();
    const auto source = source_;
    const auto principalPath = principalPath_;
    auto* delivery = new QObject;
    auto* task = QThread::create([result, source, principalPath, unreadable, readable] {
        try {
            if (readable) {
                services::VaultFileIdentity identity;
                if (!MainWindow::observeReadableReplacementPrincipal(principalPath, identity, result->error)) return;
                result->readablePrincipal = identity;
                result->principal = services::VaultPhysicalFileIdentity{identity.path, identity.device, identity.inode, identity.birthTime};
            } else if (unreadable) {
                services::VaultPhysicalFileIdentity physical;
                if (!MainWindow::observeReplacementPrincipal(principalPath, physical, result->error)) return;
                result->principal = std::move(physical);
            }
            std::string error;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
            result->ok = services::VaultSnapshotService::prevalidateVaultSource(
                source.toStdString(), error, &result->identity);
#else
            result->ok = services::VaultSnapshotService::prevalidateV2VaultSource(
                source.toStdString(), error, &result->identity);
#endif
            result->error = QString::fromStdString(error);
        } catch (...) { result->error = QStringLiteral("Prévalidation de la sauvegarde interrompue."); }
    });
    const QPointer<VaultRestoreController> guarded(this);
    connect(task, &QThread::finished, delivery,
        [guarded, result, serial, securityGeneration, delivery, task] {
            task->deleteLater(); delivery->deleteLater();
            if (!guarded || guarded->generation_ != serial || guarded->cancelled_) {
                if (guarded) emit guarded->preparationSettled(false);
                return;
            }
            if (!guarded->dialog_) { emit guarded->preparationSettled(false); return; }
            if (!result->ok) {
                guarded->stage_ = Stage::Choosing;
                guarded->dialog_->choosing();
                const bool principalRefused = !result->principal;
                guarded->dialog_->validationError((principalRefused
                    ? tr("Principal refusé avant verrouillage : %1") : tr("Sauvegarde refusée avant verrouillage : %1"))
                    .arg(result->error.isEmpty() ? tr("format ou accès incompatible.") : result->error));
                emit guarded->preparationSettled(true);
                return;
            }
            if (!result->principal) {
                guarded->fail(tr("Identité physique du principal absente."));
                emit guarded->preparationSettled(true); return;
            }
            const auto device = result->principal->device;
            const auto inode = result->principal->inode;
            if (result->identity.device == device && result->identity.inode == inode) {
                guarded->stage_ = Stage::Choosing;
                guarded->dialog_->choosing();
                guarded->dialog_->validationError(tr("Sauvegarde refusée avant verrouillage : la source est le coffre principal."));
                emit guarded->preparationSettled(true);
                return;
            }
            guarded->physicalSelection_ = result->principal;
            guarded->readableSelection_ = result->readablePrincipal;
            guarded->authorizeAfterPrevalidation(serial, securityGeneration);
        }, Qt::QueuedConnection);
    task->start();
}

void VaultRestoreController::authorizeAfterPrevalidation(quint64 serial, quint64 securityGeneration) {
    if (generation_ != serial || cancelled_ || !dialog_) {
        emit preparationSettled(false); return;
    }
    if (securityGeneration != owner_.replacementGeneration_
        || owner_.externalLockBlocksAccess() || owner_.businessOperationInProgress() || owner_.vaultLockInProgress_ || owner_.exportInProgress_
        || owner_.exportCloseRequested_ || owner_.hasOpenCredentialEditor()
        || !owner_.ensureLifecycleProtection()) {
        fail(tr("Une édition, une opération incompatible ou une protection indisponible empêche la restauration."));
        emit preparationSettled(true); return;
    }
    QString workerError;
    if (!owner_.restoreWorkerAvailable(workerError)) {
        fail(workerError); emit preparationSettled(true); return;
    }
    QString admissionError;
    std::shared_ptr<services::ManualBackupOperationAdmission> manualAdmission;
    if (owner_.automaticBackup_
        && owner_.automaticBackup_->triggerMode()
            == services::BackupTriggerMode::Generational) {
        auto admission = owner_.automaticBackup_->acquireUserOperation(
            services::BackupUserOperation::Restoration,
            principalPath_, admissionError);
        if (!admission.valid()) {
            fail(admissionError.isEmpty()
                ? tr("Restauration différée : une sauvegarde automatique a pris la priorité.")
                : admissionError);
            emit preparationSettled(true);
            return; // Preserve the still-unlocked session and form contents.
        }
        try {
            manualAdmission = std::make_shared<
                services::ManualBackupOperationAdmission>(std::move(admission));
        } catch (...) {
            fail(tr("Impossible de conserver l'admission de la restauration."));
            emit preparationSettled(true);
            return;
        }
    }
    stage_ = Stage::Preparing; dialog_->preparing();
    // No secret entered yet. Explicit confirmation permits locking even another
    // active vault; the common owner issuer then reserves the selected file.
    // This deliberate lock must NOT trigger an automatic backup or cancellation.
    owner_.lockVault(MainWindow::LockReason::ReplacementPreparation);
    if (serial != generation_ || securityGeneration != owner_.replacementGeneration_ || !owner_.isFullyLocked()) {
        fail(tr("Le verrouillage a été interrompu ; restauration non démarrée.")); return;
    }
    const QPointer<VaultRestoreController> guarded(this);
    if (!physicalSelection_) {
        fail(tr("Identité physique du principal absente.")); emit preparationSettled(true); return;
    }
    owner_.requestReplacementAuthorizationImpl([guarded, serial](auto authority, QString error) {
        if (!guarded) return;
        if (guarded->generation_ != serial) { emit guarded->preparationSettled(false); return; }
        if (guarded->cancelled_ || authority.operationId().isEmpty() || !guarded->dialog_) {
            guarded->fail(!error.isEmpty() ? error : tr("Préparation interrompue ; aucun journal de restauration créé."));
            emit guarded->preparationSettled(true); return;
        }
        services::VaultFileIdentity selected;
        if (guarded->readableSelection_) {
            selected = *guarded->readableSelection_;
        } else if (guarded->physicalSelection_) {
            const auto& p = *guarded->physicalSelection_;
            selected = {p.path, {}, p.device, p.inode, p.birthTime};
        }
        if (!guarded->owner_.replacementMatchesSelection(authority, selected)) {
            guarded->fail(tr("L’identité physique du principal a changé. Aucune restauration démarrée."));
            emit guarded->preparationSettled(true); return;
        }
        QString workerError;
        if (!guarded->owner_.restoreWorkerAvailable(workerError)) {
            guarded->fail(workerError); emit guarded->preparationSettled(true); return;
        }
        guarded->operationId_ = authority.operationId();
        guarded->authority_ = std::move(authority); guarded->stage_ = Stage::Password;
        guarded->dialog_->awaitingPassword();
        emit guarded->preparationSettled(true);
    }, std::move(manualAdmission), principalPath_,
        readableSelection_ ? std::nullopt : physicalSelection_, unknownLineageConfirmed_,
        readableSelection_, replacementConfirmed_);
}
void VaultRestoreController::execute() {
    if (stage_ != Stage::Password || !dialog_ || authority_.operationId().isEmpty()) return;
    if (!dialog_->hasPassword()) { dialog_->validationError(tr("Le mot de passe maître est obligatoire.")); return; }
    try {
        QString workerError;
        if (!owner_.restoreWorkerAvailable(workerError)) {
            dialog_->clearPassword(); fail(workerError); return;
        }
        auto password = dialog_->takePassword(); // Qt temporaries already wiped on return.
        stage_ = Stage::Running; dialog_->running(tr("Vérification de la sauvegarde et préparation de la restauration…"));
        QString startError;
        job_ = owner_.startReplacementOperation(std::move(authority_), source_, std::move(password), &startError);
        if (!job_) {
            startDiagnostic_ = startError.left(1024);
            releasePreparation(false);
            return;
        }
        using Job = services::RestoreJob;
        connect(job_, &Job::phaseChanged, this, [this](auto value) { phase(value); });
        connect(job_, &Job::secretsCleared, this, [this](auto) { cleanup_ = true; });
        connect(job_, &Job::resultReceived, this, [this](auto value) {
            if (!finalReported_) { result_ = value; displayResult(false); }
        });
        connect(job_, &Job::finished, this, [this](auto value) {
            startDiagnostic_.clear();
            const bool exactNonEngagement = value.outcome != services::RestoreOutcome::Unknown
                && value.replacementStatusKnown && !operationId_.isEmpty()
                && value.replacement.operationId == operationId_
                && (value.replacement.outcome == services::ReplacementOutcome::NotReplaced
                    || value.replacement.outcome == services::ReplacementOutcome::CancelledBeforeEngagement);
            const bool confirmed = value.outcome == services::RestoreOutcome::EngineResult
                && value.replacementStatusKnown && value.replacement.operationId == operationId_
                && value.replacement.outcome == services::ReplacementOutcome::Replaced
                && value.replacement.finalization.state == services::ReplacementFinalizationState::Resolved;
            if (!exactNonEngagement && !confirmed) transientUncertain_ = true;
            finalReported_ = true; result_ = value; displayResult(false);
        });
        connect(job_, &Job::processTerminated, this, [this] {
            if (!finalReported_) {
                if (!result_) result_.emplace();
                result_->outcome = services::RestoreOutcome::Unknown;
                transientUncertain_ = true;
            }
            cleanup_ = true; job_.clear(); stage_ = Stage::Result; displayResult(true);
        });
    } catch (const core::MemoryProtectionError&) {
        if (dialog_) dialog_->clearPassword();
        if (job_ && job_->isActive()) { cancel(); return; }
        startDiagnostic_ = tr("Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable.");
        releasePreparation(false);
    } catch (...) {
        if (dialog_) dialog_->clearPassword();
        if (job_ && job_->isActive()) { cancel(); return; }
        fail(tr("Saisie ou transfert interrompu ; aucun succès confirmé, récupération à vérifier."));
    }
}
void VaultRestoreController::releasePreparation(bool cancelled) {
    // Only before launch or on synchronous start refusal. No durable intent exists.
    authority_.reset(); owner_.revokeReplacement();
    fail(cancelled
        ? tr("Restauration annulée avant démarrage. Aucun journal de restauration créé.")
        : tr("Démarrage de la restauration refusé. Aucun journal de restauration créé. %1").arg(startDiagnostic_));
}
void VaultRestoreController::displayResult(bool terminated) {
    const services::RestoreResult value = result_.value_or(services::RestoreResult{});
    if (dialog_) dialog_->showResult(value, terminated, cleanup_);
    else owner_.statusBar()->showMessage(VaultRestoreDialog::resultMessage(value, terminated, cleanup_));
}
void VaultRestoreController::phase(services::ReplacementCheckpoint point) {
    using Phase = services::ReplacementCheckpoint;
    if (point >= Phase::Armed) engaged_ = true;
    if (!dialog_ || cancelled_) return;
    QString text;
    switch (point) {
    case Phase::BeforeWork: text = tr("Vérification de la sauvegarde…"); break;
    case Phase::SourceAuthenticated:
        text = tr("Sauvegarde authentifiée ; secrets temporaires nettoyés. Préparation du remplacement…");
        break;
    case Phase::CandidateStaged: case Phase::BeforeArm: text = tr("Candidat préparé ; préparation de l'engagement…"); break;
    case Phase::Armed: case Phase::BeforeExchange: text = tr("Remplacement engagé : l'annulation ne garantit plus l'absence de substitution."); break;
    case Phase::AfterExchange: case Phase::AfterDirectorySync: text = tr("Coffre remplacé ; vérification de durabilité et finalisation…"); break;
    }
    dialog_->running(text);
}
void VaultRestoreController::cancel() {
    if (job_ && job_->isActive()) {
        cancelled_ = true; job_->cancel();
        if (dialog_) dialog_->running(engaged_ ? tr("Arrêt demandé après engagement ; récupération éventuellement nécessaire.")
            : tr("Annulation demandée ; attente de sa confirmation et de la terminaison."), false);
    } else if (stage_ == Stage::Password) {
        cancelled_ = true;
        releasePreparation(true);
    } else if (stage_ == Stage::Prevalidating) {
        cancelled_ = true; ++generation_; stage_ = Stage::Choosing;
        if (dialog_) { dialog_->choosing(); dialog_->validationError(tr("Restauration annulée ; aucune préparation persistante créée.")); }
    } else if (stage_ == Stage::Preparing) {
        cancelled_ = true; ++generation_; owner_.revokeReplacement();
        fail(tr("Restauration non démarrée. Aucun journal de restauration créé."));
    } else if (stage_ == Stage::Loading) {
        ++generation_; stage_ = Stage::Idle;
        if (dialog_) dialog_->showError(tr("Chargement annulé. Aucune restauration démarrée."));
    }
}
void VaultRestoreController::onWorkerUnavailable() {
    if (stage_ != Stage::Prevalidating && stage_ != Stage::Preparing && stage_ != Stage::Password) return;
    // No operation was engaged. Invalidate asynchronous preparation and wipe
    // any password still in the dialog; do not lock an unrelated active vault.
    ++generation_; cancelled_ = true;
    if (stage_ != Stage::Prevalidating) owner_.revokeReplacement();
    fail(tr("Auxiliaire de restauration indisponible ; redémarrer PassWall. Aucune restauration démarrée."));
}
void VaultRestoreController::onLock(bool security) {
    if (dialog_) dialog_->clearPassword(); // Synchronous BEFORE global cleanup acknowledgement.
    if (security && (stage_ == Stage::Prevalidating || stage_ == Stage::Preparing
        || stage_ == Stage::Password || stage_ == Stage::Running)) cancel();
}
} // namespace passwall::gui
