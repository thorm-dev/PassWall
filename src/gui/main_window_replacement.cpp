#include "gui/main_window.hpp"
#include "services/automatic_backup_coordinator.hpp"
#ifdef Q_OS_LINUX
#include "gui/vault_restore_controller.hpp"
#include "services/vault_replacement_service.hpp"
#endif
#include <QScopeGuard>
#include <QThread>

#if defined(Q_OS_LINUX) && defined(PASSWALL_GUI_TESTING)
namespace passwall::tests { void beforeRestoreTerminationObserverForTest(); }
#endif

namespace {
// No secrets or GUI calls in work. Not parented to MainWindow: closing a window
// must not destroy/wait on a running QThread. Completion always runs on GUI.
void prepareOffThread(std::function<void()> work, std::function<void()> complete)
{
    auto* delivery = new QObject;
    auto* task = QThread::create([work = std::move(work)] { work(); });
    QObject::connect(task, &QThread::finished, delivery,
        [task, delivery, complete = std::move(complete)] {
            try { complete(); } catch (...) { /* No callback escapes Qt. */ }
            task->deleteLater(); delivery->deleteLater();
        }, Qt::QueuedConnection);
    task->start();
}
}

namespace passwall::gui {
void MainWindow::revokeReplacement() noexcept
{
    if (replacementGeneration_ != 0) ++replacementGeneration_; // zero stays fail-closed
    services::VaultReplacementAuthorization::revoke(replacement_.lock());
#ifdef Q_OS_LINUX
    if (restoreJob_) restoreJob_->cancel();
#endif
}
#ifdef PASSWALL_GUI_TESTING
void MainWindow::requestReadableReplacementForTest(const QString& path,
    std::function<void(services::VaultReplacementAuthorization, QString)> completion)
{
    // Like the real controller, reject reentry before observing the principal:
    // observation takes shared access and could race the first reservation.
    if (externalLockBlocksAccess()) {
        completion({}, QStringLiteral("Une opération incompatible est encore active."));
        return;
    }
    services::VaultFileIdentity selected;
    QString error;
    if (!observeReadableReplacementPrincipal(path, selected, error)) {
        completion({}, error); return;
    }
    requestReplacementAuthorizationImpl(std::move(completion), {}, selected.path,
        std::nullopt, false, selected, true);
}
#endif
bool MainWindow::observeReplacementPrincipal(const QString& path,
    services::VaultPhysicalFileIdentity& observed, QString& error)
{
    return services::VaultReplacementAuthorization::observePhysicalSelection(path, observed, error);
}
bool MainWindow::observeReadableReplacementPrincipal(const QString& path,
    services::VaultFileIdentity& observed, QString& error)
{
    return services::VaultReplacementAuthorization::observeReadableSelection(path, observed, error, guiVaultSchemaVersion);
}
void MainWindow::requestReplacementAuthorizationImpl(
    std::function<void(services::VaultReplacementAuthorization, QString)> completion,
    std::shared_ptr<services::ManualBackupOperationAdmission> admission,
    QString admittedVaultPath,
    std::optional<services::VaultPhysicalFileIdentity> unreadable, bool unknownLineageConfirmed,
    std::optional<services::VaultFileIdentity> readable, bool replacementConfirmed)
{
    using Authorization = services::VaultReplacementAuthorization;
    if (!isSessionThread()) qFatal("Replacement preparation must run on the vault owner's thread");
    if (!completion) return;
    const QPointer<MainWindow> guarded(this);
    const auto reject = [&](services::VaultReplacementAuthorization authority, QString error) noexcept {
        try { completion(std::move(authority), std::move(error)); } catch (...) {}
    };
    // No fallback to the journal issuer, even if a caller loses its selection.
    if (!readable && !unreadable) {
        reject({}, QStringLiteral("Autorisation transitoire et sélection physique requises."));
        return;
    }
    if (readable && (unreadable || unknownLineageConfirmed || !replacementConfirmed
        || readable->path != admittedVaultPath
        || readable->vaultId.size() != 16)) {
        reject({}, QStringLiteral("Sélection de lignée lisible ou confirmation de remplacement absente."));
        return;
    }
    if (unreadable && (!unknownLineageConfirmed
        || unreadable->path != admittedVaultPath)) {
        reject({}, QStringLiteral("Sélection physique ou confirmation de lignée inconnue absente."));
        return;
    }
#ifdef Q_OS_LINUX
    if (admittedVaultPath.isEmpty()) admittedVaultPath = vaultPath_;
    const bool generational = automaticBackup_
        && automaticBackup_->triggerMode()
            == services::BackupTriggerMode::Generational;
    if (generational && !admission) {
        QString admissionError;
        auto acquired = automaticBackup_->acquireUserOperation(
            services::BackupUserOperation::Restoration, admittedVaultPath,
            admissionError);
        if (!acquired.valid()) {
            reject({}, admissionError);
            return; // No reservation and therefore no persistent replacement intent.
        }
        try {
            admission = std::make_shared<
                services::ManualBackupOperationAdmission>(std::move(acquired));
        } catch (...) {
            reject({}, QStringLiteral(
                "Impossible de conserver l'admission de la restauration."));
            return;
        }
    }
    if (generational && (!admission || !admission->valid())) {
        reject({}, QStringLiteral(
            "Admission de restauration absente, révoquée ou obsolète."));
        return;
    }
#endif
    if (replacementGeneration_ == 0 || externalLockBlocksAccess() || businessOperationInProgress() || vaultLockInProgress_ || !ensureLifecycleProtection() || !guarded
#ifdef Q_OS_LINUX
        || hasOpenCredentialEditor() || exportInProgress_
#endif
    ) {
        reject({}, QStringLiteral("Une opération incompatible ou un éditeur est encore actif."));
        return;
    }
    const auto initialGeneration = sessionGeneration_;
    const auto preparationGeneration = replacementGeneration_;
    struct Pending {
        std::shared_ptr<Authorization::State> state;
        std::shared_ptr<services::ManualBackupOperationAdmission> admission;
        QString admittedVaultPath;
        QString error;
    };
    auto pending = std::make_shared<Pending>();
#ifdef Q_OS_LINUX
    if (admission && admission->generational()) {
        if (!admission->consumeForExclusive(
                services::BackupUserOperation::Restoration,
                admittedVaultPath, pending->error)) {
            reject({}, pending->error);
            return;
        }
        pending->admission = std::move(admission);
        pending->admittedVaultPath = admittedVaultPath;
    }
#endif
    if (unreadable) pending->admittedVaultPath = unreadable->path;
    if (readable) pending->admittedVaultPath = readable->path;
    // Set only after the single-use admission was consumed successfully and
    // before any registry/reservation work can start.
    replacementTransition_ = true;
    auto deliver = [guarded, completion = std::move(completion)](Authorization authority, QString error) mutable {
        if (guarded) guarded->replacementTransition_ = false;
        try { completion(std::move(authority), std::move(error)); } catch (...) {}
    };
    try {
        auto validation = [guarded, preparationGeneration] { return guarded && guarded->isSessionThread()
            && guarded->replacementGeneration_ == preparationGeneration
            && guarded->hasLifecycleProtection() && guarded->isFullyLocked(); };
        prepareOffThread([pending, validation, unreadable, unknownLineageConfirmed, readable, replacementConfirmed] {
            try {
                storage::VaultOperationGuard reservation;
                std::string reservationError;
                // The old principal is retained by the atomic exchange. No GUI
                // path may issue an authority requesting an additional copy.
                if (!reservation.tryReserve(pending->admittedVaultPath.toStdString(), reservationError)) {
                    pending->error = QString::fromStdString(reservationError);
                    return;
                }
                if (unreadable) {
                    pending->state = Authorization::reserveUnreadablePrincipal(*unreadable,
                        unknownLineageConfirmed, validation, std::move(reservation), pending->error, guiVaultSchemaVersion);
                } else if (readable) {
                    pending->state = Authorization::reserveReadablePrincipal(*readable,
                        replacementConfirmed, validation, std::move(reservation), pending->error, guiVaultSchemaVersion);
                }
            } catch (...) { pending->error = QStringLiteral("Impossible de réserver le coffre."); }
        }, [guarded, pending, initialGeneration, preparationGeneration, deliver]() mutable {
            // The real reservation is now held by state or definitively
            // refused. Release the logical slot only on the owner thread.
            pending->admission.reset();
            const auto state = pending->state;
            if (!state || !guarded || guarded->sessionGeneration_ != initialGeneration
                || guarded->replacementGeneration_ != preparationGeneration
                || !guarded->hasLifecycleProtection()
                || !Authorization::targetsSession(state, guarded->vaultPath_)) {
                Authorization::revoke(state);
                deliver({}, pending->error.isEmpty() ? QStringLiteral("Préparation devenue obsolète ou coffre incompatible.") : pending->error);
                return;
            }
            guarded->replacement_ = state;
            guarded->requestLock([guarded, pending, state, deliver](bool cleaned) mutable {
                if (!guarded || !cleaned || !Authorization::beginPreparation(state, pending->error)) {
                    Authorization::revoke(state); deliver({}, pending->error); return;
                }
                const auto lockedGeneration = guarded->sessionGeneration_;
                prepareOffThread([pending, state] {
                    try { Authorization::prepare(state, pending->error); }
                    catch (...) { pending->error = QStringLiteral("Erreur de préparation transitoire ; aucune restauration démarrée."); }
                }, [guarded, pending, state, lockedGeneration, deliver]() mutable {
                    if (!guarded || guarded->sessionGeneration_ != lockedGeneration)
                        Authorization::revoke(state);
                    auto authority = Authorization::finishPreparation(state, pending->error);
                    deliver(std::move(authority), pending->error);
                });
            }, LockReason::ReplacementPreparation);
        });
    } catch (...) {
        Authorization::revoke(pending->state);
        deliver({}, QStringLiteral("Impossible de préparer le remplacement du coffre."));
    }
}
#ifdef Q_OS_LINUX
void MainWindow::restoreVault()
{
    if (externalLockClosing_ || exportCloseRequested_) return;
    if (!restoreController_) restoreController_ = new VaultRestoreController(*this);
    restoreController_->open();
}
bool MainWindow::replacementMatchesSelection(const services::VaultReplacementAuthorization& authority,
    const services::VaultFileIdentity& selected) const noexcept
{
    return authority.state_ && authority.state_ == replacement_.lock()
        && services::VaultReplacementAuthorization::matchesSelection(authority.state_, selected);
}
void MainWindow::adoptPreparedRestoreJob(std::unique_ptr<services::RestoreJob> job)
{
    if (!isSessionThread() || preparedRestoreMode_ || restoreJob_ || !job
        || job->thread() != thread() || job->parent())
        qFatal("Prepared restoration worker must be adopted once on the owner thread");
    preparedRestoreMode_ = true;
    job->setParent(this);
    preparedRestoreJob_ = job.release();
    const QPointer<services::RestoreJob> prepared = preparedRestoreJob_;
    connect(prepared.data(), &services::RestoreJob::processTerminated, this, [this, prepared] {
        if (prepared && preparedRestoreJob_ == prepared && restoreController_)
            restoreController_->onWorkerUnavailable();
    });
}
bool MainWindow::restoreWorkerAvailable(QString& error) const
{
#ifdef PASSWALL_GUI_TESTING
    // Historical fixtures exercise on-demand admission explicitly. Production
    // never falls back to launching a worker after handling secrets.
    if (!preparedRestoreMode_)
        return services::RestoreJob::validateInstallation(services::RestoreJob::siblingWorkerPath(),
            services::RestoreJob::siblingApplicationPath(), error);
#endif
    if (!preparedRestoreJob_ || !preparedRestoreJob_->isPrepared()) {
        error = tr("Auxiliaire de restauration indisponible ou déjà utilisé ; redémarrer PassWall.");
        return false;
    }
    return services::RestoreJob::validateInstallation(services::RestoreJob::siblingWorkerPath(),
        services::RestoreJob::siblingApplicationPath(), error);
}
services::RestoreJob* MainWindow::startReplacementOperation(services::VaultReplacementAuthorization authority,
    const QString& source, core::SecureBuffer password, QString* startError)
{
    if (!isSessionThread()) qFatal("Restoration must run on the owner's thread");
    if (!authority.state_ || authority.state_ != replacement_.lock() || !authority.delegationCurrent()
        || (restoreJob_ && restoreJob_->isActive()) || restoreSecretsPending_) {
        if (startError) *startError = tr("Autorisation devenue obsolète ou opération incompatible encore active.");
        return nullptr;
    }
    services::RestoreJob* job = nullptr;
    std::unique_ptr<services::RestoreJob> uncommittedJob;
    std::function<void(services::RestoreCleanup)> cleanup;
    std::function<void()> termination;
    try {
#ifdef PASSWALL_GUI_TESTING
        if (!preparedRestoreMode_) {
            uncommittedJob = std::make_unique<services::RestoreJob>(
                services::RestoreJob::siblingWorkerPath(), this);
            job = uncommittedJob.get();
        } else
#endif
        {
            QString error;
            if (!restoreWorkerAvailable(error)) {
                if (startError) *startError = error;
                return nullptr;
            }
            job = preparedRestoreJob_.data();
        }
        const QPointer<MainWindow> window(this);
        const QPointer<services::RestoreJob> facade(job);
        // Both std::function constructions can allocate. Until both succeed,
        // no observer or pending-cleanup state is published and no worker is used.
        cleanup = [window](services::RestoreCleanup) {
            if (!window) return;
            window->restoreSecretsPending_ = false; window->completeRestoreCleanup();
        };
#if defined(PASSWALL_GUI_TESTING)
        passwall::tests::beforeRestoreTerminationObserverForTest();
#endif
        termination = [window, facade] {
            if (!window) return;
            if (window->restoreJob_ == facade) window->restoreJob_.clear();
            if (facade) facade->deleteLater();
            window->updateSessionAccessUi(); window->updateExportAction();
        };
    } catch (...) {
        // No secret reached the worker, no grant was issued, no cleanup is owed.
        if (startError) *startError = QStringLiteral("Préparation de la supervision de restauration interrompue.");
        return nullptr;
    }
    // Move the prepared observers without allocation. They are retained by
    // the independent session, not by the facade. Consume only at engagement.
    job->cleanupObserver_ = std::move(cleanup);
    job->terminationObserver_ = std::move(termination);
    if (preparedRestoreMode_) preparedRestoreJob_.clear();
    (void)uncommittedJob.release();
    restoreJob_ = job;
    restoreSecretsPending_ = true; // Before any launch/reentrant observer.
    if (!job->start(std::move(authority), source, std::move(password))) {
        restoreSecretsPending_ = false; restoreJob_.clear(); job->deleteLater();
        completeRestoreCleanup();
        if (startError) *startError = job->startError();
        return nullptr;
    }
    return job;
}
void MainWindow::completeRestoreCleanup()
{
    if (restoreSecretsPending_ || vaultLockInProgress_) return;
    // No nested event loop; queued owner-thread processing revalidates the
    // ordinary local cleanup before any global positive acknowledgement.
    QMetaObject::invokeMethod(this, [this] {
        if (restoreSecretsPending_ || vaultLockInProgress_ || !isFullyLocked()) return;
        if (lifecycleLockPending_) {
            lifecycleLockPending_ = false; emit lifecycleSecretsCleared();
        }
        scheduleExternalLockCompletion();
    }, Qt::QueuedConnection);
}
#endif
} // namespace passwall::gui
