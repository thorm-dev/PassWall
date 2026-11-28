#pragma once
#include "services/restore_job.hpp"
#include "services/vault_file_identity.hpp"
#include <QObject>
#include <QPointer>
#include <optional>

namespace passwall::gui {
class MainWindow;
class VaultRestoreDialog;
// GUI coordination only: no authority factory, SQL, crypto or password storage.
class VaultRestoreController final : public QObject {
    Q_OBJECT
public:
    explicit VaultRestoreController(MainWindow&);
    ~VaultRestoreController() override;
    void open();
    void onLock(bool security);
    void onWorkerUnavailable();
    bool hasSensitiveInput() const;
signals:
    // Completion of the real asynchronous preparation, including a stale reply.
    void preparationSettled(bool current);
private:
    void load();
    void prepare();
    void authorizeAfterPrevalidation(quint64 serial, quint64 securityGeneration);
    void execute();
    void cancel();
    void releasePreparation(bool cancelled);
    void fail(const QString&);
    void phase(services::ReplacementCheckpoint);
    void displayResult(bool terminated);
    MainWindow& owner_;
    QPointer<VaultRestoreDialog> dialog_;
    QPointer<services::RestoreJob> job_;
    services::VaultReplacementAuthorization authority_;
    std::optional<services::RestoreResult> result_;
    QString source_, principalPath_, operationId_;
    std::optional<services::VaultPhysicalFileIdentity> physicalSelection_;
    std::optional<services::VaultFileIdentity> readableSelection_;
    bool unknownLineageConfirmed_ = false, replacementConfirmed_ = false;
    // An uncertain transient operation has no persistent recovery workflow.
    // No new restoration in this application lifetime after uncertainty.
    bool transientUncertain_ = false;
    QString startDiagnostic_;
    quint64 generation_ = 0;
    enum class Stage { Idle, Loading, Choosing, Prevalidating, Preparing, Password, Running, Result } stage_ = Stage::Idle;
    bool cleanup_ = false, cancelled_ = false, engaged_ = false, finalReported_ = false;
};
} // namespace passwall::gui
