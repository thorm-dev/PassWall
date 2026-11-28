#pragma once
#include "services/restore_job.hpp"
#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QWidget;

namespace passwall::gui {
// Independent modeless window. No authority, key or durable password copy.
class VaultRestoreDialog final : public QDialog {
    Q_OBJECT
public:
    VaultRestoreDialog();
    ~VaultRestoreDialog() override;
    void resetSelection();
    bool unreadableMode() const;
    bool readableMode() const;
    QString manualPrincipal() const;
    bool unknownLineageConfirmed() const;
    QString source() const;
    bool confirmed() const;
    bool hasPassword() const;
    core::SecureBuffer takePassword();
    void clearPassword() noexcept;
    void choosing();
    void prevalidating();
    void preparing();
    void awaitingPassword();
    void running(const QString& message, bool cancellationPossible = true);
    void validationError(const QString& message);
    void showError(const QString& message);
    void showResult(const services::RestoreResult&, bool terminated, bool cleaned);
    static QString resultMessage(const services::RestoreResult&, bool terminated, bool cleaned);
    void reject() override;
signals:
    void preparationRequested();
    void executionRequested();
    void cancellationRequested();
    void closingRequested();
private:
    void updateSelection();
    void chooseFile(QLineEdit*);
    QWidget* choices_;
    QLineEdit* source_;
    QLineEdit* manualPrincipal_;
    QWidget* manualPrincipalRow_;
    QCheckBox* unreadableMode_;
    QCheckBox* unknownLineage_;
    QLineEdit* password_;
    QCheckBox* confirmation_;
    QLabel* policy_;
    QLabel* status_;
    QProgressBar* activity_;
    QPushButton* primary_;
    QPushButton* cancel_;
    enum class Stage { Choosing, Preparing, Password, Running, Result } stage_ = Stage::Preparing;
};
} // namespace passwall::gui
