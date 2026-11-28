#include "gui/vault_restore_dialog.hpp"
#include "gui/sensitive_text.hpp"
#include "gui/primary_safe_edit.hpp"
#include "services/restore_protocol.hpp"
#include <QCheckBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScopeGuard>
#include <QSignalBlocker>
#include <QVBoxLayout>
#include <sodium.h>
#include <cstring>
#include <stdexcept>

namespace passwall::gui {
namespace {
QString absolute(const QString& path) {
    return path.isEmpty() || QDir::isAbsolutePath(path) ? path : QDir::currentPath() + '/' + path;
}
QLabel* label(const QString& text, QWidget* parent) {
    auto* result = new QLabel(text, parent);
    result->setTextFormat(Qt::PlainText); result->setWordWrap(true);
    return result;
}
}
VaultRestoreDialog::VaultRestoreDialog()
    : QDialog(nullptr)
{
    setObjectName("vaultRestoreDialog"); setWindowTitle(tr("Restaurer depuis une sauvegarde"));
    setAttribute(Qt::WA_DeleteOnClose); setMinimumWidth(600);
    auto* layout = new QVBoxLayout(this);
    layout->addWidget(label(tr("Le contenu intégral du coffre principal sera remplacé, sans fusion. "
        "La sauvegarde sera authentifiée intégralement. Pour un principal lisible, sa lignée doit correspondre. "
        "Le coffre ouvert sera verrouillé. Après engagement, l'annulation peut devenir impossible. "
        "L'ancien principal sera conservé dans un emplacement privé de récupération : "
        "cela ne garantit pas un retour arrière automatique."), this));
    choices_ = new QWidget(this); auto* form = new QFormLayout(choices_);
    auto pathRow = [&](const char* name, QLineEdit*& field) {
        auto* row = new QWidget(choices_); auto* line = new QHBoxLayout(row); line->setContentsMargins(0, 0, 0, 0);
        field = new QLineEdit(row); field->setObjectName(QString::fromLatin1(name));
        auto* browse = new QPushButton(tr("Parcourir…"), row);
        browse->setObjectName(QString::fromLatin1(name) + QStringLiteral("Browse"));
        line->addWidget(field); line->addWidget(browse);
        connect(browse, &QPushButton::clicked, this, [this, field] { chooseFile(field); });
        return row;
    };
    unreadableMode_ = new QCheckBox(tr("Choisir un principal illisible"), choices_);
    unreadableMode_->setObjectName("restoreUnreadableModeCheck"); form->addRow(unreadableMode_);
    manualPrincipalRow_ = pathRow("restoreUnreadablePrincipalEdit", manualPrincipal_);
    form->addRow(manualPrincipalRow_);
    manualPrincipal_->setPlaceholderText(tr("Chemin du principal illisible à remplacer"));
    form->addRow(tr("Sauvegarde choisie librement"), pathRow("restoreSourceEdit", source_));
    policy_ = label({}, choices_); policy_->setObjectName("restorePolicyLabel"); form->addRow(policy_);
    confirmation_ = new QCheckBox(tr("Je confirme le remplacement intégral de ce coffre."), choices_);
    confirmation_->setObjectName("restoreConfirmationCheck"); form->addRow(confirmation_);
    unknownLineage_ = new QCheckBox(tr("Je confirme que la lignée de ce principal est inconnue."), choices_);
    unknownLineage_->setObjectName("restoreUnknownLineageCheck"); form->addRow(unknownLineage_);
    unknownLineage_->hide();
    layout->addWidget(choices_);
    layout->addWidget(label(tr("Le mot de passe maître de la sauvegarde sera demandé après la préparation sécurisée. "
            "En cas de résultat incertain, conservez les fichiers et vérifiez explicitement le principal."), this));
    password_ = new detail::PrimarySafeLineEdit(this); password_->setObjectName("restoreMasterPasswordEdit");
    detail::hardenSensitiveEdit(*password_);
    password_->setEchoMode(QLineEdit::Password); password_->setMaxLength(services::restore_protocol::passwordLimit);
    password_->setPlaceholderText(tr("Mot de passe maître de la sauvegarde")); password_->setEnabled(false);
    layout->addWidget(password_);
    status_ = label(tr("Préparation de la sélection…"), this); status_->setObjectName("restoreStatusLabel");
    activity_ = new QProgressBar(this); activity_->setObjectName("restoreActivity"); activity_->setRange(0, 0);
    layout->addWidget(status_); layout->addWidget(activity_);
    auto* buttons = new QHBoxLayout;
    primary_ = new QPushButton(tr("Verrouiller et préparer"), this); primary_->setObjectName("restorePrepareButton");
    primary_->setEnabled(false); primary_->setDefault(false); primary_->setAutoDefault(false);
    cancel_ = new QPushButton(tr("Fermer"), this); cancel_->setObjectName("restoreCancelButton");
    buttons->addWidget(primary_); buttons->addWidget(cancel_); layout->addLayout(buttons);
    connect(primary_, &QPushButton::clicked, this, [this] {
        if (stage_ == Stage::Choosing) emit preparationRequested();
        else if (stage_ == Stage::Password) emit executionRequested();
    });
    connect(cancel_, &QPushButton::clicked, this, [this] {
        if (stage_ == Stage::Running || stage_ == Stage::Preparing || stage_ == Stage::Password)
            emit cancellationRequested();
        else reject();
    });
    auto resetConsent = [this] { confirmation_->setChecked(false); unknownLineage_->setChecked(false); };
    connect(source_, &QLineEdit::textChanged, this, resetConsent);
    connect(manualPrincipal_, &QLineEdit::textChanged, this, [this, resetConsent] {
        resetConsent(); updateSelection();
    });
    connect(unreadableMode_, &QCheckBox::toggled, this, [this, resetConsent] {
        resetConsent(); updateSelection();
    });
}
VaultRestoreDialog::~VaultRestoreDialog() { clearPassword(); }
bool VaultRestoreDialog::unreadableMode() const { return unreadableMode_->isChecked(); }
bool VaultRestoreDialog::readableMode() const {
    return !unreadableMode();
}
QString VaultRestoreDialog::manualPrincipal() const { return absolute(manualPrincipal_->text()); }
bool VaultRestoreDialog::unknownLineageConfirmed() const { return unreadableMode() && unknownLineage_->isChecked(); }
QString VaultRestoreDialog::source() const { return absolute(source_->text()); }
bool VaultRestoreDialog::confirmed() const { return confirmation_->isChecked(); }
bool VaultRestoreDialog::hasPassword() const { return !password_->text().isEmpty(); }
void VaultRestoreDialog::clearPassword() noexcept {
    try { const QSignalBlocker blocked(password_); password_->setText(QString{}); } catch (...) {}
}
core::SecureBuffer VaultRestoreDialog::takePassword() {
    auto result = detail::takeSensitiveText(*password_);
    if (result.empty() || result.size() > services::restore_protocol::passwordLimit)
        throw std::length_error("Invalid restoration password length");
    return result;
}
void VaultRestoreDialog::resetSelection() {
    confirmation_->setChecked(false); unknownLineage_->setChecked(false);
    choosing();
}
void VaultRestoreDialog::updateSelection() {
    if (stage_ != Stage::Choosing) return;
    unknownLineage_->setVisible(unreadableMode());
    manualPrincipal_->setPlaceholderText(readableMode()
        ? tr("Chemin du principal de lignée lisible à remplacer")
        : tr("Chemin du principal illisible à remplacer"));
    if (readableMode()) {
        policy_->setText(tr("Principal de lignée lisible : le fichier doit se trouver hors des sauvegardes gérées. "
            "La sauvegarde doit appartenir à la même lignée et être authentifiée intégralement. "
            "L’ancien principal sera conservé ; aucun journal de restauration ne sera créé."));
        primary_->setEnabled(!manualPrincipal().isEmpty());
        return;
    }
    if (unreadableMode()) {
        policy_->setText(tr("Principal illisible : aucune lignée n'est établie. Le fichier doit se trouver hors des sauvegardes gérées. "
            "La sauvegarde authentifiée peut appartenir à un autre coffre. "
            "L'ancien principal sera conservé ; aucun journal de restauration ne sera créé pour ce parcours."));
        primary_->setEnabled(!manualPrincipal().isEmpty());
        return;
    }
}
void VaultRestoreDialog::choosing() {
    stage_ = Stage::Choosing; choices_->setEnabled(true); password_->setEnabled(false);
    activity_->hide(); primary_->setText(tr("Verrouiller et préparer")); cancel_->setText(tr("Fermer"));
    status_->setText(tr("Choisissez explicitement le principal et une sauvegarde. La sauvegarde n’est pas encore validée."));
    updateSelection();
}
void VaultRestoreDialog::prevalidating() {
    stage_ = Stage::Preparing; choices_->setEnabled(false); password_->setEnabled(false);
    primary_->setEnabled(false); cancel_->setEnabled(true); cancel_->setText(tr("Annuler"));
    activity_->show(); status_->setText(tr("Prévalidation non destructive de la sauvegarde…"));
}
void VaultRestoreDialog::preparing() {
    stage_ = Stage::Preparing; choices_->setEnabled(false); password_->setEnabled(false);
    primary_->setEnabled(false); cancel_->setEnabled(true); cancel_->setText(tr("Annuler"));
    activity_->show(); status_->setText(tr("Préparation et verrouillage réel du coffre…"));
}
void VaultRestoreDialog::awaitingPassword() {
    stage_ = Stage::Password; choices_->setEnabled(false); activity_->hide(); password_->setEnabled(true);
    password_->setFocus(); primary_->setEnabled(true); primary_->setText(tr("Authentifier et restaurer"));
    status_->setText(tr("Préparation acquise, coffre verrouillé. Saisissez le maître de la sauvegarde, "
        "puis confirmez son authentification et le remplacement."));
}
void VaultRestoreDialog::running(const QString& message, bool cancellationPossible) {
    stage_ = Stage::Running; choices_->setEnabled(false); password_->setEnabled(false); primary_->setEnabled(false);
    activity_->show(); status_->setText(message); cancel_->setText(tr("Demander l'arrêt"));
    cancel_->setEnabled(cancellationPossible);
}
void VaultRestoreDialog::validationError(const QString& message) { status_->setText(message); }
void VaultRestoreDialog::showError(const QString& message) {
    clearPassword(); stage_ = Stage::Result; choices_->setEnabled(false); password_->setEnabled(false);
    primary_->setEnabled(false); activity_->hide(); status_->setText(message);
    cancel_->setEnabled(true); cancel_->setText(tr("Fermer"));
}
QString VaultRestoreDialog::resultMessage(const services::RestoreResult& r, bool terminated, bool cleaned) {
    using namespace services;
    QString text;
    if (!terminated) text = r.outcome == RestoreOutcome::Unknown
        ? tr("Résultat incertain et arrêt du processus non confirmé. Le coffre reste indisponible ; récupération à vérifier.")
        : tr("Résultat métier reçu. Attente de la terminaison effective du processus ; restauration non encore confirmée.");
    else if (!cleaned || r.outcome == RestoreOutcome::Unknown || !r.replacementStatusKnown)
        text = tr("Résultat incertain : le coffre peut avoir été remplacé. Conservez les fichiers ; une vérification de récupération est nécessaire.");
    else switch (r.replacement.outcome) {
    case ReplacementOutcome::NotReplaced:
        text = r.replacement.sourceAuthenticationFailed
            ? tr("Authentification de la sauvegarde refusée. Aucun remplacement confirmé.")
            : tr("Échec avant remplacement : aucune substitution n'a eu lieu.");
        text += tr(" Le coffre reste verrouillé ; aucun journal de cette restauration n'a été créé."); break;
    case ReplacementOutcome::CancelledBeforeEngagement:
        text = tr("Annulation confirmée avant engagement. Le coffre reste verrouillé."); break;
    case ReplacementOutcome::EngagedRecoveryRequired:
        text = tr("Remplacement engagé, résultat non confirmé : récupération nécessaire. Ne relancez pas une substitution."); break;
    case ReplacementOutcome::ReplacedDurabilityUnconfirmed:
        text = tr("Le coffre a été remplacé, mais la durabilité n'est pas confirmée. Conservez les fichiers ; récupération nécessaire."); break;
    case ReplacementOutcome::ReplacedFinalizationPending:
        text = tr("Le coffre a été remplacé ; les preuves finales ne sont pas confirmées."); break;
    case ReplacementOutcome::Replaced:
        text = r.outcome == RestoreOutcome::EngineResult && r.replacement.finalization.state == ReplacementFinalizationState::Resolved
            ? tr("Restauration confirmée. Le coffre reste verrouillé : une nouvelle authentification est nécessaire. L'ancien principal est conservé.")
            : tr("Finalisation non confirmée : récupération à vérifier avant toute ouverture."); break;
    }
    if (terminated && (!cleaned || r.outcome == RestoreOutcome::Unknown || !r.replacementStatusKnown
        || r.replacement.outcome == ReplacementOutcome::EngagedRecoveryRequired
        || r.replacement.outcome == ReplacementOutcome::ReplacedDurabilityUnconfirmed
        || r.replacement.outcome == ReplacementOutcome::ReplacedFinalizationPending
        || (r.replacement.outcome == ReplacementOutcome::Replaced
            && (r.outcome != RestoreOutcome::EngineResult
                || r.replacement.finalization.state != ReplacementFinalizationState::Resolved))))
        text += tr(" Aucun journal de cette restauration : conservez les fichiers et vérifiez le principal par une ouverture explicite. "
            "Ne relancez pas de substitution sans vérification ; le parcours transitoire est bloqué pour cette exécution de PassWall.");
    if (terminated && !r.replacement.recoveryArtifact.isEmpty()) {
        const bool confirmed = cleaned && r.replacementStatusKnown && r.outcome == RestoreOutcome::EngineResult
            && r.replacement.outcome == ReplacementOutcome::Replaced
            && r.replacement.finalization.state == ReplacementFinalizationState::Resolved;
        text += '\n' + (confirmed ? tr("Ancien principal conservé à : %1")
            : tr("Artefact signalé, à conserver et vérifier : %1")).arg(r.replacement.recoveryArtifact);
    }
    if (!r.diagnostic.isEmpty()) text += '\n' + r.diagnostic.left(1024);
    if (!r.replacement.diagnostic.isEmpty()) text += '\n' + r.replacement.diagnostic.left(1024);
    return text;
}
void VaultRestoreDialog::showResult(const services::RestoreResult& r, bool terminated, bool cleaned) {
    if (terminated) showError(resultMessage(r, true, cleaned));
    else running(resultMessage(r, false, cleaned));
}
void VaultRestoreDialog::chooseFile(QLineEdit* field) {
    auto* selection = new QFileDialog(this, field == manualPrincipal_
        ? tr("Choisir le principal à remplacer") : tr("Choisir une sauvegarde"));
    selection->setAttribute(Qt::WA_DeleteOnClose); selection->setOption(QFileDialog::DontResolveSymlinks);
    selection->setAcceptMode(QFileDialog::AcceptOpen);
    selection->setFileMode(QFileDialog::ExistingFile);
    selection->setNameFilters({tr("Sauvegardes PassWall (*.pwdb *.db)"), tr("Tous les fichiers (*)")});
    selection->selectNameFilter(tr("Sauvegardes PassWall (*.pwdb *.db)"));
    connect(selection, &QFileDialog::fileSelected, this, [this, field](const QString& path) {
        if (stage_ == Stage::Choosing) field->setText(path);
    });
    selection->open(); // No nested event loop, including during file selection.
}
void VaultRestoreDialog::reject() {
    clearPassword(); emit closingRequested(); QDialog::reject();
}
} // namespace passwall::gui
