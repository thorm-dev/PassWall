#include "services/managed_backup_zone.hpp"
#include "main_window.hpp"
#include "core/password_generator.hpp"
#include "gui/credential_editor_context.hpp"
#include "gui/sensitive_text.hpp"
#include "gui/primary_safe_edit.hpp"
#include "native/native_bridge_server.hpp"
#include "services/credential_service.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "services/ui_preferences_store.hpp"
#ifdef Q_OS_LINUX
#include "services/automatic_backup_coordinator.hpp"
#include "services/backup_destination_preparer.hpp"
#include "services/global_backup_preferences_store.hpp"
#include "gui/generational_backup_status_controller.hpp"
#include "gui/global_backup_preferences_controller.hpp"
#include "services/generational_backup_rotation_controller.hpp"
#endif
#include "storage/vault_operation_guard.hpp"
#include "ui_main_window.h"
#ifdef Q_OS_LINUX
#include "gui/vault_export_dialog.hpp"
#include "gui/vault_restore_controller.hpp"
#include "services/backup_job.hpp"
#endif
#include <sodium.h>

#include <QApplication>
#include <QByteArray>
#include <QCheckBox>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QKeySequence>
#include <QMimeData>
#include <QTextCursor>
#include <QVariant>
#include <QCoreApplication>
#include <QDateTime>
#include <QDeadlineTimer>

#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QListWidgetItem>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPushButton>
#include <QScopedValueRollback>
#include <QScopeGuard>
#include <QSettings>
#include <QSpinBox>
#include <QStatusBar>
#include <QStringList>
#include <QTextEdit>
#include <QTextDocument>
#include <QTimer>
#include <QThread>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>
#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <memory>
#include <functional>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef PASSWALL_GUI_TESTING
namespace passwall::tests { void beforeSummaryItemPublicationForTest(); }
#endif
namespace passwall::gui
{
#ifdef Q_OS_LINUX
    struct GenerationalCrudPreparation final {
        services::GenerationalBackupRequestOffer offer;
        services::PreparedBackupDestination destination;
        std::optional<services::BackupInstallationIdentity>
            installationIdentity;
        QString error;
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1;
        std::atomic_bool invalidated{false};
        std::atomic_bool completed{false};
    };
#endif
    namespace
    {
        using detail::wipeCredential;
        using detail::wipeString;
        constexpr std::array autoLockDurations{1, 5, 15, 30, 60};
        bool validAutoLockDuration(int minutes) noexcept
        {
            return std::find(autoLockDurations.begin(), autoLockDurations.end(), minutes)
                != autoLockDurations.end();
        }
        bool admissibleLastVaultPath(const QString& path)
        {
            if (path.isEmpty() || !QFileInfo(path).isAbsolute())
                return false;
#ifdef Q_OS_UNIX
            const QByteArray encoded = QFile::encodeName(path);
            const int descriptor = ::open(encoded.constData(),
                O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
            if (descriptor < 0)
                return false;
            struct stat information {};
            const bool admissible = ::fstat(descriptor, &information) == 0
                && S_ISREG(information.st_mode) && information.st_nlink > 0
                && (information.st_mode & (S_IRUSR | S_IRGRP | S_IROTH));
            (void)::close(descriptor);
            return admissible;
#else
            const QFileInfo information(path);
            return information.exists() && information.isFile()
                && information.isReadable() && !information.isSymLink();
#endif
        }
        void wipeQString(QString &value);
        class CredentialWiper final
        {
        public:
            explicit CredentialWiper(models::Credential &credential) noexcept
                : credential_(credential)
            {
            }

            ~CredentialWiper()
            {
                wipeCredential(credential_);
            }

            CredentialWiper(const CredentialWiper &) = delete;
            CredentialWiper &operator=(const CredentialWiper &) = delete;

        private:
            models::Credential &credential_;
        };
        QString fromUtf8(std::string_view value)
        {
            return QString::fromUtf8(
                value.data(),
                static_cast<qsizetype>(value.size()));
        }
        void setEditText(QLineEdit *edit, std::string_view value)
        {
            edit->setText(fromUtf8(value));
        }
        core::SecureBuffer encodeEditText(QLineEdit* edit)
        {
            QString text = edit->text();
            const auto cleanup = qScopeGuard([&]() noexcept { detail::wipeOwnedText(text); });
            return detail::encodeSensitiveText(text);
        }
        void wipeQString(QString &value)
        {
            // Détacher la chaîne pour ne pas modifier une autre copie partagée.
            value.detach();
            if (!value.isEmpty())
            {
                sodium_memzero(
                    value.data(),
                    static_cast<std::size_t>(value.size() * sizeof(QChar)));
            }
            value.clear();
        }
        // Efface les champs du formulaire avant la destruction de la boîte de dialogue.
        // Cela réduit leur durée de présence dans les widgets Qt, sans garantir
        // l'effacement physique de toutes les copies internes de Qt.
        struct DialogFieldCleanup final
        {
            QPointer<QLineEdit> title;
            QPointer<QLineEdit> url;
            QPointer<QLineEdit> username;
            QPointer<QLineEdit> password;
            QPointer<QTextEdit> notes;

            ~DialogFieldCleanup()
            {
                if (title != nullptr)
                    title->setText(QString{});
                if (url != nullptr)
                    url->setText(QString{});
                if (username != nullptr)
                    username->setText(QString{});
                if (password != nullptr)
                    password->setText(QString{});
                if (notes != nullptr)
                    notes->clear();
            }
        };
        constexpr int clipboardLifetimeMs = 30'000;
        const QString& clipboardTokenFormat()
        {
            static const QString format = QStringLiteral("application/x-passwall-clipboard-token");
            return format;
        }
        // Qt owns this object after publication. Only its locked UTF-8 payload
        // is retained by PassWall; Qt/platform consumers obtain copies on demand.
        class SensitiveClipboardMime final : public QMimeData
        {
        public:
            SensitiveClipboardMime(core::SecureBuffer payload, const QByteArray& token)
                : payload_(std::move(payload))
            {
                if (!payload_.seal()) throw core::MemoryProtectionError();
                setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
                setData(clipboardTokenFormat(), token);
            }
            QStringList formats() const override
            {
                auto result = QMimeData::formats();
                if (available()) result.append(QStringLiteral("text/plain"));
                return result;
            }
            bool hasFormat(const QString& format) const override
            {
                return format == QStringLiteral("text/plain") ? available()
                    : QMimeData::hasFormat(format);
            }
            void revoke() const noexcept { payload_ = core::SecureBuffer(0); }
        protected:
            QVariant retrieveData(const QString& format, QMetaType type) const override
            {
                if (format != QStringLiteral("text/plain"))
                    return QMimeData::retrieveData(format, type);
                if (!available()) return {};
                auto access = payload_.readAccess();
                if (!access) return {};
                const auto* bytes = reinterpret_cast<const char*>(access.bytes().data());
                const auto length = static_cast<qsizetype>(access.bytes().size());
                try {
                    if (type.id() == QMetaType::QString) {
                        QStringDecoder decoder(QStringDecoder::Utf8,
                            QStringConverter::Flag::Stateless | QStringConverter::Flag::ConvertInitialBom);
                        QString text = decoder(QByteArrayView(bytes, length));
                        const auto wipe = qScopeGuard([&]() noexcept { detail::wipeOwnedText(text); });
                        if (decoder.hasError() || !access.finish() || !available()) return {};
                        return QVariant(std::move(text));
                    }
                    // Do not return fromRawData: the consumer may outlive revocation.
                    QByteArray data(bytes, length);
                    const auto wipe = qScopeGuard([&]() noexcept {
                        if (data.isDetached() && !data.isEmpty())
                            sodium_memzero(data.data(), static_cast<std::size_t>(data.size()));
                    });
                    if (!access.finish() || !available()) return {};
                    return QVariant(std::move(data));
                } catch (...) {
                    return {}; // No fallback to a persistent ordinary buffer.
                }
            }
        private:
            bool available() const noexcept
            {
                // A late event-loop timer cannot make an expired offer readable.
                if (deadline_.hasExpired()) revoke();
                return !payload_.empty();
            }
            mutable core::SecureBuffer payload_;
            const QDeadlineTimer deadline_{clipboardLifetimeMs, Qt::PreciseTimer};
        };
        struct ClipboardPublication final
        {
            QByteArray token;
            QPointer<SensitiveClipboardMime> mime;
        };
        ClipboardPublication clipboardPublication;

        bool isLocalClipboardPublication(QClipboard* clipboard, const ClipboardPublication& publication)
        {
            // Pointer identity and the per-publication token are both required.
            // Never fetch text or MIME data from an unrelated clipboard offer.
            if (!clipboard || publication.token.isEmpty() || publication.mime.isNull()) return false;
            const auto* current = clipboard->mimeData(QClipboard::Clipboard);
            if (!publication.mime || current != publication.mime.data()) return false;
            return publication.mime->data(clipboardTokenFormat()) == publication.token;
        }
        void clearPassWallClipboardIfUnchanged() noexcept
        {
            auto old = std::exchange(clipboardPublication, ClipboardPublication{});
            // Revoke only our local object. Do not call QClipboard::clear():
            // ownership checks and the system-wide clear are not atomic, and
            // clearing could erase a newer foreign publication in that gap.
            // The local offer, if still owned by us, no longer has text/plain.
            // A foreign offer and copies already delivered are untouched.
            if (old.mime) old.mime->revoke();
        }
        using ClipboardPermission = std::function<bool()>;
        bool copyTextToClipboard(QString text, QWidget *parent,
                                 const ClipboardPermission& allowed, bool notifyEmpty = true)
        {
            const auto cleanup = qScopeGuard([&]() noexcept { detail::wipeOwnedText(text); });
            const QPointer<QWidget> guardedParent(parent);
            if (!guardedParent || !allowed()) return false;
            if (text.isEmpty()) {
                if (notifyEmpty) QMessageBox::information(parent, QObject::tr("Presse-papiers"),
                    QObject::tr("Il n'y a aucun texte à copier."));
                return false;
            }
            auto* clipboard = QGuiApplication::clipboard();
            if (!clipboard) {
                QMessageBox::warning(parent, QObject::tr("Presse-papiers"),
                    QObject::tr("Le presse-papiers est indisponible."));
                return false;
            }
            QByteArray token;
            try {
                auto payload = detail::encodeSensitiveText(text);
                detail::wipeOwnedText(text);
                token.resize(32);
                if (!core::CryptoEngine::initialize()) throw std::runtime_error("Clipboard RNG unavailable");
                randombytes_buf(token.data(), static_cast<std::size_t>(token.size()));
                auto mime = std::make_unique<SensitiveClipboardMime>(std::move(payload), token);
                if (!guardedParent || !allowed()) return false;
                // Arm expiry BEFORE transferring ownership. The timer captures
                // only the non-secret token. Older timers cannot clear newer data.
                QTimer::singleShot(clipboardLifetimeMs, Qt::PreciseTimer, QCoreApplication::instance(), [token]() {
                    if (clipboardPublication.token == token) clearPassWallClipboardIfUnchanged();
                });
                auto old = std::exchange(clipboardPublication, ClipboardPublication{token, QPointer<SensitiveClipboardMime>(mime.get())});
                if (old.mime) old.mime->revoke();
                // Publication can synchronously emit dataChanged and cause a lock.
                clipboard->setMimeData(mime.release(), QClipboard::Clipboard);
                if (clipboardPublication.token != token) return false;
                const auto published = clipboardPublication;
                if (!published.mime) {
                    // A reentrant foreign copy replaced the offer already.
                    clearPassWallClipboardIfUnchanged();
                    return false;
                }
                const bool local = isLocalClipboardPublication(clipboard, published);
                if (clipboardPublication.token != token) return false;
                if (local && guardedParent && allowed() && published.mime && published.mime->hasText())
                    return true;
                clearPassWallClipboardIfUnchanged();
            } catch (...) {
                if (!token.isEmpty() && clipboardPublication.token == token)
                    clearPassWallClipboardIfUnchanged();
            }
            if (guardedParent && allowed()) QMessageBox::warning(guardedParent, QObject::tr("Presse-papiers"),
                QObject::tr("Impossible de publier le texte de manière protégée."));
            return false;
        }

        // Redirect explicit keyboard and context-menu copies of sensitive
        // selections. Do not monitor clipboard changes globally. Qt's native
        // PRIMARY selection is suppressed by the adapted sensitive editors.
        class SensitiveCopyActions final : public QObject
        {
        public:
            SensitiveCopyActions(QWidget* field, ClipboardPermission allowed)
                : QObject(field), field_(field), allowed_(std::move(allowed))
            {
                field->installEventFilter(this);
                if (auto* edit = qobject_cast<QTextEdit*>(field)) edit->viewport()->installEventFilter(this);
            }
        protected:
            bool eventFilter(QObject*, QEvent* event) override
            {
                if (event->type() == QEvent::ShortcutOverride || event->type() == QEvent::KeyPress) {
                    auto* key = static_cast<QKeyEvent*>(event);
                    if (key->matches(QKeySequence::Copy) || key->matches(QKeySequence::Cut)) {
                        key->accept();
                        if (event->type() == QEvent::KeyPress) copySelection(key->matches(QKeySequence::Cut));
                        return true;
                    }
                }
                if (event->type() == QEvent::ContextMenu) {
                    if (allowed_()) showMenu(static_cast<QContextMenuEvent*>(event)->globalPos());
                    event->accept();
                    return true;
                }
                return false;
            }
        private:
            bool canCopy() const
            {
                if (!allowed_()) return false;
                if (auto* line = qobject_cast<QLineEdit*>(field_))
                    return line->echoMode() == QLineEdit::Normal && line->hasSelectedText();
                return static_cast<QTextEdit*>(field_)->textCursor().hasSelection();
            }
            bool readOnly() const
            {
                if (auto* line = qobject_cast<QLineEdit*>(field_)) return line->isReadOnly();
                return static_cast<QTextEdit*>(field_)->isReadOnly();
            }
            void copySelection(bool cut) try
            {
                if (!canCopy() || (cut && readOnly())) return;
                const auto allowed = allowed_;
                const QPointer<QWidget> field(field_);
                QString text;
                const auto wipe = qScopeGuard([&]() noexcept { detail::wipeOwnedText(text); });
                // No deletion after a reentrant edit, lock, or changed selection.
                bool changed = false;
                QObject observation;
                if (auto* line = qobject_cast<QLineEdit*>(field_)) {
                    text = line->selectedText();
                    connect(line, &QLineEdit::textChanged, &observation, [&] { changed = true; });
                    connect(line, &QLineEdit::selectionChanged, &observation, [&] { changed = true; });
                } else {
                    auto* edit = static_cast<QTextEdit*>(field_);
                    text = edit->textCursor().selectedText();
                    text.replace(QChar::ParagraphSeparator, QChar(u'\n'));
                    text.replace(QChar::LineSeparator, QChar(u'\n'));
                    connect(edit, &QTextEdit::textChanged, &observation, [&] { changed = true; });
                    connect(edit, &QTextEdit::selectionChanged, &observation, [&] { changed = true; });
                }
                if (!copyTextToClipboard(std::move(text), field.data(), allowed, false) ||
                    !cut || !field || !allowed() || changed) return;
                if (auto* line = qobject_cast<QLineEdit*>(field.data())) {
                    if (!line->isReadOnly() && line->echoMode() == QLineEdit::Normal && line->hasSelectedText()) line->del();
                } else {
                    auto* edit = static_cast<QTextEdit*>(field.data());
                    if (!edit->isReadOnly()) { auto cursor = edit->textCursor(); cursor.removeSelectedText(); }
                }
            } catch (...) {
                // A failed selection allocation cannot publish or delete text.
            }
            void showMenu(const QPoint& pos) try
            {
                auto ownedMenu = std::make_unique<QMenu>(field_);
                auto* menu = ownedMenu.get();
                menu->setObjectName(QStringLiteral("sensitiveClipboardMenu"));
                connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
                auto* undo = menu->addAction(tr("Annuler"), this, [this] {
                    if (!allowed_() || readOnly()) return;
                    if (auto* line = qobject_cast<QLineEdit*>(field_)) line->undo();
                    else static_cast<QTextEdit*>(field_)->undo();
                });
                auto* redo = menu->addAction(tr("Rétablir"), this, [this] {
                    if (!allowed_() || readOnly()) return;
                    if (auto* line = qobject_cast<QLineEdit*>(field_)) line->redo();
                    else static_cast<QTextEdit*>(field_)->redo();
                });
                if (auto* line = qobject_cast<QLineEdit*>(field_)) {
                    undo->setEnabled(!readOnly() && line->isUndoAvailable());
                    redo->setEnabled(!readOnly() && line->isRedoAvailable());
                } else {
                    const auto* edit = static_cast<QTextEdit*>(field_);
                    undo->setEnabled(!readOnly() && edit->document()->isUndoAvailable());
                    redo->setEnabled(!readOnly() && edit->document()->isRedoAvailable());
                }
                menu->addSeparator();
                auto* copy = menu->addAction(tr("Copier"), this, [this] { copySelection(false); });
                copy->setObjectName(QStringLiteral("sensitiveCopyAction"));
                copy->setEnabled(canCopy());
                auto* cut = menu->addAction(tr("Couper"), this, [this] { copySelection(true); });
                cut->setEnabled(canCopy() && !readOnly());
                auto* paste = menu->addAction(tr("Coller"), this, [this] {
                    if (!allowed_() || readOnly()) return;
                    if (auto* line = qobject_cast<QLineEdit*>(field_)) line->paste();
                    else static_cast<QTextEdit*>(field_)->paste();
                });
                paste->setEnabled(!readOnly());
                auto* erase = menu->addAction(tr("Supprimer"), this, [this] {
                    if (!allowed_() || readOnly()) return;
                    if (auto* line = qobject_cast<QLineEdit*>(field_)) {
                        if (line->hasSelectedText()) line->del();
                    } else {
                        auto cursor = static_cast<QTextEdit*>(field_)->textCursor();
                        if (cursor.hasSelection()) cursor.removeSelectedText();
                    }
                });
                const bool selected = qobject_cast<QLineEdit*>(field_)
                    ? static_cast<QLineEdit*>(field_)->hasSelectedText()
                    : static_cast<QTextEdit*>(field_)->textCursor().hasSelection();
                erase->setEnabled(!readOnly() && selected);
                menu->addSeparator();
                menu->addAction(tr("Tout sélectionner"), this, [this] {
                    if (!allowed_()) return;
                    if (auto* line = qobject_cast<QLineEdit*>(field_)) line->selectAll();
                    else static_cast<QTextEdit*>(field_)->selectAll();
                });
                (void)ownedMenu.release(); // ownership is now the widget's; hide deletes later
                menu->popup(pos);
            } catch (...) {
                // No fallback to a native menu containing unprotected copy actions.
            }
            QWidget* field_;
            ClipboardPermission allowed_;
        };
        bool editCredentialDialog(
            QWidget *parent,
            models::Credential &credential,
            CredentialEditorContext &editorContext, bool readOnly = false)
        {
            QDialog dialog(parent);
            dialog.setObjectName(QStringLiteral("credentialEditorDialog"));
            dialog.setWindowTitle(
                readOnly ? QObject::tr("Consulter l’identifiant (lecture seule)")
                    : credential.title.empty()
                    ? QObject::tr("Nouvel identifiant")
                    : QObject::tr("Modifier l'identifiant"));
            dialog.setMinimumWidth(650);
            auto *layout = new QVBoxLayout(&dialog);
            auto *form = new QFormLayout();
            auto *titleEdit = new detail::PrimarySafeLineEdit(&dialog);
            auto *urlEdit = new detail::PrimarySafeLineEdit(&dialog);
            auto *usernameEdit = new detail::PrimarySafeLineEdit(&dialog);
            auto *passwordEdit = new detail::PrimarySafeLineEdit(&dialog);
            auto *notesEdit = new detail::PrimarySafeTextEdit(&dialog);
            titleEdit->setObjectName(QStringLiteral("credentialTitleEdit"));
            urlEdit->setObjectName(QStringLiteral("credentialUrlEdit"));
            usernameEdit->setObjectName(QStringLiteral("credentialUsernameEdit"));
            passwordEdit->setObjectName(QStringLiteral("credentialPasswordEdit"));
            notesEdit->setObjectName(QStringLiteral("credentialNotesEdit"));
            const QPointer<MainWindow> owner(qobject_cast<MainWindow*>(parent));
            const ClipboardPermission copyAllowed = [&editorContext, owner]() {
                return owner && editorContext.canCommit(owner->acquireLease());
            };
            for (auto* edit : {titleEdit, urlEdit, usernameEdit, passwordEdit}) {
                detail::hardenSensitiveEdit(*edit);
                new SensitiveCopyActions(edit, copyAllowed);
            }
            new SensitiveCopyActions(notesEdit, copyAllowed);
            notesEdit->setInputMethodHints(Qt::ImhSensitiveData | Qt::ImhNoPredictiveText |
                Qt::ImhNoAutoUppercase);
            notesEdit->setAcceptDrops(false);
            notesEdit->viewport()->setAcceptDrops(false);
            notesEdit->setUndoRedoEnabled(false);
            notesEdit->setAcceptRichText(false);
            // Déclaré après les widgets : le nettoyeur s'exécute avant que
            // la boîte de dialogue et ses champs ne soient détruits.
            DialogFieldCleanup fieldCleanup{
                titleEdit, urlEdit, usernameEdit, passwordEdit, notesEdit};
            editorContext.bindDialog(
                dialog, *titleEdit, *urlEdit, *usernameEdit, *passwordEdit, *notesEdit);
            passwordEdit->setEchoMode(QLineEdit::Password);
            passwordEdit->setPlaceholderText(
                QObject::tr("Mot de passe"));
            notesEdit->setMinimumHeight(90);
            setEditText(titleEdit, credential.title);
            setEditText(urlEdit, credential.url);
            setEditText(usernameEdit, credential.username);
            setEditText(passwordEdit, credential.password);
            notesEdit->setPlainText(fromUtf8(credential.notes));
            // Ligne du nom d'utilisateur et bouton de copie.
            auto *usernameRow = new QWidget(&dialog);
            auto *usernameRowLayout = new QHBoxLayout(usernameRow);
            usernameRowLayout->setContentsMargins(0, 0, 0, 0);
            usernameRowLayout->setSpacing(6);
            auto *copyUsernameButton =
                new QPushButton(QObject::tr("Copier"), usernameRow);
            copyUsernameButton->setObjectName(QStringLiteral("credentialCopyUsernameButton"));
            usernameRowLayout->addWidget(usernameEdit, 1);
            usernameRowLayout->addWidget(copyUsernameButton);
            QObject::connect(
                copyUsernameButton,
                &QPushButton::clicked,
                &dialog,
                [&dialog, &editorContext, usernameEdit, copyAllowed]()
                {
                    if (editorContext.isInvalidated())
                        return;
                    copyTextToClipboard(usernameEdit->text(), &dialog, copyAllowed);
                });
            // Ligne du mot de passe.
            auto *passwordRow = new QWidget(&dialog);
            auto *passwordRowLayout = new QHBoxLayout(passwordRow);
            passwordRowLayout->setContentsMargins(0, 0, 0, 0);
            passwordRowLayout->setSpacing(6);
            auto *visibilityButton =
                new QPushButton(QObject::tr("Afficher"), passwordRow);
            auto *copyPasswordButton =
                new QPushButton(QObject::tr("Copier"), passwordRow);
            copyPasswordButton->setObjectName(
                QStringLiteral("credentialCopyPasswordButton"));
            passwordRowLayout->addWidget(passwordEdit, 1);
            passwordRowLayout->addWidget(visibilityButton);
            passwordRowLayout->addWidget(copyPasswordButton);
            QObject::connect(
                visibilityButton,
                &QPushButton::clicked,
                &dialog,
                [&editorContext, passwordEdit, visibilityButton]()
                {
                    if (editorContext.isInvalidated())
                        return;
                    const bool isHidden =
                        passwordEdit->echoMode() == QLineEdit::Password;
                    passwordEdit->setEchoMode(
                        isHidden ? QLineEdit::Normal : QLineEdit::Password);
                    visibilityButton->setText(
                        isHidden
                            ? QObject::tr("Masquer")
                            : QObject::tr("Afficher"));
                });
            QObject::connect(
                copyPasswordButton,
                &QPushButton::clicked,
                &dialog,
                [&dialog, &editorContext, passwordEdit, copyAllowed]()
                {
                    if (editorContext.isInvalidated())
                        return;
                    copyTextToClipboard(passwordEdit->text(), &dialog, copyAllowed);
                });
            // Options du générateur de mots de passe.
            auto *lengthSpin = new QSpinBox(&dialog);
            lengthSpin->setRange(8, 128);
            lengthSpin->setValue(20);
            auto *lowercaseCheck =
                new QCheckBox(QObject::tr("Minuscules"), &dialog);
            auto *uppercaseCheck =
                new QCheckBox(QObject::tr("Majuscules"), &dialog);
            auto *digitsCheck =
                new QCheckBox(QObject::tr("Chiffres"), &dialog);
            auto *symbolsCheck =
                new QCheckBox(QObject::tr("Symboles"), &dialog);
            lowercaseCheck->setChecked(true);
            uppercaseCheck->setChecked(true);
            digitsCheck->setChecked(true);
            symbolsCheck->setChecked(true);
            auto *characterTypes = new QHBoxLayout();
            characterTypes->addWidget(lowercaseCheck);
            characterTypes->addWidget(uppercaseCheck);
            characterTypes->addWidget(digitsCheck);
            characterTypes->addWidget(symbolsCheck);
            auto *generateButton =
                new QPushButton(QObject::tr("Générer"), &dialog);
            generateButton->setObjectName(
                QStringLiteral("credentialGeneratePasswordButton"));
            QObject::connect(
                generateButton,
                &QPushButton::clicked,
                &dialog,
                [&dialog,
                 &editorContext,
                 lengthSpin,
                 lowercaseCheck,
                 uppercaseCheck,
                 digitsCheck,
                 symbolsCheck,
                 passwordEdit, readOnly]()
                {
                    if (editorContext.isInvalidated())
                        return;
                    if (readOnly) return;
                    core::PasswordOptions options;
                    options.length =
                        static_cast<std::size_t>(lengthSpin->value());
                    options.lowercase = lowercaseCheck->isChecked();
                    options.uppercase = uppercaseCheck->isChecked();
                    options.digits = digitsCheck->isChecked();
                    options.symbols = symbolsCheck->isChecked();
                    core::SecureBuffer generatedPassword(0);
                    std::string error;
                    const bool success =
                        core::PasswordGenerator::generate(
                            options,
                            generatedPassword,
                            error);
                    if (!success)
                    {
                        QMessageBox::warning(
                            &dialog,
                            QObject::tr("Générateur de mots de passe"),
                            QString::fromStdString(error));
                        return;
                    }
                    QString generatedText = QString::fromLatin1(
                        reinterpret_cast<const char*>(generatedPassword.data()),
                        static_cast<qsizetype>(generatedPassword.size()));

                    const auto textCleanup = qScopeGuard([&]() noexcept {
                        detail::wipeOwnedText(generatedText);
                    });
                    generatedPassword = core::SecureBuffer(0);
                    passwordEdit->setText(generatedText);
                });
            // Construction du formulaire.
            form->addRow(QObject::tr("Titre"), titleEdit);
            form->addRow(QObject::tr("URL"), urlEdit);
            form->addRow(QObject::tr("Nom d'utilisateur"), usernameRow);
            form->addRow(QObject::tr("Mot de passe"), passwordRow);
            form->addRow(QObject::tr("Longueur du mot de passe"), lengthSpin);
            form->addRow(QObject::tr("Types de caractères"), characterTypes);
            form->addRow(QString(), generateButton);
            form->addRow(QObject::tr("Notes"), notesEdit);
            layout->addLayout(form);
            if (readOnly) {
                for (auto* field : {titleEdit, urlEdit, usernameEdit, passwordEdit})
                    field->setReadOnly(true);
                notesEdit->setReadOnly(true);
                for (auto* field : {static_cast<QWidget*>(lengthSpin),
                    static_cast<QWidget*>(lowercaseCheck), static_cast<QWidget*>(uppercaseCheck),
                    static_cast<QWidget*>(digitsCheck), static_cast<QWidget*>(symbolsCheck),
                    static_cast<QWidget*>(generateButton)}) {
                    field->setEnabled(false);
                    field->hide();
                }
                if (auto* label = form->labelForField(lengthSpin)) label->hide();
                if (auto* label = form->labelForField(characterTypes)) label->hide();
                if (auto* label = form->labelForField(generateButton)) label->hide();
                auto* close = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
                QObject::connect(close, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                layout->addWidget(close);
                if (!editorContext.isInvalidated()) dialog.exec();
                // Even a programmatic accept() cannot write these fields back.
                return false;
            }
            auto *buttons = new QDialogButtonBox(
                QDialogButtonBox::Save | QDialogButtonBox::Cancel,
                &dialog);
            QObject::connect(
                buttons,
                &QDialogButtonBox::accepted,
                &dialog,
                [&dialog, &editorContext]()
                {
                    if (!editorContext.isInvalidated())
                        dialog.accept();
                });
            QObject::connect(
                buttons,
                &QDialogButtonBox::rejected,
                &dialog,
                &QDialog::reject);
            layout->addWidget(buttons);
            if (editorContext.isInvalidated() ||
                dialog.exec() != QDialog::Accepted ||
                editorContext.isInvalidated())
            {
                return false;
            }
            // QLineEdit::maxLength would silently truncate pasted values and
            // counts UTF-16 units. Reject, rather than truncate, at submission.
            namespace limits = models::credential_limits;
            const auto acceptable = [](QLineEdit* edit, std::size_t maximum) {
                const QString text = edit->text();
                return text.size() <= static_cast<qsizetype>(2 * maximum) && text.isValidUtf16();
            };
            const auto rejectInvalidText = [&]() {
                editorContext.invalidate();
                QMessageBox::warning(parent, QObject::tr("PassWall"),
                    QObject::tr("Un champ est trop long ou contient du texte Unicode invalide. "
                                "Vérifiez les limites : titre 50, identifiant et mot de passe 256, URL 2048, notes 1024 caractères."));
                return false;
            };
            // The QTextDocument count includes its final paragraph separator.
            // Avoid copying an unbounded note before the service validation.
            if (!acceptable(titleEdit, limits::Title) || !acceptable(urlEdit, limits::Url)
                || !acceptable(usernameEdit, limits::Username) || !acceptable(passwordEdit, limits::Password)
                || notesEdit->document()->characterCount() > static_cast<int>(2 * limits::Notes + 1))
                return rejectInvalidText();
            try {
                QString notesText = notesEdit->toPlainText();
                const auto notesCleanup = qScopeGuard([&]() noexcept { detail::wipeOwnedText(notesText); });
                if (notesText.size() > static_cast<qsizetype>(2 * limits::Notes) || !notesText.isValidUtf16()) {
                    detail::wipeOwnedText(notesText);
                    return rejectInvalidText();
                }
                auto title = encodeEditText(titleEdit);
                auto url = encodeEditText(urlEdit);
                auto username = encodeEditText(usernameEdit);
                auto password = encodeEditText(passwordEdit);
                auto notes = detail::encodeSensitiveText(notesText);
                credential.assignFields({detail::view(title), detail::view(url), detail::view(username),
                                         detail::view(password), detail::view(notes)});
            } catch (...) {
                editorContext.invalidate();
                QMessageBox::warning(parent, QObject::tr("PassWall"),
                    QObject::tr("Impossible de protéger les données en mémoire."));
                return false;
            }
            std::string error;
            if (!services::CredentialService::validate(credential, error)) {
                editorContext.invalidate();
                QMessageBox::warning(parent, QObject::tr("PassWall"), QString::fromStdString(error));
                return false;
            }
            return true;
        }
    } // namespace
    MainWindow::MainWindow(QWidget *parent)
#ifdef Q_OS_LINUX
        : MainWindow(services::BackupTriggerMode::Generational, parent)
    {}

    MainWindow::MainWindow(services::BackupTriggerMode backupTriggerMode,
                           QWidget *parent
#ifdef PASSWALL_GUI_TESTING
                           , bool useGenerationalTestInjections
#endif
                           )
#endif
        : QMainWindow(parent),
          inactivityTimer_(this),
          ui_(new Ui::MainWindow)
    {
        ui_->setupUi(this);
        detail::hardenSensitiveEdit(*ui_->createPasswordEdit);
        detail::hardenSensitiveEdit(*ui_->confirmPasswordEdit);
        detail::hardenSensitiveEdit(*ui_->unlockPasswordEdit);
        detail::hardenSensitiveEdit(*ui_->credentialSearchEdit);
        new SensitiveCopyActions(ui_->credentialSearchEdit, [this] { return acquireLease().unlocked; });
#ifdef Q_OS_LINUX
#ifdef PASSWALL_GUI_TESTING
        if (backupTriggerMode == services::BackupTriggerMode::Generational
            && useGenerationalTestInjections) {
            backupInstallationIdentity_ = services::BackupInstallationIdentity{
                services::BackupInstallationIdentityDomain::
                    LinuxSystemdMachineAppSpecificV1,
                QByteArray::fromHex("102132435465768798a9bacbdcedfe0f")};
        }
#endif
#ifdef PASSWALL_GUI_TESTING
        const int groupingDelayMs = useGenerationalTestInjections ? 100 : 20000;
#else
        constexpr int groupingDelayMs = 20000;
#endif
        automaticBackup_ = new services::AutomaticBackupCoordinator(
            services::BackupJob::siblingWorkerPath(), groupingDelayMs, 3000,
            backupTriggerMode, this);
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        // The only production coordinator mode is V2. Never fall back to V1
        // if its owner cannot be bound.
        if (!automaticBackup_->bindV2Session(sessionV2_))
            qFatal("Impossible de lier le coordinateur au coffre V2");
#endif
        automaticBackup_->requireGlobalBackupPreferencesInitialization();
        connect(automaticBackup_, &services::AutomaticBackupCoordinator::closeReady,
            this, &MainWindow::queueExportClose);
        connect(automaticBackup_, &services::AutomaticBackupCoordinator::activityChanged,
            this, [this](bool) { updateExportAction(); });
        connect(automaticBackup_, &services::AutomaticBackupCoordinator::generationalOperationStateChanged,
            this, [this](services::GenerationalOperationState) { updateExportAction(); });
        connect(automaticBackup_,
            &services::AutomaticBackupCoordinator::generationalShutdownDrainChanged,
            this, [this](services::GenerationalShutdownDrainState) {
                handleGenerationalDrainTerminal();
            });
        if (automaticBackup_->triggerMode()
            == services::BackupTriggerMode::Generational) {
            connect(automaticBackup_,
                &services::AutomaticBackupCoordinator::generationalBackupRequestInvalidated,
                this, &MainWindow::invalidateGenerationalCrudPreparation);
            generationalRotationController_ =
                new services::GenerationalBackupRotationController(
                    *automaticBackup_, this);
            globalBackupPreferencesController_ =
                new GlobalBackupPreferencesController(
                    services::GlobalBackupPreferencesStore(), this);
            generationalBackupStatusController_ =
                new GenerationalBackupStatusController(
                    *automaticBackup_, *generationalRotationController_, this);
            auto* generationalStatusButton = new QToolButton(this);
            generationalStatusButton->setObjectName(
                QStringLiteral("generationalBackupStatusButton"));
            generationalStatusButton->setAutoRaise(true);
            generationalStatusButton->setText(
                tr("Sauvegardes : état disponible"));
            generationalStatusButton->setToolTip(tr(
                "Consulter l'état transitoire des sauvegardes générationnelles."));
            statusBar()->addPermanentWidget(generationalStatusButton);
            connect(generationalStatusButton, &QToolButton::clicked,
                generationalBackupStatusController_,
                &GenerationalBackupStatusController::open);
            connect(generationalBackupStatusController_,
                &GenerationalBackupStatusController::presentationChanged,
                this, [generationalStatusButton](const QString& summary,
                          bool attentionRequired) {
                    generationalStatusButton->setText(attentionRequired
                        ? tr("Sauvegardes : intervention nécessaire")
                        : tr("Sauvegardes : état disponible"));
                    generationalStatusButton->setToolTip(summary);
                });
            connect(globalBackupPreferencesController_,
                &GlobalBackupPreferencesController::configurationRead,
                automaticBackup_,
                &services::AutomaticBackupCoordinator::applyGlobalBackupPreferences);
            connect(globalBackupPreferencesController_,
                &GlobalBackupPreferencesController::readSettled,
                generationalBackupStatusController_,
                &GenerationalBackupStatusController::preferencesReadSettled);
            connect(globalBackupPreferencesController_,
                &GlobalBackupPreferencesController::writeSettled,
                generationalBackupStatusController_,
                &GenerationalBackupStatusController::preferencesWriteSettled);
            connect(generationalRotationController_,
                &services::GenerationalBackupRotationController::shutdownDrainCompleted,
                this, &MainWindow::handleGenerationalDrainTerminal);
            QTimer::singleShot(0, globalBackupPreferencesController_,
                [controller = QPointer<GlobalBackupPreferencesController>(
                     globalBackupPreferencesController_)] {
                    if (controller) controller->offerInitialConfiguration();
                });
            // The presentation observer is connected first, so a direct offer
            // cannot start its worker before the UI has bound the exact token.
            connect(automaticBackup_,
                &services::AutomaticBackupCoordinator::generationalBackupRequested,
                this, &MainWindow::consumeGenerationalBackupRequest);
        }
#endif
	inactivityTimer_.setObjectName(QStringLiteral("vaultInactivityTimer"));
        // An absent preference uses one minute. A legacy/invalid preference
        // cannot disable protection, even if its migration cannot be saved.
        QSettings settings("PassWall", "PassWall");
        settings.setFallbacksEnabled(false);
        const bool storedDuration = settings.contains("security/autoLockMinutes");
        bool durationIsInteger = false;
        // Parse the text instead of QVariant::toInt(): a fractional double
        // must not be rounded into an allowed duration.
        const int storedMinutes = settings.value("security/autoLockMinutes", 1)
            .toString().toInt(&durationIsInteger);
        const bool migrateDuration = settings.status() != QSettings::NoError
            || (storedDuration && (!durationIsInteger || !validAutoLockDuration(storedMinutes)));
        autoLockMinutes_ = migrateDuration ? 1 : storedMinutes;
        inactivityTimer_.setTimerType(Qt::PreciseTimer);
        inactivityTimer_.setInterval(autoLockMinutes_ * 60 * 1000);
        if (migrateDuration)
        {
            const bool saved = persistUiPreference("security/autoLockMinutes", 1);
            QTimer::singleShot(0, this, [this, saved] {
                auto* notice = new QMessageBox(QMessageBox::Information,
                    tr("Verrouillage automatique obligatoire"),
                    tr("L'ancienne préférence de verrouillage automatique a été remplacée par 1 minute.")
                        + (saved ? QString{} : tr("\nEnregistrement impossible : la protection à 1 minute reste appliquée pour cette exécution.")),
                    QMessageBox::Ok, this);
                notice->setObjectName(QStringLiteral("autoLockMigrationNotice"));
                notice->setTextFormat(Qt::PlainText);
                notice->setAttribute(Qt::WA_DeleteOnClose);
                notice->setModal(false); notice->show();
            });
        }
        connect(
            &inactivityTimer_,
            &QTimer::timeout,
            this,
            [this]()
            {
                // Le verrouillage nettoie les éditeurs synchroniquement.
                // Aucune notification modale ne retarde ensuite leur dépilement.
                lockVault();
            });
        // Observer l'activité clavier et souris dans l'application.
        qApp->installEventFilter(this);
        // Ajouter le réglage au menu de l'application.
        QMenu *securityMenu = menuBar()->addMenu(tr("Sécurité"));
        QAction *autoLockAction =
            securityMenu->addAction(
                tr("Délai de verrouillage automatique..."));
        autoLockAction->setObjectName(QStringLiteral("autoLockDurationAction"));
        connect(
            autoLockAction,
            &QAction::triggered,
            this,
            [this]()
            {
#ifdef Q_OS_LINUX
                if (exportCloseRequested_) return;
#endif
                const QStringList options = {
                    tr("1 minute"),
                    tr("5 minutes"),
                    tr("15 minutes"),
                    tr("30 minutes"),
                    tr("60 minutes")};
                const auto current = std::find(autoLockDurations.begin(), autoLockDurations.end(), autoLockMinutes_);
                const auto index = current == autoLockDurations.end() ? 0 : int(current - autoLockDurations.begin());
                const QPointer<MainWindow> owner(this);
                QPointer<QInputDialog> dialog = new QInputDialog(this);
                const auto cleanup = qScopeGuard([dialog] { delete dialog.data(); });
                dialog->setObjectName(QStringLiteral("autoLockDurationDialog"));
                dialog->setWindowTitle(tr("Verrouillage automatique"));
                dialog->setLabelText(tr("Verrouiller le coffre après :"));
                dialog->setComboBoxItems(options);
                dialog->setComboBoxEditable(false);
                dialog->setTextValue(options.at(index));
                const auto result = dialog->exec();
                if (!owner || !dialog || result != QDialog::Accepted)
                    return;
#ifdef Q_OS_LINUX
                if (exportCloseRequested_) return;
#endif
                const int selected = options.indexOf(dialog->textValue());
                if (selected < 0) return;
                autoLockMinutes_ = autoLockDurations.at(selected);
                updateInactivityTimer();
                if (!persistUiPreference("security/autoLockMinutes", autoLockMinutes_))
                {
                    autoLockMinutes_ = 1;
                    updateInactivityTimer();
                }
            });
        ui_->stackedWidget->setCurrentWidget(ui_->pageWelcome);
        // Une indisponibilité peut être temporaire : ne pas effacer la
        // préférence, mais ne jamais proposer un chemin absent ou ambigu.
        const QString lastPath = settings.value("vault/lastPath", QString{}).toString();
        ui_->unlockPathEdit->setText(settings.status() == QSettings::NoError
                && admissibleLastVaultPath(lastPath)
            ? lastPath : QString{});
        connect(ui_->createPageButton, &QPushButton::clicked,
                this, [this]
                { ui_->stackedWidget->setCurrentWidget(ui_->pageCreate); });
        connect(ui_->openPageButton, &QPushButton::clicked,
                this, [this]
                { ui_->stackedWidget->setCurrentWidget(ui_->pageUnlock); });
        connect(ui_->createBackButton, &QPushButton::clicked,
                this, [this]
                {
        clearPasswordFields();
        ui_->stackedWidget->setCurrentWidget(ui_->pageWelcome); });
        connect(ui_->unlockBackButton, &QPushButton::clicked,
                this, [this]
                {
        clearPasswordFields();
        ui_->stackedWidget->setCurrentWidget(ui_->pageWelcome); });
        connect(ui_->createBrowseButton, &QPushButton::clicked,
                this, &MainWindow::chooseCreatePath);
        connect(ui_->unlockBrowseButton, &QPushButton::clicked,
                this, &MainWindow::chooseUnlockPath);
        connect(ui_->createVaultButton, &QPushButton::clicked,
                this, &MainWindow::createVault);
        connect(ui_->unlockVaultButton, &QPushButton::clicked,
                this, &MainWindow::unlockVault);
        connect(ui_->lockVaultButton, &QPushButton::clicked,
                this, [this] { lockVault(); });
#ifdef Q_OS_LINUX
        auto* restoreMenu = menuBar()->addMenu(tr("Coffre"));
        auto* restoreAction = restoreMenu->addAction(tr("Restaurer depuis une sauvegarde…"));
        restoreAction->setObjectName(QStringLiteral("restoreVaultAction"));
        connect(restoreAction, &QAction::triggered, this, &MainWindow::restoreVault);
        if (globalBackupPreferencesController_) {
            auto* globalBackupSettings = restoreMenu->addAction(
                tr("Préférences globales de sauvegarde…"));
            globalBackupSettings->setObjectName(
                QStringLiteral("globalBackupPreferencesAction"));
            connect(globalBackupSettings, &QAction::triggered, this, [this] {
                if (externalLockClosing_ || exportCloseRequested_
                    || !globalBackupPreferencesController_)
                    return;
                globalBackupPreferencesController_->open();
            });
            if (generationalBackupStatusController_) {
                auto* backupStatus = restoreMenu->addAction(
                    tr("État des sauvegardes…"));
                backupStatus->setObjectName(
                    QStringLiteral("generationalBackupStatusAction"));
                connect(backupStatus, &QAction::triggered,
                    generationalBackupStatusController_,
                    &GenerationalBackupStatusController::open);
            }
        }
        connect(ui_->exportVaultButton, &QPushButton::clicked,
                this, &MainWindow::exportVault);
#else
        ui_->exportVaultButton->hide(); // Snapshot backend currently Linux only.
#endif
        connect(ui_->credentialSearchEdit, &QLineEdit::textChanged,
                this, &MainWindow::filterCredentials);
        connect(ui_->previousCredentialPage, &QPushButton::clicked, this, [this] {
            if (acquireLease().unlocked && credentialPage_) { --credentialPage_; (void)refreshCredentials(); }
        });
        connect(ui_->nextCredentialPage, &QPushButton::clicked, this, [this] {
            if (acquireLease().unlocked && ui_->nextCredentialPage->isEnabled()) { ++credentialPage_; (void)refreshCredentials(); }
        });
        connect(ui_->addCredentialButton, &QPushButton::clicked,
                this, &MainWindow::addCredential);
        connect(ui_->editCredentialButton, &QPushButton::clicked,
                this, &MainWindow::editCredential);
        connect(ui_->deleteCredentialButton, &QPushButton::clicked,
                this, &MainWindow::deleteCredential);
        connect(ui_->credentialsList, &QListWidget::itemDoubleClicked,
                this, [this](QListWidgetItem *)
                { editCredential(); });
        setLifecycleProtectionAvailable(lifecycleProtectionAvailable_);
    }
#ifdef Q_OS_LINUX
#ifdef PASSWALL_GUI_TESTING
    std::unique_ptr<MainWindow> MainWindow::createForGenerationalTests(
        QWidget* parent)
    {
        return std::unique_ptr<MainWindow>(new MainWindow(
            services::BackupTriggerMode::Generational, parent, true));
    }

    std::unique_ptr<MainWindow>
    MainWindow::createForGenerationalProductionCompositionTests(
        QWidget* parent)
    {
        return std::unique_ptr<MainWindow>(new MainWindow(
            services::BackupTriggerMode::Generational, parent, false));
    }
#endif
#endif
#ifdef Q_OS_LINUX
    void MainWindow::consumeGenerationalBackupRequest(
        services::GenerationalBackupRequestOffer offer)
    {
        if (!automaticBackup_
            || automaticBackup_->triggerMode()
                != services::BackupTriggerMode::Generational
            || offer.requestId == 0)
            return;
        if (offer.kind != services::GenerationalBackupRequestKind::CrudGeneration)
            return;
        if (offer.mutationGeneration == 0 || offer.vault.path.isEmpty()
            || offer.vault.vaultId.size() != 16 || offer.vault.device == 0
            || offer.vault.inode == 0) {
            static_cast<void>(automaticBackup_->failMutationBackupPreparation(
                offer.requestId, offer.vaultPath, offer.mutationGeneration,
                QStringLiteral("Offre CRUD générationnelle incomplète ou incohérente.")));
            return;
        }
        invalidateGenerationalCrudPreparation(0);
        std::shared_ptr<GenerationalCrudPreparation> preparation;
        try {
            preparation = std::make_shared<GenerationalCrudPreparation>();
        } catch (...) {
            static_cast<void>(automaticBackup_->failMutationBackupPreparation(
                offer.requestId, offer.vaultPath, offer.mutationGeneration,
                QStringLiteral("Allocation de la préparation de sauvegarde impossible.")));
            return;
        }
        preparation->offer = std::move(offer);
        preparation->installationIdentity = backupInstallationIdentity_;
        preparation->version = automaticBackup_->requiresV2Publication()
            ? storage::VaultSchemaVersion::V2 : storage::VaultSchemaVersion::V1;
        generationalCrudPreparation_ = preparation;
        const QPointer<MainWindow> owner(this);
        auto* delivery = new QObject;
        QThread* task = nullptr;
        try {
            task = QThread::create([preparation] {
                try {
                    if (!preparation->invalidated.load(std::memory_order_acquire)) {
                        const auto configuration =
                            services::GlobalBackupPreferencesStore().load();
                        QString error;
                        services::PreparedBackupDestination destination;
                        if (!preparation->invalidated.load(std::memory_order_acquire)
                            && services::BackupDestinationPreparer::prepare(
                                configuration, preparation->offer.vault,
                                preparation->offer.mutationGeneration,
                                QDateTime::currentDateTimeUtc(), destination, error,
                                nullptr, nullptr, nullptr, nullptr,
                                preparation->installationIdentity
                                    ? &*preparation->installationIdentity : nullptr,
                                preparation->version)
                            && !preparation->invalidated.load(std::memory_order_acquire)) {
                            preparation->destination = std::move(destination);
                        } else {
                            preparation->error = std::move(error);
                        }
                    }
                } catch (...) {
                    preparation->error = QStringLiteral(
                        "Préparation asynchrone de sauvegarde interrompue.");
                }
                preparation->completed.store(true, std::memory_order_release);
            });
        } catch (...) {
            delete delivery;
            preparation->error = QStringLiteral(
                "Création de la préparation de sauvegarde impossible.");
            preparation->completed.store(true, std::memory_order_release);
            completeGenerationalCrudPreparation(preparation);
            return;
        }
        QObject::connect(task, &QThread::finished, delivery,
            [task, delivery, owner, preparation] {
                if (owner)
                    owner->completeGenerationalCrudPreparation(preparation);
                task->deleteLater();
                delivery->deleteLater();
            }, Qt::QueuedConnection);
        task->start();
    }

    void MainWindow::completeGenerationalCrudPreparation(
        const std::shared_ptr<GenerationalCrudPreparation>& preparation)
    {
        if (!preparation) return;
        if (preparation->invalidated.load(std::memory_order_acquire)
            || generationalCrudPreparation_ != preparation) {
            preparation->destination = {};
            return;
        }
        // An event loop nested in a verified read must not consume this
        // preparation while the engine is still settling its transaction.
        if (businessOperationInProgress()) return;
        generationalCrudPreparation_.reset();
        if (!automaticBackup_
            || automaticBackup_->triggerMode()
                != services::BackupTriggerMode::Generational) {
            preparation->destination = {};
            return;
        }
        const auto& offer = preparation->offer;
        if (preparation->destination.destinationPath().isEmpty()) {
            static_cast<void>(automaticBackup_->failMutationBackupPreparation(
                offer.requestId, offer.vaultPath, offer.mutationGeneration,
                preparation->error));
            return;
        }
        QString error;
        if (!automaticBackup_->startPreparedMutationBackupSnapshot(
                offer.requestId, offer.vaultPath, offer.mutationGeneration,
                std::move(preparation->destination), error)) {
            // A configuration invalidation may have already removed the exact
            // offer and retained its generation.  Only the still-current
            // offer is terminally failed here.
            static_cast<void>(automaticBackup_->failMutationBackupPreparation(
                offer.requestId, offer.vaultPath, offer.mutationGeneration,
                std::move(error)));
        }
    }

    void MainWindow::invalidateGenerationalCrudPreparation(quint64 requestId)
    {
        if (!generationalCrudPreparation_) return;
        if (requestId != 0
            && generationalCrudPreparation_->offer.requestId != requestId)
            return;
        generationalCrudPreparation_->invalidated.store(
            true, std::memory_order_release);
        if (generationalCrudPreparation_->completed.load(std::memory_order_acquire))
            generationalCrudPreparation_->destination = {};
        generationalCrudPreparation_.reset();
    }
#endif
    MainWindow::~MainWindow()
    {
        // Destruction may cancel workers or notify observers before lockVault.
        externalLockClosing_ = true;
        native::NativeBridgeServer::invalidateCurrentSession(0);
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        lockVault();
#endif
        revokeReplacement();
#ifdef Q_OS_LINUX
        exportCloseRequested_ = true;
        if (generationalBackupStatusController_)
            generationalBackupStatusController_->invalidateAuthenticatedSession();
        authenticatedBackupVault_.reset();
        invalidateGenerationalCrudPreparation(0);
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (automaticBackup_ && !vaultPath_.isEmpty())
            automaticBackup_->requestPendingMutationsForLock(vaultPath_);
#endif
        if (backupJob_)
        {
            disconnect(backupJob_, nullptr, this, nullptr);
            backupJob_->cancel(); // No wait, even outside a normal closeEvent.
        }
        delete exportDialog_.data();
#endif
        const auto pending = std::exchange(externalLockRequests_, {});
        for (const auto& completion : pending)
        {
            try { completion(false); }
            catch (...) { /* No successful acknowledgement while closing. */ }
        }
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        lockVault();
#endif
#ifdef Q_OS_LINUX
        if (automaticBackup_) automaticBackup_->shutdown();
        delete std::exchange(restoreController_, nullptr);
#endif
        delete ui_;
    }
    bool MainWindow::externalLockBlocksAccess() const noexcept
    {
#ifdef Q_OS_LINUX
        if (exportCloseRequested_)
            return true;
#endif
        return replacementTransition_ || services::VaultReplacementAuthorization::active(replacement_.lock()) ||
#ifdef Q_OS_LINUX
            (restoreJob_ && restoreJob_->isActive()) || restoreSecretsPending_ ||
#endif
            externalLockClosing_ || externalLockFailed_ ||
            externalLockReplyInProgress_ || !externalLockRequests_.empty();
    }
    void MainWindow::requestExternalLock(std::function<void(bool)> completion)
    {
        requestLock(std::move(completion), LockReason::Security);
    }
    void MainWindow::requestLock(std::function<void(bool)> completion, LockReason reason)
    {
        if (!isSessionThread())
            qFatal("External locking must run on the vault owner's thread");
        if (!completion || externalLockClosing_ || externalLockFailed_)
        {
            if (reason != LockReason::ReplacementPreparation)
                revokeReplacement();
            if (completion) completion(false);
            return;
        }
        try { externalLockRequests_.push_back(std::move(completion)); }
        catch (...)
        {
            // An acknowledgement that could not be queued must not leave the
            // old authorization usable. No successful reply is possible.
            externalLockFailed_ = true;
            try { lockVault(reason); } catch (...) {}
            try { if (completion) completion(false); } catch (...) {}
            scheduleExternalLockCompletion();
            return;
        }
        if (vaultLockInProgress_ || externalLockReplyInProgress_)
        {
            // The outer operation already closed the Native gate. Revoke
            // a new security request even while joining its cleanup.
            if (reason != LockReason::ReplacementPreparation)
                revokeReplacement();
            return;
        }
        // lockVault closes the Native gate BEFORE cancelling a worker.
        try { lockVault(reason); }
        catch (...)
        {
            externalLockFailed_ = true;
            scheduleExternalLockCompletion();
        }
    }
    void MainWindow::scheduleExternalLockCompletion()
    {
#ifdef Q_OS_LINUX
        if (restoreSecretsPending_) return;
#endif
        if (businessOperationInProgress() || externalLockRequests_.empty() || externalLockCompletionQueued_ || externalLockClosing_)
            return;
        externalLockCompletionQueued_ = true;
        QMetaObject::invokeMethod(this, [this] { completeExternalLockRequests(); }, Qt::QueuedConnection);
    }
    bool MainWindow::isFullyLocked() const
    {
#ifdef Q_OS_LINUX
        if (restoreController_ && restoreController_->hasSensitiveInput()) return false;
#endif
        if (vaultLockInProgress_ || businessOperationInProgress() || businessSessionUnlocked() || !vaultPath_.isEmpty() ||
            inactivityTimer_.isActive() || !ui_ ||
            !ui_->createPasswordEdit->text().isEmpty() ||
            !ui_->confirmPasswordEdit->text().isEmpty() ||
            !ui_->unlockPasswordEdit->text().isEmpty() ||
            !ui_->credentialSearchEdit->text().isEmpty() ||
            ui_->credentialsList->count() != 0 || !clipboardPublication.token.isEmpty())
            return false;
        for (auto* field : findChildren<QLineEdit*>())
        {
            if (field->objectName().startsWith(QStringLiteral("credential")) &&
                !field->text().isEmpty())
                return false;
        }
        for (auto* field : findChildren<QTextEdit*>())
        {
            if (field->objectName() == QStringLiteral("credentialNotesEdit") &&
                !field->document()->isEmpty())
                return false;
        }
        return true;
    }
    void MainWindow::completeExternalLockRequests()
    {
        externalLockCompletionQueued_ = false;
#ifdef Q_OS_LINUX
        if (restoreSecretsPending_) return;
#endif
        if (vaultLockInProgress_ || externalLockReplyInProgress_ || businessOperationInProgress())
            return; // A nested event loop must wait for its outer operation.
        const QPointer<MainWindow> guarded(this);
        externalLockReplyInProgress_ = true;
        const auto replying = qScopeGuard([guarded] {
            if (guarded)
            {
                guarded->externalLockReplyInProgress_ = false;
                guarded->scheduleExternalLockCompletion();
#ifdef Q_OS_LINUX
                guarded->updateExportAction();
#endif
            }
        });
        const auto pending = std::exchange(externalLockRequests_, {});
        for (const auto& completion : pending)
        {
            bool cleaned = false;
            if (guarded)
            {
                try { cleaned = !guarded->externalLockFailed_ && !guarded->externalLockClosing_ && guarded->isFullyLocked(); }
                catch (...) { guarded->externalLockFailed_ = true; }
                if (!cleaned)
                    guarded->externalLockFailed_ = true;
            }
            try { completion(cleaned); }
            catch (...) { /* Never escape into the Qt event dispatcher. */ }
        }
    }
    bool MainWindow::isSessionThread() const noexcept
    {
        return QThread::currentThread() == thread();
    }
    void MainWindow::setLifecycleProtectionValidator(
        std::function<bool()> check, std::function<void()> invalidate)
    {
        if (!isSessionThread())
            qFatal("Lifecycle validation must run on the vault owner's thread");
        setLifecycleProtectionAvailable(false);
        lifecycleValidator_ = std::make_shared<const LifecycleProtectionValidator>(
            LifecycleProtectionValidator{std::move(check), std::move(invalidate)});
    }
    bool MainWindow::hasLifecycleProtection() const noexcept
    {
        if (!isSessionThread() || !lifecycleProtectionAvailable_)
            return false;
        const auto validator = lifecycleValidator_;
        if (!validator)
        {
#ifdef Q_OS_LINUX
            return false;
#else
            return true;
#endif
        }
        try
        {
            return validator->check && validator->invalidate && validator->check() &&
                lifecycleProtectionAvailable_ && lifecycleValidator_ == validator;
        }
        catch (...)
        {
            return false;
        }
    }
    bool MainWindow::ensureLifecycleProtection()
    {
        if (hasLifecycleProtection())
            return true;
        const auto validator = lifecycleValidator_;
        if (lifecycleProtectionAvailable_ && validator && validator->invalidate)
        {
            try { validator->invalidate(); }
            catch (...) { /* Local fail-closed cleanup is still required. */ }
        }
        if (lifecycleProtectionAvailable_ || !vaultPath_.isEmpty() || businessSessionUnlocked())
            setLifecycleProtectionAvailable(false);
        return false;
    }
    void MainWindow::setLifecycleProtectionAvailable(bool available)
    {
        // The monitor must not receive an acknowledgement before cleanup on
        // this object's thread. A queued cross-thread lock would be unsafe.
        if (!isSessionThread())
            qFatal("Lifecycle protection must run on the vault owner's thread");
        lifecycleProtectionAvailable_ = available;
        if (!available)
        {
            lifecycleLockPending_ = true;
            lockVault();
        }
        updateSessionAccessUi();
    }
    void MainWindow::updateSessionAccessUi()
    {
        const bool available = lifecycleProtectionAvailable_;
        ui_->createPageButton->setEnabled(available);
        ui_->openPageButton->setEnabled(available);
        ui_->createVaultButton->setEnabled(available);
        ui_->unlockVaultButton->setEnabled(available);
        ui_->createPasswordEdit->setEnabled(available);
        ui_->confirmPasswordEdit->setEnabled(available);
        ui_->unlockPasswordEdit->setEnabled(available);
        if (available)
            statusBar()->clearMessage();
        else
            statusBar()->showMessage(tr("Coffre verrouillé : protection système indisponible ou transition en cours."));
#ifdef Q_OS_LINUX
        updateExportAction();
#endif
    }
    bool MainWindow::advanceSessionGeneration() noexcept
    {
        if (sessionGenerationExhausted_ ||
            sessionGeneration_ ==
            std::numeric_limits<std::uint64_t>::max())
        {
            // Ne jamais réutiliser une génération après débordement : la
            // valeur invalide force toutes les opérations Native à échouer.
            sessionGenerationExhausted_ = true;
            sessionGeneration_ = 0;
            return false;
        }

        ++sessionGeneration_;
        return sessionGeneration_ != 0;
    }
    void MainWindow::updateInactivityTimer()
    {
        if (!validAutoLockDuration(autoLockMinutes_)) autoLockMinutes_ = 1;
        if (!ensureLifecycleProtection() || vaultLockInProgress_ ||
            vaultPath_.isEmpty() || !businessSessionUnlocked() || sessionGeneration_ == 0)
        {
            inactivityTimer_.stop();
            return;
        }
        inactivityTimer_.start(autoLockMinutes_ * 60 * 1000);
        // Échec fermé si Qt refuse d'enregistrer le timer demandé.
        if (!inactivityTimer_.isActive())
            lockVault();
    }
    bool MainWindow::beginUnlockedSession() noexcept
    {
        if (externalLockBlocksAccess())
        {
            lockVault();
            return false;
        }
        if (vaultLockInProgress_ || !ensureLifecycleProtection())
        {
            lockVault();
            return false;
        }
        if (advanceSessionGeneration())
        {
            const native::VaultLease lease{true, sessionGeneration_};
            // Armer avant tout callback Native ou changement de page Qt :
            // une boucle modale ne doit pas publier une session sans protection.
            // La durée obligatoire a été validée avant l'accès à la session.
            updateInactivityTimer();
            if (!isLeaseCurrent(lease))
            {
                (void)ensureLifecycleProtection();
                return false;
            }
            native::NativeBridgeServer::invalidateCurrentSession(
                lease.generation);
            if (!isLeaseCurrent(lease))
            {
                (void)ensureLifecycleProtection();
                return false;
            }
            return true;
        }

        // Échec fermé : une nouvelle session ne doit pas exister si nous ne
        // pouvons plus lui attribuer une génération unique.
        lockVault();
        return false;
    }
    native::VaultAccessResult MainWindow::leaseFailureResult(
        const native::VaultLease &lease) const noexcept
    {
        if (!isSessionThread())
        {
            return native::VaultAccessResult::Failed;
        }

        if (!hasLifecycleProtection() || vaultLockInProgress_ || externalLockBlocksAccess() || vaultPath_.isEmpty() || !businessSessionUnlocked() ||
            sessionGeneration_ == 0)
        {
            return native::VaultAccessResult::Locked;
        }

        if (!lease.unlocked || lease.generation == 0 ||
            lease.generation != sessionGeneration_)
        {
            return native::VaultAccessResult::SessionChanged;
        }

        return native::VaultAccessResult::Success;
    }
    native::VaultLease MainWindow::acquireLease() const noexcept
    {
        if (!hasLifecycleProtection() || vaultLockInProgress_ || externalLockBlocksAccess() ||
            vaultPath_.isEmpty() || !businessSessionUnlocked() ||
            sessionGeneration_ == 0)
        {
            return {};
        }

        return {true, sessionGeneration_};
    }
    bool MainWindow::isLeaseCurrent(
        const native::VaultLease &lease) const noexcept
    {
        return leaseFailureResult(lease) ==
            native::VaultAccessResult::Success;
    }
    bool MainWindow::businessSessionUnlocked() const noexcept
    {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        return !dataKey_.empty();
#else
        return sessionV2_->unlocked();
#endif
    }
    void MainWindow::clearBusinessSession() noexcept
    {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        dataKey_ = core::SecureBuffer(0);
#else
        sessionV2_->lock();
#endif
    }
    bool MainWindow::businessOperationInProgress() const noexcept
    {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        return false;
#else
        return sessionV2_->operationInProgress();
#endif
    }
    void MainWindow::finishBusinessOperation()
    {
        if (businessOperationInProgress() || vaultLockInProgress_) return;
        if (lifecycleLockPending_ && !businessSessionUnlocked() && vaultPath_.isEmpty()
#ifdef Q_OS_LINUX
            && !restoreSecretsPending_
#endif
        ) {
            lifecycleLockPending_ = false;
            emit lifecycleSecretsCleared();
        }
        scheduleExternalLockCompletion();
#if defined(Q_OS_LINUX) && !defined(PASSWALL_R5_LEGACY_GUI_FIXTURE)
        // This method is also called by scope guards. Deliver backup work
        // only after returning from the business-operation boundary.
        try {
            QTimer::singleShot(0, this, [this] {
                if (businessOperationInProgress() || vaultLockInProgress_) return;
                try {
                    if (automaticBackup_) automaticBackup_->boundV2OperationSettled();
                    const auto preparation = generationalCrudPreparation_;
                    if (preparation && preparation->completed.load(std::memory_order_acquire))
                        completeGenerationalCrudPreparation(preparation);
                } catch (...) {
                    // No exception may escape Qt delivery; no publication is
                    // inferred from a failed dispatch.
                }
            });
        } catch (...) {}
#endif
    }
    bool MainWindow::businessVisit(const native::NativeVaultAccess::SummaryVisitor& visitor,
        std::string& error, services::CredentialFailure* failure, bool* memory)
    {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        return services::CredentialService::visitSummaries(vaultPath_.toStdString(), dataKey_, visitor, error, failure, memory);
#else
        return sessionV2_->visitSummaries(visitor, error, failure, memory);
#endif
    }
    bool MainWindow::businessGet(const models::EntryId& id, models::Credential& output,
        std::string& error, services::CredentialFailure* failure, bool* memory)
    {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        return services::CredentialService::get(vaultPath_.toStdString(), dataKey_, id, output, error, failure, memory);
#else
        return sessionV2_->get(id, output, error, failure, memory);
#endif
    }
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
    void MainWindow::notifyV2Commit(services::CredentialMutation mutation) noexcept
    {
        // The session has already advanced its reference and generation.
        // Observer failure cannot change the confirmed business outcome.
        try {
            const auto evidence = sessionV2_->evidence();
            if (evidence) {
                const auto path = sessionV2_->absolutePath();
                const auto source = QString::fromUtf8(path.data(), qsizetype(path.size()));
                const auto generation = sessionV2_->commitGeneration();
#ifdef Q_OS_LINUX
                if (automaticBackup_) {
                    try { automaticBackup_->observeV2Commit(source, generation, *evidence); }
                    catch (...) {
                        // A failed backup observer must not undo the CRUD or
                        // leave a partially updated authority usable.
                        try { automaticBackup_->suspendForVaultFailure(source); } catch (...) {}
                    }
                }
#endif
                emit vaultV2Committed(source, mutation, generation, *evidence);
            }
        } catch (...) {}
    }
#endif
    native::VaultAccessResult MainWindow::visitSummaries(
        const native::VaultLease& lease,
        const native::NativeVaultAccess::SummaryVisitor& visitor)
    {
        const auto initial = leaseFailureResult(lease);
        if (initial != native::VaultAccessResult::Success) return initial;
        std::string error;
        services::CredentialFailure failure{};
        bool memoryProtectionFailed = false;
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        bool ok = false;
        try { ok = businessVisit(visitor, error, &failure, &memoryProtectionFailed); }
        catch (const core::MemoryProtectionError&) { memoryProtectionFailed = true; }
        catch (...) {}
        const bool revokedHere = failure != services::CredentialFailure::None
            && lease.unlocked && lease.generation == sessionGeneration_
            && !vaultLockInProgress_ && !businessSessionUnlocked();
        if (failure != services::CredentialFailure::None && (isLeaseCurrent(lease) || revokedHere)) {
            reportCredentialFailure(failure, true);
            return native::VaultAccessResult::Locked;
        }
        const auto final = leaseFailureResult(lease);
        if (final != native::VaultAccessResult::Success) return final;
        return ok ? native::VaultAccessResult::Success : memoryProtectionFailed
            ? native::VaultAccessResult::MemoryProtectionFailed : native::VaultAccessResult::Failed;
    }
    native::VaultAccessResult MainWindow::loadCredential(
        const native::VaultLease &lease,
        const models::EntryId &entryId,
        models::Credential &output)
    {
        const auto target = entryId;
        wipeCredential(output);

        const native::VaultAccessResult initialStatus =
            leaseFailureResult(lease);
        if (initialStatus != native::VaultAccessResult::Success)
        {
            return initialStatus;
        }

        std::string error;
        services::CredentialFailure failure{};
        bool memoryProtectionFailed = false;
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        bool ok = false;
        try { ok = businessGet(target, output, error, &failure, &memoryProtectionFailed); }
        catch (const core::MemoryProtectionError&) { memoryProtectionFailed = true; }
        catch (...) {}
        if (!ok)
        {
            wipeCredential(output);
            // Revocation empties the key before returning from the service.
            // The generation still identifies this session even though its lease
            // no longer permits access. Never invalidate a replacement session.
            const bool revokedHere = failure != services::CredentialFailure::None
                && lease.unlocked && lease.generation == sessionGeneration_
                && !vaultLockInProgress_ && !businessSessionUnlocked();
            if (failure != services::CredentialFailure::None && (isLeaseCurrent(lease) || revokedHere)) {
                reportCredentialFailure(failure, true);
                return native::VaultAccessResult::Locked;
            }
            return memoryProtectionFailed ? native::VaultAccessResult::MemoryProtectionFailed : native::VaultAccessResult::Failed;
        }

        const native::VaultAccessResult finalStatus =
            leaseFailureResult(lease);
        if (finalStatus != native::VaultAccessResult::Success)
        {
            wipeCredential(output);
            return finalStatus;
        }

        return native::VaultAccessResult::Success;
    }
    native::VaultAccessResult MainWindow::loadCredentialIf(
        const native::VaultLease& lease, const models::EntryId& id,
        const native::NativeVaultAccess::SummaryVisitor& predicate, models::Credential& output)
    {
        const auto target = id;
        output.clear();
        const auto initial = leaseFailureResult(lease);
        if (initial != native::VaultAccessResult::Success) return initial;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        bool admitted = false;
        const auto scanned = visitSummaries(lease, [&](const auto& summary) {
            if (summary.id == target) admitted = predicate(summary);
            return true;
        });
        if (scanned != native::VaultAccessResult::Success) return scanned;
        if (!admitted) return native::VaultAccessResult::NotFound;
        return loadCredential(lease, target, output);
#else
        std::string error;
        services::CredentialFailure failure{};
        bool memory = false;
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        bool ok = false;
        try { ok = sessionV2_->getIf(target, predicate, output, error, &failure, &memory); }
        catch (const core::MemoryProtectionError&) { memory = true; output.clear(); }
        catch (...) { output.clear(); }
        if (failure != services::CredentialFailure::None && lease.generation == sessionGeneration_
            && !vaultLockInProgress_) {
            output.clear(); reportCredentialFailure(failure, true);
            return native::VaultAccessResult::Locked;
        }
        const auto final = leaseFailureResult(lease);
        if (!ok || final != native::VaultAccessResult::Success) output.clear();
        if (final != native::VaultAccessResult::Success) return final;
        return ok ? native::VaultAccessResult::Success : memory
            ? native::VaultAccessResult::MemoryProtectionFailed : native::VaultAccessResult::NotFound;
#endif
    }
    void MainWindow::chooseCreatePath()
    {
        const QString path = QFileDialog::getSaveFileName(
            this,
            tr("Créer un coffre PassWall"),
            QStringLiteral("PassWall.pwdb"),
            tr("Coffres PassWall (*.pwdb);;Tous les fichiers (*)"));
        if (!path.isEmpty())
        {
            ui_->createPathEdit->setText(path);
        }
    }
    void MainWindow::chooseUnlockPath()
    {
        const QString previousPath =
            ui_->unlockPathEdit->text().trimmed();
        const QString path = QFileDialog::getOpenFileName(
            this,
            tr("Ouvrir un coffre PassWall"),
            previousPath,
            tr("Coffres PassWall (*.pwdb);;Tous les fichiers (*)"));
        if (!path.isEmpty())
        {
            ui_->unlockPathEdit->setText(path);
        }
    }
    void MainWindow::createVault()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (businessSessionUnlocked() || businessOperationInProgress()) return;
#endif
        if (externalLockBlocksAccess())
            return;
        if (vaultLockInProgress_ || !ensureLifecycleProtection())
            return;
        const QString path = ui_->createPathEdit->text().trimmed();
        if (path.isEmpty())
        {
            showError(tr("Choisis un emplacement pour le coffre."));
            return;
        }

        bool success = false;
        QString failureMessage;
        services::VaultFileIdentity authenticatedIdentity;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        services::VaultFileIdentity* identityOutput = nullptr;
#ifdef Q_OS_LINUX
        if (automaticBackup_ && automaticBackup_->triggerMode()
                == services::BackupTriggerMode::Generational
            && !services::isManagedBackupZone(path))
            identityOutput = &authenticatedIdentity;
#endif
#endif
        try
        {
            auto password = detail::takeSensitiveText(*ui_->createPasswordEdit);
            auto confirmation = detail::takeSensitiveText(*ui_->confirmPasswordEdit);

            if (password.empty())
                failureMessage = tr("Le mot de passe maître est obligatoire.");
            else if (password.size() != confirmation.size() ||
                sodium_memcmp(password.data(), confirmation.data(), password.size()) != 0)
                failureMessage = tr("Les deux mots de passe ne correspondent pas.");
            else
            {
                confirmation = core::SecureBuffer(0);
                std::string error;
                const auto failedKeyCleanup = qScopeGuard([&]() noexcept {
                    if (!success)
                        clearBusinessSession();
                });
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
                success = services::VaultLifecycleService::createVault(
                    path.toStdString(), detail::view(password), dataKey_, error, identityOutput);
#else
                success = sessionV2_->create(path.toStdString(), detail::view(password), error);
#endif
                password = core::SecureBuffer(0);
                if (!success)
                    failureMessage = QString::fromStdString(error);
            }
        }
        catch (const core::MemoryProtectionError&)
        {
            success = false;
            clearBusinessSession();
            clearPasswordFields();
            failureMessage = tr("Le système refuse de verrouiller la mémoire sensible.");
        }
        catch (...)
        {
            // Les buffers locaux ont déjà été nettoyés par déroulement de
            // pile. Ne pas exposer what(), ni conserver une clé partielle.
            success = false;
            clearBusinessSession();
            clearPasswordFields();
            failureMessage = tr("Impossible de créer le coffre : erreur inattendue.");
        }
        if (!success)
        {
            // Aucun mot de passe local vivant pendant cette boucle modale.
            showError(failureMessage);
            return;
        }
        vaultPath_ = path;
        if (!beginUnlockedSession())
        {
            showError(tr("Impossible d'initialiser une nouvelle session de coffre."));
            return;
        }
        registerAuthenticatedVault(path, authenticatedIdentity);
        showUnlockedVault();
    }
    void MainWindow::unlockVault()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (businessSessionUnlocked() || businessOperationInProgress()) return;
#endif
        if (externalLockBlocksAccess())
            return;
        if (vaultLockInProgress_ || !ensureLifecycleProtection())
            return;
        const QString path = ui_->unlockPathEdit->text().trimmed();
        if (path.isEmpty())
        {
            showError(tr("Choisis le fichier du coffre à ouvrir."));
            return;
        }
        bool success = false;
        QString failureMessage;
        services::VaultFileIdentity authenticatedIdentity;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        services::VaultFileIdentity* identityOutput = nullptr;
#ifdef Q_OS_LINUX
        if (automaticBackup_ && automaticBackup_->triggerMode()
                == services::BackupTriggerMode::Generational
            && !services::isManagedBackupZone(path))
            identityOutput = &authenticatedIdentity;
#endif
#endif
        try
        {
            auto password = detail::takeSensitiveText(*ui_->unlockPasswordEdit);

            if (password.empty())
                failureMessage = tr("Saisis le mot de passe maître.");
            else
            {
                std::string error;
                const auto failedKeyCleanup = qScopeGuard([&]() noexcept {
                    if (!success)
                        clearBusinessSession();
                });
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
                success = services::VaultLifecycleService::unlockVault(
                    path.toStdString(), detail::view(password), dataKey_, error, identityOutput);
#else
                success = sessionV2_->unlock(path.toStdString(), detail::view(password), error);
#endif
                password = core::SecureBuffer(0);
                if (!success) {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
                    failureMessage = QString::fromStdString(error);
#else
                    failureMessage = tr("Un coffre V2 est requis ; aucune migration V1 n'est effectuée.\n")
                        + QString::fromStdString(error);
#endif
                }
            }
        }
        catch (const core::MemoryProtectionError&)
        {
            success = false;
            clearBusinessSession();
            clearPasswordFields();
            failureMessage = tr("Le système refuse de verrouiller la mémoire sensible.");
        }
        catch (...)
        {
            success = false;
            clearBusinessSession();
            clearPasswordFields();
            failureMessage = tr("Impossible d'ouvrir le coffre : erreur inattendue.");
        }
        if (!success)
        {
            showError(failureMessage);
            return;
        }
        vaultPath_ = path;
        if (!beginUnlockedSession())
        {
            showError(tr("Impossible d'initialiser une nouvelle session de coffre."));
            return;
        }
        registerAuthenticatedVault(path, authenticatedIdentity);
        showUnlockedVault();
    }
    void MainWindow::registerAuthenticatedVault(const QString& path,
        const services::VaultFileIdentity& authenticatedIdentity)
    {
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        Q_UNUSED(authenticatedIdentity);
        const auto lease = acquireLease();
#ifdef Q_OS_LINUX
        authenticatedBackupVault_.reset();
        if (automaticBackup_) {
            QString diagnostic;
            try {
                const auto evidence = sessionV2_->evidence();
                if (evidence) {
                    const auto canonicalPath = sessionV2_->absolutePath();
                    const services::VaultFileIdentity identity{
                        QString::fromUtf8(canonicalPath.data(), qsizetype(canonicalPath.size())),
                        QByteArray(reinterpret_cast<const char*>(evidence->reference.vaultId.data()),
                            qsizetype(evidence->reference.vaultId.size())), evidence->device, evidence->inode};
                    const bool tracked = automaticBackup_->trackV2Session(diagnostic);
                    // Tracking may publish a suspension or invalidate an old offer.
                    // Never re-enable presentation for a session locked by an observer.
                    if (!isLeaseCurrent(lease)) return;
                    if (!services::isManagedBackupZone(identity.path)) {
                        if (tracked || automaticBackup_->generationalBackupSuspension(identity.path).requiresContinuityRecovery) {
                            authenticatedBackupVault_ = std::make_shared<const services::VaultFileIdentity>(identity);
                            if (generationalBackupStatusController_)
                                generationalBackupStatusController_->setAuthenticatedVault(identity);
                        } else if (generationalBackupStatusController_) {
                            generationalBackupStatusController_->invalidateAuthenticatedSession();
                        }
                    } else if (generationalBackupStatusController_) {
                        generationalBackupStatusController_->invalidateAuthenticatedSession();
                    }
                    if (!tracked && isLeaseCurrent(lease))
                        statusBar()->showMessage(diagnostic.isEmpty()
                            ? tr("Suivi des sauvegardes V2 indisponible.") : diagnostic);
                }
            } catch (...) {
                authenticatedBackupVault_.reset();
                if (generationalBackupStatusController_)
                    generationalBackupStatusController_->invalidateAuthenticatedSession();
                statusBar()->showMessage(tr("Suivi des sauvegardes V2 indisponible."));
            }
        }
#endif
        if (isLeaseCurrent(lease) && !services::isManagedBackupZone(path))
            persistUiPreference("vault/lastPath", QFileInfo(path).absoluteFilePath());
        return;
#else
        // Called only after successful authentication, password cleanup and
        // beginUnlockedSession() (which already arms the inactivity timer).
        // Configuration and SQLite publication are NOT one transaction.
        if (services::isManagedBackupZone(path)) {
#ifdef Q_OS_LINUX
            authenticatedBackupVault_.reset();
            if (automaticBackup_) {
                // Only a transient physical binding for the explicit working
                // copy. No registry registration or mutation tracking.
                try {
                    services::VaultFileIdentity identity;
                    QString diagnostic;
                    if (services::VaultPreferencesStore::inspectVault(
                            QFileInfo(path).absoluteFilePath(), identity, diagnostic)) {
                        automaticBackup_->trackReadOnlyVault(identity);
                    } else {
                        automaticBackup_->trackReadOnlyVault({});
                        statusBar()->showMessage(tr("Consultation seule : identité de la copie de travail non confirmée."));
                    }
                } catch (...) {
                    automaticBackup_->trackReadOnlyVault({});
                    statusBar()->showMessage(tr("Consultation seule : identité de la copie de travail non confirmée."));
                }
            }
            if (generationalBackupStatusController_)
                generationalBackupStatusController_->invalidateAuthenticatedSession();
#endif
            return;
        }
        // Track the authenticated physical session, without creating or
        // consulting a registry entry in the production authentication path.
        bool trackingUnavailable = false;
#ifdef Q_OS_LINUX
        if (automaticBackup_ && automaticBackup_->triggerMode()
                == services::BackupTriggerMode::Generational) {
            authenticatedBackupVault_.reset();
            try {
                services::VaultFileIdentity current;
                QString diagnostic;
                if (!authenticatedIdentity.path.isEmpty()
                    && authenticatedIdentity.vaultId.size() == 16
                    && authenticatedIdentity.device != 0 && authenticatedIdentity.inode != 0
                    && services::VaultPreferencesStore::inspectVault(
                        authenticatedIdentity.path, current, diagnostic)
                    && current == authenticatedIdentity) {
                    authenticatedBackupVault_ =
                        std::make_shared<const services::VaultFileIdentity>(current);
                }
            } catch (...) {
                authenticatedBackupVault_.reset();
            }
            automaticBackup_->trackAuthenticatedVault(authenticatedBackupVault_
                ? *authenticatedBackupVault_ : services::VaultFileIdentity{});
            trackingUnavailable = !authenticatedBackupVault_;
            if (generationalBackupStatusController_) {
                if (authenticatedBackupVault_)
                    generationalBackupStatusController_->setAuthenticatedVault(*authenticatedBackupVault_);
                else
                    generationalBackupStatusController_->invalidateAuthenticatedSession();
            }
        }
#else
        Q_UNUSED(authenticatedIdentity);
#endif
        // Non-authorizing convenience setting. Its persistence may fail
        // without blocking the already authenticated session.
        persistUiPreference("vault/lastPath", QFileInfo(path).absoluteFilePath());
        if (!trackingUnavailable) return;

        // No modal loop and no rollback/deletion of a successfully created vault.
        const QString message = tr("Identité de session non confirmée : suivi automatique des sauvegardes indisponible. Verrouillez puis ouvrez de nouveau le coffre avant de le modifier.");
        auto* notice = new QMessageBox(QMessageBox::Warning,
            tr("Configuration du coffre non confirmée"), message,
            QMessageBox::Ok, this);
        notice->setObjectName(QStringLiteral("vaultRegistrationWarning"));
        notice->setAttribute(Qt::WA_DeleteOnClose);
        notice->setModal(false);
        notice->show();
#endif
    }
    bool MainWindow::persistUiPreference(const QString& key, const QVariant& value)
    {
        try
        {
            QString error;
            if (services::writeUiPreference(key, value, error)) return true;
        }
        catch (...) {}
        // Nonmodal; runtime inactivity policy still applies even if saving it
        // fails. Do not include values/paths in diagnostics.
        statusBar()->showMessage(tr("Préférences non enregistrées : configuration illisible, occupée ou inaccessible."));
        return false;
    }
    void MainWindow::showUnlockedVault()
    {
        const auto protectionCleanup = qScopeGuard([this]() {
            (void)ensureLifecycleProtection();
        });
        const native::VaultLease lease = acquireLease();
        if (!lease.unlocked)
            return;
        const bool readOnly = services::isManagedBackupZone(vaultPath_);
        ui_->vaultTitle->setText(readOnly ? tr("Sauvegarde — lecture seule") : tr("Mes identifiants"));
        ui_->addCredentialButton->setEnabled(!readOnly);
        ui_->deleteCredentialButton->setEnabled(!readOnly);
        ui_->editCredentialButton->setText(readOnly ? tr("Consulter") : tr("Modifier"));
#ifdef Q_OS_LINUX
        ui_->exportVaultButton->setText(readOnly ? tr("Créer une copie de travail") : tr("Exporter le coffre"));
#endif
        ui_->stackedWidget->setCurrentWidget(ui_->pageVault);
        // setCurrentWidget() peut déclencher du code réentrant. Ne pas
        // rafraîchir une autre session, ni réarmer un timer arrêté au verrouillage.
        if (!isLeaseCurrent(lease))
            return;
#ifdef Q_OS_LINUX
        updateExportAction();
#endif
        refreshCredentials();
    }
    void MainWindow::activateFromNativeRequest()
    {
#ifdef Q_OS_LINUX
        if (exportCloseRequested_) return;
#endif
        // Si le coffre est verrouillé, afficher l'écran de déverrouillage.
        if (vaultPath_.isEmpty() || !businessSessionUnlocked())
        {
            ui_->stackedWidget->setCurrentWidget(ui_->pageUnlock);
            ui_->unlockPasswordEdit->setFocus();
        }
        // Restaurer la fenêtre si elle était minimisée.
        showNormal();
        raise();
        activateWindow();
    }
    native::NativeRequestResponse MainWindow::handleNativeRequest(
        const native::NativeRequest &request)
    {
        (void)ensureLifecycleProtection();
        native::NativeRequestProcessor processor(*this);
        native::NativeRequestResponse response = processor.handle(request);
        if (!hasLifecycleProtection())
        {
            // Processor locals are already wiped. Wipe its response BEFORE
            // revocation can acknowledge cleanup and release the inhibitor.
            response.wipePayload();
            (void)ensureLifecycleProtection();
            response = processor.handle(request); // now a locked-vault response
        }

        // Le processeur ne dépend pas des widgets. L'activation reste donc
        // ici et est réalisée avant que le bridge prenne possession du buffer.
        if (response.requestVaultActivation)
        {
            activateFromNativeRequest();
            // MainWindow owns the activation workflow. Do not ask the bridge
            // to activate the window a second time after returning.
            response.requestVaultActivation = false;
        }

        return response;
    }
    bool MainWindow::eventFilter(QObject *watched, QEvent *event)
    {
#ifdef Q_OS_LINUX
        // A pending close must not extend the lifetime of retained secrets.
        if (exportCloseRequested_)
            return QMainWindow::eventFilter(watched, event);
#endif
        if (inactivityTimer_.isActive())
        {
            switch (event->type())
            {
            case QEvent::MouseMove:
            case QEvent::MouseButtonPress:
            case QEvent::KeyPress:
            case QEvent::Wheel:
            case QEvent::TouchBegin:
            case QEvent::TabletPress:
                inactivityTimer_.start();
                break;
            default:
                break;
            }
        }
        return QMainWindow::eventFilter(watched, event);
    }
    bool MainWindow::refreshCredentials()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        const auto protectionCleanup = qScopeGuard([this]() { (void)ensureLifecycleProtection(); });
        const auto lease = acquireLease();
        if (!lease.unlocked) return false;
        const auto refresh = ++credentialRefreshGeneration_;
        const auto current = [&]() noexcept { return isLeaseCurrent(lease) && credentialRefreshGeneration_ == refresh; };
        namespace limits = models::credential_limits;
        constexpr std::size_t capacity = CredentialPageSize * 4 * (limits::Title + limits::Url + limits::Username);
        core::SecureBuffer page(0);
        std::vector<models::CredentialSummaryView> loaded;
        QString query;
        QObject pageLifetime;
        auto clearPage = [&]() noexcept {
            loaded.clear(); page = core::SecureBuffer(0); detail::wipeOwnedText(query);
        };
        const auto cleanup = qScopeGuard(clearPage);
        // Preserve the previous case-insensitive search over the three fields
        // separated by spaces, including matches that span a field boundary.
        // Decode each field once, guard it before the next allocation, and
        // reserve the complete destination before copying sensitive characters.
        const auto formatSummary = [&](const models::CredentialSummaryView& summary,
                                      QString& text, bool forDisplay) -> qsizetype {
            QString title, url, username;
            const auto wipe = qScopeGuard([&]() noexcept {
                detail::wipeOwnedText(title);
                detail::wipeOwnedText(url);
                detail::wipeOwnedText(username);
            });
            title = fromUtf8(summary.title);
            url = fromUtf8(summary.url);
            username = fromUtf8(summary.username);
            if (forDisplay && title.isEmpty()) title = tr("(Sans titre)");
            const QString label = forDisplay && !username.isEmpty()
                ? tr("Utilisateur : ") : QString{};
            const bool includeUrl = !forDisplay || !url.isEmpty();
            const bool includeUsername = !forDisplay || !username.isEmpty();
            text.resize(title.size() + url.size() + username.size() + label.size()
                        + qsizetype(includeUrl) + qsizetype(includeUsername));
            auto* destination = text.data();
            const auto append = [&](const QString& field) {
                if (!field.isEmpty()) {
                    std::copy_n(field.constData(), field.size(), destination);
                    destination += field.size();
                }
            };
            const QChar separator = forDisplay ? QLatin1Char('\n') : QLatin1Char(' ');
            append(title);
            if (includeUrl) { *destination++ = separator; append(url); }
            if (includeUsername) { *destination++ = separator; append(label); append(username); }
            return title.size();
        };
        std::size_t matched = 0, used = 0;
        std::string error;
        services::CredentialFailure failure{};
        bool success = false;
        const char* loadDiagnostic = nullptr;
        try {
            connect(this, &MainWindow::vaultSessionInvalidated, &pageLifetime, clearPage);
            query = ui_->credentialSearchEdit->text();
            page = core::SecureBuffer(capacity);
            loaded.reserve(CredentialPageSize);
            success = businessVisit([&](const models::CredentialSummaryView& summary) {
                    if (!current()) return false;
                    if (!query.isEmpty()) {
                        QString text;
                        const auto wipe = qScopeGuard([&]() noexcept { detail::wipeOwnedText(text); });
                        formatSummary(summary, text, false);
                        if (!text.contains(query, Qt::CaseInsensitive)) return true;
                    }
                    const auto index = matched++;
                    if (index / CredentialPageSize != credentialPage_) return true;
                    auto append = [&](std::string_view value) -> std::string_view {
                        if (value.empty()) return {};
                        if (value.size() > capacity-used) throw std::length_error("Summary page capacity");
                        auto* destination = reinterpret_cast<char*>(page.data()+used);
                        std::memcpy(destination, value.data(), value.size());
                        used += value.size();
                        return {destination, value.size()};
                    };
                    loaded.push_back({summary.id, summary.version, append(summary.title),
                                      append(summary.url), append(summary.username)});
                    return true;
                }, error, &failure);
        } catch (const core::MemoryProtectionError&) {
            loadDiagnostic = "Le système refuse de verrouiller la mémoire sensible.";
        } catch (...) {
            loadDiagnostic = "Impossible de charger la page d'identifiants.";
        }
        const bool revokedHere = failure != services::CredentialFailure::None
            && lease.generation == sessionGeneration_ && !vaultLockInProgress_ && !businessSessionUnlocked();
        if (!current() && !revokedHere) return false;
        if (!success) {
            clearPage();
            if (failure != services::CredentialFailure::None) { reportCredentialFailure(failure); return false; }
            clearCredentials();
            if (current()) ui_->credentialsList->clear();
            if (current()) showError(loadDiagnostic ? QString::fromUtf8(loadDiagnostic)
                                                    : QString::fromStdString(error));
            return false;
        }
        const auto lastPage = matched ? (matched-1)/CredentialPageSize : 0;
        if (credentialPage_ > lastPage) {
            credentialPage_ = lastPage;
            clearPage();
            return refreshCredentials();
        }
        try {
            ui_->credentialsList->clear();
            if (!current()) return false;
            for (const auto& summary : loaded) {
                // End the lifetime of our temporary display string before
                // inserting the item (which can emit reentrant Qt signals).
                auto item = [&] {
                    QString display;
                    const auto wipe = qScopeGuard([&]() noexcept { detail::wipeOwnedText(display); });
                    const auto titleSize = formatSummary(summary, display, true);
                    auto result = std::make_unique<QListWidgetItem>(display);
                    result->setData(Qt::UserRole, QByteArray(reinterpret_cast<const char*>(summary.id.data()),
                                                          static_cast<qsizetype>(summary.id.size())));
                    result->setData(Qt::UserRole + 1, QVariant::fromValue(titleSize));
#ifdef PASSWALL_GUI_TESTING
                    passwall::tests::beforeSummaryItemPublicationForTest();
#endif
                    return result;
                }();
                ui_->credentialsList->addItem(item.release());
                if (!current()) return false;
            }
            clearPage();
            ui_->credentialPageLabel->setText(tr("Page %1 / %2").arg(qulonglong(credentialPage_+1)).arg(qulonglong(lastPage+1)));
            ui_->previousCredentialPage->setEnabled(credentialPage_ > 0);
            ui_->nextCredentialPage->setEnabled(credentialPage_ < lastPage);
        } catch (...) {
            // Never retain an incomplete page or announce it as successful.
            // A reentrant lock/refresh may already have replaced this page.
            clearPage();
            if (current()) {
                clearCredentials();
                if (current()) ui_->credentialsList->clear();
                if (current()) showError(tr("Impossible de charger la page d'identifiants."));
            }
            return false;
        }
        return current();
    }
    void MainWindow::filterCredentials(const QString&)
    {
        if (!acquireLease().unlocked) return;
        credentialPage_ = 0;
        (void)refreshCredentials();
    }
    void MainWindow::addCredential()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        if (services::isManagedBackupZone(vaultPath_)) return;
#ifdef Q_OS_LINUX
        const QPointer<MainWindow> autoRetryOwner(this);
        const auto refreshExportAction = qScopeGuard([autoRetryOwner] {
            if (autoRetryOwner) QTimer::singleShot(0, autoRetryOwner, [autoRetryOwner] {
                if (autoRetryOwner) autoRetryOwner->updateExportAction();
            });
        });
#endif
        const auto protectionCleanup = qScopeGuard([this]() {
            (void)ensureLifecycleProtection();
        });
        if (!ensureLifecycleProtection())
            return;
        storage::VaultOperationGuard editing;
        std::string accessError;
        if (!editing.tryAccess(vaultPath_.toStdString(), accessError)) {
            showError(QString::fromStdString(accessError));
            return;
        }
        models::Credential credential;
        CredentialWiper credentialWiper(credential);
        CredentialEditorContext editorContext(credential, acquireLease());
        connect(this, &MainWindow::vaultSessionInvalidated,
                &editorContext, &CredentialEditorContext::invalidate);
        connect(this, &MainWindow::vaultEditorsMustClose,
                &editorContext, &CredentialEditorContext::rejectDialog);
        if (!editorContext.canCommit(acquireLease()) ||
            !editCredentialDialog(this, credential, editorContext) ||
            !editorContext.canCommit(acquireLease()))
        {
            return;
        }
        std::string error;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        const services::VaultFileIdentity* expectedIdentity = nullptr;
#ifdef Q_OS_LINUX
        const auto triggerMode = automaticBackup_ ? automaticBackup_->triggerMode()
            : services::BackupTriggerMode::Generational;
        const auto authenticatedIdentity = authenticatedBackupVault_;
        if (triggerMode == services::BackupTriggerMode::Generational) {
            if (!authenticatedIdentity) {
                showError(tr("Identité physique de la session authentifiée indisponible. Verrouille puis déverrouille le coffre."));
                return;
            }
            expectedIdentity = authenticatedIdentity.get();
        }
#else
        constexpr auto triggerMode = services::BackupTriggerMode::Generational;
#endif
#endif
        services::CredentialFailure failure{};
        bool success = false;
        bool interrupted = false;
        try {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
            success = services::CredentialService::add(
                vaultPath_.toStdString(), dataKey_, credential, error, triggerMode, expectedIdentity, &failure);
#else
            success = sessionV2_->add(credential, error, &failure);
#endif
        } catch (...) {
            interrupted = true;
        }
        wipeCredential(credential);
        if (failure != services::CredentialFailure::None) {
            reportCredentialFailure(failure);
            return;
        }
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (success) {
            const auto committedLease = acquireLease();
            notifyV2Commit(services::CredentialMutation::Added);
            if (!isLeaseCurrent(committedLease)) return;
        }
#endif
        if (!ensureLifecycleProtection())
            return;
        if (!success)
        {
            showError(interrupted ? tr("L'enregistrement n'a pas pu être terminé.") : QString::fromStdString(error));
            return;
        }
        refreshCredentials();
    }
    void MainWindow::editCredential()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
#ifdef Q_OS_LINUX
        const QPointer<MainWindow> autoRetryOwner(this);
        const auto refreshExportAction = qScopeGuard([autoRetryOwner] {
            if (autoRetryOwner) QTimer::singleShot(0, autoRetryOwner, [autoRetryOwner] {
                if (autoRetryOwner) autoRetryOwner->updateExportAction();
            });
        });
#endif
        const auto protectionCleanup = qScopeGuard([this]() {
            (void)ensureLifecycleProtection();
        });
        if (!ensureLifecycleProtection())
            return;
        storage::VaultOperationGuard editing;
        std::string accessError;
        if (!editing.tryAccess(vaultPath_.toStdString(), accessError)) {
            showError(QString::fromStdString(accessError));
            return;
        }
        auto *item = ui_->credentialsList->currentItem();
        if (item == nullptr)
        {
            showError(tr("Sélectionne d'abord un identifiant."));
            return;
        }
        const QByteArray selectedId =
            item->data(Qt::UserRole).toByteArray();
        models::EntryId entryId{};
        if (selectedId.size() != static_cast<qsizetype>(entryId.size())) {
            showError(tr("L'identifiant sélectionné est introuvable."));
            return;
        }
        std::memcpy(entryId.data(), selectedId.constData(), entryId.size());
        models::Credential updated;
        CredentialWiper updatedWiper(updated);
        CredentialEditorContext editorContext(updated, acquireLease());
        connect(this, &MainWindow::vaultSessionInvalidated,
                &editorContext, &CredentialEditorContext::invalidate);
        connect(this, &MainWindow::vaultEditorsMustClose,
                &editorContext, &CredentialEditorContext::rejectDialog);
        if (!editorContext.canCommit(acquireLease()))
            return;
        std::string error;
        services::CredentialFailure readFailure{};
        bool readSuccess = false;
        bool readInterrupted = false;
        try {
            readSuccess = businessGet(entryId, updated, error, &readFailure);
        } catch (...) {
            readInterrupted = true;
        }
        if (!readSuccess)
        {
            wipeCredential(updated);
            if (readFailure != services::CredentialFailure::None)
                reportCredentialFailure(readFailure);
            else
                showError(readInterrupted ? tr("La lecture n'a pas pu être terminée.") : QString::fromStdString(error));
            return;
        }
        if (!editorContext.canCommit(acquireLease()) ||
            !editCredentialDialog(this, updated, editorContext,
                services::isManagedBackupZone(vaultPath_)))
        {
            return;
        }
        if (!editorContext.canCommit(acquireLease()))
        {
            return;
        }
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        const services::VaultFileIdentity* expectedIdentity = nullptr;
#ifdef Q_OS_LINUX
        const auto triggerMode = automaticBackup_ ? automaticBackup_->triggerMode()
            : services::BackupTriggerMode::Generational;
        const auto authenticatedIdentity = authenticatedBackupVault_;
        if (triggerMode == services::BackupTriggerMode::Generational) {
            if (!authenticatedIdentity) {
                showError(tr("Identité physique de la session authentifiée indisponible. Verrouille puis déverrouille le coffre."));
                return;
            }
            expectedIdentity = authenticatedIdentity.get();
        }
#else
        constexpr auto triggerMode = services::BackupTriggerMode::Generational;
#endif
#endif
        services::CredentialFailure failure{};
        bool success = false;
        bool interrupted = false;
        try {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
            success = services::CredentialService::update(
                vaultPath_.toStdString(), dataKey_, updated, error, triggerMode, expectedIdentity, &failure);
#else
            success = sessionV2_->update(updated, error, &failure);
#endif
        } catch (...) {
            interrupted = true;
        }
        wipeCredential(updated);
        if (failure != services::CredentialFailure::None) {
            reportCredentialFailure(failure);
            return;
        }
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (success) {
            const auto committedLease = acquireLease();
            notifyV2Commit(services::CredentialMutation::Updated);
            if (!isLeaseCurrent(committedLease)) return;
        }
#endif
        if (!ensureLifecycleProtection())
            return;
        if (!success)
        {
            showError(interrupted ? tr("L'enregistrement n'a pas pu être terminé.") : QString::fromStdString(error));
            return;
        }
        refreshCredentials();
    }
    void MainWindow::deleteCredential()
    {
        const auto settled = qScopeGuard([this] { finishBusinessOperation(); });
        const auto protectionCleanup = qScopeGuard([this] { (void)ensureLifecycleProtection(); });
        if (services::isManagedBackupZone(vaultPath_)) return;
        if (!ensureLifecycleProtection())
            return;
        const auto lease = acquireLease();
        if (!lease.unlocked) return;
        auto *item = ui_->credentialsList->currentItem();
        if (item == nullptr)
        {
            showError(tr("Sélectionne d'abord un identifiant."));
            return;
        }
        const QByteArray selectedId =
            item->data(Qt::UserRole).toByteArray();
        models::EntryId entryId{};
        if (selectedId.size() != static_cast<qsizetype>(entryId.size())) {
            showError(tr("L'identifiant sélectionné est introuvable."));
            return;
        }
        std::memcpy(entryId.data(), selectedId.constData(), entryId.size());
        QString title = item->text().left(item->data(Qt::UserRole + 1).toLongLong());
        const auto answer = QMessageBox::question(
            this,
            tr("Supprimer l'identifiant"),
            tr("Supprimer définitivement « %1 » ?").arg(title),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        wipeQString(title);
        if (!ensureLifecycleProtection())
            return;
        if (answer != QMessageBox::Yes)
        {
            return;
        }
        if (!isLeaseCurrent(lease))
        {
            showError(tr("Le coffre a été verrouillé."));
            return;
        }
        std::string error;
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        const services::VaultFileIdentity* expectedIdentity = nullptr;
#ifdef Q_OS_LINUX
        const auto triggerMode = automaticBackup_ ? automaticBackup_->triggerMode()
            : services::BackupTriggerMode::Generational;
        const auto authenticatedIdentity = authenticatedBackupVault_;
        if (triggerMode == services::BackupTriggerMode::Generational) {
            if (!authenticatedIdentity) {
                showError(tr("Identité physique de la session authentifiée indisponible. Verrouille puis déverrouille le coffre."));
                return;
            }
            expectedIdentity = authenticatedIdentity.get();
        }
#else
        constexpr auto triggerMode = services::BackupTriggerMode::Generational;
#endif
#endif
        services::CredentialFailure failure{};
        bool success = false;
        bool interrupted = false;
        try {
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
            success = services::CredentialService::remove(
                vaultPath_.toStdString(), dataKey_, entryId, error, triggerMode, expectedIdentity, &failure);
#else
            success = sessionV2_->remove(entryId, error, &failure);
#endif
        } catch (...) {
            interrupted = true;
        }
        if (failure != services::CredentialFailure::None) {
            reportCredentialFailure(failure);
            return;
        }
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (success) {
            const auto committedLease = acquireLease();
            notifyV2Commit(services::CredentialMutation::Removed);
            if (!isLeaseCurrent(committedLease)) return;
        }
#endif
        if (!success)
        {
            showError(interrupted ? tr("L'enregistrement n'a pas pu être terminé.") : QString::fromStdString(error));
            return;
        }
        refreshCredentials();
    }
    void MainWindow::lockVault(LockReason reason)
    {
        // Close the authorization gate and revoke queued Native bytes before
        // any controller, clipboard operation or signal can reenter Qt.
        const bool alreadyLocking = vaultLockInProgress_;
        const QScopedValueRollback<bool> locking(vaultLockInProgress_, true);
        if (!alreadyLocking)
        {
            inactivityTimer_.stop();
            if (!vaultPath_.isEmpty() || businessSessionUnlocked())
            {
                static_cast<void>(advanceSessionGeneration());
                native::NativeBridgeServer::invalidateCurrentSession(sessionGeneration_);
            }
        }
#ifndef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (!alreadyLocking) {
#ifdef Q_OS_LINUX
            // Capture only the trusted public reference before erasing the
            // key. The coordinator erases it before any notification.
            if (automaticBackup_ && !vaultPath_.isEmpty()) {
                try {
                    automaticBackup_->lockBoundV2Session(vaultPath_, reason == LockReason::VaultFailure);
                } catch (...) {
                    clearBusinessSession();
                    try { automaticBackup_->suspendForVaultFailure(vaultPath_); } catch (...) {}
                }
            }
#endif
            clearBusinessSession();
        }
#endif
        // Revoke only our local clipboard payload, not a foreign publication.
        clearPassWallClipboardIfUnchanged();
        // Even a repeated/reentrant security lock revokes a pending operation.
        // The deliberate preparation lock is the only exception, never a
        // change in Control1.Lock() or system/manual/idle locking semantics.
        if (reason != LockReason::ReplacementPreparation)
            revokeReplacement();
        if (alreadyLocking)
        {
#ifdef Q_OS_LINUX
            if (restoreController_) restoreController_->onLock(reason != LockReason::ReplacementPreparation);
#endif
            return;
        }
#ifdef Q_OS_LINUX
        const QString lockedSource = vaultPath_; // Non-secret, before session cleanup.
        if (generationalBackupStatusController_)
            generationalBackupStatusController_->invalidateAuthenticatedSession();
        authenticatedBackupVault_.reset();
#endif
#ifdef Q_OS_LINUX
        if (restoreController_) restoreController_->onLock(reason != LockReason::ReplacementPreparation);
#ifdef PASSWALL_R5_LEGACY_GUI_FIXTURE
        if (automaticBackup_) {
            if (reason == LockReason::VaultFailure)
                automaticBackup_->suspendForVaultFailure(lockedSource);
            else if (reason != LockReason::ReplacementPreparation && !lockedSource.isEmpty()
                && !externalLockClosing_)
                automaticBackup_->requestPendingMutationsForLock(lockedSource);
            else
                automaticBackup_->stopModificationGrouping();
        }
#endif
#endif
        vaultPath_.clear();
        clearBusinessSession();
        emit vaultSessionInvalidated();
        emit vaultEditorsMustClose();
        // Conserver aussi l'annulation des confirmations et réglages modaux.
        // Les QPointer protègent le parcours si un rejet détruit un autre UI.
        std::vector<QPointer<QDialog>> dialogs;
        for (QDialog *dialog : findChildren<QDialog *>())
            dialogs.emplace_back(dialog);
        for (const auto &dialog : dialogs)
        {
#ifdef Q_OS_LINUX
            // This non-secret notice records the user's explicit close/stay
            // choice. A security lock must not silently choose Stay for them.
            if (dialog.data() == generationalCloseFailureNotice_.data())
                continue;
#endif
            if (!dialog.isNull() && dialog->isVisible())
                dialog->reject();
        }
        clearCredentials();
        clearPasswordFields();
        if (ui_ != nullptr)
        {
            ui_->credentialsList->clear();
            {
                QString searchText;
                const auto wipe = qScopeGuard([&]() noexcept { detail::wipeOwnedText(searchText); });
                searchText = ui_->credentialSearchEdit->text();
                // setText also clears QLineEdit's undo/redo history.
                ui_->credentialSearchEdit->setText(QString{});
            }
            ui_->stackedWidget->setCurrentWidget(ui_->pageWelcome);
        }
        if (lifecycleLockPending_ && !businessOperationInProgress()
#ifdef Q_OS_LINUX
            && !restoreSecretsPending_
#endif
        )
        {
            lifecycleLockPending_ = false;
            emit lifecycleSecretsCleared();
        }
#ifdef Q_OS_LINUX
        updateExportAction();
#endif
        // Posting is safe while the guard is still set: even a nested loop in
        // a callback cannot acknowledge until the outer operation has returned.
        scheduleExternalLockCompletion();
#ifdef Q_OS_LINUX
        if (reason != LockReason::ReplacementPreparation && !lockedSource.isEmpty()
            && !externalLockClosing_ && !exportCloseRequested_)
            QTimer::singleShot(0, this, [this] {
                // Refresh admission after the cleanup guard has been released.
                // Pending committed generations were already captured above.
                updateExportAction();
            });
#endif
    }
    void MainWindow::clearCredentials()
    {
        credentialPage_ = 0;
        if (!ui_) return;
        ui_->credentialPageLabel->clear();
        ui_->previousCredentialPage->setEnabled(false);
        ui_->nextCredentialPage->setEnabled(false);
    }
    void MainWindow::clearPasswordFields()
    {
        ui_->createPasswordEdit->setText(QString{});
        ui_->confirmPasswordEdit->setText(QString{});
        ui_->unlockPasswordEdit->setText(QString{});
    }
    void MainWindow::reportCredentialFailure(services::CredentialFailure failure, bool native)
    {
        if (failure == services::CredentialFailure::None) return;
        // No diagnostic argument is accepted: callers cannot accidentally
        // allocate a converted diagnostic before revocation and GUI cleanup.
        // Revoke the key before emitting any notification or entering a nested UI loop.
        clearBusinessSession();
        lockVault(LockReason::VaultFailure);
        const QString message = failure == services::CredentialFailure::MemoryProtectionLost
            ? tr("La protection de la clé en mémoire a échoué. Le coffre a été verrouillé. Vérifie les protections du système avant de le déverrouiller à nouveau.")
            : failure == services::CredentialFailure::WriteUncertain
            ? tr("L'enregistrement n'a pas pu être confirmé. Le coffre a été verrouillé. Vérifie le support, déverrouille le coffre et vérifie l'entrée avant de recommencer.")
                + tr(" Si nécessaire, relance une sauvegarde manuelle.")
            : tr("Le coffre n'a pas passé un contrôle de sécurité. Il a été verrouillé. Vérifie le support.")
                + tr(" Si le problème persiste, restaure une sauvegarde.");
        // Do not open a modal dialog inside the native messaging callback.
        if (native) statusBar()->showMessage(message);
        else showError(message);
    }
    void MainWindow::showError(const QString &message)
    {
        QMessageBox::warning(this, tr("PassWall"), message);
    }
} // namespace passwall::gui
