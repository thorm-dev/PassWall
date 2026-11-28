#pragma once

// R04-A06: suppress native PRIMARY publication in sensitive editors.
// Qt 6.8.2 audited paths: QLineEdit::mouseReleaseEvent,
// QWidgetLineControl::processKeyEvent, QWidgetTextControl selection events,
// QTextEdit page navigation. Do not forward selection-producing events.
#include "gui/sensitive_text.hpp"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QCursor>
#include <QElapsedTimer>
#include <QFocusEvent>
#include <QKeyEvent>
#include <QKeySequence>
#include <QMenu>
#include <QMimeData>
#include <QMouseEvent>
#include <QPointer>
#include <QScrollBar>
#include <QTextCursor>
#include <QTextEdit>
#include <QTimer>
#include <memory>

namespace passwall::gui::detail {
inline bool primaryPasteKey(const QKeyEvent* e)
{
    return e->key() == Qt::Key_Insert &&
        e->modifiers() == (Qt::ControlModifier | Qt::ShiftModifier);
}
inline bool printable(const QKeyEvent* e)
{
    const auto t = e->text();
    return !t.isEmpty() && (t.front().isPrint() || t.front().isHighSurrogate());
}

class PrimarySafeLineEdit final : public QLineEdit {
public:
    explicit PrimarySafeLineEdit(QWidget* parent = nullptr) : QLineEdit(parent)
    {
        setDragEnabled(false);
        setAcceptDrops(false);
        setCompleter(nullptr);
    }
protected:
    bool event(QEvent* e) override
    {
        if (e->type() == QEvent::Hide || e->type() == QEvent::EnabledChange || e->type() == QEvent::FocusOut)
            ++pasteRevision_;
        return QLineEdit::event(e);
    }
    void mouseReleaseEvent(QMouseEvent* e) override
    {
        // Exact audited Qt 6.8.2: native left release calls copy(Selection).
        // Keep native press/move/double-click, but never delegate left release.
        if (e->button() == Qt::LeftButton) { e->accept(); return; }
        if (e->button() == Qt::MiddleButton) {
            if (!isReadOnly()) {
                QPointer<PrimarySafeLineEdit> self(this);
                deselect();
                if (self && self->isEnabled() && self->isVisible()) self->pastePrimary();
            }
            e->accept(); return;
        }
        QLineEdit::mouseReleaseEvent(e);
    }
    void contextMenuEvent(QContextMenuEvent* e) override try
    {
        // Entry/search menus are intercepted by SensitiveCopyActions. For the
        // master fields offer editing commands but never a native copy/cut.
        auto ownedMenu = std::make_unique<QMenu>(this);
        auto* menu = ownedMenu.get();
        connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
        auto* undoAction = menu->addAction(tr("Annuler"), this, [this] { if (isEnabled() && !isReadOnly()) undo(); });
        undoAction->setEnabled(!isReadOnly() && isUndoAvailable());
        auto* redoAction = menu->addAction(tr("Rétablir"), this, [this] { if (isEnabled() && !isReadOnly()) redo(); });
        redoAction->setEnabled(!isReadOnly() && isRedoAvailable());
        auto* pasteAction = menu->addAction(tr("Coller"), this, [this] { if (isEnabled() && !isReadOnly()) paste(); });
        pasteAction->setEnabled(!isReadOnly());
        auto* erase = menu->addAction(tr("Supprimer"), this, [this] { if (isEnabled() && !isReadOnly() && hasSelectedText()) del(); });
        erase->setEnabled(!isReadOnly() && hasSelectedText());
        menu->addAction(tr("Tout sélectionner"), this, [this] { if (isEnabled()) selectAll(); });
        (void)ownedMenu.release();
        menu->popup(e->globalPos());
        e->accept();
    } catch (...) { e->accept(); } // never fall back to an unprotected native menu
    void keyPressEvent(QKeyEvent* e) override
    {
        // No general fallback to the native keyboard handler: its common
        // epilogue may publish a selection after ANY recognized command.
        using K = QKeySequence;
        const auto m = [&](K::StandardKey k) { return e->matches(k); };
        const bool rtl = layoutDirection() == Qt::RightToLeft;
        if (m(K::Copy) || m(K::Cut)) { /* explicit copy belongs to R04-3 */ }
        else if (primaryPasteKey(e)) {
            if (!isReadOnly()) pastePrimary();
        } else if (m(K::Paste)) { if (!isReadOnly()) paste(); }
        else if (m(K::SelectAll)) selectAll();
        else if (m(K::Undo)) { if (!isReadOnly()) undo(); }
        else if (m(K::Redo)) { if (!isReadOnly()) redo(); }
        else if (m(K::SelectStartOfLine) || m(K::SelectStartOfBlock)) home(true);
        else if (m(K::SelectEndOfLine) || m(K::SelectEndOfBlock)) end(true);
        else if (m(K::MoveToStartOfLine) || m(K::MoveToStartOfBlock)) home(false);
        else if (m(K::MoveToEndOfLine) || m(K::MoveToEndOfBlock)) end(false);
        else if (m(K::SelectNextChar)) cursorForward(true, rtl ? -1 : 1);
        else if (m(K::SelectPreviousChar)) cursorForward(true, rtl ? 1 : -1);
        else if (m(K::MoveToNextChar)) cursorForward(false, rtl ? -1 : 1);
        else if (m(K::MoveToPreviousChar)) cursorForward(false, rtl ? 1 : -1);
        else if (m(K::SelectNextWord) || m(K::MoveToNextWord)) {
            const bool mark = m(K::SelectNextWord);
            if (echoMode() != Normal) { if (rtl) home(mark); else end(mark); }
            else if (rtl) cursorWordBackward(mark); else cursorWordForward(mark);
        } else if (m(K::SelectPreviousWord) || m(K::MoveToPreviousWord)) {
            const bool mark = m(K::SelectPreviousWord);
            if (echoMode() != Normal) { if (rtl) end(mark); else home(mark); }
            else if (rtl) cursorWordForward(mark); else cursorWordBackward(mark);
        } else if (m(K::DeleteEndOfWord)) {
            if (!isReadOnly()) { if (!hasSelectedText()) cursorWordForward(true); if (hasSelectedText()) del(); }
        } else if (m(K::DeleteStartOfWord)) {
            if (!isReadOnly()) { if (!hasSelectedText()) cursorWordBackward(true); if (hasSelectedText()) del(); }
        } else if (m(K::DeleteCompleteLine)) {
            // Qt's native DeleteCompleteLine copies before deleting.
            if (!isReadOnly()) { selectAll(); del(); }
        } else if (m(K::DeleteEndOfLine)) {
            if (!isReadOnly()) { if (!hasSelectedText()) end(true); if (hasSelectedText()) del(); }
        } else if (m(K::Delete) || e->key() == Qt::Key_Delete) {
            if (!isReadOnly()) del();
        } else if (e->key() == Qt::Key_Backspace) {
            if (!isReadOnly()) {
                if (e->modifiers().testFlag(Qt::ControlModifier)) {
                    if (!hasSelectedText()) cursorWordBackward(true);
                    if (hasSelectedText()) del();
                } else backspace();
            }
        } else if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
            // Audited early return before native PRIMARY publication.
            QLineEdit::keyPressEvent(e); return;
        } else if (e->key() == Qt::Key_Direction_L || e->key() == Qt::Key_Direction_R) {
            setLayoutDirection(e->key() == Qt::Key_Direction_L ? Qt::LeftToRight : Qt::RightToLeft);
        } else if (printable(e)) { if (!isReadOnly()) insert(e->text()); }
        else { e->ignore(); return; } // let the parent handle Escape etc., never the native editor
        e->accept();
    }
private:
    void pastePrimary() try
    {
        auto* clipboard = QApplication::clipboard();
        if (!clipboard->supportsSelection()) return;
        QPointer<PrimarySafeLineEdit> self(this);
        const auto revision = pasteRevision_;
        QString value;
        const auto cleanup = qScopeGuard([&]() noexcept { wipeOwnedText(value); });
        value = clipboard->text(QClipboard::Selection);
        // Reading an external offer can run a nested event loop.
        if (self && self->pasteRevision_ == revision && self->isEnabled() && self->isVisible() && !self->isReadOnly()) self->insert(value);
    } catch (...) { /* no native fallback */ }
    quint64 pasteRevision_ = 0;
};

class PrimarySafeTextEdit final : public QTextEdit {
public:
    explicit PrimarySafeTextEdit(QWidget* parent = nullptr) : QTextEdit(parent)
    {
        setAcceptRichText(false);
        setAcceptDrops(false);
        viewport()->setAcceptDrops(false);
        scrollTimer_.setInterval(50);
        connect(&scrollTimer_, &QTimer::timeout, this, [this] {
            if (!dragging_ || !isEnabled() || !isVisible() ||
                !(QApplication::mouseButtons() & Qt::LeftButton)) { stopDrag(); return; }
            const QPoint p = viewport()->mapFromGlobal(QCursor::pos());
            if (viewport()->rect().contains(p)) { scrollTimer_.stop(); return; }
            extendSelection(p);
        });
    }
protected:
    bool event(QEvent* e) override
    {
        if (e->type() == QEvent::Hide || e->type() == QEvent::EnabledChange || e->type() == QEvent::FocusOut) {
            ++pasteRevision_;
            stopDrag();
        }
        return QTextEdit::event(e);
    }
    void contextMenuEvent(QContextMenuEvent* e) override { e->accept(); }
    QMimeData* createMimeDataFromSelection() const override
    {
        // Defense in depth: no native export may contain sensitive text.
        // A missed native PRIMARY path could still replace a foreign offer
        // with an empty one; the independent XCB regression detects that.
        return new QMimeData;
    }
    void mousePressEvent(QMouseEvent* e) override
    {
        if (e->button() == Qt::LeftButton) {
            const QPoint p = e->position().toPoint();
            auto c = textCursor();
            const auto target = cursorForPosition(p);
            selectionUnit_ = QTextCursor::NoMove;
            if (doubleClick_.isValid() && doubleClick_.elapsed() < QApplication::doubleClickInterval() &&
                (p - doubleClickPosition_).manhattanLength() < QApplication::startDragDistance()) {
                c = target;
                c.select(QTextCursor::BlockUnderCursor);
                selectionUnit_ = QTextCursor::StartOfBlock;
                doubleClick_.invalidate();
            } else {
                c.setPosition(target.position(), e->modifiers().testFlag(Qt::ShiftModifier)
                    ? QTextCursor::KeepAnchor : QTextCursor::MoveAnchor);
            }
            dragging_ = true;
            initialSelection_ = c;
            setTextCursor(c);
        }
        e->accept();
    }
    void mouseMoveEvent(QMouseEvent* e) override
    {
        if (dragging_ && e->buttons().testFlag(Qt::LeftButton)) {
            const QPoint p = e->position().toPoint();
            if (!viewport()->rect().contains(p)) scrollTimer_.start();
            else scrollTimer_.stop();
            extendSelection(p);
        }
        e->accept();
    }
    void mouseReleaseEvent(QMouseEvent* e) override
    {
        stopDrag();
        if (e->button() == Qt::MiddleButton && !isReadOnly()) {
            QPointer<PrimarySafeTextEdit> self(this);
            setTextCursor(cursorForPosition(e->position().toPoint()));
            if (self && self->isEnabled() && self->isVisible()) self->pastePrimary();
        }
        e->accept();
    }
    void mouseDoubleClickEvent(QMouseEvent* e) override
    {
        if (e->button() == Qt::LeftButton) {
            auto c = cursorForPosition(e->position().toPoint());
            c.select(QTextCursor::WordUnderCursor);
            dragging_ = true;
            selectionUnit_ = QTextCursor::StartOfWord;
            initialSelection_ = c;
            doubleClickPosition_ = e->position().toPoint();
            doubleClick_.start();
            setTextCursor(c);
        }
        e->accept();
    }
    void keyPressEvent(QKeyEvent* e) override
    {
        using K = QKeySequence;
        using C = QTextCursor;
        const auto m = [&](K::StandardKey k) { return e->matches(k); };
        const auto move = [&](K::StandardKey plain, K::StandardKey marked, C::MoveOperation op) {
            if (m(marked)) { moveCursor(op, C::KeepAnchor); return true; }
            if (m(plain)) { moveCursor(op, C::MoveAnchor); return true; }
            return false;
        };
        if (m(K::Copy) || m(K::Cut)) { /* explicit copy belongs to R04-3 */ }
        else if (primaryPasteKey(e)) {
            if (!isReadOnly()) pastePrimary();
        } else if (m(K::Paste)) { if (!isReadOnly()) paste(); }
        else if (m(K::SelectAll)) selectAll();
        else if (m(K::Undo)) { if (!isReadOnly()) undo(); }
        else if (m(K::Redo)) { if (!isReadOnly()) redo(); }
        else if (move(K::MoveToNextChar, K::SelectNextChar, C::Right) ||
                 move(K::MoveToPreviousChar, K::SelectPreviousChar, C::Left) ||
                 move(K::MoveToNextWord, K::SelectNextWord, C::NextWord) ||
                 move(K::MoveToPreviousWord, K::SelectPreviousWord, C::PreviousWord) ||
                 move(K::MoveToNextLine, K::SelectNextLine, C::Down) ||
                 move(K::MoveToPreviousLine, K::SelectPreviousLine, C::Up) ||
                 move(K::MoveToStartOfLine, K::SelectStartOfLine, C::StartOfLine) ||
                 move(K::MoveToEndOfLine, K::SelectEndOfLine, C::EndOfLine) ||
                 move(K::MoveToStartOfBlock, K::SelectStartOfBlock, C::StartOfBlock) ||
                 move(K::MoveToEndOfBlock, K::SelectEndOfBlock, C::EndOfBlock) ||
                 move(K::MoveToStartOfDocument, K::SelectStartOfDocument, C::Start) ||
                 move(K::MoveToEndOfDocument, K::SelectEndOfDocument, C::End)) {}
        else if (m(K::MoveToNextPage) || m(K::MoveToPreviousPage) ||
                 m(K::SelectNextPage) || m(K::SelectPreviousPage)) {
            const bool down = m(K::MoveToNextPage) || m(K::SelectNextPage);
            const bool mark = m(K::SelectNextPage) || m(K::SelectPreviousPage);
            auto c = textCursor();
            const QPoint pos = cursorRect().center();
            auto* bar = verticalScrollBar();
            QPointer<PrimarySafeTextEdit> self(this);
            const auto revision = pasteRevision_;
            bar->setValue(bar->value() + (down ? 1 : -1) * bar->pageStep());
            if (!self || !self->isEnabled() || self->pasteRevision_ != revision) { e->accept(); return; }
            c.setPosition(cursorForPosition(pos).position(), mark ? C::KeepAnchor : C::MoveAnchor);
            setTextCursor(c);
        } else if (!isReadOnly()) {
            auto c = textCursor();
            if (m(K::DeleteEndOfWord) || m(K::DeleteStartOfWord)) {
                if (!c.hasSelection()) c.movePosition(m(K::DeleteEndOfWord) ? C::NextWord : C::PreviousWord, C::KeepAnchor);
                c.removeSelectedText(); setTextCursor(c);
            } else if (m(K::DeleteEndOfLine)) {
                if (!c.hasSelection()) c.movePosition(C::EndOfBlock, C::KeepAnchor);
                c.removeSelectedText(); setTextCursor(c);
            } else if (m(K::Delete) || e->key() == Qt::Key_Delete) {
                c.deleteChar(); setTextCursor(c);
            } else if (e->key() == Qt::Key_Backspace) {
                c.deletePreviousChar(); setTextCursor(c);
            } else if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
                insertPlainText(QStringLiteral("\n"));
            } else if (e->key() == Qt::Key_Tab && !tabChangesFocus() && e->modifiers() == Qt::NoModifier) {
                insertPlainText(QStringLiteral("\t"));
            } else if (e->key() == Qt::Key_Insert && e->modifiers() == Qt::NoModifier) {
                setOverwriteMode(!overwriteMode());
            } else if (printable(e)) {
                if (overwriteMode() && !c.hasSelection() && !c.atBlockEnd()) c.deleteChar();
                c.insertText(e->text()); setTextCursor(c);
            } else { e->ignore(); return; }
        } else if (e->key() == Qt::Key_Space) {
            verticalScrollBar()->triggerAction(e->modifiers().testFlag(Qt::ShiftModifier)
                ? QAbstractSlider::SliderPageStepSub : QAbstractSlider::SliderPageStepAdd);
        } else { e->ignore(); return; }
        e->accept();
    }
private:
    void stopDrag()
    {
        dragging_ = false;
        scrollTimer_.stop();
        initialSelection_ = QTextCursor{};
    }
    void extendSelection(const QPoint& p)
    {
        auto c = textCursor();
        QPointer<PrimarySafeTextEdit> self(this);
        if (p.y() < 0 || p.y() >= viewport()->height()) {
            auto* bar = verticalScrollBar();
            bar->setValue(bar->value() + (p.y() < 0 ? -1 : 1) * bar->singleStep());
            if (!self || !self->dragging_ || !self->isEnabled()) return;
        }
        if (p.x() < 0 || p.x() >= viewport()->width()) {
            auto* bar = horizontalScrollBar();
            bar->setValue(bar->value() + (p.x() < 0 ? -1 : 1) * bar->singleStep());
            if (!self || !self->dragging_ || !self->isEnabled()) return;
        }
        const QPoint clamped(qBound(0, p.x(), qMax(0, viewport()->width()-1)),
                             qBound(0, p.y(), qMax(0, viewport()->height()-1)));
        auto target = cursorForPosition(clamped);
        if (selectionUnit_ != QTextCursor::NoMove && !initialSelection_.isNull()) {
            const bool before = target.position() < initialSelection_.selectionStart();
            const bool after = target.position() > initialSelection_.selectionEnd();
            if (!before && !after) { setTextCursor(initialSelection_); return; }
            target.select(selectionUnit_ == QTextCursor::StartOfWord ? QTextCursor::WordUnderCursor : QTextCursor::BlockUnderCursor);
            c.setPosition(before ? initialSelection_.selectionEnd() : initialSelection_.selectionStart());
            c.setPosition(before ? target.selectionStart() : target.selectionEnd(), QTextCursor::KeepAnchor);
        } else c.setPosition(target.position(), QTextCursor::KeepAnchor);
        setTextCursor(c);
    }
    void pastePrimary() try
    {
        auto* clipboard = QApplication::clipboard();
        if (!clipboard->supportsSelection()) return;
        QPointer<PrimarySafeTextEdit> self(this);
        const auto revision = pasteRevision_;
        QString value;
        const auto cleanup = qScopeGuard([&]() noexcept { wipeOwnedText(value); });
        value = clipboard->text(QClipboard::Selection);
        if (self && self->pasteRevision_ == revision && self->isEnabled() && self->isVisible() && !self->isReadOnly()) self->insertPlainText(value);
    } catch (...) { /* no native fallback */ }
    QTimer scrollTimer_;
    QElapsedTimer doubleClick_;
    QPoint doubleClickPosition_;
    QTextCursor initialSelection_;
    QTextCursor::MoveOperation selectionUnit_ = QTextCursor::NoMove;
    bool dragging_ = false;
    quint64 pasteRevision_ = 0;
};

} // namespace passwall::gui::detail
