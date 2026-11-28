// R04-A06 integration regression: uses the actual production widgets.
// Fictitious data only. Uses the public Qt 6 Widgets and Test APIs.
#include "gui/primary_safe_edit.hpp"
#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QProcess>
#include <QTextCursor>
#include <QTextEdit>
#include <QTest>
#include <QVBoxLayout>
#include <QWidget>
#include <cstdio>
#include <cstdlib>

namespace {
const QString foreign = QStringLiteral("R04_A06_FOREIGN_123");
const QString sample = QStringLiteral("alpha exemple échantillon omega");

using ProbeLine = passwall::gui::detail::PrimarySafeLineEdit;
using ProbeText = passwall::gui::detail::PrimarySafeTextEdit;

// A real independent Qt process owns PRIMARY. No modification of the normal
// CLIPBOARD. All payloads in the probe are fictitious.
class ExternalOwner {
public:
    QProcess process;
    bool start()
    {
        process.start(QCoreApplication::applicationFilePath(), {QStringLiteral("--owner")});
        if (!process.waitForStarted(3000)) return false;
        QByteArray output;
        QElapsedTimer timer; timer.start();
        while (timer.elapsed() < 5000 && process.state() != QProcess::NotRunning) {
            process.waitForReadyRead(100);
            output += process.readAllStandardOutput();
            if (output.contains("READY\n")) return true;
        }
        return false;
    }
    ~ExternalOwner()
    {
        if (process.state() == QProcess::NotRunning) return;
        process.terminate();
        if (!process.waitForFinished(2000)) { process.kill(); process.waitForFinished(2000); }
    }
};

struct Result {
    int failures = 0;
    void check(bool condition, const char* name)
    {
        std::printf("%s %s\n", condition ? "PASS" : "FAIL", name);
        std::fflush(stdout);
        if (!condition) ++failures;
    }
};
void drag(QWidget* target, QPoint from, QPoint to)
{
    QTest::mousePress(target, Qt::LeftButton, Qt::NoModifier, from);
    QMouseEvent move(QEvent::MouseMove, QPointF(to), QPointF(target->mapToGlobal(to)),
        Qt::NoButton, Qt::LeftButton, Qt::NoModifier);
    QApplication::sendEvent(target, &move);
    QTest::mouseRelease(target, Qt::LeftButton, Qt::NoModifier, to);
}
void runChecks(ProbeLine& line, ProbeText& notes, QLineEdit& nativeLine, QTextEdit& nativeText, Result& r)
{
    auto* cb = QApplication::clipboard();
    // Positive controls: detect the real native PRIMARY publication for
    // both widget families, otherwise a quiet test proves nothing.
    {
        ExternalOwner owner;
        if (!owner.start()) { r.check(false, "external owner starts (line control)"); return; }
        QTest::qWait(100);
        r.check(!cb->ownsSelection() && cb->text(QClipboard::Selection) == foreign, "foreign PRIMARY initial (line control)");
        nativeLine.setText(sample); nativeLine.setFocus();
        QTest::keyClick(&nativeLine, Qt::Key_A, Qt::ControlModifier); QTest::qWait(100);
        r.check(cb->ownsSelection() && cb->text(QClipboard::Selection) == sample, "native line publishes PRIMARY (positive control)");
    }
    {
        ExternalOwner owner;
        if (!owner.start()) { r.check(false, "external owner starts (text control)"); return; }
        QTest::qWait(100);
        r.check(!cb->ownsSelection() && cb->text(QClipboard::Selection) == foreign, "foreign PRIMARY initial (text control)");
        nativeText.setPlainText(sample); nativeText.setFocus();
        QTest::keyClick(&nativeText, Qt::Key_A, Qt::ControlModifier); QTest::qWait(100);
        r.check(cb->ownsSelection() && cb->text(QClipboard::Selection) == sample, "native notes publish PRIMARY (positive control)");
    }
    ExternalOwner owner;
    if (!owner.start()) { r.check(false, "external owner starts (protected fields)"); return; }
    QTest::qWait(150);
    r.check(!cb->ownsSelection() && cb->text(QClipboard::Selection) == foreign, "foreign PRIMARY initial (protected fields)");
    int changes = 0, normalChanges = 0;
    const auto connection = QObject::connect(cb, &QClipboard::selectionChanged, &line, [&] { ++changes; });
    const auto normalConnection = QObject::connect(cb, &QClipboard::dataChanged, &line, [&] { ++normalChanges; });
    const auto intact = [&](bool functional, const char* name) {
        QTest::qWait(80);
        r.check(functional && changes == 0 && normalChanges == 0 && !cb->ownsSelection() &&
            cb->text(QClipboard::Selection) == foreign, name);
    };
    const auto resetLine = [&] { line.setEchoMode(QLineEdit::Normal); line.setText(sample); line.setFocus(); line.home(false); };
    resetLine();
    QTest::keyClick(&line, Qt::Key_A, Qt::ControlModifier);
    intact(line.selectedText() == sample, "line Ctrl+A selects; foreign PRIMARY intact");
    resetLine();
    QTest::keyClick(&line, Qt::Key_Right, Qt::ShiftModifier);
    intact(line.selectedText() == QStringLiteral("a"), "line Shift+Right");
    resetLine();
    QTest::keyClick(&line, Qt::Key_Right, Qt::ControlModifier | Qt::ShiftModifier);
    intact(line.hasSelectedText(), "line Ctrl+Shift+Right");
    resetLine();
    QTest::keyClick(&line, Qt::Key_End, Qt::ShiftModifier);
    intact(line.selectedText() == sample, "line Shift+End");
    resetLine();
    drag(&line, QPoint(5, line.height()/2), QPoint(line.width()-8, line.height()/2));
    intact(line.hasSelectedText(), "line mouse drag");
    resetLine();
    QTest::mouseDClick(&line, Qt::LeftButton, Qt::NoModifier, QPoint(15, line.height()/2));
    intact(line.hasSelectedText(), "line double click");
    resetLine();
    line.setEchoMode(QLineEdit::Password);
    QTest::keyClick(&line, Qt::Key_A, Qt::ControlModifier);
    intact(line.hasSelectedText(), "masked line selection");
    line.setEchoMode(QLineEdit::Normal); line.clear();
    QTest::mouseClick(&line, Qt::MiddleButton, Qt::NoModifier, QPoint(10, line.height()/2));
    intact(line.text() == foreign, "line middle-button paste");
    line.clear(); QTest::keyClick(&line, Qt::Key_Insert, Qt::ControlModifier | Qt::ShiftModifier);
    intact(line.text() == foreign, "line primary keyboard paste");
    line.clear(); QTest::keyClicks(&line, "abc");
    intact(line.text() == QStringLiteral("abc"), "line typing");
    QTest::keyClick(&line, Qt::Key_Backspace);
    intact(line.text() == QStringLiteral("ab"), "line backspace");
    resetLine();
    QTest::keyClick(&line, Qt::Key_A, Qt::ControlModifier);
    QTest::keyClick(&line, Qt::Key_C, Qt::ControlModifier);
    QTest::keyClick(&line, Qt::Key_X, Qt::ControlModifier);
    intact(line.text() == sample, "line native explicit copy/cut blocked without R04-3 handler");
    resetLine(); line.setReadOnly(true);
    QTest::mouseClick(&line, Qt::MiddleButton, Qt::NoModifier, QPoint(10, line.height()/2));
    intact(line.text() == sample, "line read-only middle paste refused");
    line.setReadOnly(false); line.clear();
    QInputMethodEvent lineCommit; lineCommit.setCommitString(QStringLiteral("\u00e9\U0001f512"));
    QApplication::sendEvent(&line, &lineCommit);
    intact(line.text() == QStringLiteral("\u00e9\U0001f512"), "line input method Unicode commit");
    const auto resetText = [&] { notes.setPlainText(sample + QStringLiteral("\nsecond line")); notes.setFocus(); notes.moveCursor(QTextCursor::Start); };
    resetText(); QTest::keyClick(&notes, Qt::Key_A, Qt::ControlModifier);
    intact(notes.textCursor().hasSelection() && notes.textCursor().selectionStart() == 0 &&
        notes.textCursor().selectionEnd() == notes.toPlainText().size(), "notes Ctrl+A");
    resetText(); QTest::keyClick(&notes, Qt::Key_Right, Qt::ShiftModifier);
    intact(notes.textCursor().selectedText() == QStringLiteral("a"), "notes Shift+Right");
    resetText(); QTest::keyClick(&notes, Qt::Key_Right, Qt::ControlModifier | Qt::ShiftModifier);
    intact(notes.textCursor().hasSelection(), "notes Ctrl+Shift+Right");
    resetText(); QTest::keyClick(&notes, Qt::Key_End, Qt::ShiftModifier);
    intact(notes.textCursor().selectedText() == sample, "notes Shift+End");
    resetText(); drag(notes.viewport(), QPoint(5, 10), QPoint(notes.viewport()->width()-8, 10));
    intact(notes.textCursor().hasSelection(), "notes mouse drag");
    resetText(); QTest::mouseDClick(notes.viewport(), Qt::LeftButton, Qt::NoModifier, QPoint(15, 10));
    intact(notes.textCursor().hasSelection(), "notes double click");
    QTest::mouseClick(notes.viewport(), Qt::LeftButton, Qt::NoModifier, QPoint(15, 10));
    intact(notes.textCursor().hasSelection() && notes.textCursor().selectionStart() == 0 &&
        notes.textCursor().selectionEnd() >= sample.size(), "notes triple click selects block");
    notes.clear(); QTest::mouseClick(notes.viewport(), Qt::MiddleButton, Qt::NoModifier, QPoint(10, 10));
    intact(notes.toPlainText() == foreign, "notes middle-button paste");
    notes.clear(); QTest::keyClick(&notes, Qt::Key_Insert, Qt::ControlModifier | Qt::ShiftModifier);
    intact(notes.toPlainText() == foreign, "notes primary keyboard paste");
    notes.clear(); QTest::keyClicks(&notes, "abc"); QTest::keyClick(&notes, Qt::Key_Return); QTest::keyClicks(&notes, "def");
    intact(notes.toPlainText() == QStringLiteral("abc\ndef"), "notes typing and newline");
    QTest::keyClick(&notes, Qt::Key_Backspace);
    intact(notes.toPlainText() == QStringLiteral("abc\nde"), "notes backspace");
    notes.setPlainText(QStringLiteral("fictitious line\n").repeated(80));
    notes.moveCursor(QTextCursor::Start);
    QTest::keyClick(&notes, Qt::Key_PageDown, Qt::ShiftModifier);
    intact(notes.textCursor().hasSelection() && notes.textCursor().selectionStart() == 0,
        "notes Shift+PageDown selects without publication");
    notes.moveCursor(QTextCursor::Start);
    drag(notes.viewport(), QPoint(5, 10), QPoint(30, notes.viewport()->height()+20));
    intact(notes.textCursor().hasSelection() && notes.verticalScrollBar()->value() > 0,
        "notes selection outside viewport scrolls without publication");
    resetText(); notes.setReadOnly(true);
    QTest::mouseClick(notes.viewport(), Qt::MiddleButton, Qt::NoModifier, QPoint(10, 10));
    intact(notes.toPlainText() == sample + QStringLiteral("\nsecond line"), "notes read-only middle paste refused");
    notes.setReadOnly(false); notes.clear();
    QInputMethodEvent notesCommit; notesCommit.setCommitString(QStringLiteral("\u00e9\U0001f512"));
    QApplication::sendEvent(&notes, &notesCommit);
    intact(notes.toPlainText() == QStringLiteral("\u00e9\U0001f512"), "notes input method Unicode commit");
    QObject::disconnect(connection);
    QObject::disconnect(normalConnection);
}
} // namespace

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    const auto args = app.arguments();
    auto* cb = app.clipboard();
    if (QGuiApplication::platformName() != QStringLiteral("xcb") || !cb->supportsSelection()) {
        std::fprintf(stderr, "FAIL: requires xcb and PRIMARY support (not offscreen)\n"); return 2;
    }
    if (args.contains(QStringLiteral("--owner"))) {
        cb->setText(foreign, QClipboard::Selection);
        std::puts("READY"); std::fflush(stdout);
        return app.exec();
    }
    const bool manual = args.contains(QStringLiteral("--manual"));
    QWidget window;
    window.setWindowTitle(QStringLiteral("R04-A06 — fictitious data only"));
    auto* layout = new QVBoxLayout(&window);
    layout->addWidget(new QLabel(QStringLiteral("Protected probe: line / notes. Only PRIMARY is tested.")));
    auto* line = new ProbeLine(&window); line->setText(sample); layout->addWidget(line);
    auto* notes = new ProbeText(&window); notes->setPlainText(sample + QStringLiteral("\nsecond line"));
    notes->setMinimumHeight(110); layout->addWidget(notes);
    auto* nativeLine = new QLineEdit(&window); auto* nativeText = new QTextEdit(&window);
    if (!manual) {
        layout->addWidget(new QLabel(QStringLiteral("Native positive controls")));
        layout->addWidget(nativeLine); layout->addWidget(nativeText);
    } else { nativeLine->hide(); nativeText->hide(); }
    window.resize(650, 400); window.show();
    if (manual) return app.exec();
    QTest::qWait(200);
    std::printf("Qt=%s platform=xcb PRIMARY=yes\n", qVersion());
    Result result; runChecks(*line, *notes, *nativeLine, *nativeText, result);
    std::printf("R04-A06 probe: %s (%d failures)\n", result.failures ? "FAIL" : "PASS", result.failures);
    return result.failures ? 1 : 0;
}
