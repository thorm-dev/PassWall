// Deliberately faulty protocol peer. Never linked to production.
#include "services/backup_protocol.hpp"
#include "services/backup_publication_verifier.hpp"
#include "posix_test_io.hpp"
#include <QCoreApplication>
#include <QFile>
#include <QThread>
#include <csignal>
#include <poll.h>
#include <unistd.h>

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    QByteArray bytes;
    char byte;
    while (passwall::test_io::readSome(0, &byte, 1) == 1 && bytes.size() < 32768) {
        bytes += byte;
        if (byte == '\n') break;
    }
    QString source, destination;
    using namespace passwall::services;
    bool wantReceipt = false;
    if (!backup_protocol::parseRequest(bytes, source, destination, nullptr, &wantReceipt)) return 1;
    QString mode = source.mid(1);
    QFile selection(source + ".fake-mode");
    if (selection.open(QIODevice::ReadOnly)) mode = QString::fromUtf8(selection.readAll());
    if (mode == "ignore") ::signal(SIGTERM, SIG_IGN);
    QFile ready(destination + ".ready");
    if (!ready.open(QIODevice::WriteOnly)) return 1;
    const auto pid = QByteArray::number(::getpid());
    if (ready.write(pid) != pid.size()) return 1;
    ready.close();
    if (mode == "orphan") {
        // Deliberately ignores parent loss; tests exercise inherited locks,
        // not a claim that every helper can always be killed immediately.
        while (!QFile::exists(destination + ".exit")) QThread::msleep(5);
        return 0;
    }
    if (mode == "crash") { ::raise(SIGKILL); return 1; }
    if (mode == "missing") return 0;
    if (mode == "malformed") return passwall::test_io::writeAll(1, "not-json", 8) ? 0 : 1;
    if (mode == "partial") return passwall::test_io::writeAll(1, "{\"v\":1", 6) ? 0 : 1;
    if (mode == "oversize") {
        const QByteArray flood(65536, 'x');
        return passwall::test_io::writeAll(1, flood.constData(), flood.size()) ? 0 : 1;
    }
    if (mode == "ignore") {
        for (;;) ::pause();
    }
    if (mode == "slow") QThread::msleep(250);
    if (mode == "slow-published-file" || mode == "slow-snapshot-published-file") QThread::msleep(250);
    if (mode == "gated-snapshot-published-file" || mode == "gated-enospc")
        while (!QFile::exists(destination + ".release")) QThread::msleep(5);
    if (mode == "published-file" || mode == "slow-published-file" || mode == "durability-file"
        || mode == "snapshot-published-file" || mode == "slow-snapshot-published-file"
        || mode == "gated-snapshot-published-file"
        || mode == "snapshot-published-without-receipt"
        || mode == "snapshot-insufficient-receipt"
        || mode == "snapshot-no-birth-receipt"
        || mode == "snapshot-wrong-path-receipt") {
        if (!QFile::copy(source, destination)) return 1;
        QFile::setPermissions(destination, QFile::ReadOwner | QFile::WriteOwner);
    }
    if (mode == "cancel" || mode == "late") {
        struct pollfd input{0, POLLIN, 0};
        if (::poll(&input, 1, 5000) <= 0) return 1;
        if (passwall::test_io::readSome(0, &byte, 1) < 0) return 1;
    }
    const auto outcome = mode == "cancel" ? BackupOutcome::CancelledBeforePublication :
        (mode == "failed" || mode == "enospc" || mode == "gated-enospc")
            ? BackupOutcome::FailedBeforePublication :
        (mode == "durability" || mode == "durability-file") ? BackupOutcome::DurabilityUnconfirmed : BackupOutcome::Published;
    BackupResult value{outcome,
        (mode == "enospc" || mode == "gated-enospc")
            ? QStringLiteral("Écriture [errno=28].") : QString()};
    if (wantReceipt && outcome != BackupOutcome::FailedBeforePublication
        && outcome != BackupOutcome::CancelledBeforePublication
        && mode != "snapshot-published-without-receipt") {
        BackupFileEvidence evidence; QString error;
        if (!BackupPublicationVerifier::inspectEncryptedFile(destination, evidence, error)) return 1;
        if (mode == "snapshot-insufficient-receipt") evidence.mount = 0;
        if (mode == "snapshot-no-birth-receipt") {
            evidence.birth.clear();
            evidence.directoryBirth.clear();
        }
        value.receipt = evidence;
        value.publishedPath = mode == "snapshot-wrong-path-receipt" ? source : destination;
    }
    const auto result = backup_protocol::result(value);
    // Fragmented output is legal; terminal parsing occurs only after exit.
    for (auto part : {result.first(5), result.sliced(5)})
        if (!passwall::test_io::writeAll(1, part.constData(), part.size())) return 1;
    return 0;
}
