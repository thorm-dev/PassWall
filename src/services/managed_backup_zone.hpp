#pragma once

#include "storage/vault_file_checks.hpp"
#include <QDir>
#include <QFileInfo>
#include <QString>
#include <string>
#include <cerrno>
#include <array>
#include <cstring>
#ifdef Q_OS_UNIX
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace passwall::services {

// Conservative, registry-free recognition of a generation directory, including
// old roots: <32 hex vault_id>/<64 hex series_id>. The shape is NOT an
// authentication or deletion proof. Protect the entire subtree, not just names
// with a valid generation number. Explicit copies outside that subtree are
// independent. This cannot recognize an externally renamed/moved directory.
inline bool isManagedBackupZone(const QString& path)
{
    if (path.isEmpty()) return false;
    const auto isHex = [](const QString& part, qsizetype length) {
        if (part.size() != length) return false;
        for (const QChar c : part) {
            const auto u = c.unicode();
            if (!((u >= '0' && u <= '9') || (u >= 'a' && u <= 'f')
                || (u >= 'A' && u <= 'F'))) return false;
        }
        return true;
    };
    const auto parts = QDir::cleanPath(QFileInfo(path).absoluteFilePath()).split('/', Qt::SkipEmptyParts);
    for (qsizetype i = 1; i + 1 < parts.size(); ++i)
        if (isHex(parts[i - 1], 32) && isHex(parts[i], 64)) return true;
    return false;
}

// Caller holds the ordinary business access guard. No writable recovery of a
// managed copy and no alias through a second hard link. No artifact is removed.
inline bool checkManagedBackupRead(const std::string& path, std::string& error)
{
#ifdef Q_OS_UNIX
    storage::VaultFilePin pin;
    if (!pin.open(path, storage::VaultFileMode::Readable, error)
        || !pin.companions(storage::VaultCompanions::None, error)) return false;
    struct Descriptor { int fd; ~Descriptor() { if (fd >= 0) ::close(fd); } };
    Descriptor file{::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)};
    struct stat information {};
    if (file.fd < 0 || ::fstat(file.fd, &information) != 0
        || !storage::privateVaultFile(information, storage::VaultFileMode::Readable)
        || !storage::samePhysicalFile(information, pin.identity())) {
        error = "Identité de la sauvegarde gérée non sûre.";
        return false;
    }
    // A read-only SQLite connection may still initialize a WAL pager. Check
    // the on-disk format bytes before opening it; no immutable=1 shortcut.
    std::array<unsigned char, 20> header{};
    ssize_t count;
    do { count = ::pread(file.fd, header.data(), header.size(), 0); } while (count < 0 && errno == EINTR);
    if (count != ssize_t(header.size()) || std::memcmp(header.data(), "SQLite format 3\0", 16) != 0
        || header[18] != 1 || header[19] != 1) {
        error = "En-tête SQLite non conforme au mode DELETE : consultation refusée.";
        return false;
    }
    return pin.companions(storage::VaultCompanions::None, error);
#else
    (void)path;
    error = "Consultation sécurisée indisponible sur cette plateforme.";
    return false;
#endif
}

inline bool checkIndependentVaultDestination(const std::string& path, std::string& error)
{
    if (!isManagedBackupZone(QString::fromStdString(path))) return true;
    error = "Sauvegarde gérée en lecture seule : choisissez une copie de travail hors zone gérée.";
    return false;
}

// Refuse additional physical links, including an alias outside a managed zone.
// Used before any ordinary read-write SQLite connection (even logical reads).
// The access guard already rejects symlink components; this does not purport
// to constrain non-cooperating external processes or arbitrary renames.
inline bool checkIndependentVaultMutation(const std::string& path, std::string& error)
{
    if (!checkIndependentVaultDestination(path, error)) return false;
#ifdef Q_OS_UNIX
    storage::VaultFilePin pin;
    return pin.open(path, storage::VaultFileMode::Writable, error)
        && pin.companions(storage::VaultCompanions::AllowRollbackJournal, error);
#else
    return storage::fileCheckFailure(error, "Contrôle physique indisponible sur cette plateforme.");
#endif
}

} // namespace passwall::services
