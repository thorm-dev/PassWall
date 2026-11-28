#pragma once

#include "services/vault_file_identity_internal.hpp"
#include <QSettings>
#include <QTemporaryFile>
#include <cerrno>

namespace passwall::services::settings_file_detail {
using file_identity_detail::fail;
using file_identity_detail::absolutePath;
#ifdef Q_OS_UNIX
using file_identity_detail::Fd;
using file_identity_detail::openDirectory;
#endif
inline constexpr qint64 MaxConfigBytes = 16 * 1024 * 1024;

inline bool prepareSettings(const QString& path, QString& error)
{
    if (!absolutePath(path))
        return fail(error, "Chemin de configuration invalide.");
    const QFileInfo file(path);
    const QString parent = file.absolutePath();
    if (parent == "/" || parent == QDir::homePath() || parent == QDir::tempPath())
        return fail(error, "La configuration exige un répertoire applicatif dédié.");
    if (!QDir().mkpath(parent))
        return fail(error, "Impossible de créer le répertoire de configuration.");
#ifdef Q_OS_UNIX
    Fd directory{openDirectory(parent)};
    struct stat info {};
    if (directory.value < 0 || ::fstat(directory.value, &info) != 0
        || info.st_uid != ::geteuid() || ::fchmod(directory.value, 0700) != 0)
        return fail(error, "Répertoire de configuration non sûr ou inaccessible.");
    const auto name = QFile::encodeName(file.fileName());
    Fd descriptor{::openat(directory.value, name.constData(),
                          O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)};
    if (descriptor.value < 0) {
        if (errno != ENOENT)
            return fail(error, "Fichier de configuration inaccessible ou non sûr.");
    } else if (::fstat(descriptor.value, &info) != 0 || !S_ISREG(info.st_mode)
               || info.st_uid != ::geteuid() || info.st_nlink != 1
               || info.st_size > MaxConfigBytes || ::fchmod(descriptor.value, 0600) != 0) {
        return fail(error, "Fichier de configuration non sûr ou trop volumineux.");
    }
#else
    if (file.isSymLink() || (file.exists() && (!file.isFile() || file.size() > MaxConfigBytes)))
        return fail(error, "Fichier de configuration invalide.");
#endif
    return true;
}

// Validate bytes under a unique filename: QSettings caches by filename and
// may otherwise hide an earlier parse error. No write to the original file.
template<class Inspect>
[[nodiscard]] bool inspectIniSnapshot(const QString& path, const QByteArray& bytes,
    QString& error, Inspect inspect)
{
    QTemporaryFile snapshot(path + ".validate-XXXXXX");
    if (!snapshot.open() || snapshot.write(bytes) != bytes.size() || !snapshot.flush())
        return fail(error, "Impossible de valider la configuration sans la modifier.");
    snapshot.close();
    QSettings fresh(snapshot.fileName(), QSettings::IniFormat);
    fresh.setFallbacksEnabled(false);
    (void)fresh.allKeys();
    if (fresh.status() != QSettings::NoError)
        return fail(error, "Configuration INI corrompue ; aucune réinitialisation effectuée.");
    inspect(fresh);
    return true;
}

[[nodiscard]] inline bool readSettingsBytes(const QString& path, QByteArray& bytes, QString& error)
{
    bytes.clear();
    QFile source(path);
    if (!source.exists()) return true;
    if (!source.open(QIODevice::ReadOnly) || source.size() > MaxConfigBytes)
        return fail(error, "Lecture du fichier de configuration impossible.");
    bytes = source.read(MaxConfigBytes + 1);
    if (source.error() != QFile::NoError || bytes.size() > MaxConfigBytes || !source.atEnd())
        return fail(error, "Lecture du fichier de configuration incomplète.");
    return true;
}
} // namespace passwall::services::settings_file_detail
