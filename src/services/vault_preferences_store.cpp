#include "services/vault_preferences_store.hpp"
#include "storage/vault_file_checks.hpp"
#include "services/vault_file_identity_internal.hpp"
#include "storage/vault_operation_guard.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSettings>

#include <utility>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace passwall::services {
namespace {
using file_identity_detail::fail;
#ifdef Q_OS_UNIX
using file_identity_detail::Fd;
using file_identity_detail::openDirectory;
using file_identity_detail::birthTime;
#endif

} // namespace

VaultPreferencesStore::VaultPreferencesStore()
    : settingsFile_(QSettings("PassWall", "PassWall").fileName()) {}
VaultPreferencesStore::VaultPreferencesStore(QString settingsFile)
    : settingsFile_(std::move(settingsFile)) {}

bool VaultPreferencesStore::inspectVault(const QString& path, VaultFileIdentity& output, QString& error,
    storage::VaultSchemaVersion version)
{
    storage::VaultOperationGuard access;
    std::string failure;
    if (!access.tryAccess(path.toStdString(), failure)) {
        output = {};
        error = QString::fromStdString(failure);
        return false;
    }
    return VaultFileIdentityInspector::inspect(path, &access, output, error, version);
}
bool VaultPreferencesStore::admitGenerationalMutation(const QString& path,
    storage::VaultOperationGuard& access, QString& error,
    const VaultFileIdentity* expected) const
{
    error.clear();
    storage::VaultOperationGuard candidate;
    std::string accessError;
    if (!candidate.tryAccess(path.toStdString(), accessError)) {
        error = QString::fromStdString(accessError);
        return false;
    }
    // Without the obsolete register, a mutation needs the identity of the
    // authenticated session. Never infer that identity from an arbitrary file.
    if (!expected)
        return fail(error, "Identité physique de la session authentifiée requise.");
    const QString normalized = QDir::cleanPath(QFileInfo(path).absoluteFilePath());
#ifdef Q_OS_UNIX
    storage::VaultFilePin pin;
    if (!pin.open(normalized.toStdString(), storage::VaultFileMode::Writable, accessError)
        || !pin.companions(storage::VaultCompanions::AllowRollbackJournal, accessError))
        return fail(error, "Identité du coffre impossible à confirmer avant modification.");
    const auto& info = pin.identity();
    const auto birth = birthTime(pin.descriptor());
    if (expected && (expected->path != normalized || expected->vaultId.size() != 16
        || expected->device == 0 || expected->inode == 0
        || expected->device != quint64(info.st_dev) || expected->inode != quint64(info.st_ino)
        || expected->birthTime != birth))
        return fail(error, "Identité physique de la session authentifiée modifiée ; modification refusée.");
#else
    return fail(error, "Admission locale des modifications indisponible sur cette plateforme.");
#endif
    if (expected && !candidate.matchesAccess(path.toStdString(), accessError))
        return fail(error, "Admission physique de la session authentifiée devenue obsolète.");
    access = std::move(candidate);
    return true;
}

} // namespace passwall::services
