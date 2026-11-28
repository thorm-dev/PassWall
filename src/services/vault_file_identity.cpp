#include "services/managed_backup_zone.hpp"
#include "services/vault_file_identity.hpp"
#include "services/vault_file_identity_internal.hpp"
#include "storage/sqlite_connection_config.hpp"
#include "storage/sqlite_file_checks.hpp"
#include "storage/vault_operation_guard.hpp"

#include <sqlite3.h>
#include <cerrno>
#include <memory>
#include <string>
#include <utility>

namespace passwall::services {
namespace {
using file_identity_detail::fail;
using file_identity_detail::absolutePath;
#ifdef Q_OS_UNIX
using file_identity_detail::birthTime;

struct PinnedFile {
    storage::VaultFilePin pin;
    bool open(const QString& path, QString& error, bool physicalOnly = false) {
        std::string failure;
        const auto mode = !physicalOnly && isManagedBackupZone(path)
            ? storage::VaultFileMode::Readable : storage::VaultFileMode::Writable;
        if (!pin.open(path.toStdString(), mode, failure)) {
            error = QString::fromStdString(failure);
            return false;
        }
        return true;
    }
    VaultPhysicalFileIdentity identity(const QString& path) const {
        const auto& before = pin.identity();
        return {path, quint64(before.st_dev), quint64(before.st_ino), birthTime(pin.descriptor())};
    }
    bool unchanged(QString& error, bool physicalOnly = false) const {
        std::string failure;
        struct stat after {};
        const auto& before = pin.identity();
        if (!pin.unchanged(failure) || ::fstat(pin.descriptor(), &after) != 0
            || before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec
            || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
            || (physicalOnly && (before.st_ctim.tv_sec != after.st_ctim.tv_sec
                || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)))
            return fail(error, "Le coffre a changé pendant son identification.");
        return true;
    }
    bool noCompanions(QString& error) const {
        std::string failure;
        if (pin.companions(storage::VaultCompanions::None, failure)) return true;
        error = QString::fromStdString(failure);
        return false;
    }
};
#endif
}

bool VaultFileIdentityInspector::inspectReserved(const QString& path,
    const storage::VaultOperationGuard& reservation, VaultFileIdentity& output, QString& error,
    storage::VaultSchemaVersion version)
{
    std::string failure;
    if (!reservation.matchesReservation(path.toStdString(), failure))
        return fail(error, "Réservation exclusive du coffre non confirmée.");
    return inspect(path, &reservation, output, error, version);
}
bool VaultFileIdentityInspector::inspect(const QString& path,
    const storage::VaultOperationGuard* reservation, VaultFileIdentity& output, QString& error,
    storage::VaultSchemaVersion version)
{
    output = {};
    error.clear();
    if (!absolutePath(path))
        return fail(error, "Chemin de coffre non canonique ; réassociation nécessaire.");
    VaultFileIdentity identity;
    identity.path = path;
#ifdef Q_OS_UNIX
    PinnedFile file;
    if (!file.open(path, error)) return false;
    const auto physical = file.identity(path);
    identity.device = physical.device;
    identity.inode = physical.inode;
    identity.birthTime = physical.birthTime;
#else
    return fail(error, "Identification locale des coffres non disponible sur cette plateforme.");
#endif
    sqlite3* raw = nullptr;
    storage::VaultOperationGuard access;
    std::string accessError;
    if (!reservation && !access.tryAccess(path.toStdString(), accessError))
        return fail(error, "Coffre réservé ou synchronisation indisponible.");
    const bool managedRead = isManagedBackupZone(path);
    const auto companions = managedRead ? storage::VaultCompanions::None : storage::VaultCompanions::AllowRollbackJournal;
    // A supplied reservation is validated by the private caller. In the
    // exchanged-pair proof the candidate inode now has the principal name;
    // only the two-lock replacement proof can authorize that case.
    if (!reservation && !access.matchesAccess(path.toStdString(), accessError))
        return fail(error, "Réservation ou identité du coffre devenue obsolète.");
    if (!file.pin.companions(companions, accessError)
        || (managedRead && !checkManagedBackupRead(path.toStdString(), accessError))) {
        error = QString::fromStdString(accessError);
        return false;
    }
    const auto encodedPath = QFile::encodeName(path);
    const int opened = sqlite3_open_v2(encodedPath.constData(), &raw,
        SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> database(raw, sqlite3_close_v2);
    std::string sqlError;
    if (opened != SQLITE_OK || !storage::checkOpenedVault(raw, file.pin, true, false, companions, sqlError)
        || !storage::configureSqliteConnection(raw, sqlError, storage::SqliteConnectionProfile::ReadOnly, nullptr, version)
        || !file.pin.unchanged(sqlError))
        return fail(error, "Impossible de lire l'identité du coffre (SQLite).");
    sqlite3_stmt* statement = nullptr;
    const int prepared = sqlite3_prepare_v2(raw,
        "SELECT vault_id FROM vault_metadata WHERE id = 1", -1, &statement, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(statement, sqlite3_finalize);
    if (prepared != SQLITE_OK || sqlite3_step(statement) != SQLITE_ROW
        || sqlite3_column_type(statement, 0) != SQLITE_BLOB || sqlite3_column_bytes(statement, 0) != 16)
        return fail(error, "Identifiant cryptographique du coffre invalide.");
    identity.vaultId = QByteArray(static_cast<const char*>(sqlite3_column_blob(statement, 0)), 16);
    if (sqlite3_step(statement) != SQLITE_DONE)
        return fail(error, "Lecture de l'identité du coffre incomplète.");
#ifdef Q_OS_UNIX
    if (!file.unchanged(error)) return false;
    if (!file.pin.companions(companions, sqlError)
        || (!reservation && !access.matchesAccess(path.toStdString(), sqlError)))
        return fail(error, "Identité ou compagnons du coffre modifiés pendant son identification.");
#endif
    output = std::move(identity);
    return true;
}

bool VaultFileIdentityInspector::inspectPhysicalReserved(const QString& path,
    const storage::VaultOperationGuard& reservation, VaultPhysicalFileIdentity& output, QString& error)
{
    output = {};
    error.clear();
    if (!absolutePath(path)) return fail(error, "Chemin de coffre non canonique.");
    std::string failure;
    if (!reservation.matchesReservation(path.toStdString(), failure))
        return fail(error, "Réservation exclusive du coffre non confirmée.");
    VaultPhysicalFileIdentity identity;
    if (!inspectPhysicalPath(path, identity, error)) return false;
    if (!reservation.matchesReservation(path.toStdString(), failure))
        return fail(error, "Réservation exclusive devenue invalide.");
    output = std::move(identity);
    return true;
}

bool VaultFileIdentityInspector::inspectPhysicalPath(const QString& path,
    VaultPhysicalFileIdentity& output, QString& error)
{
    output = {};
    error.clear();
    if (!absolutePath(path)) return fail(error, "Chemin de coffre non canonique.");
#ifdef Q_OS_UNIX
    PinnedFile file;
    if (!file.open(path, error, true) || !file.noCompanions(error)) return false;
    auto identity = file.identity(path);
    if (!file.unchanged(error, true) || !file.noCompanions(error)) return false;
    output = std::move(identity);
    return true;
#else
    return fail(error, "Identification locale des coffres non disponible sur cette plateforme.");
#endif
}

} // namespace passwall::services
