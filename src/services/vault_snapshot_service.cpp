#include "models/credential.hpp"
#include "services/managed_backup_zone.hpp"
#include "services/vault_snapshot_service.hpp"
#include "services/backup_filesystem_policy.hpp"
#include "storage/vault_operation_guard.hpp"

#include "storage/sqlite_connection_config.hpp"
#include "storage/sqlite_file_checks.hpp"
#include "storage/vault_storage.hpp"

#include <sqlite3.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <string_view>
#include <thread>
#include <fcntl.h>
#include <cstdio>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace passwall::services {
namespace {

struct Descriptor {
    int value = -1;
    Descriptor() = default;
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    ~Descriptor() noexcept { close(); }
    int close() noexcept
    {
        const int fd = value;
        value = -1;
        return fd >= 0 ? ::close(fd) : 0; // Do not retry close(EINTR) on Linux.
    }
};

struct Database {
    sqlite3* value = nullptr;
    Database() = default;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
    ~Database() noexcept { if (value != nullptr) sqlite3_close_v2(value); }
    int close() noexcept
    {
        const int code = value != nullptr ? sqlite3_close(value) : SQLITE_OK;
        if (code == SQLITE_OK) value = nullptr;
        return code;
    }
};

struct Statement {
    sqlite3_stmt* value = nullptr;
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() noexcept { if (value != nullptr) sqlite3_finalize(value); }
};

struct Backup {
    sqlite3_backup* value = nullptr;
    Backup() = default;
    Backup(const Backup&) = delete;
    Backup& operator=(const Backup&) = delete;
    ~Backup() noexcept { finish(); }
    int finish() noexcept
    {
        auto* handle = value;
        value = nullptr;
        return handle != nullptr ? sqlite3_backup_finish(handle) : SQLITE_OK;
    }
};

bool fail(std::string& error, const char* operation)
{
    error = operation;
    return false;
}

bool posixFailure(std::string& error, const char* operation)
{
    const int code = errno;
    error = std::string(operation) + " [errno=" + std::to_string(code) + "].";
    return false;
}

bool sqlFailure(sqlite3* database, int code, const char* operation, std::string& error)
{
    const int extended = sqlite3_extended_errcode(database);
    const int primary = code & 0xff;
    error = std::string(operation) + " [SQLite primaire=" + std::to_string(primary)
        + ", étendu=" + std::to_string((extended & 0xff) == primary ? extended : code) + "].";
    return false;
}

bool validPath(const std::string& path)
{
    if (path.empty() || path.find('\0') != std::string::npos)
        return false;
    const std::filesystem::path parsed(path);
    if (!parsed.is_absolute() || parsed.filename().empty())
        return false;
    for (const auto& part : parsed)
        if (part == "." || part == "..") return false;
    return true;
}

bool trustedDirectory(int fd)
{
    struct stat status{};
    if (::fstat(fd, &status) != 0 || !S_ISDIR(status.st_mode)
        || (status.st_uid != ::geteuid() && status.st_uid != 0))
        return false;
    // A root-owned sticky directory such as /tmp protects our own child names.
    return (status.st_mode & 0022) == 0
        || (status.st_uid == 0 && (status.st_mode & S_ISVTX) != 0);
}

bool openParent(const std::filesystem::path& path, Descriptor& output, std::string& error)
{
    output.value = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (output.value < 0) return posixFailure(error, "Ouverture du dossier racine impossible");
    for (const auto& component : path.parent_path().relative_path()) {
        const int next = ::openat(output.value, component.c_str(),
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) return posixFailure(error, "Dossier inaccessible ou lien symbolique refusé");
        output.close();
        output.value = next;
        if (!trustedDirectory(next))
            return fail(error, "Un dossier du chemin est modifiable par un autre utilisateur.");
    }
    return true;
}

struct StagingDirectory {
    const int parent;
    std::string name;
    Descriptor directory;
    bool owned = false;
    bool fileKnown = false, publishedLink = false, preserve = false;
    struct stat directoryIdentity {}, fileIdentity {};

    explicit StagingDirectory(int parent) noexcept : parent(parent) {}
    StagingDirectory(const StagingDirectory&) = delete;
    StagingDirectory& operator=(const StagingDirectory&) = delete;
    ~StagingDirectory() noexcept { cleanup(); }

    bool cleanup() noexcept
    {
        if (!owned) return true;
        if (preserve || directory.value < 0) return false;
        struct stat namedDirectory {}, namedFile {};
        if (::fstatat(parent, name.c_str(), &namedDirectory, AT_SYMLINK_NOFOLLOW) != 0
            || !storage::samePhysicalFile(directoryIdentity, namedDirectory)
            || !S_ISDIR(namedDirectory.st_mode)) return false;
        // Never unlink an unproven companion or a substituted temporary file.
        for (const char* companion : {"snapshot.pwdb-journal", "snapshot.pwdb-wal", "snapshot.pwdb-shm"}) {
            struct stat status {};
            if (::fstatat(directory.value, companion, &status, AT_SYMLINK_NOFOLLOW) == 0
                || errno != ENOENT) return false;
        }
        if (::fstatat(directory.value, "snapshot.pwdb", &namedFile, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!fileKnown || !storage::samePhysicalFile(fileIdentity, namedFile)
                || !S_ISREG(namedFile.st_mode) || namedFile.st_uid != ::geteuid()
                || namedFile.st_nlink != (publishedLink ? 2 : 1)
                || ::unlinkat(directory.value, "snapshot.pwdb", 0) != 0) return false;
        } else if (errno != ENOENT) return false;
        if (::unlinkat(parent, name.c_str(), AT_REMOVEDIR) != 0) return false;
        owned = false;
        return true;
    }

    bool create(std::string& error)
    {
        std::array<unsigned char, 16> random{};
        std::size_t offset = 0;
        while (offset < random.size()) {
            const auto count = ::getrandom(random.data() + offset, random.size() - offset, 0);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return posixFailure(error, "Génération du nom temporaire impossible");
            offset += static_cast<std::size_t>(count);
        }
        constexpr char alphabet[] = "0123456789abcdef";
        name = ".passwall-snapshot-";
        for (const auto byte : random) {
            name += alphabet[byte >> 4];
            name += alphabet[byte & 15];
        }
        if (::mkdirat(parent, name.c_str(), 0700) != 0)
            return posixFailure(error, "Création du dossier temporaire impossible");
        owned = true; // Arm cleanup before any subsequent allocation/API call.
        directory.value = ::openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (directory.value < 0) return posixFailure(error, "Ouverture du dossier temporaire impossible");
        if (::fstat(directory.value, &directoryIdentity) != 0 || directoryIdentity.st_uid != ::geteuid()
            || (directoryIdentity.st_mode & 0777) != 0700)
            return fail(error, "Les permissions du dossier temporaire ne sont pas privées.");
        return true;
    }
};

bool openDatabase(const std::string& path, bool source, Database& database,
    const storage::VaultFilePin& pin, storage::VaultCompanions companions, std::string& error,
    storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1)
{
    if (!pin.companions(companions, error)) return false;
    const int flags = (source ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE)
        | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW;
    const int code = sqlite3_open_v2(path.c_str(), &database.value, flags, nullptr);
    if (code != SQLITE_OK)
        return sqlFailure(database.value, code, "Ouverture SQLite impossible", error);
    return storage::checkOpenedVault(database.value, pin, source, !source, companions, error)
        && storage::configureSqliteConnection(database.value, error, source
            ? storage::SqliteConnectionProfile::ReadOnly : storage::SqliteConnectionProfile::SnapshotDestination, nullptr, version)
        && pin.unchanged(error);
}

bool prepare(sqlite3* database, const char* sql, Statement& query, std::string& error,
    const char* operation)
{
    const int code = sqlite3_prepare_v2(database, sql, -1, &query.value, nullptr);
    return code == SQLITE_OK || sqlFailure(database, code, operation, error);
}

bool singleInteger(sqlite3* database, const char* sql, sqlite3_int64 expected, std::string& error,
    const char* preparationOperation)
{
    Statement query;
    if (!prepare(database, sql, query, error, preparationOperation)) return false;
    const int code = sqlite3_step(query.value);
    if (code != SQLITE_ROW)
        return sqlFailure(database, code, "Lecture du contrôle impossible", error);
    if (sqlite3_column_type(query.value, 0) != SQLITE_INTEGER
        || sqlite3_column_int64(query.value, 0) != expected)
        return fail(error, "Structure ou enregistrements du coffre incompatibles.");
    const int end = sqlite3_step(query.value);
    return end == SQLITE_DONE || sqlFailure(database, end, "Fin du contrôle impossible", error);
}

bool blobOfSize(sqlite3_stmt* statement, int column, int size)
{
    return sqlite3_column_type(statement, column) == SQLITE_BLOB
        && sqlite3_column_bytes(statement, column) == size
        && sqlite3_column_blob(statement, column) != nullptr;
}

bool validateMetadata(sqlite3* database, std::string& error,
    storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1)
{
    const bool v2 = version == storage::VaultSchemaVersion::V2;
    Statement query;
    if (!prepare(database,
            "SELECT vault_id,format_version,salt,argon2_operations,argon2_memory,"
            "wrap_nonce,wrapped_dek FROM main.vault_metadata WHERE id=1;",
            query, error, "Préparation du contrôle des métadonnées impossible")) return false;
    if (sqlite3_step(query.value) != SQLITE_ROW
        || !blobOfSize(query.value, 0, 16)
        || sqlite3_column_type(query.value, 1) != SQLITE_INTEGER
        || sqlite3_column_int64(query.value, 1) != (v2 ? 2 : VaultFormatVersion)
        || !blobOfSize(query.value, 2, 16)
        || sqlite3_column_type(query.value, 3) != SQLITE_INTEGER
        || sqlite3_column_int64(query.value, 3) < 3
        || sqlite3_column_int64(query.value, 3) > 4
        || sqlite3_column_type(query.value, 4) != SQLITE_INTEGER
        || sqlite3_column_int64(query.value, 4) < sqlite3_int64(VaultArgon2Memory)
        || sqlite3_column_int64(query.value, 4) > sqlite3_int64(2 * VaultArgon2Memory)
        || !blobOfSize(query.value, 5, 24)
        || !blobOfSize(query.value, 6, 48)
        || sqlite3_step(query.value) != SQLITE_DONE)
        return fail(error, v2 ? "Métadonnées ou format du coffre incompatibles avec PassWall V2."
            : "Métadonnées ou format du coffre incompatibles avec PassWall V1.");
    if (v2) {
        Statement proofs;
        if (!prepare(database, "SELECT state_id,global_mac,signature FROM main.vault_metadata WHERE id=1;",
                proofs, error, "Préparation du contrôle des preuves impossible")
            || sqlite3_step(proofs.value) != SQLITE_ROW
            || !blobOfSize(proofs.value,0,32) || !blobOfSize(proofs.value,1,32)
            || !blobOfSize(proofs.value,2,64) || sqlite3_step(proofs.value) != SQLITE_DONE)
            return fail(error, "Structure des preuves V2 incompatible.");
    }
    return true;
}

bool validateSnapshot(sqlite3* database, std::string& error,
    storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1)
{
    const bool v2 = version == storage::VaultSchemaVersion::V2;
    // The common connection policy has already validated the exact schema.
    // SQLite 3.46.1 may report a null database name for a columnless
    // read of an unqualified table. Keep the main-only authorizer strict:
    // explicitly qualify the tables and reference the non-null metadata id.
    const std::string entryCheck = std::string(
        "SELECT count(*) FROM main.entries WHERE typeof(entry_id)!='blob' OR length(entry_id)!=16 "
        "OR typeof(entry_version)!='integer' OR entry_version!=") + (v2 ? "2 " : "1 ") +
        "OR typeof(nonce)!='blob' OR length(nonce)!=24 OR typeof(ciphertext)!='blob' "
        + (v2 ? std::string("OR length(ciphertext) NOT IN (272,528,1040,2064,4112,8208,16400);")
              : "OR length(ciphertext)<" + std::to_string(models::credential_limits::MinCiphertext)
                  + " OR length(ciphertext)>" + std::to_string(models::credential_limits::MaxCiphertext) + ";");
    if (!singleInteger(database, "SELECT count(id) FROM main.vault_metadata;", 1, error,
            "Préparation du comptage des métadonnées impossible")
        || !singleInteger(database,
            entryCheck.c_str(),
            0, error, "Préparation du contrôle des entrées impossible"))
        return false;
    return storage::checkSqliteIntegrity(database, error);
}

bool inspectSnapshotContents(sqlite3* database, SnapshotVaultContents& contents,
    std::string& error)
{
    SnapshotVaultContents observed;
    Statement metadata;
    if (!prepare(database, "SELECT vault_id FROM main.vault_metadata WHERE id=1;",
            metadata, error, "Préparation de la lecture du vault_id impossible")) return false;
    const int metadataCode = sqlite3_step(metadata.value);
    if (metadataCode != SQLITE_ROW)
        return sqlFailure(database, metadataCode,
            "Lecture du vault_id impossible", error);
    if (!blobOfSize(metadata.value, 0, 16))
        return fail(error, "vault_id incompatible avec PassWall V1.");
    std::memcpy(observed.vaultId.data(), sqlite3_column_blob(metadata.value, 0),
        observed.vaultId.size());
    const int metadataEnd = sqlite3_step(metadata.value);
    if (metadataEnd != SQLITE_DONE)
        return sqlFailure(database, metadataEnd,
            "Fin de lecture du vault_id impossible", error);

    Statement entries;
    if (!prepare(database, "SELECT EXISTS(SELECT entry_id FROM main.entries LIMIT 1);",
            entries, error, "Préparation de la détection des entrées impossible")) return false;
    const int entriesCode = sqlite3_step(entries.value);
    if (entriesCode != SQLITE_ROW)
        return sqlFailure(database, entriesCode,
            "Détection des entrées impossible", error);
    if (sqlite3_column_type(entries.value, 0) != SQLITE_INTEGER)
        return fail(error, "État de peuplement du coffre incompatible.");
    observed.hasEntries = sqlite3_column_int(entries.value, 0) != 0;
    const int entriesEnd = sqlite3_step(entries.value);
    if (entriesEnd != SQLITE_DONE)
        return sqlFailure(database, entriesEnd,
            "Fin de détection des entrées impossible", error);
    contents = observed;
    return true;
}

bool prevalidateVaultSourceImpl(const std::string& path, std::string& error,
    SnapshotSourceIdentity* identity, SnapshotVaultContents* contents,
    bool exhaustive, storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1)
{
    const bool v2 = version == storage::VaultSchemaVersion::V2;
    error.clear();
    if (identity) *identity = {};
    if (contents) *contents = {};
    try {
        if (!validPath(path)) return fail(error, "Chemin de sauvegarde invalide.");
        storage::VaultOperationGuard access;
        if (v2 && !access.tryAccess(path,error)) return false;
        const std::filesystem::path source(path);
        Descriptor parent;
        if (!openParent(source, parent, error)) return false;
        storage::VaultFilePin file;
        if (!file.open(path, storage::VaultFileMode::Readable, error)
            || !file.companions(storage::VaultCompanions::None, error)) return false;
        const auto& original = file.identity();
        struct stat named {}, opened {};
        if (::fstatat(parent.value, source.filename().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0
            || !storage::samePhysicalFile(original, named))
            return fail(error, "La sauvegarde a changé avant sa prévalidation.");

        Database database;
        SnapshotVaultContents observedContents;
        if (!openDatabase(path, true, database, file, storage::VaultCompanions::None, error, version))
            return false;
        if (v2) {
            const int code = sqlite3_exec(database.value,"BEGIN DEFERRED",nullptr,nullptr,nullptr);
            if (code != SQLITE_OK) return sqlFailure(database.value,code,"Prévalidation V2 : ouverture de la lecture impossible",error);
            if (!storage::validateVaultSchema(database.value,error,version)
                || sqlite3_get_autocommit(database.value) != 0
                || sqlite3_txn_state(database.value,"main") != SQLITE_TXN_READ)
                return fail(error,"Vue de prévalidation V2 non confirmée.");
        }
        if ((exhaustive && !validateSnapshot(database.value, error, version))
            || !validateMetadata(database.value, error, version)
            || (contents != nullptr
                && !inspectSnapshotContents(database.value, observedContents, error)))
            return false;
        if (v2) {
            const int code = sqlite3_exec(database.value,"COMMIT",nullptr,nullptr,nullptr);
            if (code != SQLITE_OK) return sqlFailure(database.value,code,"Prévalidation V2 : fin de lecture impossible",error);
            if (sqlite3_get_autocommit(database.value) == 0
                || sqlite3_txn_state(database.value,"main") != SQLITE_TXN_NONE)
                return fail(error,"Fin de prévalidation V2 non confirmée.");
        }
        if (database.close() != SQLITE_OK)
            return fail(error, "Fermeture du contrôle SQLite impossible.");

        if ((v2 && !access.matchesAccess(path,error)) || !file.companions(storage::VaultCompanions::None, error)
            || ::fstatat(parent.value, source.filename().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0
            || ::fstat(file.descriptor(), &opened) != 0
            || named.st_dev != original.st_dev || named.st_ino != original.st_ino
            || named.st_size != original.st_size
            || named.st_mtim.tv_sec != original.st_mtim.tv_sec
            || named.st_mtim.tv_nsec != original.st_mtim.tv_nsec
            || named.st_ctim.tv_sec != original.st_ctim.tv_sec
            || named.st_ctim.tv_nsec != original.st_ctim.tv_nsec
            || opened.st_dev != original.st_dev || opened.st_ino != original.st_ino
            || opened.st_size != original.st_size
            || opened.st_mtim.tv_sec != original.st_mtim.tv_sec
            || opened.st_mtim.tv_nsec != original.st_mtim.tv_nsec
            || opened.st_ctim.tv_sec != original.st_ctim.tv_sec
            || opened.st_ctim.tv_nsec != original.st_ctim.tv_nsec)
            return fail(error, "La sauvegarde a changé pendant sa prévalidation.");
        if (identity) *identity = {
            std::uint64_t(original.st_dev), std::uint64_t(original.st_ino)};
        if (contents) *contents = observedContents;
        return true;
    } catch (...) {
        try { error = "Prévalidation de la sauvegarde interrompue."; }
        catch (...) { error.clear(); }
        return false;
    }
}

} // namespace

bool VaultSnapshotService::prevalidateVaultSource(const std::string& path,
    std::string& error, SnapshotSourceIdentity* identity,
    SnapshotVaultContents* contents)
{
    return prevalidateVaultSourceImpl(path, error, identity, contents, true);
}

bool VaultSnapshotService::prevalidateV2VaultSource(const std::string& path,
    std::string& error, SnapshotSourceIdentity* identity)
{
    return prevalidateVaultSourceImpl(path,error,identity,nullptr,true,storage::VaultSchemaVersion::V2);
}

bool VaultSnapshotService::prevalidateVaultSourceLightweight(
    const std::string& path, std::string& error,
    SnapshotSourceIdentity* identity, SnapshotVaultContents* contents)
{
    return prevalidateVaultSourceImpl(path, error, identity, contents, false);
}

bool VaultSnapshotService::inspectDestinationDirectory(const std::string& path,
    SnapshotDirectoryIdentity& identity, std::string& error, SnapshotDestinationUse use)
{
    identity = {};
    if (!validPath(path)) return fail(error, "Chemin de destination invalide.");
    Descriptor parent;
    if (!openParent(std::filesystem::path(path) / ".passwall-probe", parent, error)) return false;
    struct stat status {};
    if (::fstat(parent.value, &status) != 0 || status.st_uid != ::geteuid()
        || (status.st_mode & 0022) != 0)
        return fail(error, "Le dossier de destination doit appartenir à l'utilisateur et être protégé en écriture.");
    struct statfs filesystem {};
    if (::fstatfs(parent.value, &filesystem) != 0)
        return posixFailure(error, "Identification du système de fichiers impossible");
    const auto method = backupPublicationMethod(filesystem.f_type);
    if (method == BackupPublicationMethod::Unsupported
        || (use == SnapshotDestinationUse::Replacement && method != BackupPublicationMethod::HardLink))
        return fail(error, "Destination non prise en charge pour cette opération (système de fichiers).");
    if (::faccessat(parent.value, ".", W_OK | X_OK, AT_EACCESS) != 0)
        return posixFailure(error, "Destination inaccessible en écriture");
    identity = {std::uint64_t(status.st_dev), std::uint64_t(status.st_ino)};
    return true;
}

bool VaultSnapshotService::createSnapshot(const std::string& sourcePath,
    const std::string& destinationPath, SnapshotResult& result, SnapshotCancellation cancellation,
    SnapshotVerification verification, const storage::VaultOperationGuard* reservation,
    const SnapshotDirectoryIdentity* expectedDirectory, const SnapshotSourceIdentity* expectedV2Source)
{
    result.publication = SnapshotPublication::NotPublished;
    result.publicationIdentityUnconfirmed = false;
    result.diagnostic.clear();
    auto& error = result.diagnostic;
    const auto version = expectedV2Source ? storage::VaultSchemaVersion::V2 : storage::VaultSchemaVersion::V1;
    if (expectedV2Source && (!verification.verify || !expectedDirectory || !expectedV2Source->inode))
        return fail(error, "Vérification et identités V2 obligatoires.");
    const auto cancelled = [&](SnapshotCheckpoint checkpoint) {
        if (!cancellation.requested || !cancellation.requested(cancellation.context, checkpoint))
            return false;
        result.publication = SnapshotPublication::CancelledBeforePublication;
        return true;
    };
    if (cancelled(SnapshotCheckpoint::BeforeWork)) return false;
    if (!validPath(sourcePath) || !validPath(destinationPath))
        return fail(error, "Des chemins absolus sans composante ambiguë sont requis.");
    storage::VaultOperationGuard ownedReservation;
    if (reservation) {
        const bool confirmed = reservation->matchesSnapshotAccess(sourcePath, error)
            || reservation->matchesReservation(sourcePath, error);
        if (!confirmed)
            return fail(error, "Accès réservé à la source non confirmé.");
    } else if (!ownedReservation.trySnapshotAccess(sourcePath, error)) {
        return false;
    }
    const bool managedRead = isManagedBackupZone(QString::fromStdString(sourcePath));
    storage::VaultFilePin sourcePin;
    if (!sourcePin.open(sourcePath, storage::VaultFileMode::Readable, error)) return false;
    if (expectedV2Source && *expectedV2Source != SnapshotSourceIdentity{
        std::uint64_t(sourcePin.identity().st_dev), std::uint64_t(sourcePin.identity().st_ino)})
        return fail(error, "Identité de la source V2 inattendue.");
    const auto sourceCompanions = managedRead || (sourcePin.identity().st_mode & 07777) == 0400
        ? storage::VaultCompanions::None : storage::VaultCompanions::AllowRollbackJournal;
    if (!sourcePin.companions(sourceCompanions, error)
        || (managedRead && !checkManagedBackupRead(sourcePath, error))) return false;
    const auto& liveReservation = reservation ? *reservation : ownedReservation;
    const auto sourceReserved = [&] {
        return liveReservation.matchesSnapshotAccess(sourcePath, error)
            || liveReservation.matchesReservation(sourcePath, error);
    };
    if (!sourceReserved()) return fail(error, "Accès réservé à la source devenu obsolète.");
    const std::filesystem::path source(sourcePath), destination(destinationPath);
    Descriptor sourceParent, parent;
    if (!openParent(source, sourceParent, error) || !openParent(destination, parent, error)) return false;
    struct stat parentStatus{};
    if (::fstat(parent.value, &parentStatus) != 0 || parentStatus.st_uid != ::geteuid()
        || (parentStatus.st_mode & 0022) != 0)
        return fail(error, "Le dossier de destination doit appartenir à l'utilisateur et être protégé en écriture.");
    if (expectedDirectory && *expectedDirectory != SnapshotDirectoryIdentity{
            std::uint64_t(parentStatus.st_dev), std::uint64_t(parentStatus.st_ino)})
        return fail(error, "Le support ou le dossier de destination a changé.");
    struct statfs filesystem{};
    if (::fstatfs(parent.value, &filesystem) != 0)
        return posixFailure(error, "Identification du système de fichiers impossible");
    const auto method = backupPublicationMethod(filesystem.f_type);
    if (method == BackupPublicationMethod::Unsupported)
        return fail(error, "Destination non prise en charge pour cette opération (système de fichiers).");
    struct stat existing{};
    if (::fstatat(parent.value, destination.filename().c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
        return fail(error, "La destination existe déjà ; aucun écrasement autorisé.");
    if (errno != ENOENT) return posixFailure(error, "Vérification de la destination impossible");
    if (!storage::checkVaultCompanionsAt(parent.value, destination.filename().string(),
            storage::VaultCompanions::None, error)) return false;
    // Reject unsupported directory synchronization BEFORE building a snapshot.
    if (::fsync(parent.value) != 0) return posixFailure(error, "Synchronisation du dossier indisponible");

    const auto& sourceStatus = sourcePin.identity();
    struct stat current {};
    if (::fstatat(sourceParent.value, source.filename().c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0
        || !storage::samePhysicalFile(current, sourceStatus))
        return fail(error, "La source a changé avant son ouverture.");

    StagingDirectory staging(parent.value);
    if (!staging.create(error)) return false;
    const std::string temporaryPath = (destination.parent_path() / staging.name / "snapshot.pwdb").string();
    Descriptor temporaryFile;
    temporaryFile.value = ::openat(staging.directory.value, "snapshot.pwdb",
        O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (temporaryFile.value < 0) return posixFailure(error, "Création du fichier temporaire impossible");
    staging.fileKnown = ::fstat(temporaryFile.value, &staging.fileIdentity) == 0;
    if (!staging.fileKnown || !storage::privateVaultFile(staging.fileIdentity, storage::VaultFileMode::Writable))
        return fail(error, "Le fichier temporaire ne possède pas les permissions privées requises.");
    storage::VaultFilePin temporaryPin;
    if (!temporaryPin.open(temporaryPath, storage::VaultFileMode::Writable, error)
        || !storage::samePhysicalFile(staging.fileIdentity, temporaryPin.identity()))
        return fail(error, "Fichier temporaire substitué avant ouverture SQLite.");

    Database from, to;
    if (!openDatabase(sourcePath, true, from, sourcePin, sourceCompanions, error, version)
        || !openDatabase(temporaryPath, false, to, temporaryPin, storage::VaultCompanions::None, error, version)) return false;
    if (!sourceReserved() || !sourcePin.unchanged(error) || !temporaryPin.unchanged(error))
        return fail(error, "Identité de la source ou de la destination devenue obsolète.");

    Backup backup;
    backup.value = sqlite3_backup_init(to.value, "main", from.value, "main");
    if (backup.value == nullptr)
        return sqlFailure(to.value, sqlite3_errcode(to.value), "Initialisation de l'instantané impossible", error);
    unsigned consecutiveContention = 0;
    int code;
    while (true) {
        if (cancelled(SnapshotCheckpoint::CopyStep)) return false;
        code = sqlite3_backup_step(backup.value, 16);
        if (code == SQLITE_DONE) break;
        if (code == SQLITE_OK) {
            // Progress (including SQLite's legitimate source restarts) is not
            // subject to a global time or iteration limit.
            consecutiveContention = 0;
        } else if ((code & 0xff) == SQLITE_BUSY || (code & 0xff) == SQLITE_LOCKED) {
            // Each BUSY call already uses the unchanged V1 busy_timeout. Bound
            // only consecutive failed attempts, never the healthy copy itself.
            if (++consecutiveContention >= 3) {
                backup.finish();
                return sqlFailure(to.value, code,
                    "Contention SQLite persistante après 3 tentatives consécutives", error);
            }
        } else {
            // Do not query the destination connection while backup is active.
            // finish() releases/rolls back the copy before diagnostic APIs.
            backup.finish();
            return sqlFailure(to.value, code, "Copie SQLite interrompue", error);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    code = backup.finish();
    if (code != SQLITE_OK) return sqlFailure(to.value, code, "Finalisation de l'instantané impossible", error);
    // No destination API calls were made while the backup handle was active.
    if (cancelled(SnapshotCheckpoint::BeforeValidation)) return false;
    if (!sourcePin.companions(sourceCompanions, error)
        || !temporaryPin.companions(storage::VaultCompanions::None, error)) return false;
    if (!storage::configureSqliteConnection(to.value, error, storage::SqliteConnectionProfile::ReadOnly, nullptr, version)
        || (!expectedV2Source && !validateSnapshot(to.value, error))) return false;
    code = to.close();
    if (code != SQLITE_OK) return sqlFailure(to.value, code, "Fermeture de la copie impossible", error);
    code = from.close();
    if (code != SQLITE_OK) return sqlFailure(from.value, code, "Fermeture de la source impossible", error);

    if (!expectedV2Source) {
        VaultKeyMetadata metadata;
        if (!storage::VaultStorage::readMetadata(temporaryPath, metadata, error)) return false;
        if (metadata.formatVersion != VaultFormatVersion || metadata.operationsLimit < 3
            || metadata.operationsLimit > 4 || metadata.memoryLimit < VaultArgon2Memory
            || metadata.memoryLimit > 2 * VaultArgon2Memory)
            return fail(error, "Métadonnées ou format du coffre incompatibles avec PassWall V1.");
    }
    if (verification.verify && !verification.verify(verification.context, temporaryPath, error))
        return false;
    if (!temporaryPin.companions(storage::VaultCompanions::None, error)) return false;
    if (::fsync(temporaryFile.value) != 0) return posixFailure(error, "Synchronisation de la copie impossible");
    if (temporaryFile.close() != 0) return posixFailure(error, "Fermeture du fichier temporaire impossible");
    if (cancelled(SnapshotCheckpoint::BeforePublication)) return false;
    if (!sourceReserved() || !sourcePin.companions(sourceCompanions, error)
        || !temporaryPin.companions(storage::VaultCompanions::None, error))
        return fail(error, "Identité physique ou compagnons modifiés avant publication.");
    // Always check the named destination directory, not only requests that
    // carried an external expectedDirectory (manual export also needs this).
    Descriptor namedParent;
    struct stat named {};
    if (!openParent(destination, namedParent, error) || ::fstat(namedParent.value, &named) != 0
        || !storage::samePhysicalFile(parentStatus, named))
        return fail(error, "La destination a disparu ou changé avant publication.");
    if (!storage::checkVaultCompanionsAt(parent.value, destination.filename().string(),
            storage::VaultCompanions::None, error)) return false;
    const int published = method == BackupPublicationMethod::RenameNoReplace
        ? ::renameat2(staging.directory.value, "snapshot.pwdb", parent.value,
            destination.filename().c_str(), RENAME_NOREPLACE)
        : ::linkat(staging.directory.value, "snapshot.pwdb", parent.value,
            destination.filename().c_str(), 0);
    if (published != 0)
        return posixFailure(error, "Publication sans écrasement impossible sur ce support");
    // No allocation, callback or throwing operation before recording this fact.
    result.publication = SnapshotPublication::PublishedDurabilityUnconfirmed;
    staging.publishedLink = method == BackupPublicationMethod::HardLink;
    struct stat publishedFile {};
    if (::fstatat(parent.value, destination.filename().c_str(), &publishedFile, AT_SYMLINK_NOFOLLOW) != 0
        || !storage::samePhysicalFile(staging.fileIdentity, publishedFile)
        || !S_ISREG(publishedFile.st_mode) || publishedFile.st_uid != ::geteuid()
        || (publishedFile.st_mode & 07777) != 0600
        || publishedFile.st_nlink != (staging.publishedLink ? 2 : 1)) {
        staging.preserve = true;
        result.publicationIdentityUnconfirmed = true;
        return fail(error, "Copie publiée ; identité de publication non confirmée.");
    }
    const bool cleaned = staging.cleanup();
    if (!cleaned) (void)staging.cleanup(); // retry only our owned staging, as on destruction
    if (::fsync(parent.value) != 0)
        return posixFailure(error, "Copie publiée ; durabilité du répertoire non confirmée");
    storage::VaultFilePin finalPin;
    if (!finalPin.open(destinationPath, storage::VaultFileMode::Writable, error)
        || !storage::samePhysicalFile(staging.fileIdentity, finalPin.identity())
        || !finalPin.companions(storage::VaultCompanions::None, error)) {
        staging.preserve = true;
        result.publicationIdentityUnconfirmed = true;
        return fail(error, "Copie publiée ; identité finale non confirmée.");
    }
    result.publication = SnapshotPublication::Published;
    if (!cleaned) error = "Copie publiée ; un temporaire privé n'a pas pu être supprimé.";
    return true;
}

} // namespace passwall::services
