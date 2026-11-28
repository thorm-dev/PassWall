#pragma once
// Common R3 private-file publication boundary; V1 and the V2 candidate use it.
#include "storage/vault_file_checks.hpp"
#include "storage/vault_operation_guard.hpp"
#include <sodium.h>
#include <array>
#include <cstring>
#include <filesystem>
namespace passwall::services::vault_creation_internal {
inline std::string makeTemporaryPath(const std::filesystem::path& finalPath)
{
    std::array<unsigned char, 16> randomBytes{};
    randombytes_buf(randomBytes.data(), randomBytes.size());

    char hexadecimal[crypto_generichash_BYTES * 2 + 1]{};
    sodium_bin2hex(
        hexadecimal,
        sizeof(hexadecimal),
        randomBytes.data(),
        randomBytes.size());

    sodium_memzero(randomBytes.data(), randomBytes.size());

    const std::string temporaryName =
        "." + finalPath.filename().string() +
        ".tmp-" + hexadecimal;

    return (finalPath.parent_path() / temporaryName).string();
}

struct TemporaryFiles {
    // Allocate paths before acquiring any file. Cleanup must not allocate,
    // including when an error message itself throws std::bad_alloc.
    const std::array<std::string, 4> paths;
    bool active = false;
    storage::VaultFilePin pin;

    explicit TemporaryFiles(const std::string& path)
        : paths{path, path + "-journal", path + "-wal", path + "-shm"} {}
    TemporaryFiles(const TemporaryFiles&) = delete;
    TemporaryFiles& operator=(const TemporaryFiles&) = delete;
    ~TemporaryFiles() noexcept
    {
        if (!active) return;
        for (std::size_t i = 1; i < paths.size(); ++i) {
            struct stat companion {};
            if (::lstat(paths[i].c_str(), &companion) == 0 || errno != ENOENT) return;
        }
        (void)storage::unlinkOwnedVault(paths[0].c_str(), pin.identity());
    }
};


inline bool syncFile(const std::string& path, const storage::VaultFilePin& pin, std::string& error)
{
    if (!pin.companions(storage::VaultCompanions::None, error)) return false;
    const int fd = ::open(
        path.c_str(),
        O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);

    if (fd == -1) {
        error = "Impossible d'ouvrir le coffre pour synchronisation : ";
        error += std::strerror(errno);
        return false;
    }

    struct stat opened {};
    if (::fstat(fd, &opened) != 0 || !storage::privateVaultFile(opened, storage::VaultFileMode::Writable)
        || !storage::samePhysicalFile(opened, pin.identity())) {
        ::close(fd);
        return storage::fileCheckFailure(error, "Fichier temporaire substitué avant synchronisation.");
    }

    if (::fsync(fd) != 0) {
        const int savedErrno = errno;
        ::close(fd);

        error = "Impossible de synchroniser le fichier du coffre : ";
        error += std::strerror(savedErrno);
        return false;
    }

    if (::close(fd) != 0) {
        error = "Impossible de fermer le fichier après synchronisation.";
        return false;
    }

    return true;
}

inline bool syncDirectory(
    const std::filesystem::path& path,
    std::string& error)
{
    const int fd = ::open(
        path.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    if (fd == -1) {
        error = "Impossible d'ouvrir le dossier du coffre : ";
        error += std::strerror(errno);
        return false;
    }

    if (::fsync(fd) != 0) {
        const int savedErrno = errno;
        ::close(fd);

        error = "Impossible de synchroniser le dossier du coffre : ";
        error += std::strerror(savedErrno);
        return false;
    }

    if (::close(fd) != 0) {
        error = "Impossible de fermer le dossier après synchronisation.";
        return false;
    }

    return true;
}


inline bool publish(const std::string& databasePath, const std::string& temporaryPath,
    const std::filesystem::path& parentPath, TemporaryFiles& temporaryFiles,
    const storage::VaultOperationGuard& access, storage::VaultFilePin& publishedPin,
    std::string& error)
{
    if (!syncFile(temporaryPath, temporaryFiles.pin, error)) {
        return false;
    }

    if (!temporaryFiles.pin.companions(storage::VaultCompanions::None, error)
        || !storage::checkVaultCompanions(databasePath, storage::VaultCompanions::None, error)
        || !access.matchesAccess(databasePath, error))
        return storage::fileCheckFailure(error, "Identité de création ou destination devenue obsolète.");

    // link() échoue si la destination existe : aucun écrasement.
    if (::link(temporaryPath.c_str(), databasePath.c_str()) != 0) {
        error = errno == EEXIST
            ? "Un fichier existe déjà à cet emplacement."
            : "Impossible de publier le coffre à son emplacement final.";

        return false;
    }

    // Publication is irreversible here: retain the existing post-publication
    // diagnostics, and never remove the final vault on a later failure.
    temporaryFiles.active = false;
    struct stat published {};
    if (::lstat(databasePath.c_str(), &published) != 0
        || !storage::samePhysicalFile(temporaryFiles.pin.identity(), published)
        || !S_ISREG(published.st_mode) || published.st_uid != ::geteuid()
        || published.st_nlink != 2 || (published.st_mode & 07777) != 0600)
        return storage::fileCheckFailure(error, "Coffre publié mais identité non confirmée ; conservez les fichiers.");
    const bool temporaryRemoved = storage::unlinkOwnedVault(temporaryPath.c_str(), temporaryFiles.pin.identity(), true);

    std::string syncError;

    if (!syncDirectory(parentPath, syncError)) {
        error =
            "Le coffre a été publié, mais la synchronisation du dossier "
            "a échoué. La durabilité après une panne n'est pas garantie. "
            + syncError;
        return false;
    }

    // Publication alone is not admission: the ordinary business paths now
    // require a single physical name. Preserve both names on cleanup failure,
    // but do not return a key or announce a usable vault.
    if (!temporaryRemoved) {
        error =
            "Le coffre a été publié, mais son lien temporaire n'a pas pu "
            "être supprimé. Conservez le fichier final. Vérifiez le lien "
            "temporaire avant de le supprimer : " + temporaryPath
            + ". L'ouverture est refusée tant que le coffre a plusieurs liens physiques.";
        return false;
    }
    if (!publishedPin.open(databasePath, storage::VaultFileMode::Writable, error)
        || !storage::samePhysicalFile(temporaryFiles.pin.identity(), publishedPin.identity())
        || !publishedPin.companions(storage::VaultCompanions::None, error))
        return storage::fileCheckFailure(error, "Coffre publié mais admission physique non confirmée.");

    return true;
}
} // namespace passwall::services::vault_creation_internal
