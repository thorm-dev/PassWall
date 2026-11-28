
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_creation_internal.hpp"

#include "services/vault_key_service.hpp"
#include "services/credential_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "services/managed_backup_zone.hpp"
#include "storage/vault_storage.hpp"
#include "storage/vault_file_checks.hpp"
#include "storage/vault_operation_guard.hpp"

#include <sodium.h>
#include <QDir>
#include <QFileInfo>

#include <array>
#include <cerrno>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>
#include <fcntl.h>
#include <cstring>

#include <unistd.h>

namespace passwall::services {
namespace {
using namespace vault_creation_internal;

// Evidence belongs to the successful authentication, not to a later registry
// lookup. Keep the cooperative file/path guard live across the observation,
// and compare the vault_id authenticated by the key service. Failure to obtain
// this optional evidence is NOT an authorization to track another file.
void captureAuthenticatedIdentity(const std::string& path,
    const VaultKeyMetadata& metadata, const storage::VaultOperationGuard& access,
    VaultFileIdentity* output)
{
    if (!output) return;
    try {
        VaultFileIdentity observed;
        QString diagnostic;
        std::string failure;
        const auto normalized = QDir::cleanPath(QFileInfo(QString::fromStdString(path)).absoluteFilePath());
        const QByteArray authenticatedId(reinterpret_cast<const char*>(metadata.vaultId.data()),
            static_cast<qsizetype>(metadata.vaultId.size()));
        if (access.matchesAccess(path, failure)
            && VaultPreferencesStore::inspectVault(normalized, observed, diagnostic)
            && observed.vaultId == authenticatedId
            && access.matchesAccess(path, failure))
            *output = std::move(observed);
    } catch (...) {
        *output = {};
    }
}

} // namespace

bool VaultLifecycleService::createVault(
    const std::string& databasePath,
    std::string_view masterPassword,
    core::SecureBuffer& dataKey,
    std::string& error,
    VaultFileIdentity* authenticatedIdentity)
{
    if (authenticatedIdentity) *authenticatedIdentity = {};
    error.clear();
    dataKey = core::SecureBuffer(0);

    if (databasePath.empty() || masterPassword.empty()) {
        error = "Le chemin du coffre et le mot de passe maître sont obligatoires.";
        return false;
    }

    if (!checkIndependentVaultDestination(databasePath, error)) return false;
    storage::VaultOperationGuard access;
    if (!access.tryAccess(databasePath, error)) return false;
    if (!storage::checkVaultCompanions(databasePath, storage::VaultCompanions::None, error)) return false;
    if (!core::CryptoEngine::initialize()) {
        error = "Impossible d'initialiser le moteur cryptographique.";
        return false;
    }

    const std::filesystem::path finalPath(databasePath);
    const std::filesystem::path parentPath =
        finalPath.parent_path().empty()
            ? std::filesystem::path(".")
            : finalPath.parent_path();

    if (finalPath.filename().empty()) {
        error = "Le chemin du coffre doit désigner un fichier.";
        return false;
    }

    std::error_code filesystemError;

    if (!std::filesystem::is_directory(parentPath, filesystemError) ||
        filesystemError) {
        error = "Le dossier de destination n'existe pas ou est inaccessible.";
        return false;
    }

    const std::string temporaryPath = makeTemporaryPath(
        std::filesystem::path(
            parentPath / finalPath.filename()));

    const auto* passwordBytes =
        reinterpret_cast<const unsigned char*>(masterPassword.data());

    const auto password = std::span<const unsigned char>(
        passwordBytes, masterPassword.size());

    VaultKeyMetadata metadata;
    core::SecureBuffer candidateKey(0);

    const core::CryptoError cryptoResult =
        VaultKeyService::create(password, metadata, candidateKey);

    if (cryptoResult != core::CryptoError::None) {
        error = cryptoResult == core::CryptoError::MemoryAccessProtectionFailed
            ? "Le système refuse de protéger les accès à la clé en mémoire."
            : cryptoResult == core::CryptoError::MemoryProtectionFailed
            ? "Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable."
            : "Impossible de générer les clés du coffre.";
        return false;
    }

    TemporaryFiles temporaryFiles(temporaryPath);
    if (!storage::VaultStorage::createSchema(temporaryPath, error, &temporaryFiles.pin)) {
        return false;
    }
    // createSchema owns cleanup until it has successfully created the file.
    // In particular, a failed exclusive creation must not remove another file.
    temporaryFiles.active = true;

    if (!storage::VaultStorage::writeMetadata(
            temporaryPath, metadata, error, &temporaryFiles.pin)) {
        return false;
    }


    storage::VaultFilePin publishedPin;
    if (!publish(databasePath, temporaryPath, parentPath, temporaryFiles, access, publishedPin, error))
        return false;

    // The initial guard predates publication (no inode lock yet). Obtain a
    // fresh shared capability for the final name without releasing the old one.
    if (authenticatedIdentity) {
        try {
            storage::VaultOperationGuard publishedAccess;
            std::string diagnostic;
            if (publishedAccess.tryAccess(databasePath, diagnostic))
                captureAuthenticatedIdentity(databasePath, metadata, publishedAccess,
                    authenticatedIdentity);
        } catch (...) {
            *authenticatedIdentity = {};
        }
    }
    if (!publishedPin.unchanged(error)) {
        if (authenticatedIdentity) *authenticatedIdentity = {};
        return false;
    }
    // Le coffre final est publié, synchronisé et admissible.
    dataKey = std::move(candidateKey);
    return true;

}

bool VaultLifecycleService::unlockVault(
    const std::string& databasePath,
    std::string_view masterPassword,
    core::SecureBuffer& dataKey,
    std::string& error,
    VaultFileIdentity* authenticatedIdentity)
{
    if (authenticatedIdentity) *authenticatedIdentity = {};
    error.clear();
    dataKey = core::SecureBuffer(0);

    if (databasePath.empty() || masterPassword.empty()) {
        error = "Le chemin du coffre et le mot de passe maître sont obligatoires.";
        return false;
    }

    storage::VaultOperationGuard access;
    if (!access.tryAccess(databasePath, error)) return false;
    const bool managedRead = isManagedBackupZone(QString::fromStdString(databasePath));
    const auto companions = managedRead ? storage::VaultCompanions::None : storage::VaultCompanions::AllowRollbackJournal;
    storage::VaultFilePin pin;
    if (!pin.open(databasePath, managedRead ? storage::VaultFileMode::Readable : storage::VaultFileMode::Writable, error)
        || !pin.companions(companions, error)) return false;
    services::VaultKeyMetadata metadata;

    if (!storage::VaultStorage::readMetadataAdmitted(
            databasePath, access, metadata, error) || !pin.unchanged(error)) {
        return false;
    }

    const auto* passwordBytes =
        reinterpret_cast<const unsigned char*>(masterPassword.data());

    const auto password = std::span<const unsigned char>(
        passwordBytes, masterPassword.size());

    core::SecureBuffer candidateKey(0);
    const core::CryptoError result =
        VaultKeyService::unlock(password, metadata, candidateKey);

    if (result == core::CryptoError::None) {
        // Keep the derived key in a local wipe-on-exit candidate until all
        // physical checks have succeeded, including possible diagnostic exceptions.
        if (!CredentialService::verifyForUnlock(databasePath, candidateKey, metadata, pin, error)) {
            error = "Impossible de vérifier le coffre. " + error;
            return false;
        }
        captureAuthenticatedIdentity(databasePath, metadata, access, authenticatedIdentity);
        if (!access.matchesAccess(databasePath, error) || !pin.companions(companions, error)) {
            if (authenticatedIdentity) *authenticatedIdentity = {};
            return storage::fileCheckFailure(error, "Identité physique du coffre changée pendant l'authentification.");
        }
        dataKey = std::move(candidateKey);
        return true;
    }

    if (result == core::CryptoError::AuthenticationFailed) {
        error = "Mot de passe maître incorrect ou données cryptographiques altérées.";
    } else if (result == core::CryptoError::MemoryAccessProtectionFailed) {
        error = "Le système refuse de protéger les accès à la clé en mémoire.";
    } else if (result == core::CryptoError::MemoryProtectionFailed) {
        error = "Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable.";
    } else if (result == core::CryptoError::InvalidInput) {
        error = "Le format du coffre ou ses paramètres sont incompatibles ou invalides.";
    } else {
        error = "Impossible de déverrouiller le coffre.";
    }

    return false;
}

} // namespace passwall::services
