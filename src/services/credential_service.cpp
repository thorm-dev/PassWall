
#include "services/credential_service.hpp"
#include "services/credential_transaction_internal.hpp"
#include "storage/vault_operation_guard.hpp"

#include "services/vault_key_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "services/managed_backup_zone.hpp"
#include "storage/vault_storage.hpp"
#include "storage/sqlite_connection_config.hpp"
#include "storage/sqlite_file_checks.hpp"

#include <sqlite3.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace passwall::services {
namespace {
using namespace credential_internal;

using models::Credential;
using models::CredentialSummary;
using models::EntryId;
using core::CryptoEngine;
using core::CryptoError;
using core::EncryptedData;
using core::SecureBuffer;

std::atomic<quint64> commitGeneration{0};

void wipeString(std::string& value) noexcept
{
    if (!value.empty()) {
        sodium_memzero(value.data(), value.size());
    }
    value.clear();
}

void wipeCredential(Credential& credential) noexcept
{
    credential.clear();
}

class CredentialWiper final {
public:
    explicit CredentialWiper(Credential& credential) noexcept
        : credential_(credential)
    {
    }

    ~CredentialWiper() { wipeCredential(credential_); }

    CredentialWiper(const CredentialWiper&) = delete;
    CredentialWiper& operator=(const CredentialWiper&) = delete;

private:
    Credential& credential_;
};

class CredentialVectorWiper final {
public:
    explicit CredentialVectorWiper(std::vector<Credential>& credentials) noexcept
        : credentials_(credentials)
    {
    }

    ~CredentialVectorWiper()
    {
        for (auto& credential : credentials_) {
            wipeCredential(credential);
        }
    }

    CredentialVectorWiper(const CredentialVectorWiper&) = delete;
    CredentialVectorWiper& operator=(const CredentialVectorWiper&) = delete;

private:
    std::vector<Credential>& credentials_;
};

constexpr std::uint32_t EntryFormatVersion = 1;
constexpr std::size_t FieldCount = 5;
constexpr std::size_t HeaderSize = 4 + FieldCount * 4;
namespace limits = models::credential_limits;
constexpr std::size_t MaxPlaintextSize = limits::MaxPlaintext;
static_assert(HeaderSize == 24 && FieldCount == limits::FieldCharacters.size());
static_assert(MaxPlaintextSize + core::AuthenticationTagSize == limits::MaxCiphertext);
constexpr std::size_t AadSize = 52;

constexpr std::array<unsigned char, 4> Magic = {
    'P', 'W', 'C', '1'
};

constexpr std::array<unsigned char, 16> EntryPurpose = {
    'P', 'W', '-', 'E', 'N', 'T', 'R', 'Y',
    '-', 'E', 'N', 'C', '-', 'v', '1', 0
};

struct Statement {
    sqlite3_stmt* handle = nullptr;

    ~Statement()
    {
        if (handle != nullptr) {
            sqlite3_finalize(handle);
        }
    }

    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
};

bool prepare(
    sqlite3* database,
    const char* sql,
    Statement& statement,
    std::string& error, CredentialFailure* failure = nullptr)
{
    const int result = sqlite3_prepare_v2(database, sql, -1, &statement.handle, nullptr);
    if (result != SQLITE_OK)
        return sqlError(database, result, "Préparation SQL", error, failure);

    return true;
}

bool validKey(const SecureBuffer& key)
{
    return key.size() == core::KeySize;
}

void writeU32(unsigned char* destination, std::uint32_t value)
{
    destination[0] = static_cast<unsigned char>(value & 0xFF);
    destination[1] = static_cast<unsigned char>((value >> 8) & 0xFF);
    destination[2] = static_cast<unsigned char>((value >> 16) & 0xFF);
    destination[3] = static_cast<unsigned char>((value >> 24) & 0xFF);
}

std::uint32_t readU32(const unsigned char* source)
{
    return static_cast<std::uint32_t>(source[0])
        | (static_cast<std::uint32_t>(source[1]) << 8)
        | (static_cast<std::uint32_t>(source[2]) << 16)
        | (static_cast<std::uint32_t>(source[3]) << 24);
}

std::array<unsigned char, AadSize> makeAssociatedData(
    const services::VaultKeyMetadata& metadata,
    const EntryId& entryId)
{
    std::array<unsigned char, AadSize> aad{};

    std::copy(
        metadata.vaultId.begin(),
        metadata.vaultId.end(),
        aad.begin());

    std::copy(
        entryId.begin(),
        entryId.end(),
        aad.begin() + 16);

    writeU32(aad.data() + 32, EntryFormatVersion);

    std::copy(
        EntryPurpose.begin(),
        EntryPurpose.end(),
        aad.begin() + 36);

    return aad;
}

bool serialize(
    const Credential& credential,
    SecureBuffer& plaintext,
    std::string& error)
{
    if (!CredentialService::validate(credential, error)) {
        return false;
    }

    const auto fields = credential.views();

    std::size_t totalSize = HeaderSize;

    for (const auto field : fields) {
        if (field.size() >
            std::numeric_limits<std::uint32_t>::max()) {
            error = "Un champ est trop volumineux.";
            return false;
        }

        if (totalSize > MaxPlaintextSize - field.size()) {
            error = "L'identifiant est trop volumineux.";
            return false;
        }

        totalSize += field.size();
    }

    if (totalSize > MaxPlaintextSize) {
        error = "L'identifiant est trop volumineux.";
        return false;
    }

    try {
        plaintext = SecureBuffer(totalSize);
    } catch (const core::MemoryProtectionError&) {
        error = "Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable.";
        return false;
    } catch (...) {
        error = "Impossible d'allouer la mémoire sécurisée.";
        return false;
    }

    unsigned char* output = plaintext.data();

    std::copy(Magic.begin(), Magic.end(), output);
    std::size_t offset = 4;

    for (const auto field : fields) {
        writeU32(
            output + offset,
            static_cast<std::uint32_t>(field.size()));
        offset += 4;
    }

    for (const auto field : fields) {
        if (!field.empty()) {
            std::memcpy(
                output + offset,
                field.data(),
                field.size());
        }

        offset += field.size();
    }

    return true;
}

bool deserialize(
    SecureBuffer& buffer,
    const EntryId& entryId,
    Credential& credential,
    std::string& error, CredentialFailure* failure = nullptr)
{
    const std::span<const unsigned char> plaintext(buffer.data(), buffer.size());
    if (plaintext.size() < HeaderSize ||
        plaintext.size() > MaxPlaintextSize ||
        !std::equal(
            Magic.begin(),
            Magic.end(),
            plaintext.begin())) {
        markUnsafe(failure);
        error = "Le contenu déchiffré est invalide.";
        return false;
    }

    std::array<std::uint32_t, FieldCount> lengths{};
    std::size_t offset = 4;
    std::size_t payloadSize = 0;

    for (std::size_t i = 0; i < FieldCount; ++i) {
        lengths[i] = readU32(plaintext.data() + offset);
        offset += 4;

        if (lengths[i] > 4 * limits::FieldCharacters[i] ||
            payloadSize > MaxPlaintextSize - lengths[i]) {
            markUnsafe(failure);
            error = "Les longueurs des champs sont invalides.";
            return false;
        }

        payloadSize += lengths[i];
    }

    if (HeaderSize + payloadSize != plaintext.size()) {
        markUnsafe(failure);
        error = "La structure de l'identifiant est invalide.";
        return false;
    }

    Credential candidate;
    CredentialWiper candidateWiper(candidate);
    candidate.id = entryId;
    candidate.version = EntryFormatVersion;

    candidate.adoptPlaintext(std::move(buffer), HeaderSize, lengths);

    if (!CredentialService::validate(candidate, error)) {
        markUnsafe(failure);
        return false;
    }
    wipeCredential(credential);
    credential = std::move(candidate);
    return true;
}

bool bindEntryId(
    sqlite3_stmt* statement,
    int index,
    const EntryId& entryId,
    sqlite3* database,
    std::string& error)
{
    const int result = sqlite3_bind_blob(
            statement,
            index,
            entryId.data(),
            static_cast<int>(entryId.size()),
            SQLITE_TRANSIENT);
    if (result != SQLITE_OK)
        return sqlError(database, result, "Liaison de l'identifiant", error);

    return true;
}

bool keyProtectionFailure(std::string& error, CredentialFailure* failure) noexcept
{
    if (failure && *failure == CredentialFailure::None) *failure = CredentialFailure::MemoryProtectionLost;
    // The security outcome must survive even a failed diagnostic allocation.
    try {
        error = "La protection de la clé en mémoire a échoué. Déverrouillez à nouveau le coffre après avoir vérifié le système.";
    } catch (...) { error.clear(); }
    return false;
}

bool encryptCredential(
    const services::VaultKeyMetadata& metadata,
    const SecureBuffer& dataKey,
    const Credential& credential,
    const EntryId& entryId,
    EncryptedData& encrypted,
    std::string& error, CredentialFailure* failure)
{
    SecureBuffer plaintext(0);

    if (!serialize(credential, plaintext, error)) {
        return false;
    }

    const auto aad = makeAssociatedData(metadata, entryId);

    auto access = dataKey.readAccess();
    if (!access) return keyProtectionFailure(error, failure);

    const CryptoError result = CryptoEngine::encrypt(
        std::span<const unsigned char>(
            plaintext.data(), plaintext.size()),
        std::span<const unsigned char>(aad.data(), aad.size()),
        access.bytes(),
        encrypted);
    if (!access.finish()) {
        encrypted = EncryptedData{};
        return keyProtectionFailure(error, failure);
    }

    if (result != CryptoError::None) {
        error = "Le chiffrement de l'identifiant a échoué.";
        return false;
    }

    return true;
}

bool decryptCredential(
    const services::VaultKeyMetadata& metadata,
    const SecureBuffer& dataKey,
    const EntryId& entryId,
    std::uint32_t version,
    const EncryptedData& encrypted,
    Credential& credential,
    std::string& error, CredentialFailure* failure = nullptr, bool* memoryProtectionFailed = nullptr)
{
    if (version != EntryFormatVersion) {
        markUnsafe(failure);
        error = "La version de cet identifiant n'est pas prise en charge.";
        return false;
    }

    const auto aad = makeAssociatedData(metadata, entryId);

    SecureBuffer plaintext(0);

    auto access = dataKey.readAccess();
    if (!access) return keyProtectionFailure(error, failure);

    const CryptoError result = CryptoEngine::decrypt(
        encrypted,
        std::span<const unsigned char>(aad.data(), aad.size()),
        access.bytes(),
        plaintext);
    if (!access.finish()) return keyProtectionFailure(error, failure);

    if (result == CryptoError::MemoryProtectionFailed) {
        if (memoryProtectionFailed) *memoryProtectionFailed = true;
        error = "Le système refuse de verrouiller la mémoire sensible. Vérifiez la limite de mémoire verrouillable.";
        return false;
    }
    if (result == CryptoError::AllocationFailed) {
        error = "Impossible d'allouer la mémoire sécurisée.";
        return false;
    }
    if (result != CryptoError::None) {
        if (result == CryptoError::AuthenticationFailed || result == CryptoError::InvalidInput) markUnsafe(failure);
        error = "Impossible d'authentifier l'identifiant. "
                "La clé est incorrecte ou les données ont été modifiées.";
        return false;
    }

    return deserialize(
        plaintext,
        entryId,
        credential,
        error, failure);
}

bool readEntry(
    sqlite3* database,
    const services::VaultKeyMetadata& metadata,
    const SecureBuffer& dataKey,
    const EntryId& entryId,
    Credential& credential,
    std::string& error, CredentialFailure* failure = nullptr, bool* memoryProtectionFailed = nullptr)
{
    Statement statement;

    if (!prepare(
            database,
            "SELECT entry_version, nonce, ciphertext "
            "FROM entries WHERE entry_id = ?;",
            statement,
            error, failure)) {
        return false;
    }

    if (!bindEntryId(statement.handle, 1, entryId, database, error)) {
        return false;
    }

    const int result = sqlite3_step(statement.handle);

    if (result != SQLITE_ROW) {
        if (result != SQLITE_DONE) {
            if ((result & 0xff) == SQLITE_TOOBIG) markUnsafe(failure);
            return sqlError(database, result, "Lecture de l'identifiant", error, failure);
        }
        error = "Cet identifiant n'existe pas.";
        return false;
    }

    if (sqlite3_column_type(statement.handle, 0) != SQLITE_INTEGER ||
        sqlite3_column_type(statement.handle, 1) != SQLITE_BLOB ||
        sqlite3_column_type(statement.handle, 2) != SQLITE_BLOB) {
        markUnsafe(failure);
        error = "L'enregistrement SQLite est invalide.";
        return false;
    }

    const sqlite3_int64 storedVersion =
        sqlite3_column_int64(statement.handle, 0);

    const int nonceSize = sqlite3_column_bytes(statement.handle, 1);
    const int ciphertextSize = sqlite3_column_bytes(statement.handle, 2);

    if (storedVersion <= 0 ||
        storedVersion > std::numeric_limits<std::uint32_t>::max() ||
        nonceSize != static_cast<int>(core::NonceSize) ||
        ciphertextSize < static_cast<int>(limits::MinCiphertext) ||
        ciphertextSize > static_cast<int>(limits::MaxCiphertext) ||
        sqlite3_column_blob(statement.handle, 1) == nullptr ||
        sqlite3_column_blob(statement.handle, 2) == nullptr) {
        if (sqlite3_errcode(database) == SQLITE_NOMEM)
            return sqlError(database, SQLITE_NOMEM, "Lecture de l'identifiant", error, failure);
        markUnsafe(failure);
        error = "L'enregistrement SQLite est corrompu.";
        return false;
    }

    EncryptedData encrypted;

    std::copy_n(
        static_cast<const unsigned char*>(
            sqlite3_column_blob(statement.handle, 1)),
        encrypted.nonce.size(),
        encrypted.nonce.begin());

    const auto* ciphertext =
        static_cast<const unsigned char*>(
            sqlite3_column_blob(statement.handle, 2));

    try {
        encrypted.ciphertext.assign(
            ciphertext,
            ciphertext + ciphertextSize);
    } catch (...) {
        error = "Mémoire insuffisante pour lire l'identifiant.";
        return false;
    }

    return decryptCredential(
        metadata,
        dataKey,
        entryId,
        static_cast<std::uint32_t>(storedVersion),
        encrypted,
        credential,
        error, failure, memoryProtectionFailed);
}

bool insertEncrypted(
    sqlite3* database,
    const EntryId& entryId,
    const EncryptedData& encrypted,
    std::string& error, CredentialFailure* failure = nullptr)
{
    Statement statement;

    if (!prepare(
            database,
            "INSERT INTO entries "
            "(entry_id, entry_version, nonce, ciphertext) "
            "VALUES (?, ?, ?, ?);",
            statement,
            error, failure)) {
        return false;
    }

    if (!bindEntryId(
            statement.handle, 1, entryId, database, error)) {
        return false;
    }

    int result;
    if ((result = sqlite3_bind_int64(
            statement.handle, 2, EntryFormatVersion)) != SQLITE_OK ||
        (result = sqlite3_bind_blob(
            statement.handle,
            3,
            encrypted.nonce.data(),
            static_cast<int>(encrypted.nonce.size()),
            SQLITE_TRANSIENT)) != SQLITE_OK ||
        (result = sqlite3_bind_blob(
            statement.handle,
            4,
            encrypted.ciphertext.data(),
            static_cast<int>(encrypted.ciphertext.size()),
            SQLITE_TRANSIENT)) != SQLITE_OK)
        return sqlError(database, result, "Liaison pour INSERT", error, failure);

    result = sqlite3_step(statement.handle);
    if (result != SQLITE_DONE)
        return sqlError(database, result, "INSERT", error, failure);

    return true;
}

bool loadMetadata(
    const std::string& databasePath,
    services::VaultKeyMetadata& metadata,
    std::string& error,
    const storage::VaultOperationGuard* admittedAccess = nullptr, CredentialFailure* failure = nullptr)
{
    bool invalid = false;
    const bool success = admittedAccess
        ? storage::VaultStorage::readMetadataAdmitted(databasePath, *admittedAccess, metadata, error, &invalid)
        : storage::VaultStorage::readMetadata(databasePath, metadata, error, &invalid);
    if (invalid) markUnsafe(failure);
    return success;
}

// Keep the same physical file and the ordinary cooperative access live across
// the metadata read and the second SQLite connection used for entry reads.
bool loadReadMetadata(const std::string& path, storage::VaultOperationGuard& access,
    storage::VaultFilePin& pin, VaultKeyMetadata& metadata, std::string& error, CredentialFailure* failure = nullptr)
{
    const bool managedRead = isManagedBackupZone(QString::fromStdString(path));
    return access.tryAccess(path, error)
        && pin.open(path, managedRead ? storage::VaultFileMode::Readable : storage::VaultFileMode::Writable, error)
        && loadMetadata(path, metadata, error, &access, failure)
        && pin.unchanged(error);
}

bool prepareMutation(const std::string& path, storage::VaultOperationGuard& access,
                     std::string& error, BackupTriggerMode triggerMode,
                     const VaultFileIdentity* expectedIdentity)
{
    if (!checkIndependentVaultMutation(path, error)) return false;
    QString failure;
    const VaultPreferencesStore store;
    bool admitted = false;
    switch (triggerMode) {
    case BackupTriggerMode::Generational:
        admitted = store.admitGenerationalMutation(
            QString::fromStdString(path), access, failure, expectedIdentity);
        break;
    default:
        failure = QStringLiteral("Politique de sauvegarde inconnue.");
        break;
    }
    if (admitted) return true;
    error = std::string("Modification refusée (admission du coffre) : ")
        + failure.toStdString();
    return false;
}

// The session identity is not a key or an authorization on its own. Compare
// the observed lineage and revalidate the live cooperative guard before SQL
// writes, in addition to the physical mutation admission.
bool verifyMutationSession(const std::string& path, const VaultFileIdentity* expected,
    const VaultKeyMetadata& metadata, const storage::VaultOperationGuard& access,
    std::string& error)
{
    if (!expected) return true;
    const QByteArray observed(reinterpret_cast<const char*>(metadata.vaultId.data()),
        static_cast<qsizetype>(metadata.vaultId.size()));
    if (expected->vaultId != observed) {
        error = "Lignée de la session authentifiée modifiée ; modification refusée.";
        return false;
    }
    if (!access.matchesAccess(path, error)) {
        if (error.empty()) error = "Admission physique de la session authentifiée devenue obsolète.";
        return false;
    }
    return true;
}

void notifyCommitted(CredentialEvents& events, const QString& databasePath,
                     CredentialMutation mutation) noexcept
{
    // A confirmed business result must never be reported as failed because an
    // in-process observer misbehaved after COMMIT. Qt slots are expected not to
    // throw; keep the storage contract conservative if one nevertheless does.
    const quint64 generation = commitGeneration.fetch_add(1, std::memory_order_acq_rel) + 1;
    try {
        emit events.committed(databasePath, mutation, generation);
    } catch (...) {
    }
}

} // namespace

CredentialEvents& CredentialService::events()
{
    static CredentialEvents value;
    static const int registered = qRegisterMetaType<CredentialMutation>();
    (void)registered;
    return value;
}

quint64 CredentialService::currentCommitGeneration() noexcept
{
    return commitGeneration.load(std::memory_order_acquire);
}

bool CredentialService::validate(const Credential& credential, std::string& error)
{
    error.clear();
    const std::array<std::string_view, FieldCount> fields{
        credential.title, credential.url, credential.username, credential.password, credential.notes};
    constexpr std::array<const char*, FieldCount> names{
        "Titre", "URL", "Identifiant", "Mot de passe", "Notes"};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto maximum = limits::FieldCharacters[i];
        if (fields[i].size() > 4 * maximum || !limits::validUtf8(fields[i], maximum)) {
            // Only inspect malformed/over-limit text a second time when its
            // byte length is already bounded. Never include a field value.
            if (fields[i].size() <= 4 * maximum && !limits::validUtf8(fields[i]))
                error = std::string(names[i]) + " : texte Unicode invalide.";
            else
                error = std::string(names[i]) + " : maximum " + std::to_string(maximum) + " caractères.";
            return false;
        }
    }
    if (!limits::containsNonWhitespace(credential.title)) {
        error = "Le titre est obligatoire et ne doit pas contenir uniquement des espaces.";
        return false;
    }
    if (!limits::containsNonWhitespace(credential.username)) {
        error = "Le nom d'utilisateur est obligatoire et ne doit pas contenir uniquement des espaces.";
        return false;
    }
    if (credential.password.empty()) {
        error = "Le mot de passe est obligatoire.";
        return false;
    }
    return true;
}

bool CredentialService::add(
    const std::string& databasePath,
    SecureBuffer& dataKey,
    Credential& credential,
    std::string& error,
    BackupTriggerMode triggerMode,
    const VaultFileIdentity* expectedIdentity, CredentialFailure* failure)
{
    MutationSafety safety(dataKey, failure);
    error.clear();

    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    if (!validate(credential, error)) {
        return false;
    }

    storage::VaultOperationGuard mutation;
    if (expectedIdentity && triggerMode != BackupTriggerMode::Generational) {
        error = "Identité de session incompatible avec la politique de modification.";
        return false;
    }
    if (!prepareMutation(databasePath, mutation, error, triggerMode, expectedIdentity)) return false;
    const bool generationalAdmission = triggerMode == BackupTriggerMode::Generational;

    services::VaultKeyMetadata metadata{};

    if (!loadMetadata(databasePath, metadata, error,
            generationalAdmission ? &mutation : nullptr, &safety.failure)) {
        return false;
    }
    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    // Build the non-secret event payload before entering the transaction: no
    // allocation is allowed to turn a confirmed COMMIT into a reported failure.
    const QString notificationPath = QString::fromStdString(databasePath);
    CredentialEvents& notificationEvents = events();

    EntryId candidateId{};

    if (!CryptoEngine::initialize()) {
        error = "L'initialisation du moteur cryptographique a échoué.";
        return false;
    }

    randombytes_buf(candidateId.data(), candidateId.size());

    EncryptedData encrypted;

    if (!encryptCredential(
            metadata, dataKey, credential, candidateId, encrypted, error, &safety.failure)) {
        sodium_memzero(candidateId.data(), candidateId.size());
        return false;
    }

    Database database;

    if (!openDatabase(databasePath, database, error, false, nullptr, &safety.failure)) {
        sodium_memzero(candidateId.data(), candidateId.size());
        return false;
    }

    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.transactionPending = true;
    if (!beginTransaction(database.handle, "Ajout", error, safety.failure)) {
        sodium_memzero(candidateId.data(), candidateId.size());
        return false;
    }

    if (!insertEncrypted(database.handle, candidateId, encrypted, error, &safety.failure)) {
        rollback(database.handle, "Ajout", error, safety.failure);
        sodium_memzero(candidateId.data(), candidateId.size());
        return false;
    }

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) {
        rollback(database.handle, "Ajout", error, safety.failure);
        return false;
    }
    if (!commit(database.handle, "Ajout", error, safety.failure)) {
        sodium_memzero(candidateId.data(), candidateId.size());
        return false;
    }

    safety.failure = CredentialFailure::WriteUncertain;
    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.failure = CredentialFailure::None;
    safety.transactionPending = false;
    credential.id = candidateId;
    credential.version = EntryFormatVersion;
    sodium_memzero(candidateId.data(), candidateId.size());

    notifyCommitted(notificationEvents, notificationPath, CredentialMutation::Added);

    return true;
}

bool CredentialService::get(
    const std::string& databasePath,
    const SecureBuffer& dataKey,
    const EntryId& entryId,
    Credential& credential,
    std::string& error, CredentialFailure* failure, bool* memoryProtectionFailed)
{
    if (memoryProtectionFailed) *memoryProtectionFailed = false;
    if (failure) *failure = CredentialFailure::None;
    error.clear();
    wipeCredential(credential);
    credential.version = EntryFormatVersion;

    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    services::VaultKeyMetadata metadata{};

    storage::VaultOperationGuard readAccess;
    storage::VaultFilePin readPin;
    if (!loadReadMetadata(databasePath, readAccess, readPin, metadata, error, failure)) {
        return false;
    }

    Database database;

    if (!openDatabase(databasePath, database, error, true, &readPin, failure)) {
        return false;
    }

    Credential candidate;
    CredentialWiper candidateWiper(candidate);

    if (!readEntry(
            database.handle,
            metadata,
            dataKey,
            entryId,
            candidate,
            error, failure, memoryProtectionFailed)) {
        return false;
    }

    if (!database.pin.companions(database.companions, error)) return false;
    credential = std::move(candidate);
    return true;
}

bool CredentialService::list(
    const std::string& databasePath,
    const SecureBuffer& dataKey,
    std::vector<Credential>& credentials,
    std::string& error)
{
    error.clear();
    for (auto& credential : credentials) {
        wipeCredential(credential);
    }
    credentials.clear();

    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    services::VaultKeyMetadata metadata{};

    storage::VaultOperationGuard readAccess;
    storage::VaultFilePin readPin;
    if (!loadReadMetadata(databasePath, readAccess, readPin, metadata, error)) {
        return false;
    }

    Database database;

    if (!openDatabase(databasePath, database, error, true, &readPin)) {
        return false;
    }

    Statement statement;

    if (!prepare(
            database.handle,
            "SELECT entry_id FROM entries ORDER BY entry_id;",
            statement,
            error)) {
        return false;
    }

    std::vector<Credential> result;
    CredentialVectorWiper resultWiper(result);

    try {
        while (true) {
            const int stepResult = sqlite3_step(statement.handle);

            if (stepResult == SQLITE_DONE) {
                break;
            }

            if (stepResult != SQLITE_ROW) {
                error = sqlite3_errmsg(database.handle);
                return false;
            }

            if (sqlite3_column_type(statement.handle, 0) != SQLITE_BLOB ||
                sqlite3_column_bytes(statement.handle, 0) !=
                    static_cast<int>(models::EntryIdSize)) {
                error = "Un identifiant d'entrée SQLite est invalide.";
                return false;
            }

            EntryId entryId{};

            std::copy_n(
                static_cast<const unsigned char*>(
                    sqlite3_column_blob(statement.handle, 0)),
                entryId.size(),
                entryId.begin());

            Credential credential;
            CredentialWiper credentialWiper(credential);

            if (!readEntry(
                    database.handle,
                    metadata,
                    dataKey,
                    entryId,
                    credential,
                    error)) {
                sodium_memzero(entryId.data(), entryId.size());
                return false;
            }

            sodium_memzero(entryId.data(), entryId.size());
            result.push_back(std::move(credential));
        }
    } catch (...) {
        error = "Mémoire insuffisante pour charger les identifiants.";
        return false;
    }

    if (!database.pin.companions(database.companions, error)) return false;
    credentials = std::move(result);
    return true;
}

bool CredentialService::visitSummaries(
    const std::string& databasePath,
    const SecureBuffer& dataKey,
    const SummaryVisitor& visitor,
    std::string& error, CredentialFailure* failure, bool* memoryProtectionFailed)
{
    if (memoryProtectionFailed) *memoryProtectionFailed = false;
    if (failure) *failure = CredentialFailure::None;
    error.clear();


    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    services::VaultKeyMetadata metadata{};

    storage::VaultOperationGuard readAccess;
    storage::VaultFilePin readPin;
    if (!loadReadMetadata(databasePath, readAccess, readPin, metadata, error, failure)) {
        return false;
    }

    Database database;

    if (!openDatabase(databasePath, database, error, true, &readPin, failure)) {
        return false;
    }

    Statement statement;

    if (!prepare(
            database.handle,
            "SELECT entry_id FROM entries ORDER BY entry_id;",
            statement,
            error, failure)) {
        return false;
    }



    try {
        while (true) {
            const int stepResult = sqlite3_step(statement.handle);

            if (stepResult == SQLITE_DONE) {
                break;
            }

            if (stepResult != SQLITE_ROW) {
                return sqlError(database.handle, stepResult, "Lecture des résumés", error, failure);
            }

            if (sqlite3_column_type(statement.handle, 0) != SQLITE_BLOB ||
                sqlite3_column_bytes(statement.handle, 0) !=
                    static_cast<int>(models::EntryIdSize)
                || sqlite3_column_blob(statement.handle, 0) == nullptr) {
                if (sqlite3_errcode(database.handle) == SQLITE_NOMEM)
                    return sqlError(database.handle, SQLITE_NOMEM, "Lecture des résumés", error, failure);
                markUnsafe(failure);
                error = "Un identifiant d'entrée SQLite est invalide.";
                return false;
            }

            EntryId entryId{};

            std::copy_n(
                static_cast<const unsigned char*>(
                    sqlite3_column_blob(statement.handle, 0)),
                entryId.size(),
                entryId.begin());

            Credential credential;
            CredentialWiper credentialWiper(credential);

            if (!readEntry(
                    database.handle,
                    metadata,
                    dataKey,
                    entryId,
                    credential,
                    error, failure, memoryProtectionFailed)) {
                sodium_memzero(entryId.data(), entryId.size());
                return false;
            }

            const models::CredentialSummaryView summary{
                credential.id, credential.version, credential.title,
                credential.url, credential.username};
            if (!visitor(summary)) {
                error = "Lecture des résumés interrompue.";
                return false;
            }
        }
    } catch (const core::MemoryProtectionError&) {
        if (memoryProtectionFailed) *memoryProtectionFailed = true;
        error = "Le système refuse de verrouiller la mémoire sensible.";
        return false;
    } catch (...) {
        error = "Impossible de parcourir les résumés d'identifiants.";
        return false;
    }

    if (!database.pin.companions(database.companions, error)) return false;
    return true;
}

// Compatibility for callers requesting materialized results (not used by
// the GUI or Native Messaging scan). Each object owns locked memory.
bool CredentialService::listSummaries(const std::string& databasePath,
    const SecureBuffer& dataKey, std::vector<CredentialSummary>& summaries,
    std::string& error, CredentialFailure* failure)
{
    summaries.clear();
    std::vector<CredentialSummary> result;
    if (!visitSummaries(databasePath, dataKey, [&](const models::CredentialSummaryView& view) {
        CredentialSummary item;
        item.id = view.id;
        item.version = view.version;
        item.assignFields({view.title, view.url, view.username});
        result.push_back(std::move(item));
        return true;
    }, error, failure)) return false;
    summaries = std::move(result);
    return true;
}

bool CredentialService::authenticateAll(
    const std::string& databasePath, const SecureBuffer& dataKey, std::string& error)
{
    return authenticateAll(databasePath, dataKey, error, nullptr, nullptr);
}
static bool authenticateAllImpl(
    const std::string& databasePath, const SecureBuffer& dataKey, std::string& error,
    bool (*cancelled)(void*) noexcept, void* context, const VaultKeyMetadata* authenticatedMetadata, const storage::VaultFilePin* authenticatedPin)
{
    error.clear();
    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }
    VaultKeyMetadata metadata{};
    storage::VaultOperationGuard readAccess;
    storage::VaultFilePin readPin;
    if (!authenticatedMetadata && !loadReadMetadata(databasePath, readAccess, readPin, metadata, error)) return false;
    Database database;
    if (!openDatabase(databasePath, database, error, true, authenticatedMetadata ? authenticatedPin : &readPin)) return false;
    Statement metadataStatement;
    if (authenticatedMetadata) {
        // Keep this statement at SQLITE_ROW until the scan ends. Its implicit
        // SQLite read transaction makes the metadata, integrity_check and entry
        // authentication one consistent read snapshot, even for an empty vault.
        if (!prepare(database.handle,
            "SELECT vault_id,format_version,salt,argon2_operations,argon2_memory,wrap_nonce,wrapped_dek "
            "FROM main.vault_metadata WHERE id=1;", metadataStatement, error)) return false;
        const int code = sqlite3_step(metadataStatement.handle);
        if (code != SQLITE_ROW) {
            if (code != SQLITE_DONE) return sqlError(database.handle, code, "Vérification des métadonnées", error);
            error = "Les métadonnées du coffre sont absentes.";
            return false;
        }
        const auto blobMatches = [&](int col, const auto& expected) {
            if (sqlite3_column_type(metadataStatement.handle, col) != SQLITE_BLOB) return false;
            const auto* blob = sqlite3_column_blob(metadataStatement.handle, col);
            return blob && sqlite3_column_bytes(metadataStatement.handle, col) == static_cast<int>(expected.size())
                && std::memcmp(blob, expected.data(), expected.size()) == 0;
        };
        const auto integerMatches = [&](int col, sqlite3_int64 expected) {
            return sqlite3_column_type(metadataStatement.handle, col) == SQLITE_INTEGER
                && sqlite3_column_int64(metadataStatement.handle, col) == expected;
        };
        metadata = *authenticatedMetadata;
        if (!blobMatches(0, metadata.vaultId) || !integerMatches(1, metadata.formatVersion)
            || !blobMatches(2, metadata.salt) || !integerMatches(3, metadata.operationsLimit)
            || !integerMatches(4, metadata.memoryLimit) || !blobMatches(5, metadata.wrapNonce)
            || !blobMatches(6, metadata.wrappedDek)) {
            error = "Les métadonnées ont changé pendant le déverrouillage.";
            return false;
        }
        if (!storage::checkSqliteIntegrity(database.handle, error)) return false;
    }
    Statement statement;
    if (!prepare(database.handle, "SELECT entry_id FROM entries ORDER BY entry_id;", statement, error))
        return false;
    for (;;) {
        if (cancelled && cancelled(context)) {
            error = "Authentification interrompue.";
            return false;
        }
        const int code = sqlite3_step(statement.handle);
        if (code == SQLITE_DONE) return database.pin.companions(database.companions, error);
        if (code != SQLITE_ROW)
            return sqlError(database.handle, code, "Parcours d'authentification", error);
        if (sqlite3_column_type(statement.handle, 0) != SQLITE_BLOB
            || sqlite3_column_bytes(statement.handle, 0) != static_cast<int>(models::EntryIdSize)
            || sqlite3_column_blob(statement.handle, 0) == nullptr) {
            error = "Un identifiant d'entrée SQLite est invalide.";
            return false;
        }
        Credential credential;
        CredentialWiper wiper(credential); // Armed before read/assign can throw.
        EntryId id{};
        std::copy_n(static_cast<const unsigned char*>(sqlite3_column_blob(statement.handle, 0)), id.size(), id.begin());
        if (!readEntry(database.handle, metadata, dataKey, id, credential, error)) return false;
        // readEntry authenticates and validates all plaintext fields before success.
        // The scope ends (and wipes all five strings) before the next SQL step.
    }
}

bool CredentialService::authenticateAll(
    const std::string& databasePath, const SecureBuffer& dataKey, std::string& error,
    bool (*cancelled)(void*) noexcept, void* context)
{
    return authenticateAllImpl(databasePath, dataKey, error, cancelled, context, nullptr, nullptr);
}

bool CredentialService::verifyForUnlock(const std::string& databasePath,
    const SecureBuffer& dataKey, const VaultKeyMetadata& authenticatedMetadata,
    const storage::VaultFilePin& authenticatedPin, std::string& error)
{
    return authenticateAllImpl(databasePath, dataKey, error, nullptr, nullptr, &authenticatedMetadata, &authenticatedPin);
}

bool CredentialService::update(
    const std::string& databasePath,
    SecureBuffer& dataKey,
    const Credential& credential,
    std::string& error,
    BackupTriggerMode triggerMode,
    const VaultFileIdentity* expectedIdentity, CredentialFailure* failure)
{
    MutationSafety safety(dataKey, failure);
    error.clear();

    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    if (!validate(credential, error)) {
        return false;
    }

    storage::VaultOperationGuard mutation;
    if (expectedIdentity && triggerMode != BackupTriggerMode::Generational) {
        error = "Identité de session incompatible avec la politique de modification.";
        return false;
    }
    if (!prepareMutation(databasePath, mutation, error, triggerMode, expectedIdentity)) return false;
    const bool generationalAdmission = triggerMode == BackupTriggerMode::Generational;

    services::VaultKeyMetadata metadata{};

    if (!loadMetadata(databasePath, metadata, error,
            generationalAdmission ? &mutation : nullptr, &safety.failure)) {
        return false;
    }
    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    const QString notificationPath = QString::fromStdString(databasePath);
    CredentialEvents& notificationEvents = events();

    Database database;

    if (!openDatabase(databasePath, database, error, false, nullptr, &safety.failure)) {
        return false;
    }

    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.transactionPending = true;
    if (!beginTransaction(database.handle, "Modification", error, safety.failure)) {
        return false;
    }

    Credential existing;
    CredentialWiper existingWiper(existing);

    if (!readEntry(
            database.handle,
            metadata,
            dataKey,
            credential.id,
            existing,
            error, &safety.failure)) {
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }

    // L'ancienne entrée n'est nécessaire que pour vérifier son authenticité.
    // Son nettoyeur RAII reste actif, mais ses secrets ne doivent pas attendre
    // la fin du chiffrement ou de la transaction pour être effacés.
    wipeCredential(existing);

    EncryptedData encrypted;

    // Le sérialiseur et l'écriture SQL imposent déjà EntryFormatVersion ;
    // aucune copie modifiable des champs de l'appelant n'est nécessaire.
    if (!encryptCredential(
            metadata, dataKey, credential, credential.id, encrypted, error, &safety.failure)) {
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }

    Statement statement;

    if (!prepare(
            database.handle,
            "UPDATE entries SET entry_version = ?, nonce = ?, "
            "ciphertext = ? WHERE entry_id = ?;",
            statement,
            error, &safety.failure)) {
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }

    int bindResult;
    const bool bound =
        (bindResult = sqlite3_bind_int64(
            statement.handle, 1, EntryFormatVersion)) == SQLITE_OK &&
        (bindResult = sqlite3_bind_blob(
            statement.handle,
            2,
            encrypted.nonce.data(),
            static_cast<int>(encrypted.nonce.size()),
            SQLITE_TRANSIENT)) == SQLITE_OK &&
        (bindResult = sqlite3_bind_blob(
            statement.handle,
            3,
            encrypted.ciphertext.data(),
            static_cast<int>(encrypted.ciphertext.size()),
            SQLITE_TRANSIENT)) == SQLITE_OK &&
        (bindResult = sqlite3_bind_blob(
            statement.handle,
            4,
            credential.id.data(),
            static_cast<int>(credential.id.size()),
            SQLITE_TRANSIENT)) == SQLITE_OK;

    if (!bound) {
        sqlError(database.handle, bindResult, "Liaison pour UPDATE", error, &safety.failure);
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }

    const int stepResult = sqlite3_step(statement.handle);
    if (stepResult != SQLITE_DONE) {
        sqlError(database.handle, stepResult, "UPDATE", error, &safety.failure);
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }
    if (sqlite3_changes(database.handle) != 1) {
        error = "UPDATE : nombre de lignes modifiées inattendu.";
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) {
        rollback(database.handle, "Modification", error, safety.failure);
        return false;
    }
    if (!commit(database.handle, "Modification", error, safety.failure)) return false;
    safety.failure = CredentialFailure::WriteUncertain;
    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.failure = CredentialFailure::None;
    safety.transactionPending = false;
    notifyCommitted(notificationEvents, notificationPath, CredentialMutation::Updated);
    return true;
}

bool CredentialService::remove(
    const std::string& databasePath,
    SecureBuffer& dataKey,
    const EntryId& entryId,
    std::string& error,
    BackupTriggerMode triggerMode,
    const VaultFileIdentity* expectedIdentity, CredentialFailure* failure)
{
    MutationSafety safety(dataKey, failure);
    error.clear();

    if (!validKey(dataKey)) {
        error = "La clé du coffre est invalide ou le coffre est verrouillé.";
        return false;
    }

    storage::VaultOperationGuard mutation;
    if (expectedIdentity && triggerMode != BackupTriggerMode::Generational) {
        error = "Identité de session incompatible avec la politique de modification.";
        return false;
    }
    if (!prepareMutation(databasePath, mutation, error, triggerMode, expectedIdentity)) return false;
    const bool generationalAdmission = triggerMode == BackupTriggerMode::Generational;

    services::VaultKeyMetadata metadata{};

    if (!loadMetadata(databasePath, metadata, error,
            generationalAdmission ? &mutation : nullptr, &safety.failure)) {
        return false;
    }
    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    const QString notificationPath = QString::fromStdString(databasePath);
    CredentialEvents& notificationEvents = events();

    Database database;

    if (!openDatabase(databasePath, database, error, false, nullptr, &safety.failure)) {
        return false;
    }

    if (!verifyMutationSession(databasePath, expectedIdentity, metadata, mutation, error))
        return false;

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.transactionPending = true;
    if (!beginTransaction(database.handle, "Suppression", error, safety.failure)) {
        return false;
    }

    // Vérifie l'existence et l'authenticité de l'entrée avant suppression.
    Credential existing;
    CredentialWiper existingWiper(existing);

    if (!readEntry(
            database.handle,
            metadata,
            dataKey,
            entryId,
            existing,
            error, &safety.failure)) {
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }

    Statement statement;

    if (!prepare(
            database.handle,
            "DELETE FROM entries WHERE entry_id = ?;",
            statement,
            error, &safety.failure)) {
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }

    if (!bindEntryId(
            statement.handle, 1, entryId, database.handle, error)) {
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }

    const int stepResult = sqlite3_step(statement.handle);
    if (stepResult != SQLITE_DONE) {
        sqlError(database.handle, stepResult, "DELETE", error, &safety.failure);
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }
    if (sqlite3_changes(database.handle) != 1) {
        error = "DELETE : nombre de lignes supprimées inattendu.";
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }

    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) {
        rollback(database.handle, "Suppression", error, safety.failure);
        return false;
    }
    if (!commit(database.handle, "Suppression", error, safety.failure)) return false;
    safety.failure = CredentialFailure::WriteUncertain;
    if (!database.pin.companions(storage::VaultCompanions::AllowRollbackJournal, error)) return false;
    safety.failure = CredentialFailure::None;
    safety.transactionPending = false;
    notifyCommitted(notificationEvents, notificationPath, CredentialMutation::Removed);
    return true;
}

} // namespace passwall::services
