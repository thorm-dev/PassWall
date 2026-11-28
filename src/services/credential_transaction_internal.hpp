#pragma once
// Shared R3 connection and transaction boundary. Internal to credential services.
#include "services/credential_service.hpp"
#include "services/managed_backup_zone.hpp"
#include "storage/vault_operation_guard.hpp"
#include "storage/sqlite_connection_config.hpp"
#include "storage/sqlite_file_checks.hpp"
#include <sqlite3.h>
#include <exception>
#include <string>
namespace passwall::services::credential_internal {
using core::SecureBuffer;
struct Database {
    storage::VaultOperationGuard access;
    storage::VaultFilePin pin;
    storage::VaultCompanions companions = storage::VaultCompanions::AllowRollbackJournal;
    sqlite3* handle = nullptr;

    ~Database() { (void)close(); }
    int close() noexcept {
        const int rc = handle ? sqlite3_close_v2(handle) : SQLITE_OK;
        if (rc == SQLITE_OK) handle = nullptr;
        return rc;
    }

    Database() = default;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
};

// Wipe the calling session key on an unsafe mutation, after all SQLite
// resources have unwound. Direct callers must authenticate again too.
struct MutationSafety {
    SecureBuffer& key;
    CredentialFailure* output;
    CredentialFailure failure = CredentialFailure::None;
    bool transactionPending = false;
    const int initialExceptions = std::uncaught_exceptions();
    MutationSafety(SecureBuffer& k, CredentialFailure* out) : key(k), output(out) {
        if (output) *output = CredentialFailure::None;
    }
    ~MutationSafety() noexcept {
        // An exception escaping an armed transaction bypasses the explicit
        // rollback diagnostics. RAII close alone is not proof of rollback.
        if (transactionPending && std::uncaught_exceptions() > initialExceptions
            && (failure == CredentialFailure::None || failure == CredentialFailure::MemoryProtectionLost)) {
            failure = CredentialFailure::WriteUncertain;
        }
        if (failure != CredentialFailure::None) key = SecureBuffer(0);
        if (output) *output = failure;
    }
};

inline void markUnsafe(CredentialFailure* failure) noexcept
{
    if (failure && *failure == CredentialFailure::None) *failure = CredentialFailure::UnsafeVault;
}

inline void observeSqlFailure(int result, CredentialFailure* failure) noexcept
{
    const int primary = result & 0xff;
    if (primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB) markUnsafe(failure);
}

struct SqlFailure {
    int primary;
    int extended;
    bool extendedConfirmed;
};

inline SqlFailure captureSqlFailure(sqlite3* database, int result) noexcept
{
    // Save immediately: finalize(), ROLLBACK and even subsequent API calls
    // may replace the connection's last error. A returned extended code also
    // remains usable if the connection has no matching diagnostic (e.g. MISUSE).
    const int extended = database ? sqlite3_extended_errcode(database) : result;
    const int primary = result & 0xff;
    const bool matching = (extended & 0xff) == primary;
    return {primary, matching ? extended : result, matching || result > 0xff};
}

inline std::string describeSqlFailure(const SqlFailure& failure)
{
    // errstr(), unlike errmsg(), cannot include trigger text, bound values,
    // SQL fragments or other database-controlled content.
    const char* reason = sqlite3_errstr(failure.primary);
    return std::string(reason != nullptr ? reason : "erreur SQLite")
        + " [SQLite primaire=" + std::to_string(failure.primary)
        + ", étendu=" + std::to_string(failure.extended)
        + (failure.extendedConfirmed ? "]." : ", détail étendu non confirmé].");
}

inline bool sqlError(sqlite3* database, int result, const char* operation, std::string& error,
    CredentialFailure* security = nullptr)
{
    observeSqlFailure(result, security);
    const auto failure = captureSqlFailure(database, result);
    error = std::string(operation) + " : " + describeSqlFailure(failure);
    return false;
}

inline bool openDatabase(
    const std::string& path,
    Database& database,
    std::string& error,
    bool logicalRead = false, const storage::VaultFilePin* expected = nullptr,
    CredentialFailure* failure = nullptr,
    storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1,
    bool newlyCreated = false)
{
    if (path.empty()) {
        error = "Le chemin du coffre est vide.";
        return false;
    }

    if (!database.access.tryAccess(path, error)) return false;
    const bool managedRead = logicalRead && isManagedBackupZone(QString::fromStdString(path));
    const auto companions = (managedRead || newlyCreated) ? storage::VaultCompanions::None : storage::VaultCompanions::AllowRollbackJournal;
    database.companions = companions;
    if (!managedRead && !checkIndependentVaultDestination(path, error)) return false;
    const auto physicalFailure = [&]() noexcept {
        if (version == storage::VaultSchemaVersion::V2 && expected) markUnsafe(failure);
        return false;
    };
    if (!database.pin.open(path, managedRead ? storage::VaultFileMode::Readable : storage::VaultFileMode::Writable, error)
        || !database.pin.companions(companions, error)) return physicalFailure();
    if (expected && (!expected->unchanged(error)
        || !storage::samePhysicalFile(expected->identity(), database.pin.identity()))) {
        (void)storage::fileCheckFailure(error, "Identité du coffre modifiée entre les lectures.");
        return physicalFailure();
    }
    if (managedRead && !checkManagedBackupRead(path, error)) return physicalFailure();
    if (!database.access.matchesAccess(path, error) || !database.pin.unchanged(error)) {
        (void)storage::fileCheckFailure(error, "Réservation ou identité du coffre devenue obsolète.");
        return physicalFailure();
    }
    const int result = sqlite3_open_v2(
        path.c_str(),
        &database.handle,
        (managedRead ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE) | SQLITE_OPEN_NOFOLLOW | SQLITE_OPEN_FULLMUTEX,
        nullptr);

    if (result != SQLITE_OK) {
        if (version == storage::VaultSchemaVersion::V2)
            return sqlError(database.handle, result, "Ouverture SQLite V2", error, failure);
        observeSqlFailure(result, failure);
        error = database.handle != nullptr
            ? sqlite3_errmsg(database.handle)
            : "Impossible d'ouvrir le coffre SQLite.";
        return false;
    }

    bool invalid = false;
    const bool physical = storage::checkOpenedVault(database.handle, database.pin, managedRead, newlyCreated, companions, error);
    if (!physical) {
        observeSqlFailure(sqlite3_errcode(database.handle), failure);
        return physicalFailure();
    }
    const bool configured = storage::configureSqliteConnection(database.handle, error,
        newlyCreated ? storage::SqliteConnectionProfile::Creation : logicalRead
            ? storage::SqliteConnectionProfile::ReadOnly : storage::SqliteConnectionProfile::ReadWrite, &invalid, version);
    if (invalid) markUnsafe(failure);
    if (!configured) {
        observeSqlFailure(sqlite3_errcode(database.handle), failure);
        return false;
    }
    if (!database.pin.unchanged(error)) {
        observeSqlFailure(sqlite3_errcode(database.handle), failure);
        return physicalFailure();
    }
    return true;
}

struct TransactionState {
    bool autocommit;
    int main;

    bool ended() const noexcept { return autocommit && main == SQLITE_TXN_NONE; }
    bool active() const noexcept
    {
        return !autocommit && main >= SQLITE_TXN_NONE && main <= SQLITE_TXN_WRITE;
    }
};

inline TransactionState transactionState(sqlite3* database) noexcept
{
    const bool autocommit = sqlite3_get_autocommit(database) != 0;
    return {autocommit, sqlite3_txn_state(database, "main")};
}

inline std::string describeState(const TransactionState& state)
{
    const char* name = state.main == SQLITE_TXN_NONE ? "NONE"
        : state.main == SQLITE_TXN_READ ? "READ"
        : state.main == SQLITE_TXN_WRITE ? "WRITE" : "inconnu";
    return std::string("autocommit=") + (state.autocommit ? "1" : "0") + ", main=" + name;
}

inline void rollback(sqlite3* database, const char* operation, std::string& error,
              CredentialFailure& failure, bool commitAttempted = false)
{
    // The initial cause/code is already saved in error, before any cleanup.
    const auto previous = failure;
    failure = CredentialFailure::WriteUncertain;
    error.insert(0, std::string(operation) + " : ");
    const auto before = transactionState(database);
    if (before.ended()) {
        if (!commitAttempted) failure = previous;
        error += commitAttempted
            ? " Après échec de COMMIT : aucune transaction active ; résultat persistant non confirmé."
            : " Annulation automatique observée avant COMMIT ; aucune transaction active.";
        return;
    }
    if (!before.active()) {
        failure = CredentialFailure::WriteUncertain;
        error += " État transactionnel non confirmé (" + describeState(before)
            + ") ; aucun rollback annoncé. Fermeture par RAII.";
        return;
    }

    const int result = sqlite3_exec(database, "ROLLBACK;", nullptr, nullptr, nullptr);
    // Capture cleanup's own error BEFORE inspecting the post-rollback state.
    const auto cleanupFailure = result == SQLITE_OK ? SqlFailure{0, 0, true}
                                                  : captureSqlFailure(database, result);
    const auto after = transactionState(database);
    error += " Transaction encore active avant nettoyage (" + describeState(before) + ").";
    if (result == SQLITE_OK && after.ended()) {
        failure = previous;
        error += " ROLLBACK explicite confirmé par SQLite.";
    } else {
        failure = CredentialFailure::WriteUncertain;
        error += result == SQLITE_OK ? " ROLLBACK a retourné SQLITE_OK, mais"
            : " Échec secondaire de ROLLBACK : " + describeSqlFailure(cleanupFailure);
        error += " annulation non confirmée (" + describeState(after) + "). Fermeture par RAII.";
    }
}

inline bool beginTransaction(sqlite3* database, const char* operation, std::string& error, CredentialFailure& failure)
{
    const int result = sqlite3_exec(database, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr);
    if (result != SQLITE_OK) {
        sqlError(database, result, "BEGIN IMMEDIATE", error, &failure);
        const auto state = transactionState(database);
        if (state.ended()) {
            error.insert(0, std::string(operation) + " : ");
            error += " BEGIN refusé ; aucune transaction active observée.";
        } else {
            rollback(database, operation, error, failure);
        }
        return false;
    }
    const auto state = transactionState(database);
    if (state.autocommit || state.main != SQLITE_TXN_WRITE) {
        if (!state.ended()) failure = CredentialFailure::WriteUncertain;
        error = std::string(operation) + " : BEGIN IMMEDIATE a retourné SQLITE_OK, mais la transaction "
            "d'écriture n'est pas confirmée (" + describeState(state) + "). Fermeture par RAII.";
        return false;
    }
    return true;
}

inline bool commit(sqlite3* database, const char* operation, std::string& error, CredentialFailure& failure)
{
    // An exception from the COMMIT boundary must not leave the key usable.
    const auto previous = failure;
    failure = CredentialFailure::WriteUncertain;
    const int result = sqlite3_exec(database, "COMMIT;", nullptr, nullptr, nullptr);
    if (result != SQLITE_OK) {
        // Keep uncertainty until rollback has returned and been confirmed.
        CredentialFailure rollbackFailure = previous;
        sqlError(database, result, "COMMIT", error, &rollbackFailure);
        rollback(database, operation, error, rollbackFailure, true);
        failure = rollbackFailure;
        return false;
    }
    const auto state = transactionState(database);
    if (!state.ended()) {
        error = std::string(operation) + " : COMMIT a retourné SQLITE_OK, mais la fin de transaction "
            "n'est pas confirmée (" + describeState(state)
            + "). Résultat persistant non confirmé. Fermeture par RAII.";
        return false;
    }
    failure = previous;
    return true;
}

} // namespace passwall::services::credential_internal
