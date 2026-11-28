#include "storage/sqlite_connection_config.hpp"
#include "models/credential.hpp"

#include <sqlite3.h>

#include <cstring>
#include <array>
#include <string_view>

namespace passwall::storage {
namespace {
static_assert(models::credential_limits::MaxCiphertext + models::EntryIdSize + 24 + 64
    < SqliteMaxRecordBytes);
static_assert(16400 + models::EntryIdSize + 24 + 64 < SqliteV2MaxRecordBytes);

struct Statement {
    sqlite3_stmt* handle = nullptr;
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() noexcept
    {
        if (handle != nullptr)
            sqlite3_finalize(handle);
    }
};

bool fail(std::string& error, const char* parameter, const char* reason)
{
    // Parameter names and reasons are constants, never database/user contents.
    error = std::string("Configuration SQLite : ") + parameter + " : " + reason + ".";
    return false;
}

bool prepare(sqlite3* database, const char* sql, const char* parameter,
             Statement& statement, std::string& error)
{
    if (sqlite3_prepare_v2(database, sql, -1, &statement.handle, nullptr) != SQLITE_OK)
        return fail(error, parameter, "préparation impossible");
    return true;
}

bool finish(Statement& statement, const char* parameter, std::string& error)
{
    if (sqlite3_step(statement.handle) != SQLITE_DONE)
        return fail(error, parameter, "fin du résultat non vérifiable");
    auto* handle = statement.handle;
    statement.handle = nullptr;
    if (sqlite3_finalize(handle) != SQLITE_OK)
        return fail(error, parameter, "finalisation impossible");
    return true;
}

bool checkInteger(sqlite3* database, const char* sql, const char* parameter,
                  int expected, std::string& error)
{
    Statement statement;
    if (!prepare(database, sql, parameter, statement, error))
        return false;
    if (sqlite3_step(statement.handle) != SQLITE_ROW
        || sqlite3_column_count(statement.handle) != 1
        || sqlite3_column_type(statement.handle, 0) != SQLITE_INTEGER
        || sqlite3_column_int64(statement.handle, 0) != expected)
        return fail(error, parameter, "valeur effective absente ou inattendue");
    return finish(statement, parameter, error);
}

bool setAndCheck(sqlite3* database, const char* setting, const char* query,
                 const char* parameter, int expected, std::string& error)
{
    if (sqlite3_exec(database, setting, nullptr, nullptr, nullptr) != SQLITE_OK)
        return fail(error, parameter, "application impossible");
    return checkInteger(database, query, parameter, expected, error);
}

bool checkJournal(sqlite3* database, bool newlyCreated, std::string& error)
{
    Statement statement;
    if (!prepare(database, newlyCreated ? "PRAGMA main.journal_mode=DELETE;"
                                        : "PRAGMA main.journal_mode;",
                 "journal_mode", statement, error))
        return false;
    if (sqlite3_step(statement.handle) != SQLITE_ROW
        || sqlite3_column_count(statement.handle) != 1
        || sqlite3_column_type(statement.handle, 0) != SQLITE_TEXT)
        return fail(error, "journal_mode", "mode effectif non vérifiable");
    const auto* value = sqlite3_column_text(statement.handle, 0);
    if (value == nullptr || sqlite3_column_bytes(statement.handle, 0) != 6
        || std::memcmp(value, "delete", 6) != 0)
        return fail(error, "journal_mode", "DELETE requis, aucune conversion autorisée");
    return finish(statement, "journal_mode", error);
}

bool checkTempStoreBuild(sqlite3* database, std::string& error)
{
    Statement statement;
    if (!prepare(database, "PRAGMA compile_options;", "temp_store", statement, error))
        return false;
    bool found = false;
    int result;
    while ((result = sqlite3_step(statement.handle)) == SQLITE_ROW) {
        if (sqlite3_column_count(statement.handle) != 1
            || sqlite3_column_type(statement.handle, 0) != SQLITE_TEXT)
            return fail(error, "temp_store", "options de compilation non vérifiables");
        const auto* value = sqlite3_column_text(statement.handle, 0);
        if (value == nullptr)
            return fail(error, "temp_store", "option de compilation illisible");
        const int size = sqlite3_column_bytes(statement.handle, 0);
        if (size >= 11 && std::memcmp(value, "TEMP_STORE=", 11) == 0) {
            if (found || size != 12 || value[11] < '1' || value[11] > '3')
                return fail(error, "temp_store", "option TEMP_STORE incompatible avec MEMORY");
            found = true;
        }
    }
    if (result != SQLITE_DONE || !found)
        return fail(error, "temp_store", "option TEMP_STORE absente ou non vérifiable");
    auto* handle = statement.handle;
    statement.handle = nullptr;
    if (sqlite3_finalize(handle) != SQLITE_OK)
        return fail(error, "temp_store", "finalisation impossible");
    return true;
}

// No dynamic SQL or user data is passed to the authorizer. In particular,
// origin must be null: neither a trigger nor a view can confer permission.
bool equal(const char* actual, const char* expected) noexcept
{
    return actual != nullptr && std::strcmp(actual, expected) == 0;
}

bool schemaTable(const char* name) noexcept
{
    return equal(name, "sqlite_master") || equal(name, "sqlite_schema");
}

bool vaultTable(const char* name) noexcept
{
    return equal(name, "vault_metadata") || equal(name, "entries");
}

bool configurationPragma(const char* name, const char* value, bool setting) noexcept
{
    if (value == nullptr)
        return equal(name, "journal_mode") || equal(name, "synchronous")
            || equal(name, "secure_delete") || equal(name, "temp_store")
            || equal(name, "busy_timeout") || equal(name, "compile_options");
    return setting && ((equal(name, "journal_mode") && equal(value, "DELETE"))
        || (equal(name, "synchronous") && equal(value, "EXTRA"))
        || (equal(name, "secure_delete") && equal(value, "ON"))
        || (equal(name, "temp_store") && equal(value, "MEMORY")));
}

int authorizeConfiguration(void*, int action, const char* a, const char* b,
    const char* database, const char* origin) noexcept
{
    if (origin != nullptr) return SQLITE_DENY;
    if (action == SQLITE_SELECT) return SQLITE_OK; // constant expressions only; READ/FUNCTION denied
    if (action == SQLITE_PRAGMA && (database == nullptr || equal(database, "main"))
        && configurationPragma(a, b, true)) return SQLITE_OK;
    return SQLITE_DENY;
}

template<SqliteConnectionProfile Profile, VaultSchemaVersion Version>
int authorize(void*, int action, const char* a, const char* b,
    const char* database, const char* origin) noexcept
{
    if (origin != nullptr) return SQLITE_DENY;
    const bool main = equal(database, "main");
    constexpr bool creation = Profile == SqliteConnectionProfile::Creation;
    constexpr bool writable = Profile == SqliteConnectionProfile::ReadWrite;
    constexpr bool v2 = Version == VaultSchemaVersion::V2;
    switch (action) {
    case SQLITE_SELECT:
        return SQLITE_OK;
    case SQLITE_READ:
        return main && (vaultTable(a) || schemaTable(a)) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_INSERT:
        // V2 initializes metadata only in the exclusive Creation profile.
        return main && ((writable && (v2 ? equal(a, "entries") : vaultTable(a)))
            || (creation && (schemaTable(a) || (v2 && equal(a, "vault_metadata")))))
            ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_UPDATE:
        return main && ((writable && (equal(a, "entries") || (v2 && equal(a, "vault_metadata")
            && (equal(b, "state_id") || equal(b, "global_mac") || equal(b, "signature")))))
            || (creation && schemaTable(a))) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_DELETE:
        return main && writable && equal(a, "entries") ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_CREATE_TABLE:
        return main && creation && vaultTable(a) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_CREATE_INDEX:
        return main && creation && ((equal(a, "sqlite_autoindex_entries_1") && equal(b, "entries"))
            || (equal(a, "sqlite_autoindex_vault_metadata_1") && equal(b, "vault_metadata")))
            ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_TRANSACTION:
        return (writable || creation || (v2 && Profile == SqliteConnectionProfile::ReadOnly))
            && (equal(a, "BEGIN") || equal(a, "COMMIT")
            || equal(a, "ROLLBACK")) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_PRAGMA:
        return (database == nullptr || main) && (configurationPragma(a, b, false)
            || (equal(a, "integrity_check") && b == nullptr)) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_FUNCTION:
        return equal(b, "length") || equal(b, "typeof") || equal(b, "count")
            ? SQLITE_OK : SQLITE_DENY;
    default:
        // ATTACH, DETACH, TEMP objects, explicit DDL, virtual tables, extensions,
        // unknown functions/PRAGMAs and all other unneeded operations.
        return SQLITE_DENY;
    }
}

using Authorizer = int (*)(void*, int, const char*, const char*, const char*, const char*);

template<VaultSchemaVersion Version>
Authorizer policy(SqliteConnectionProfile profile) noexcept
{
    switch (profile) {
    case SqliteConnectionProfile::Creation: return authorize<SqliteConnectionProfile::Creation, Version>;
    case SqliteConnectionProfile::ReadWrite: return authorize<SqliteConnectionProfile::ReadWrite, Version>;
    case SqliteConnectionProfile::ReadOnly: return authorize<SqliteConnectionProfile::ReadOnly, Version>;
    case SqliteConnectionProfile::SnapshotDestination: return authorize<SqliteConnectionProfile::SnapshotDestination, Version>;
    }
    return nullptr;
}

bool configureFlag(sqlite3* database, int option, int expected, const char* name,
                   std::string& error)
{
    int effective = -1;
    if (sqlite3_db_config(database, option, expected, &effective) != SQLITE_OK
        || effective != expected)
        return fail(error, name, "application impossible ou non confirmée");
    effective = -1;
    if (sqlite3_db_config(database, option, -1, &effective) != SQLITE_OK
        || effective != expected)
        return fail(error, name, "protection effective non vérifiable");
    return true;
}

bool textEquals(sqlite3_stmt* statement, int column, std::string_view expected)
{
    if (sqlite3_column_type(statement, column) != SQLITE_TEXT) return false;
    const auto* text = sqlite3_column_text(statement, column);
    return text != nullptr && sqlite3_column_bytes(statement, column) == static_cast<int>(expected.size())
        && std::memcmp(text, expected.data(), expected.size()) == 0;
}

constexpr char schemaQuery[] = "SELECT type,name,tbl_name,sql,rootpage FROM main.sqlite_schema ORDER BY type,name;";

bool checkSchema(sqlite3* database, bool empty, std::string& error, VaultSchemaVersion version,
    bool* invalidVault = nullptr, int* sqliteCode = nullptr)
{
    if (sqliteCode) *sqliteCode = SQLITE_OK;
    const auto recordCode = [&](int code) {
        if (sqliteCode) {
            const int extended = sqlite3_extended_errcode(database);
            *sqliteCode = (extended & 0xff) == (code & 0xff) ? extended : code;
        }
    };
    const bool v2 = version == VaultSchemaVersion::V2;
    if (!v2 && version != VaultSchemaVersion::V1)
        return fail(error, "schéma", "version non prise en charge");
    const char* label = v2 ? "schéma V2" : "schéma V1";
    Statement statement;
    if (!prepare(database, schemaQuery, label, statement, error)) {
        const int code = sqlite3_errcode(database) & 0xff;
        recordCode(code);
        if (invalidVault && (code == SQLITE_CORRUPT || code == SQLITE_NOTADB)) *invalidVault = true;
        return false;
    }
    const auto invalid = [&](const char* reason) {
        if (invalidVault) *invalidVault = true;
        return fail(error, label, reason);
    };
    if (!empty) {
        struct Object { const char* type; const char* name; const char* table; const char* sql; };
        const Object expected[] = {
            {"index", "sqlite_autoindex_entries_1", "entries", nullptr},
            {"index", "sqlite_autoindex_vault_metadata_1", "vault_metadata", nullptr},
            {"table", "entries", "entries", v2 ? VaultV2EntriesSchema : VaultEntriesSchema},
            {"table", "vault_metadata", "vault_metadata", v2 ? VaultV2MetadataSchema : VaultMetadataSchema}
        };
        std::array<sqlite3_int64, 4> pages{};
        for (std::size_t index = 0; index < pages.size(); ++index) {
            const auto& object = expected[index];
            const int code = sqlite3_step(statement.handle);
            if (code != SQLITE_ROW) {
                recordCode(code);
                if (code == SQLITE_DONE || (code & 0xff) == SQLITE_CORRUPT || (code & 0xff) == SQLITE_NOTADB)
                    return invalid("objet attendu absent ou illisible");
                return fail(error, label, "lecture impossible");
            }
            if (sqlite3_column_count(statement.handle) != 5
                || !textEquals(statement.handle, 0, object.type)
                || !textEquals(statement.handle, 1, object.name)
                || !textEquals(statement.handle, 2, object.table)
                || (object.sql == nullptr ? sqlite3_column_type(statement.handle, 3) != SQLITE_NULL
                                          : !textEquals(statement.handle, 3, object.sql))
                || sqlite3_column_type(statement.handle, 4) != SQLITE_INTEGER) {
                if (v2 && sqlite3_errcode(database) == SQLITE_NOMEM) {
                    recordCode(SQLITE_NOMEM);
                    return fail(error, label, "mémoire SQLite indisponible");
                }
                return invalid("objet ou définition non autorisés");
            }
            const auto page = sqlite3_column_int64(statement.handle, 4);
            if (page <= 1) return invalid("page racine invalide");
            for (std::size_t previous = 0; previous < index; ++previous)
                if (pages[previous] == page) return invalid("page racine dupliquée");
            pages[index] = page;
        }
    }
    const int end = sqlite3_step(statement.handle);
    if (end != SQLITE_DONE) recordCode(end);
    if (end == SQLITE_ROW || (end & 0xff) == SQLITE_CORRUPT || (end & 0xff) == SQLITE_NOTADB)
        return invalid("objet supplémentaire ou schéma illisible");
    if (end != SQLITE_DONE) return fail(error, label, "fin du résultat non vérifiable");
    auto* handle = statement.handle;
    statement.handle = nullptr;
    const int finalized = sqlite3_finalize(handle);
    if (finalized != SQLITE_OK) {
        recordCode(finalized);
        if (invalidVault && ((finalized & 0xff) == SQLITE_CORRUPT || (finalized & 0xff) == SQLITE_NOTADB)) *invalidVault = true;
        return fail(error, label, "finalisation impossible");
    }
    return true;
}

bool installPolicy(sqlite3* database, Authorizer callback, std::string& error)
{
    if (callback == nullptr || sqlite3_set_authorizer(database, callback, nullptr) != SQLITE_OK)
        return fail(error, "authorizer", "installation impossible");
    // SQLite has no getter for the authorizer: verify a denied compilation,
    // without stepping a statement, as well as the installation result.
    Statement forbidden;
    const int code = sqlite3_prepare_v2(database, "CREATE TEMP TABLE passwall_policy_probe(x);",
        -1, &forbidden.handle, nullptr);
    if (code != SQLITE_AUTH || forbidden.handle != nullptr)
        return fail(error, "authorizer", "refus effectif non confirmé");
    return true;
}

} // namespace

bool validateVaultSchema(sqlite3* database, std::string& error, VaultSchemaVersion version,
    bool* invalidVault, int* sqliteCode)
{
    if (invalidVault) *invalidVault = false;
    if (sqliteCode) *sqliteCode = SQLITE_OK;
    return database != nullptr ? checkSchema(database, false, error, version, invalidVault, sqliteCode)
        : fail(error, version == VaultSchemaVersion::V2 ? "schéma V2" : "schéma V1", "connexion absente");
}

bool checkSqliteIntegrity(sqlite3* database, std::string& error, bool* invalidVault, int* sqliteCode)
{
    if (invalidVault) *invalidVault = false;
    if (sqliteCode) *sqliteCode = SQLITE_OK;
    if (!database) return fail(error, "integrity_check", "connexion absente");
    const auto sqlFailure = [&](int code, const char* operation) {
        const int extended = sqlite3_extended_errcode(database);
        if (sqliteCode) *sqliteCode = (extended & 0xff) == (code & 0xff) ? extended : code;
        if (invalidVault && ((code & 0xff) == SQLITE_CORRUPT || (code & 0xff) == SQLITE_NOTADB
            || code == SQLITE_DONE)) *invalidVault = true;
        error = std::string("integrity_check : ") + operation + " [SQLite primaire="
            + std::to_string(code & 0xff) + ", étendu="
            + std::to_string((extended & 0xff) == (code & 0xff) ? extended : code) + "].";
        return false;
    };
    Statement statement;
    int code = sqlite3_prepare_v2(database, "PRAGMA main.integrity_check;", -1, &statement.handle, nullptr);
    if (code != SQLITE_OK) return sqlFailure(code, "préparation impossible");
    code = sqlite3_step(statement.handle);
    if (code != SQLITE_ROW) return sqlFailure(code, "vérification impossible");
    if (!textEquals(statement.handle, 0, "ok")) {
        if ((invalidVault || sqliteCode) && sqlite3_errcode(database) == SQLITE_NOMEM)
            return sqlFailure(SQLITE_NOMEM, "mémoire SQLite indisponible");
        if (invalidVault) *invalidVault = true;
        return fail(error, "integrity_check", "intégrité du coffre invalide ; utilisez une sauvegarde si nécessaire");
    }
    code = sqlite3_step(statement.handle);
    if (code == SQLITE_ROW) {
        if (invalidVault) *invalidVault = true;
        return fail(error, "integrity_check", "résultat d'intégrité inattendu");
    }
    if (code != SQLITE_DONE) return sqlFailure(code, "fin du contrôle impossible");
    auto* handle = statement.handle;
    statement.handle = nullptr;
    code = sqlite3_finalize(handle);
    return code == SQLITE_OK || sqlFailure(code, "finalisation impossible");
}

bool configureSqliteConnection(sqlite3* database, std::string& error, SqliteConnectionProfile profile, bool* invalidVault, VaultSchemaVersion version)
{
    if (invalidVault) *invalidVault = false;
    error.clear();
    if (database == nullptr)
        return fail(error, "connexion", "connexion absente");

    // Connection-local only. Establish this before any PRAGMA can initialize
    // a WAL pager; refusing WAL must not cause a close-time checkpoint.
    int enabled = 0;
    if (sqlite3_db_config(database, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, &enabled) != SQLITE_OK
        || enabled != 1)
        return fail(error, "NO_CKPT_ON_CLOSE", "activation impossible ou non confirmée");
    enabled = 0;
    if (sqlite3_db_config(database, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, -1, &enabled) != SQLITE_OK
        || enabled != 1)
        return fail(error, "NO_CKPT_ON_CLOSE", "protection effective non vérifiable");

    if (sqlite3_get_autocommit(database) == 0 || sqlite3_next_stmt(database, nullptr) != nullptr)
        return fail(error, "connexion", "configuration interdite pendant une transaction ou une requête");
    const bool newlyCreated = profile == SqliteConnectionProfile::Creation
        || profile == SqliteConnectionProfile::SnapshotDestination;
    const bool v2 = version == VaultSchemaVersion::V2;
    const auto callback = v2 ? policy<VaultSchemaVersion::V2>(profile)
        : version == VaultSchemaVersion::V1 ? policy<VaultSchemaVersion::V1>(profile) : nullptr;
    const int readOnly = sqlite3_db_readonly(database, "main");
    if (callback == nullptr || readOnly < 0 || (profile != SqliteConnectionProfile::ReadOnly && readOnly != 0))
        return fail(error, "connexion", "profil ou accès effectif incompatible");

    // Before any SQL/PRAGMA can read a possibly hostile on-disk schema.
    if (!configureFlag(database, SQLITE_DBCONFIG_DEFENSIVE, 1, "DEFENSIVE", error)
        || !configureFlag(database, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, "TRUSTED_SCHEMA", error)
        || !configureFlag(database, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, "ENABLE_TRIGGER", error)
        || !configureFlag(database, SQLITE_DBCONFIG_ENABLE_VIEW, 0, "ENABLE_VIEW", error))
        return false;
    if (sqlite3_enable_load_extension(database, 0) != SQLITE_OK)
        return fail(error, "load_extension", "désactivation impossible");
    if (!configureFlag(database, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, "ENABLE_LOAD_EXTENSION", error))
        return false;
    sqlite3_limit(database, SQLITE_LIMIT_ATTACHED, 0);
    if (sqlite3_limit(database, SQLITE_LIMIT_ATTACHED, -1) != 0)
        return fail(error, "SQLITE_LIMIT_ATTACHED", "limite effective non vérifiable");

    // Bound SQLite's allocations and SQL compilation before schema inspection.
    // Fail closed on a build that cannot enforce the requested limits.
    struct Limit { int category; int value; const char* name; };
    const Limit limits[] = {
        {SQLITE_LIMIT_LENGTH, v2 ? SqliteV2MaxRecordBytes : SqliteMaxRecordBytes, "SQLITE_LIMIT_LENGTH"},
        {SQLITE_LIMIT_SQL_LENGTH, SqliteMaxSqlBytes, "SQLITE_LIMIT_SQL_LENGTH"},
        {SQLITE_LIMIT_COLUMN, SqliteMaxColumns, "SQLITE_LIMIT_COLUMN"},
        {SQLITE_LIMIT_EXPR_DEPTH, SqliteMaxExpressionDepth, "SQLITE_LIMIT_EXPR_DEPTH"},
        {SQLITE_LIMIT_VARIABLE_NUMBER, SqliteMaxVariables, "SQLITE_LIMIT_VARIABLE_NUMBER"},
        {SQLITE_LIMIT_COMPOUND_SELECT, SqliteMaxCompoundSelect, "SQLITE_LIMIT_COMPOUND_SELECT"},
        {SQLITE_LIMIT_FUNCTION_ARG, SqliteMaxFunctionArgs, "SQLITE_LIMIT_FUNCTION_ARG"}
    };
    for (const auto& limit : limits) {
        sqlite3_limit(database, limit.category, limit.value);
        if (sqlite3_limit(database, limit.category, -1) != limit.value)
            return fail(error, limit.name, "limite effective non vérifiable");
    }

    // Reconfiguration is used on the copied snapshot only after backup_finish.
    // Narrow, temporary configuration policy; no untrusted SQL is executed.
    if (sqlite3_set_authorizer(database, authorizeConfiguration, nullptr) != SQLITE_OK)
        return fail(error, "authorizer", "configuration impossible");
    if (!checkJournal(database, newlyCreated, error) || !checkTempStoreBuild(database, error)) {
        const int code = sqlite3_errcode(database) & 0xff;
        if (invalidVault && (code == SQLITE_CORRUPT || code == SQLITE_NOTADB)) *invalidVault = true;
        return false;
    }
    if (sqlite3_busy_timeout(database, 3000) != SQLITE_OK)
        return fail(error, "busy_timeout", "application impossible");
    if (!checkInteger(database, "PRAGMA busy_timeout;", "busy_timeout", 3000, error)
        || !setAndCheck(database, "PRAGMA main.synchronous=EXTRA;", "PRAGMA main.synchronous;",
                       "synchronous", 3, error)
        || !setAndCheck(database, "PRAGMA main.secure_delete=ON;", "PRAGMA main.secure_delete;",
                       "secure_delete", 1, error)
        || !setAndCheck(database, "PRAGMA temp_store=MEMORY;", "PRAGMA temp_store;",
                       "temp_store", 2, error)
        || !installPolicy(database, callback, error))
        return false;
    return checkSchema(database, newlyCreated, error, version, invalidVault);
}

} // namespace passwall::storage
