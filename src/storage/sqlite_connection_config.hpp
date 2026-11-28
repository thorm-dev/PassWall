#pragma once

#include <string>

struct sqlite3;

namespace passwall::storage {

enum class SqliteConnectionProfile { Creation, ReadWrite, ReadOnly, SnapshotDestination };
// Explicit during the R5b transition. Never infer a version from hostile file contents.
enum class VaultSchemaVersion { V1, V2 };

// V1 maximum ciphertext plus row header, entry ID, nonce and version fits
// with margin in 16 KiB. These are per-value/row and SQL compiler limits,
// NOT a page count or a vault size/entry-count limit. Reassess for V2.
inline constexpr int SqliteMaxRecordBytes = 16 * 1024;
inline constexpr int SqliteV2MaxRecordBytes = 32 * 1024;
inline constexpr int SqliteMaxSqlBytes = 8 * 1024;
inline constexpr int SqliteMaxColumns = 32;
inline constexpr int SqliteMaxExpressionDepth = 64;
inline constexpr int SqliteMaxVariables = 32;
inline constexpr int SqliteMaxCompoundSelect = 8;
inline constexpr int SqliteMaxFunctionArgs = 16;

// The exact V1 definitions used both for creation and strict admission.
// Preserve their SQL text: SQLite stores CREATE TABLE through the closing ')'.
inline constexpr char VaultMetadataSchema[] = R"sql(CREATE TABLE vault_metadata (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                vault_id BLOB NOT NULL UNIQUE CHECK (length(vault_id) = 16),
                format_version INTEGER NOT NULL CHECK (format_version > 0),
                salt BLOB NOT NULL CHECK (length(salt) = 16),
                argon2_operations INTEGER NOT NULL CHECK (argon2_operations > 0),
                argon2_memory INTEGER NOT NULL CHECK (argon2_memory > 0),
                wrap_nonce BLOB NOT NULL CHECK (length(wrap_nonce) = 24),
                wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 48)
            ))sql";
inline constexpr char VaultEntriesSchema[] = R"sql(CREATE TABLE entries (
                entry_id BLOB PRIMARY KEY CHECK (length(entry_id) = 16),
                entry_version INTEGER NOT NULL CHECK (entry_version > 0),
                nonce BLOB NOT NULL CHECK (length(nonce) = 24),
                ciphertext BLOB NOT NULL CHECK (length(ciphertext) >= 16)
            ))sql";

// Exact R5a §5.6.3 definitions. SQLite retains STRICT in sqlite_schema.sql.
inline constexpr char VaultV2MetadataSchema[] = R"sql(CREATE TABLE vault_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    vault_id BLOB NOT NULL UNIQUE CHECK (length(vault_id) = 16),
    state_id BLOB NOT NULL CHECK (length(state_id) = 32),
    format_version INTEGER NOT NULL CHECK (format_version = 2),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    argon2_operations INTEGER NOT NULL CHECK (argon2_operations BETWEEN 3 AND 4),
    argon2_memory INTEGER NOT NULL CHECK (argon2_memory BETWEEN 268435456 AND 536870912),
    wrap_nonce BLOB NOT NULL CHECK (length(wrap_nonce) = 24),
    wrapped_dek BLOB NOT NULL CHECK (length(wrapped_dek) = 48),
    global_mac BLOB NOT NULL CHECK (length(global_mac) = 32),
    signature BLOB NOT NULL CHECK (length(signature) = 64)
) STRICT)sql";
inline constexpr char VaultV2EntriesSchema[] = R"sql(CREATE TABLE entries (
    entry_id BLOB NOT NULL PRIMARY KEY CHECK (length(entry_id) = 16),
    entry_version INTEGER NOT NULL CHECK (entry_version = 2),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24),
    ciphertext BLOB NOT NULL CHECK (
        length(ciphertext) IN (
            272, 528, 1040, 2064, 4112, 8208, 16400
        )
    )
) STRICT)sql";

// Compare every persistent schema object with the explicitly selected definitions.
// Requires an already protected connection; does not authenticate data.
[[nodiscard]] bool validateVaultSchema(sqlite3* database, std::string& error,
    VaultSchemaVersion version = VaultSchemaVersion::V1, bool* invalidVault = nullptr,
    int* sqliteCode = nullptr);
// An already protected connection; success requires the sole result "ok".
[[nodiscard]] bool checkSqliteIntegrity(sqlite3* database, std::string& error,
    bool* invalidVault = nullptr, int* sqliteCode = nullptr);

// Configure a caller-owned connection, before transactions or business SQL.
// Creation and SnapshotDestination require an exclusively created empty file.
// ReadOnly forbids business SQL writes even on a writable handle used for normal
// SQLite recovery of the principal. Other read-only callers open READONLY.
// Existing files are inspected, never converted to another journal mode.
// NO_CKPT_ON_CLOSE is verified before inspection and retained on this connection
// until close. It inhibits only the automatic WAL checkpoint at close (no effect
// in accepted DELETE mode), not recovery, SHM maintenance, explicit checkpoints
// or checkpoints/writes by other connections. If it cannot be confirmed, no
// PRAGMA is inspected. On false or exception, the caller's RAII owner must close
// the connection; the function never assumes ownership or deletes any file.
[[nodiscard]] bool configureSqliteConnection(
    sqlite3* database, std::string& error, SqliteConnectionProfile profile, bool* invalidVault = nullptr,
    VaultSchemaVersion version = VaultSchemaVersion::V1);

} // namespace passwall::storage
