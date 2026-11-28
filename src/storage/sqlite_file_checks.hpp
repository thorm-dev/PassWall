#pragma once
#include "storage/vault_file_checks.hpp"
#include <sqlite3.h>
#include <array>
#include <cstring>

namespace passwall::storage {

// Check the SQLite VFS's actual open file as well as our independently pinned
// pathname. The Unix VFS can report a moved/replaced file; do not silently
// accept a VFS that cannot supply this check. No pager query before admission.
inline bool checkOpenedVault(sqlite3* database, const VaultFilePin& pin,
    bool readOnly, bool newlyCreated, VaultCompanions companions, std::string& error)
{
    int moved = -1;
    if (!pin.companions(companions, error)) return false;
    if (sqlite3_file_control(database, "main", SQLITE_FCNTL_HAS_MOVED, &moved) != SQLITE_OK
        || moved != 0 || sqlite3_db_readonly(database, "main") != (readOnly ? 1 : 0))
        return fileCheckFailure(error, "Identité du fichier ouvert par SQLite ou mode d'accès non confirmé.");
    if (!newlyCreated) {
        // Read the file header through SQLite's already-open VFS descriptor,
        // not an additional POSIX descriptor. A WAL header with no sidecars
        // must not cause SQLite to create WAL/SHM while checking journal_mode.
        sqlite3_file* file = nullptr;
        std::array<unsigned char, 20> header {};
        if (sqlite3_file_control(database, "main", SQLITE_FCNTL_FILE_POINTER, &file) != SQLITE_OK
            || !file || !file->pMethods || !file->pMethods->xRead) return fileCheckFailure(error, "Descripteur SQLite non vérifiable.");
        const int read = file->pMethods->xRead(file, header.data(), static_cast<int>(header.size()), 0);
        if (read != SQLITE_OK && read != SQLITE_IOERR_SHORT_READ)
            return fileCheckFailure(error, "En-tête SQLite inaccessible.");
        const bool sqliteHeader = read == SQLITE_OK && std::memcmp(header.data(), "SQLite format 3\0", 16) == 0;
        if ((sqliteHeader && (header[18] != 1 || header[19] != 1))
            || (companions == VaultCompanions::None && !sqliteHeader))
            return fileCheckFailure(error, "En-tête SQLite incompatible avec journal_mode DELETE.");
        // A damaged principal may require normal rollback-journal recovery.
        // Leave non-WAL structural checks to SQLite's ordinary pager/schema.
    }
    return pin.companions(companions, error);
}

} // namespace passwall::storage
