#include "services/v2_backup_candidate.hpp"
#include "services/backup_publication_verifier.hpp"
#include "storage/sqlite_file_checks.hpp"
#include "storage/sqlite_connection_config.hpp"
#include <sqlite3.h>

namespace passwall::services {
namespace {
struct Connection {
    sqlite3* db=nullptr;
    ~Connection() { if (db) sqlite3_close_v2(db); }
    bool close() noexcept {
        if (sqlite3_close(db)!=SQLITE_OK) return false;
        db=nullptr; return true;
    }
};
bool cancelled(void* p) noexcept {
    const auto& c=*static_cast<SnapshotCancellation*>(p);
    return c.requested && c.requested(c.context,SnapshotCheckpoint::BeforeValidation);
}
int progress(void* p) noexcept { return cancelled(p) ? 1 : 0; }
}
bool inspectV2BackupCandidate(const QString& path, const backup_protocol_v2::Request& r,
    backup_protocol_v2::Candidate& output, QString& error, SnapshotCancellation cancellation) {
    output={}; error.clear();
    std::string diagnostic;
    const auto fail=[&] {
        error=diagnostic.empty() ? QStringLiteral("Contrôle de la copie V2 impossible.") : QString::fromStdString(diagnostic);
        return false;
    };
    const auto name=path.toStdString();
    storage::VaultFilePin pin;
    constexpr auto companions=storage::VaultCompanions::None;
    if (!r.token || !pin.open(name,storage::VaultFileMode::Writable,diagnostic)
        || !pin.companions(companions,diagnostic)) return fail();
    backup_protocol_v2::Candidate candidate;
    candidate.token=r.token;
    if (!BackupPublicationVerifier::inspectEncryptedFile(path,candidate.material,error,cancellation)
        || !candidate.material.permitsPublication()) return false;
    if (candidate.material.device!=quint64(pin.identity().st_dev)
        || candidate.material.inode!=quint64(pin.identity().st_ino)) return fail();
    // The material verifier's normal fd is closed BEFORE SQLite opens its fd,
    // so POSIX process locks cannot be inadvertently released by hashing.
    Connection connection;
    if (sqlite3_open_v2(name.c_str(),&connection.db,SQLITE_OPEN_READONLY|SQLITE_OPEN_FULLMUTEX|SQLITE_OPEN_NOFOLLOW,nullptr)!=SQLITE_OK
        || !storage::checkOpenedVault(connection.db,pin,true,false,companions,diagnostic)
        || !storage::configureSqliteConnection(connection.db,diagnostic,storage::SqliteConnectionProfile::ReadOnly,nullptr,storage::VaultSchemaVersion::V2)) return fail();
    sqlite3_progress_handler(connection.db,1000,progress,&cancellation);
    if (sqlite3_exec(connection.db,"BEGIN DEFERRED;",nullptr,nullptr,nullptr)!=SQLITE_OK
        || !storage::verifyV2PublicContent(connection.db,r.family,r.publicKey,candidate.reference,diagnostic,cancelled,&cancellation)
        || sqlite3_txn_state(connection.db,"main")!=SQLITE_TXN_READ
        || !storage::checkOpenedVault(connection.db,pin,true,false,companions,diagnostic)
        || sqlite3_exec(connection.db,"COMMIT;",nullptr,nullptr,nullptr)!=SQLITE_OK
        || !sqlite3_get_autocommit(connection.db) || sqlite3_txn_state(connection.db,"main")!=SQLITE_TXN_NONE
        || !connection.close()) return fail();
    BackupFileEvidence after;
    if (!pin.companions(companions,diagnostic)) return fail();
    if (!BackupPublicationVerifier::inspectEncryptedFile(path,after,error,cancellation)) return false;
    if (after!=candidate.material || cancelled(&cancellation) || !pin.companions(companions,diagnostic)) return fail();
    output=std::move(candidate); return true;
}
} // namespace passwall::services
