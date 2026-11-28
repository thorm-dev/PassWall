#include "storage/vault_v2_content.hpp"
#include "storage/sqlite_connection_config.hpp"

#include <sqlite3.h>
#include <algorithm>
#include <new>
#include <utility>

namespace passwall::storage {
namespace {
namespace v2 = core::v2;
using Result = V2SqlResult;
using Failure = Result::Failure;
using CryptoError = core::CryptoError;
using Byte = unsigned char;

struct Statement {
    sqlite3_stmt* handle = nullptr;
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() { if (handle) sqlite3_finalize(handle); }
    int finish() noexcept {
        auto* statement = handle;
        handle = nullptr;
        return sqlite3_finalize(statement);
    }
};

Result reject(std::string& error, Failure failure, const char* text) {
    error = text;
    return {failure};
}
Result sqlError(sqlite3* db, int code, std::string& error, const char* operation) {
    const int extended = sqlite3_extended_errcode(db);
    const int actual = (extended & 0xff) == (code & 0xff) ? extended : code;
    const int primary = actual & 0xff;
    const auto kind = primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB
        ? Failure::InvalidVault : Failure::Sqlite;
    error = std::string("SQLite V2 : ") + operation + " [primaire=" + std::to_string(primary)
        + ", étendu=" + std::to_string(actual) + "].";
    return {kind, actual};
}
// A failed BLOB materialization can indicate SQLite memory exhaustion rather
// than malformed content. Never misclassify that resource failure as tampering.
Result malformed(sqlite3_stmt* statement, std::string& error, const char* text) {
    auto* db = sqlite3_db_handle(statement);
    if (sqlite3_errcode(db) == SQLITE_NOMEM)
        return sqlError(db,SQLITE_NOMEM,error,"mémoire SQLite indisponible");
    return reject(error,Failure::InvalidVault,text);
}
Result cryptoError(CryptoError code, bool checkingStored, std::string& error) {
    if (code == CryptoError::None) return {};
    const bool malformed = checkingStored && (code == CryptoError::InvalidInput
        || code == CryptoError::AuthenticationFailed || code == CryptoError::DecryptionFailed);
    error = malformed ? "Authenticité ou contenu du coffre V2 invalide."
        : "Opération cryptographique V2 impossible.";
    return {malformed ? Failure::InvalidVault : Failure::Crypto, 0, code};
}
Result boundary(sqlite3* db, bool write, bool established, std::string& error) {
    if (!db || sqlite3_get_autocommit(db) != 0)
        return reject(error, Failure::Boundary, "Transaction SQLite V2 explicite requise.");
    const int state = sqlite3_txn_state(db, "main");
    if (write ? state != SQLITE_TXN_WRITE :
        (state != SQLITE_TXN_READ && state != SQLITE_TXN_WRITE && (established || state != SQLITE_TXN_NONE)))
        return reject(error, Failure::Boundary, "État transactionnel SQLite V2 non confirmé.");
    return {};
}
Result prepare(sqlite3* db, const char* sql, Statement& s, std::string& error) {
    const int rc = sqlite3_prepare_v2(db, sql, -1, &s.handle, nullptr);
    return rc == SQLITE_OK ? Result{} : sqlError(db, rc, error, "préparation impossible");
}
Result finish(sqlite3* db, Statement& s, std::string& error) {
    const int rc = s.finish();
    return rc == SQLITE_OK ? Result{} : sqlError(db, rc, error, "finalisation impossible");
}
Result exec(sqlite3* db, const char* sql, std::string& error) {
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
    return rc == SQLITE_OK ? Result{} : sqlError(db, rc, error, "instruction impossible");
}
template<std::size_t N>
bool blob(sqlite3_stmt* s, int column, std::array<Byte,N>& output) noexcept {
    if (sqlite3_column_type(s, column) != SQLITE_BLOB || sqlite3_column_bytes(s, column) != static_cast<int>(N))
        return false;
    const auto* p = static_cast<const Byte*>(sqlite3_column_blob(s, column));
    if (!p) return false;
    std::copy_n(p, N, output.begin());
    return true;
}
bool integer(sqlite3_stmt* s, int column, sqlite3_int64 expected) noexcept {
    return sqlite3_column_type(s, column) == SQLITE_INTEGER && sqlite3_column_int64(s, column) == expected;
}
Result schema(sqlite3* db, std::string& error) {
    bool invalid = false;
    int code = SQLITE_OK;
    if (validateVaultSchema(db, error, VaultSchemaVersion::V2, &invalid, &code)) return {};
    return {invalid ? Failure::InvalidVault : Failure::Sqlite, code};
}
Result metadata(sqlite3* db, V2StoredContent& output, std::string& error) {
    output = {};
    Statement s;
    if (auto result = prepare(db, "SELECT id,vault_id,state_id,format_version,salt,argon2_operations,"
        "argon2_memory,wrap_nonce,wrapped_dek,global_mac,signature FROM main.vault_metadata;", s, error); !result) return result;
    int rc = sqlite3_step(s.handle);
    if (rc == SQLITE_DONE) return reject(error, Failure::InvalidVault, "Métadonnées V2 absentes.");
    if (rc != SQLITE_ROW) return sqlError(db, rc, error, "lecture des métadonnées impossible");
    V2StoredContent candidate;
    auto& m = candidate.metadata;
    auto& p = candidate.proofs;
    if (sqlite3_column_count(s.handle) != 11 || !integer(s.handle, 0, 1)
        || !blob(s.handle, 1, m.vaultId) || !blob(s.handle, 2, m.stateId)
        || !integer(s.handle, 3, v2::FormatVersion) || !blob(s.handle, 4, m.salt)
        || sqlite3_column_type(s.handle, 5) != SQLITE_INTEGER
        || sqlite3_column_type(s.handle, 6) != SQLITE_INTEGER
        || !blob(s.handle, 7, m.wrapNonce) || !blob(s.handle, 8, m.wrappedDek)
        || !blob(s.handle, 9, p.mac) || !blob(s.handle, 10, p.signature))
        return malformed(s.handle,error,"Types ou tailles des métadonnées V2 invalides.");
    const auto operations = sqlite3_column_int64(s.handle, 5);
    const auto memory = sqlite3_column_int64(s.handle, 6);
    if (operations < 0 || memory < 0)
        return reject(error, Failure::InvalidVault, "Paramètres Argon2id V2 invalides.");
    m.operations = static_cast<std::uint64_t>(operations);
    m.memoryBytes = static_cast<std::uint64_t>(memory);
    if (!v2::validMetadata(m)) return reject(error, Failure::InvalidVault, "Paramètres Argon2id V2 hors limites.");
    rc = sqlite3_step(s.handle);
    if (rc == SQLITE_ROW) return reject(error, Failure::InvalidVault, "Cardinalité des métadonnées V2 invalide.");
    if (rc != SQLITE_DONE) return sqlError(db, rc, error, "fin des métadonnées impossible");
    if (auto result = finish(db, s, error); !result) return result;
    output = candidate;
    return {};
}
Result entryView(sqlite3_stmt* s, v2::EntryView& out, std::string& error) {
    if (sqlite3_column_count(s) != 4 || !blob(s, 0, out.id)
        || !integer(s, 1, v2::FormatVersion) || !blob(s, 2, out.nonce)
        || sqlite3_column_type(s, 3) != SQLITE_BLOB)
        return malformed(s,error,"Structure d'entrée V2 invalide.");
    const int size = sqlite3_column_bytes(s, 3);
    if (size <= 0 || !v2::validCiphertextSize(static_cast<std::size_t>(size)))
        return malformed(s,error,"Taille d'entrée V2 invalide.");
    const auto* bytes = static_cast<const Byte*>(sqlite3_column_blob(s, 3));
    if (!bytes) return malformed(s,error,"Entrée V2 illisible.");
    out.ciphertext = {bytes, static_cast<std::size_t>(size)};
    return {};
}
// SQLite's BLOB comparison is binary lexicographic. Require the exact index
// admitted by schema() and scan without a materialized sorting table.
template<class Visitor>
Result scan(sqlite3* db, Visitor&& visitor, std::string& error) {
    Statement s;
    if (auto result = prepare(db, "SELECT entry_id,entry_version,nonce,ciphertext FROM main.entries "
        "INDEXED BY sqlite_autoindex_entries_1 ORDER BY entry_id ASC;", s, error); !result) return result;
    int rc;
    while ((rc = sqlite3_step(s.handle)) == SQLITE_ROW) {
        v2::EntryView row;
        if (auto result = entryView(s.handle, row, error); !result) return result;
        if (auto result = visitor(row); !result) return result;
    }
    if (rc != SQLITE_DONE) return sqlError(db, rc, error, "parcours des entrées impossible");
    return finish(db, s, error);
}
Result scanProof(sqlite3* db, v2::ContentProof& proof, std::string& error) {
    return scan(db, [&](const v2::EntryView& row) {
        return cryptoError(proof.append(row), true, error);
    }, error);
}
Result decrypt(const v2::EntryView& row, const v2::VaultId& vault, const v2::EntryKey& key,
    models::Credential& output, std::string& error) {
    core::EncryptedData encrypted;
    encrypted.nonce = row.nonce;
    try { encrypted.ciphertext.assign(row.ciphertext.begin(), row.ciphertext.end()); }
    catch (const std::bad_alloc&) { return cryptoError(CryptoError::AllocationFailed, false, error); }
    return cryptoError(v2::decryptEntry(key, vault, row.id, row.version, encrypted, output), true, error);
}
Result bindBlob(sqlite3* db, sqlite3_stmt* s, int i, std::span<const Byte> bytes, std::string& error) {
    const int rc = sqlite3_bind_blob(s, i, bytes.data(), static_cast<int>(bytes.size()), SQLITE_TRANSIENT);
    return rc == SQLITE_OK ? Result{} : sqlError(db, rc, error, "liaison impossible");
}
Result bindInt(sqlite3* db, sqlite3_stmt* s, int i, sqlite3_int64 value, std::string& error) {
    const int rc = sqlite3_bind_int64(s, i, value);
    return rc == SQLITE_OK ? Result{} : sqlError(db, rc, error, "liaison impossible");
}
Result writeOne(sqlite3* db, Statement& s, std::string& error) {
    const int rc = sqlite3_step(s.handle);
    if (rc != SQLITE_DONE) return sqlError(db, rc, error, "écriture impossible");
    if (sqlite3_changes(db) != 1)
        return reject(error, Failure::InvalidVault, "Nombre de lignes modifiées V2 inattendu.");
    return finish(db, s, error);
}
Result insertMetadata(sqlite3* db, const V2StoredContent& content, std::string& error) {
    Statement s;
    if (auto r = prepare(db, "INSERT INTO main.vault_metadata(id,vault_id,state_id,format_version,salt,"
        "argon2_operations,argon2_memory,wrap_nonce,wrapped_dek,global_mac,signature) "
        "VALUES(1,?,?,?,?,?,?,?,?,?,?);", s, error); !r) return r;
    const auto& m = content.metadata;
    const auto& p = content.proofs;
    // Stop at the first error so its extended SQLite code is not replaced.
    if (auto r = bindBlob(db,s.handle,1,m.vaultId,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,2,m.stateId,error); !r) return r;
    if (auto r = bindInt(db,s.handle,3,m.formatVersion,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,4,m.salt,error); !r) return r;
    if (auto r = bindInt(db,s.handle,5,static_cast<sqlite3_int64>(m.operations),error); !r) return r;
    if (auto r = bindInt(db,s.handle,6,static_cast<sqlite3_int64>(m.memoryBytes),error); !r) return r;
    if (auto r = bindBlob(db,s.handle,7,m.wrapNonce,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,8,m.wrappedDek,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,9,p.mac,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,10,p.signature,error); !r) return r;
    return writeOne(db,s,error);
}
bool sameStored(const V2StoredContent& a, const V2StoredContent& b) noexcept {
    const auto aHeader = v2::encodeHeader(a.metadata);
    const auto bHeader = v2::encodeHeader(b.metadata);
    return aHeader && bHeader && *aHeader == *bHeader
        && a.proofs.mac == b.proofs.mac && a.proofs.signature == b.proofs.signature;
}
Result confirmEmpty(sqlite3* db, const char* sql, std::string& error) {
    Statement s;
    if (auto r = prepare(db, sql, s, error); !r) return r;
    const int rc = sqlite3_step(s.handle);
    if (rc == SQLITE_ROW) return reject(error, Failure::InvalidVault, "Initialisation V2 réservée à un coffre vide neuf.");
    if (rc != SQLITE_DONE) return sqlError(db, rc, error, "contrôle du contenu vide impossible");
    return finish(db,s,error);
}
Result checkOldTarget(sqlite3* db, const models::EntryId& id, const v2::VaultId& vault,
    const v2::EntryKey& key, std::string& error) {
    Statement s;
    if (auto r = prepare(db, "SELECT entry_id,entry_version,nonce,ciphertext FROM main.entries WHERE entry_id=?;", s,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,1,id,error); !r) return r;
    int rc = sqlite3_step(s.handle);
    if (rc == SQLITE_DONE) return reject(error, Failure::NotFound, "Entrée V2 introuvable.");
    if (rc != SQLITE_ROW) return sqlError(db,rc,error,"lecture de l'entrée impossible");
    v2::EntryView row;
    if (auto r = entryView(s.handle,row,error); !r) return r;
    if (row.id != id) return reject(error, Failure::InvalidVault, "Identifiant d'entrée V2 incohérent.");
    {
        models::Credential previous;
        if (auto r = decrypt(row,vault,key,previous,error); !r) return r;
    } // wipe the previous entry before new encryption or business SQL
    rc = sqlite3_step(s.handle);
    if (rc == SQLITE_ROW) return reject(error, Failure::InvalidVault, "Identifiant d'entrée V2 dupliqué.");
    if (rc != SQLITE_DONE) return sqlError(db,rc,error,"fin de lecture impossible");
    return finish(db,s,error);
}
Result writeEntry(sqlite3* db, V2MutationKind kind, const models::EntryId& id,
    const core::EncryptedData& encrypted, std::string& error) {
    Statement s;
    const char* sql = kind == V2MutationKind::Add
        ? "INSERT INTO main.entries(entry_id,entry_version,nonce,ciphertext) VALUES(?,2,?,?);"
        : kind == V2MutationKind::Update
            ? "UPDATE main.entries SET entry_version=2,nonce=?2,ciphertext=?3 WHERE entry_id=?1;"
            : "DELETE FROM main.entries WHERE entry_id=?;";
    if (auto r = prepare(db,sql,s,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,1,id,error); !r) return r;
    if (kind != V2MutationKind::Remove) {
        if (auto r = bindBlob(db,s.handle,2,encrypted.nonce,error); !r) return r;
        if (auto r = bindBlob(db,s.handle,3,encrypted.ciphertext,error); !r) return r;
    }
    return writeOne(db,s,error);
}
Result writeProofs(sqlite3* db, const V2StoredContent& content, std::string& error) {
    Statement s;
    if (auto r = prepare(db, "UPDATE main.vault_metadata SET state_id=?,global_mac=?,signature=? WHERE id=1;",s,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,1,content.metadata.stateId,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,2,content.proofs.mac,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,3,content.proofs.signature,error); !r) return r;
    return writeOne(db,s,error);
}
} // namespace

V2SqlResult readV2StoredContent(sqlite3* db, V2StoredContent& output, std::string& error) {
    output = {}; error.clear();
    if (auto r = boundary(db,false,false,error); !r) return r;
    if (auto r = schema(db,error); !r) return r;
    if (auto r = boundary(db,false,true,error); !r) return r;
    V2StoredContent candidate;
    if (auto r = metadata(db,candidate,error); !r) return r;
    if (auto r = boundary(db,false,true,error); !r) return r;
    output = candidate;
    return {};
}

V2SqlResult verifyV2PublicContent(sqlite3* db, const v2::VaultId& family,
    const v2::PublicKey& key, V2StateReference& output, std::string& error,
    bool (*cancelled)(void*) noexcept, void* context) {
    output = {}; error.clear();
    const auto stopped = [&] { return cancelled && cancelled(context); };
    if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
    V2StoredContent stored;
    if (auto r = readV2StoredContent(db,stored,error); !r) return r;
    if (stored.metadata.vaultId != family)
        return reject(error,Failure::InvalidVault,"Famille V2 inattendue.");
    bool invalid = false;
    int code = SQLITE_OK;
    if (!checkSqliteIntegrity(db,error,&invalid,&code))
        return {invalid ? Failure::InvalidVault : Failure::Sqlite,code};
    v2::ContentProof proof;
    if (auto r = cryptoError(proof.beginPublicVerify(stored.metadata,key),false,error); !r) return r;
    if (auto r = scan(db,[&](const v2::EntryView& row) {
        if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
        return cryptoError(proof.append(row),true,error);
    },error); !r) return r;
    if (auto r = cryptoError(proof.finishPublicVerify(stored.proofs),true,error); !r) return r;
    if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
    if (auto r = boundary(db,false,true,error); !r) return r;
    output = {family,stored.metadata.stateId,stored.proofs.mac};
    return {};
}

V2SqlResult verifyV2Content(sqlite3* db, const core::SecureBuffer& root,
    V2VerificationScope scope, const V2StateReference* expected, V2VerifiedContent& output,
    std::string& error, bool (*cancelled)(void*) noexcept, void* context) {
    output = {}; error.clear();
    const auto stopped = [&] { return cancelled && cancelled(context); };
    if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
    if (scope != V2VerificationScope::Proofs && scope != V2VerificationScope::Admission)
        return reject(error, Failure::Boundary, "Périmètre de vérification V2 inconnu.");
    V2VerifiedContent candidate;
    if (auto r = readV2StoredContent(db,candidate.stored,error); !r) return r;
    if (scope == V2VerificationScope::Admission) {
        bool invalid = false;
        int code = SQLITE_OK;
        if (!checkSqliteIntegrity(db,error,&invalid,&code))
            return {invalid ? Failure::InvalidVault : Failure::Sqlite,code};
    }
    v2::ContentProof proof;
    if (auto r = cryptoError(proof.beginVerify(candidate.stored.metadata,root),false,error); !r) return r;
    if (auto r = scan(db,[&](const v2::EntryView& row) {
        if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
        return cryptoError(proof.append(row),true,error);
    },error); !r) return r;
    if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
    if (auto r = cryptoError(proof.finishVerify(candidate.stored.proofs,candidate.publicKey),true,error); !r) return r;
    if (expected && candidate.reference() != *expected)
        return reject(error, Failure::InvalidVault, "Continuité de l'état authentifié V2 invalide.");
    if (scope == V2VerificationScope::Admission) {
        v2::EntryKey key;
        if (auto r = cryptoError(v2::deriveEntryKey(root,key),false,error); !r) return r;
        if (auto r = scan(db,[&](const v2::EntryView& row) {
            if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
            models::Credential credential;
            return decrypt(row,candidate.stored.metadata.vaultId,key,credential,error);
        },error); !r) return r;
    }
    if (auto r = boundary(db,false,true,error); !r) return r;
    if (stopped()) return reject(error,Failure::Boundary,"Vérification V2 annulée.");
    output = candidate;
    return {};
}

V2SqlResult visitV2Entries(sqlite3* db, const core::SecureBuffer& root,
    const V2VerifiedContent& verified, const V2EntryVisitor& visitor, std::string& error) {
    if (auto r = boundary(db,false,true,error); !r) return r;
    v2::EntryKey key;
    if (auto r = cryptoError(v2::deriveEntryKey(root,key),false,error); !r) return r;
    return scan(db,[&](const v2::EntryView& row) {
        models::Credential credential;
        if (auto r = decrypt(row,verified.stored.metadata.vaultId,key,credential,error); !r) return r;
        return visitor(credential) ? Result{} : reject(error,Failure::Boundary,"Lecture V2 interrompue.");
    },error);
}

V2SqlResult readV2Entry(sqlite3* db, const core::SecureBuffer& root,
    const V2VerifiedContent& verified, const models::EntryId& id, models::Credential& output,
    std::string& error) {
    output.clear();
    if (auto r = boundary(db,false,true,error); !r) return r;
    v2::EntryKey key;
    if (auto r = cryptoError(v2::deriveEntryKey(root,key),false,error); !r) return r;
    Statement s;
    if (auto r = prepare(db,"SELECT entry_id,entry_version,nonce,ciphertext FROM main.entries WHERE entry_id=?;",s,error); !r) return r;
    if (auto r = bindBlob(db,s.handle,1,id,error); !r) return r;
    int rc = sqlite3_step(s.handle);
    if (rc == SQLITE_DONE) return reject(error,Failure::NotFound,"Entrée V2 introuvable.");
    if (rc != SQLITE_ROW) return sqlError(db,rc,error,"lecture de l'entrée impossible");
    v2::EntryView row;
    if (auto r = entryView(s.handle,row,error); !r) return r;
    if (row.id != id) return reject(error,Failure::InvalidVault,"Identifiant d'entrée V2 incohérent.");
    models::Credential candidate;
    if (auto r = decrypt(row,verified.stored.metadata.vaultId,key,candidate,error); !r) return r;
    rc = sqlite3_step(s.handle);
    if (rc == SQLITE_ROW) return reject(error,Failure::InvalidVault,"Identifiant d'entrée V2 dupliqué.");
    if (rc != SQLITE_DONE) return sqlError(db,rc,error,"fin de lecture impossible");
    if (auto r = finish(db,s,error); !r) return r;
    output = std::move(candidate);
    return {};
}

V2SqlResult initializeV2Content(sqlite3* db, const v2::Metadata& metadataInput,
    const core::SecureBuffer& root, V2VerifiedContent& output, std::string& error) {
    const auto candidateMetadata = metadataInput;
    output = {}; error.clear();
    if (auto r = boundary(db,true,true,error); !r) return r;
    if (!v2::validMetadata(candidateMetadata) || candidateMetadata.operations != v2::CreationOperations
        || candidateMetadata.memoryBytes != v2::CreationMemory)
        return reject(error, Failure::Boundary, "Paramètres de création V2 invalides.");
    if (auto r = confirmEmpty(db,"SELECT name FROM main.sqlite_schema;",error); !r) return r;
    if (auto r = exec(db,VaultV2MetadataSchema,error); !r) return r;
    if (auto r = exec(db,VaultV2EntriesSchema,error); !r) return r;
    if (auto r = schema(db,error); !r) return r;
    if (auto r = confirmEmpty(db,"SELECT entry_id FROM main.entries;",error); !r) return r;
    if (auto r = confirmEmpty(db,"SELECT id FROM main.vault_metadata;",error); !r) return r;
    V2StoredContent candidate;
    candidate.metadata = candidateMetadata;
    v2::ContentProof proof;
    if (auto r = cryptoError(proof.beginCreate(candidateMetadata,root),false,error); !r) return r;
    if (auto r = cryptoError(proof.finishCreate(candidate.proofs),false,error); !r) return r;
    if (auto r = insertMetadata(db,candidate,error); !r) return r;
    V2VerifiedContent verified;
    if (auto r = verifyV2Content(db,root,V2VerificationScope::Admission,nullptr,verified,error); !r) return r;
    if (!sameStored(candidate,verified.stored))
        return reject(error, Failure::InvalidVault, "État initial V2 enregistré différent du candidat.");
    if (auto r = boundary(db,true,true,error); !r) return r;
    output = verified;
    return {};
}

V2SqlResult mutateV2Content(sqlite3* db, const core::SecureBuffer& root,
    const V2StateReference& expected, V2MutationKind kind, const models::EntryId& id,
    const models::Credential* input, V2VerifiedContent& output, std::string& error) {
    // Allow expected to reference state derived from the caller's prior result;
    // copy it before clearing the output, which is not yet a committed state.
    const auto reference = expected;
    output = {}; error.clear();
    if (auto r = boundary(db,true,true,error); !r) return r;
    if ((kind != V2MutationKind::Add && kind != V2MutationKind::Update && kind != V2MutationKind::Remove)
        || (kind == V2MutationKind::Remove ? input != nullptr : input == nullptr)
        || (kind == V2MutationKind::Update && input->id != id))
        return reject(error, Failure::Boundary, "Mutation V2 invalide.");
    V2VerifiedContent old;
    if (auto r = verifyV2Content(db,root,V2VerificationScope::Proofs,&reference,old,error); !r) return r;
    core::EncryptedData encrypted;
    {
        v2::EntryKey key;
        if (auto r = cryptoError(v2::deriveEntryKey(root,key),false,error); !r) return r;
        if (kind != V2MutationKind::Add) {
            if (auto r = checkOldTarget(db,id,old.stored.metadata.vaultId,key,error); !r) return r;
        }
        if (kind != V2MutationKind::Remove) {
            if (auto r = cryptoError(v2::encryptEntry(key,old.stored.metadata.vaultId,id,*input,encrypted),false,error); !r) return r;
        }
    } // entry subkey released before business SQL or proof generation
    if (auto r = boundary(db,true,true,error); !r) return r;
    if (auto r = writeEntry(db,kind,id,encrypted,error); !r) return r;
    V2VerifiedContent candidate = old;
    auto& state = candidate.stored.metadata.stateId;
    randombytes_buf(state.data(),state.size());
    if (state == old.stored.metadata.stateId)
        return reject(error, Failure::Crypto, "Identifiant d'état V2 non renouvelé.");
    v2::ContentProof proof;
    if (auto r = cryptoError(proof.beginCreate(candidate.stored.metadata,root),false,error); !r) return r;
    if (auto r = scanProof(db,proof,error); !r) return r;
    if (auto r = cryptoError(proof.finishCreate(candidate.stored.proofs),false,error); !r) return r;
    if (auto r = writeProofs(db,candidate.stored,error); !r) return r;
    V2StoredContent recorded;
    if (auto r = metadata(db,recorded,error); !r) return r;
    if (!sameStored(recorded,candidate.stored))
        return reject(error, Failure::InvalidVault, "Preuves V2 enregistrées différentes du candidat.");
    if (auto r = boundary(db,true,true,error); !r) return r;
    output = candidate;
    return {};
}
} // namespace passwall::storage
