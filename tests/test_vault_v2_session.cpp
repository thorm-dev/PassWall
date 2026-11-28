#include "services/vault_v2_session.hpp"
#include "storage/sqlite_connection_config.hpp"
#include "storage/vault_operation_guard.hpp"
#include <gtest/gtest.h>
#include <sqlite3.h>
#include <QTemporaryDir>
#include <QDir>
#include <QFile>
#include <filesystem>
#include <utility>
#include <cstring>

namespace {
using passwall::services::VaultV2Session;
using passwall::services::CredentialFailure;
using passwall::models::Credential;
using passwall::models::EntryId;
namespace v2 = passwall::core::v2;
namespace storage = passwall::storage;
constexpr auto Master = "fictitious master for V2 session tests";

struct RawDatabase {
    sqlite3* handle = nullptr;
    ~RawDatabase() { if (handle) sqlite3_close_v2(handle); }
    void open(const std::string& path, bool create = false) {
        ASSERT_EQ(sqlite3_open_v2(path.c_str(),&handle,SQLITE_OPEN_READWRITE
            | (create ? SQLITE_OPEN_CREATE : 0),nullptr),SQLITE_OK);
    }
    void execute(const char* sql) {
        ASSERT_EQ(sqlite3_exec(handle,sql,nullptr,nullptr,nullptr),SQLITE_OK);
    }
};

Credential entry() {
    Credential c;
    c.assignFields({"Example","https://example.test/","alice"," exact secret ","test note"});
    return c;
}

QByteArray fileBytes(const std::string& path) {
    QFile file(QString::fromStdString(path));
    EXPECT_TRUE(file.open(QIODevice::ReadOnly));
    return file.readAll();
}

class VaultV2SessionTest : public testing::Test {
protected:
    QTemporaryDir directory;
    std::string path, error;
    VaultV2Session session;
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        path = directory.filePath(QStringLiteral("test.pwdb")).toStdString();
    }
    void create() {
        ASSERT_TRUE(session.create(path,Master,error)) << error;
        ASSERT_TRUE(session.unlocked());
        ASSERT_TRUE(session.evidence());
    }
    void add(Credential& c) {
        ASSERT_TRUE(session.add(c,error)) << error;
        EXPECT_EQ(c.version,2u);
    }
};

TEST_F(VaultV2SessionTest, CreateCrudReadAndReopenPreserveAuthenticatedContinuity) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto initial = *session.evidence();
    EXPECT_EQ(session.commitGeneration(),0u);
    struct stat mode {};
    ASSERT_EQ(::stat(path.c_str(),&mode),0);
    EXPECT_EQ(mode.st_mode & 07777,0600);
    EXPECT_EQ(mode.st_nlink,1u);
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    const auto added = *session.evidence();
    EXPECT_EQ(session.commitGeneration(),1u);
    EXPECT_EQ(initial.reference.vaultId,added.reference.vaultId);
    EXPECT_EQ(initial.publicKey,added.publicKey);
    EXPECT_NE(initial.reference.stateId,added.reference.stateId);
    EXPECT_NE(initial.reference.mac,added.reference.mac);
    EXPECT_EQ(initial.inode,added.inode);
    Credential output;
    ASSERT_TRUE(session.get(c.id,output,error)) << error;
    EXPECT_EQ(output.password.view()," exact secret ");
    EXPECT_EQ(output.id,c.id); EXPECT_EQ(output.version,2u);
    EXPECT_EQ(session.evidence(),std::optional(added));
    output.password = "new secret";
    ASSERT_TRUE(session.update(output,error)) << error;
    const auto updated = *session.evidence();
    EXPECT_EQ(session.commitGeneration(),2u);
    EXPECT_NE(added.reference.stateId,updated.reference.stateId);
    EXPECT_NE(added.reference.mac,updated.reference.mac);
    session.lock(); EXPECT_FALSE(session.evidence()); EXPECT_FALSE(session.unlocked());
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    EXPECT_EQ(session.evidence(),std::optional(updated));
    ASSERT_TRUE(session.get(c.id,output,error)) << error;
    EXPECT_EQ(output.password.view(),"new secret");
    ASSERT_TRUE(session.remove(c.id,error)) << error;
    EXPECT_EQ(session.commitGeneration(),3u);
    ASSERT_TRUE(session.evidence());
    EXPECT_NE(initial.reference.stateId,session.evidence()->reference.stateId);
    EXPECT_NE(initial.reference.mac,session.evidence()->reference.mac);
    EXPECT_FALSE(session.get(c.id,output,error)); EXPECT_TRUE(output.password.empty());
    EXPECT_TRUE(session.unlocked());
    session.lock(); ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    int count = 0;
    ASSERT_TRUE(session.visitSummaries([&](const auto&) { ++count; return true; },error));
    EXPECT_EQ(count,0);
}

TEST_F(VaultV2SessionTest, WrongMasterAndExistingDestinationNeverAdmitOrOverwrite) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto before = fileBytes(path);
    ASSERT_FALSE(before.isEmpty());
    session.lock();
    EXPECT_FALSE(session.unlock(path,"wrong password",error));
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    EXPECT_EQ(fileBytes(path),before);
    EXPECT_FALSE(session.create(path,Master,error));
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    EXPECT_EQ(fileBytes(path),before);
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
}

TEST_F(VaultV2SessionTest, TamperedMacRefusesEvenMissingEntryAndRevokesSession) {
    ASSERT_NO_FATAL_FAILURE(create());
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    {
        RawDatabase raw; ASSERT_NO_FATAL_FAILURE(raw.open(path));
        ASSERT_NO_FATAL_FAILURE(raw.execute("UPDATE vault_metadata SET global_mac=zeroblob(32);"));
    }
    Credential output = entry(); CredentialFailure failure{};
    EntryId missing = c.id; missing[0] ^= 1;
    EXPECT_FALSE(session.get(missing,output,error,&failure));
    EXPECT_EQ(failure,CredentialFailure::UnsafeVault);
    EXPECT_TRUE(output.password.empty()); EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    const auto corrupt = fileBytes(path);
    EXPECT_FALSE(session.unlock(path,Master,error));
    EXPECT_FALSE(session.unlocked()); EXPECT_EQ(fileBytes(path),corrupt);
}

TEST_F(VaultV2SessionTest, TamperedSignaturePreventsMutationAndResigning) {
    ASSERT_NO_FATAL_FAILURE(create());
    {
        RawDatabase raw; ASSERT_NO_FATAL_FAILURE(raw.open(path));
        ASSERT_NO_FATAL_FAILURE(raw.execute("UPDATE vault_metadata SET signature=zeroblob(64);"));
    }
    const auto corrupt = fileBytes(path);
    Credential c = entry(); const auto originalId = c.id;
    CredentialFailure failure{};
    EXPECT_FALSE(session.add(c,error,&failure));
    EXPECT_EQ(failure,CredentialFailure::UnsafeVault);
    EXPECT_EQ(c.id,originalId); EXPECT_EQ(c.version,1u);
    EXPECT_FALSE(session.unlocked()); EXPECT_EQ(fileBytes(path),corrupt);
}

TEST_F(VaultV2SessionTest, AuthenticReplayOnSameInodeIsRejectedUntilFreshAdmission) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto old = *session.evidence();
    v2::Signature oldSignature{};
    {
        RawDatabase raw; ASSERT_NO_FATAL_FAILURE(raw.open(path));
        sqlite3_stmt* statement = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(raw.handle,"SELECT signature FROM vault_metadata;",-1,&statement,nullptr),SQLITE_OK);
        ASSERT_EQ(sqlite3_step(statement),SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_bytes(statement,0),static_cast<int>(oldSignature.size()));
        std::memcpy(oldSignature.data(),sqlite3_column_blob(statement,0),oldSignature.size());
        ASSERT_EQ(sqlite3_finalize(statement),SQLITE_OK);
    }
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    {
        RawDatabase raw; ASSERT_NO_FATAL_FAILURE(raw.open(path));
        ASSERT_NO_FATAL_FAILURE(raw.execute("BEGIN IMMEDIATE; DELETE FROM entries;"));
        sqlite3_stmt* statement = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(raw.handle,"UPDATE vault_metadata SET state_id=?,global_mac=?,signature=?;",-1,&statement,nullptr),SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement,1,old.reference.stateId.data(),32,SQLITE_TRANSIENT),SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement,2,old.reference.mac.data(),32,SQLITE_TRANSIENT),SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement,3,oldSignature.data(),64,SQLITE_TRANSIENT),SQLITE_OK);
        ASSERT_EQ(sqlite3_step(statement),SQLITE_DONE); ASSERT_EQ(sqlite3_finalize(statement),SQLITE_OK);
        ASSERT_NO_FATAL_FAILURE(raw.execute("COMMIT;"));
    }
    CredentialFailure failure{}; int callbacks = 0;
    EXPECT_FALSE(session.visitSummaries([&](const auto&) { ++callbacks; return true; },error,&failure));
    EXPECT_EQ(callbacks,0); EXPECT_EQ(failure,CredentialFailure::UnsafeVault); EXPECT_FALSE(session.unlocked());
    // New independent session without an anchor: full authentic replay is a
    // documented limitation. This is not an implicit retry or re-signature.
    VaultV2Session fresh;
    ASSERT_TRUE(fresh.unlock(path,Master,error)) << error;
    EXPECT_EQ(fresh.evidence(),std::optional(old));
}

TEST_F(VaultV2SessionTest, IdenticalAuthenticCopyCannotReplaceThePinnedSessionFile) {
    ASSERT_NO_FATAL_FAILURE(create());
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    const auto original = path + ".original";
    std::filesystem::rename(path,original);
    ASSERT_TRUE(std::filesystem::copy_file(original,path));
    ASSERT_EQ(::chmod(path.c_str(),0600),0);
    Credential output; CredentialFailure failure{};
    EXPECT_FALSE(session.get(c.id,output,error,&failure));
    EXPECT_EQ(failure,CredentialFailure::UnsafeVault);
    EXPECT_FALSE(session.unlocked()); EXPECT_TRUE(output.password.empty());
    EXPECT_EQ(fileBytes(path),fileBytes(original));
}

TEST_F(VaultV2SessionTest, SelectionUsesSameAuthenticatedRowAndNeverReturnsRejectedSecret) {
    ASSERT_NO_FATAL_FAILURE(create());
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    Credential output = entry(); int calls = 0;
    CredentialFailure failure{};
    EXPECT_FALSE(session.getIf(c.id,[&](const auto& summary) {
        ++calls; EXPECT_EQ(summary.id,c.id); EXPECT_EQ(summary.url,"https://example.test/"); return false;
    },output,error,&failure));
    EXPECT_EQ(calls,1); EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_TRUE(output.password.empty()); EXPECT_TRUE(session.unlocked());
    ASSERT_TRUE(session.getIf(c.id,[&](const auto& summary) {
        ++calls; return summary.id == c.id && summary.url == "https://example.test/";
    },output,error,&failure)) << error;
    EXPECT_EQ(calls,2); EXPECT_EQ(output.password.view()," exact secret ");
}

TEST_F(VaultV2SessionTest, ReentryAndLockDuringBorrowedSummaryCannotConfirmRead) {
    ASSERT_NO_FATAL_FAILURE(create());
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    int calls = 0;
    EXPECT_FALSE(session.visitSummaries([&](const auto&) {
        ++calls; Credential nested; std::string nestedError;
        EXPECT_FALSE(session.get(c.id,nested,nestedError)); EXPECT_TRUE(nested.password.empty());
        EXPECT_FALSE(session.unlock(path,Master,nestedError));
        EXPECT_TRUE(session.unlocked());
        session.lock(); return true;
    },error));
    EXPECT_EQ(calls,1); EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    ASSERT_TRUE(session.unlock(path,Master,error)) << error;
    Credential output; ASSERT_TRUE(session.get(c.id,output,error));
}

TEST_F(VaultV2SessionTest, InvalidInputAndMissingTargetDoNotAdvanceReference) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto before = *session.evidence();
    Credential invalid; invalid.assignFields({"","","alice","secret",""});
    CredentialFailure failure{};
    EXPECT_FALSE(session.add(invalid,error,&failure));
    EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_EQ(session.evidence(),std::optional(before));
    EXPECT_FALSE(session.remove(EntryId{},error,&failure));
    EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_EQ(session.evidence(),std::optional(before));
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
}

TEST_F(VaultV2SessionTest, ManagedCopyIsReadableButCannotBeMutated) {
    ASSERT_NO_FATAL_FAILURE(create());
    Credential c = entry(); ASSERT_NO_FATAL_FAILURE(add(c));
    session.lock();
    const auto zone = directory.filePath(QString(32,QLatin1Char('a')) + "/" + QString(64,QLatin1Char('b')));
    ASSERT_TRUE(QDir().mkpath(zone));
    const auto managed = (zone + "/copy.pwdb").toStdString();
    ASSERT_TRUE(std::filesystem::copy_file(path,managed)); ASSERT_EQ(::chmod(managed.c_str(),0400),0);
    ASSERT_TRUE(session.unlock(managed,Master,error)) << error;
    const auto before = fileBytes(managed);
    Credential output; ASSERT_TRUE(session.get(c.id,output,error)) << error;
    CredentialFailure failure{};
    EXPECT_FALSE(session.remove(c.id,error,&failure)); EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_TRUE(session.unlocked()); EXPECT_EQ(fileBytes(managed),before);
    EXPECT_FALSE(std::filesystem::exists(managed+"-journal"));
    EXPECT_FALSE(std::filesystem::exists(managed+"-wal"));
}

TEST_F(VaultV2SessionTest, ReservationContentionDoesNotRevokeHealthySession) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto before = *session.evidence();
    storage::VaultOperationGuard reservation;
    ASSERT_TRUE(reservation.tryReserve(path,error)) << error;
    Credential c = entry(), output; CredentialFailure failure{};
    EXPECT_FALSE(session.add(c,error,&failure)); EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_FALSE(session.get(c.id,output,error,&failure)); EXPECT_EQ(failure,CredentialFailure::None);
    EXPECT_EQ(session.evidence(),std::optional(before));
    reservation.reset(); ASSERT_NO_FATAL_FAILURE(add(c));
}

TEST_F(VaultV2SessionTest, RealReaderContentionRollsBackBothProofsAndKeepsReference) {
    ASSERT_NO_FATAL_FAILURE(create());
    const auto before = *session.evidence();
    Credential c = entry(); CredentialFailure failure{};
    {
        RawDatabase reader; ASSERT_NO_FATAL_FAILURE(reader.open(path));
        ASSERT_NO_FATAL_FAILURE(reader.execute("BEGIN; SELECT count(*) FROM entries;"));
        ASSERT_EQ(sqlite3_txn_state(reader.handle,"main"),SQLITE_TXN_READ);
        EXPECT_FALSE(session.add(c,error,&failure)); EXPECT_EQ(failure,CredentialFailure::None) << error;
        EXPECT_EQ(session.evidence(),std::optional(before));
        ASSERT_NO_FATAL_FAILURE(reader.execute("ROLLBACK;"));
    }
    int count = 0; ASSERT_TRUE(session.visitSummaries([&](const auto&) { ++count; return true; },error));
    EXPECT_EQ(count,0); ASSERT_NO_FATAL_FAILURE(add(c));
}

TEST_F(VaultV2SessionTest, IncompatibleV1SchemaIsRefusedWithoutMigration) {
    {
        RawDatabase raw; ASSERT_NO_FATAL_FAILURE(raw.open(path,true));
        ASSERT_NO_FATAL_FAILURE(raw.execute(storage::VaultMetadataSchema));
        ASSERT_NO_FATAL_FAILURE(raw.execute(storage::VaultEntriesSchema));
    }
    ASSERT_EQ(::chmod(path.c_str(),0600),0);
    const auto before = fileBytes(path);
    EXPECT_FALSE(session.unlock(path,Master,error));
    EXPECT_FALSE(session.unlocked()); EXPECT_FALSE(session.evidence());
    EXPECT_EQ(fileBytes(path),before);
}
} // namespace
