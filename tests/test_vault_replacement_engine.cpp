#include "services/vault_replacement_service.hpp"
#include "services/restore_job.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_v2_session.hpp"
#include "services/vault_key_service.hpp"
#include "services/global_backup_preferences_store.hpp"
#include "services/credential_service.hpp"
#include "core/crypto_engine.hpp"
#include "storage/vault_storage.hpp"
#include "storage/vault_operation_guard.hpp"
#include "posix_test_io.hpp"
#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QThread>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUuid>
#include <array>
#include <cstring>
#include <functional>
#include <new>
#include <memory>
#include <span>
#include <utility>
#include <vector>
#include <sodium.h>
#include <sqlite3.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwall::services;
using passwall::core::SecureBuffer;
using passwall::storage::VaultOperationGuard;
VaultReplacementAuthorization issueUnreadableReplacementEngineTest(const QString&, bool, QString&);
VaultReplacementAuthorization issueReadableReplacementEngineTest(const QString&, bool, QString&);
VaultReplacementAuthorization issueV2ReplacementEngineTest(const QString&, bool, bool, QString&);

namespace {
constexpr std::string_view master = "fictitious-replacement-master-v1";
constexpr std::array<std::size_t, 5> largeFieldSizes{196, 1100, 1012, 1020, 4084};
// Serialized entry: four magic bytes, five uint32 lengths, then the fields.
constexpr std::size_t entryHeaderSize = 24;
constexpr std::size_t smallPlaintextSize = entryHeaderSize
    + std::string_view("fictitious-title").size()
    + std::string_view("fictitious-user").size()
    + std::string_view("fictitious-password").size()
    + std::string_view("fictitious-notes").size();
constexpr std::size_t largePlaintextSize = entryHeaderSize + [] {
    std::size_t total = 0;
    for (const auto size : largeFieldSizes) total += size;
    return total;
}();
constexpr bool isEntryPlaintextSize(std::size_t size) noexcept {
    return size == smallPlaintextSize || size == largePlaintextSize;
}
struct Probe {
    int liveSecrets = 0, decryptions = 0, exchanges = 0;
    bool wiped = true, cleanAtExchange = false, cleanAtCandidatePublication = false, failExchange = false;
    bool failDirectoryAfterExchange = false, throwAuth = false, unsupportedFs = false;
    bool failCandidatePublication = false, failCandidateDurability = false, candidatePublished = false;
    bool assertReservations = false, reservationsHeld = false;
    bool failCredentialAllocation = false, credentialAllocationInjected = false;
    int credentialAllocationAttempts = 0, credentialBuffersWiped = 0;
    std::function<void()> afterCopyStep;
    QString principal, artifact;
    std::array<std::pair<void*, std::size_t>, 128> allocations {};
};
thread_local Probe* active = nullptr;
bool isZero(const void* pointer, std::size_t size) noexcept {
    const auto* bytes = static_cast<const unsigned char*>(pointer);
    for (std::size_t i = 0; i < size; ++i) if (bytes[i]) return false;
    return true;
}
QByteArray bytes(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    return file.readAll();
}
void sql(const QString& path, const char* statement) {
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path.toLocal8Bit().constData(), &db), SQLITE_OK);
    struct Close { sqlite3* db; ~Close() { sqlite3_close(db); } } close{db};
    ASSERT_EQ(sqlite3_exec(db, statement, nullptr, nullptr, nullptr), SQLITE_OK);
}
SecureBuffer password(std::string_view value = master) {
    SecureBuffer result(value.size());
    std::memcpy(result.data(), value.data(), value.size()); return result;
}
struct Control {
    std::function<bool(ReplacementCheckpoint)> function;
    static bool call(void* value, ReplacementCheckpoint point) noexcept {
        return static_cast<Control*>(value)->function(point);
    }
    ReplacementControl callback() { return {&call, this}; }
};
class VaultReplacementEngineTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    QString principal, source, precaution, config, error;
    VaultFileIdentity selected;
    QString globalConfig;
    QByteArray original, sourceBytes;
    Probe probe;
    ReplacementResult result;
    void SetUp() override {
        ASSERT_GE(sodium_init(), 0); ASSERT_TRUE(directory.isValid());
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat})
            for (auto scope : {QSettings::UserScope, QSettings::SystemScope})
                QSettings::setPath(format, scope, directory.path());
        config = QSettings("PassWall", "PassWall").fileName();
        principal = directory.filePath("principal.db"); source = directory.filePath("selected.db");
        precaution = directory.filePath("precaution.db"); probe.principal = principal;
        std::string failure;
        SecureBuffer key(0);
        ASSERT_TRUE(VaultLifecycleService::createVault(principal.toStdString(), std::string(master), key, failure, &selected));
        for (int index = 0; index < 3; ++index) {
            passwall::models::Credential entry;
            if (index == 1) {
                const auto scalarBytes = [](std::size_t bytes) {
                    std::string value;
                    value.reserve(bytes);
                    for (std::size_t i = 0; i < bytes / 4; ++i) value += "\xF0\x9F\x94\x91";
                    return value;
                };
                entry.title = scalarBytes(largeFieldSizes[0]);
                entry.url.assign(largeFieldSizes[1], 'u');
                entry.username = scalarBytes(largeFieldSizes[2]);
                entry.password = scalarBytes(largeFieldSizes[3]);
                entry.notes = scalarBytes(largeFieldSizes[4]);
            } else {
                entry.title = "fictitious-title"; entry.username = "fictitious-user";
                entry.password = "fictitious-password"; entry.notes = "fictitious-notes";
            }
            ASSERT_TRUE(CredentialService::add(principal.toStdString(), key, entry, failure, BackupTriggerMode::Generational, &selected));
            for (auto* field : {&entry.title, &entry.username, &entry.password, &entry.notes}) {
                sodium_memzero(field->data(), field->size()); field->clear();
            }
            if (index == 1) { ASSERT_TRUE(QFile::copy(principal, source)); ASSERT_EQ(::chmod(source.toLocal8Bit(), 0600), 0); }
        }
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(principal, selected, error)) << error.toStdString();
        { QSettings settings(config, QSettings::IniFormat); settings.setValue("unrelated/value", "keep");
          settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError); }
        globalConfig = GlobalBackupPreferencesStore().fileName();
        original = bytes(principal); sourceBytes = bytes(source);
    }
    void TearDown() override { active = nullptr; }
    void seedObsoleteRegistry() {
        const QJsonObject file{{"path", selected.path}, {"vaultId", QString::fromLatin1(selected.vaultId.toHex())},
            {"device", QString::number(selected.device)}, {"inode", QString::number(selected.inode)}, {"birthTime", selected.birthTime}};
        const QJsonObject record{{"localId", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"file", file},
            {"backup", QJsonObject{{"automatic", false}, {"directory", QString{}}, {"retainedVersions", 7}}}};
        QSettings settings(config, QSettings::IniFormat);
        settings.setValue("vaultRegistry/data", QJsonDocument(QJsonObject{{"version", 1}, {"vaults", QJsonArray{record}}}).toJson(QJsonDocument::Compact));
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    void corruptOrdinaryBackupFields() {
        ASSERT_NO_FATAL_FAILURE(seedObsoleteRegistry());
        QSettings settings(config, QSettings::IniFormat);
        auto root = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
        auto records = root["vaults"].toArray(); ASSERT_FALSE(records.isEmpty());
        auto record = records[0].toObject();
        record.remove("backup"); record["backupRequired"] = "invalid";
        records[0] = record; root["vaults"] = records;
        settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact)); settings.sync();
        ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    QString candidatePath(const QString& operation) const {
        return directory.filePath(".passwall-restore-" + operation + "/candidate.db");
    }
    void automatic() {
        const GlobalBackupPreferences preferences{directory.filePath("absent-automatic-destination"), 11};
        const auto saved = GlobalBackupPreferencesStore(globalConfig).save(preferences);
        ASSERT_TRUE(saved.valid()) << saved.diagnostic.toStdString();
    }
    bool run(Control* control = nullptr, std::string_view value = master) {
        const auto configBefore = bytes(config), globalBefore = bytes(globalConfig);
        auto authority = issueReadableReplacementEngineTest(principal, true, error);
        if (!authority.valid(error)) { ADD_FAILURE() << error.toStdString(); return false; }
        active = &probe;
        const bool success = authority.replacePrincipal(principal, source, password(value),
            result, control ? control->callback() : ReplacementControl{});
        EXPECT_EQ(probe.liveSecrets, 0); EXPECT_TRUE(probe.wiped); active = nullptr;
        EXPECT_EQ(bytes(config), configBefore); EXPECT_EQ(bytes(globalConfig), globalBefore);
        authority.reset(); // simulate the caller leaving its operation scope
        EXPECT_FALSE(authority.valid(error));
        return success;
    }
    // Exercise a separate physically unreadable principal.
    void makeUnreadablePrincipal() {
        principal = directory.filePath("unreadable.db");
        QFile file(principal);
        ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        ASSERT_TRUE(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner));
        const QByteArray payload("fictitious corrupt principal bytes");
        ASSERT_EQ(file.write(payload), payload.size());
        file.close();
        original = bytes(principal);
        ASSERT_EQ(original, payload);
        probe.principal = principal;
    }
    void makeReadableUnregisteredPrincipal() {
        const auto originalPrincipal = principal;
        principal = directory.filePath("readable-unregistered.db");
        ASSERT_TRUE(QFile::copy(originalPrincipal, principal));
        ASSERT_EQ(::chmod(principal.toLocal8Bit(), 0600), 0);
        original = bytes(principal);
        ASSERT_FALSE(original.isEmpty());
        ASSERT_NE(original, sourceBytes);
        probe.principal = principal;
    }
    bool runUnreadable(VaultReplacementAuthorization& authority, Control* control = nullptr,
        std::string_view value = master) {
        if (!authority.valid(error)) { ADD_FAILURE() << error.toStdString(); return false; }
        active = &probe;
        const bool success = authority.replacePrincipal(principal, source, password(value),
            result, control ? control->callback() : ReplacementControl{});
        EXPECT_EQ(probe.liveSecrets, 0); EXPECT_TRUE(probe.wiped); active = nullptr;
        return success;
    }
    // Exercise the actual supervisor/private protocol/test worker, not a
    // second copy of the engine. The private engine issuer uses a simulated
    // cleanup acknowledgement; real MainWindow issuance is not tested here.
    void runDelegated(VaultReplacementAuthorization authority, RestoreResult& received,
        std::vector<ReplacementCheckpoint>& phases, std::string_view value = master,
        bool cancelBeforeArm = false, bool* reservedAtResult = nullptr) {
        RestoreJob job(QString::fromUtf8(RESTORE_ENGINE_TEST_WORKER));
        bool finished = false, terminated = false;
        QObject::connect(&job, &RestoreJob::phaseChanged, &job, [&](ReplacementCheckpoint phase) {
            phases.push_back(phase);
            if (cancelBeforeArm && phase == ReplacementCheckpoint::BeforeArm) job.cancel();
        });
        QObject::connect(&job, &RestoreJob::resultReceived, &job, [&](RestoreResult) {
            if (reservedAtResult) {
                VaultOperationGuard contender;
                std::string failure;
                *reservedAtResult = !contender.tryReserve(principal.toStdString(), failure)
                    && contender.contended();
            }
        });
        QObject::connect(&job, &RestoreJob::finished, &job, [&](RestoreResult terminal) {
            received = std::move(terminal); finished = true;
        });
        QObject::connect(&job, &RestoreJob::processTerminated, &job, [&] { terminated = true; });
        ASSERT_TRUE(job.start(std::move(authority), source, password(value))) << job.startError().toStdString();
        const auto wait = [&](int limit) {
            QElapsedTimer timer; timer.start();
            while (!terminated && timer.elapsed() < limit) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
                QThread::msleep(1);
            }
        };
        wait(30000);
        if (!terminated) {
            job.cancel(); wait(10000);
            ADD_FAILURE() << "Restoration worker did not terminate within the test deadline";
        }
        ASSERT_TRUE(terminated);
        ASSERT_TRUE(finished);
        EXPECT_FALSE(job.isActive());
        EXPECT_NE(job.cleanup(), RestoreCleanup::Pending);
        VaultOperationGuard released; std::string failure;
        EXPECT_TRUE(released.tryReserve(principal.toStdString(), failure)) << failure;
    }
    void unchanged() { EXPECT_TRUE(bytes(principal) == original); EXPECT_TRUE(bytes(source) == sourceBytes); }
    void makeAuthenticatedBusinessInvalidSource() {
        VaultKeyMetadata metadata; std::string failure;
        ASSERT_TRUE(passwall::storage::VaultStorage::readMetadata(source.toStdString(), metadata, failure));
        SecureBuffer key(0);
        ASSERT_EQ(VaultKeyService::unlock({reinterpret_cast<const unsigned char*>(master.data()), master.size()},
            metadata, key), passwall::core::CryptoError::None);
        sqlite3* database = nullptr;
        ASSERT_EQ(sqlite3_open(source.toLocal8Bit().constData(), &database), SQLITE_OK);
        struct Close { sqlite3* value; ~Close() { sqlite3_close(value); } } close{database};
        sqlite3_stmt* raw = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(database,
            "SELECT entry_id,nonce,ciphertext FROM entries ORDER BY entry_id LIMIT 1;", -1, &raw, nullptr), SQLITE_OK);
        struct Finalize { sqlite3_stmt* value; ~Finalize() { sqlite3_finalize(value); } } finalize{raw};
        ASSERT_EQ(sqlite3_step(raw), SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_bytes(raw, 0), 16);
        ASSERT_EQ(sqlite3_column_bytes(raw, 1), int(passwall::core::NonceSize));
        passwall::models::EntryId id{};
        std::memcpy(id.data(), sqlite3_column_blob(raw, 0), id.size());
        passwall::core::EncryptedData encrypted;
        std::memcpy(encrypted.nonce.data(), sqlite3_column_blob(raw, 1), encrypted.nonce.size());
        const auto* ciphertext = static_cast<const unsigned char*>(sqlite3_column_blob(raw, 2));
        const auto ciphertextSize = sqlite3_column_bytes(raw, 2);
        ASSERT_NE(ciphertext, nullptr); ASSERT_GT(ciphertextSize, 0);
        encrypted.ciphertext.assign(ciphertext, ciphertext + ciphertextSize);
        std::array<unsigned char, 52> aad{};
        std::copy(metadata.vaultId.begin(), metadata.vaultId.end(), aad.begin());
        std::copy(id.begin(), id.end(), aad.begin() + 16);
        aad[32] = 1;
        constexpr std::array<unsigned char, 16> purpose{
            'P','W','-','E','N','T','R','Y','-','E','N','C','-','v','1',0};
        std::copy(purpose.begin(), purpose.end(), aad.begin() + 36);
        SecureBuffer plaintext(0);
        {
            auto access = key.readAccess();
            ASSERT_TRUE(access);
            ASSERT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, aad,
                access.bytes(), plaintext), passwall::core::CryptoError::None);
            ASSERT_TRUE(access.finish());
        }
        ASSERT_GE(plaintext.size(), 24U);
        const std::uint32_t titleSize = std::uint32_t(plaintext.data()[4])
            | (std::uint32_t(plaintext.data()[5]) << 8)
            | (std::uint32_t(plaintext.data()[6]) << 16)
            | (std::uint32_t(plaintext.data()[7]) << 24);
        ASSERT_GT(titleSize, 0U); ASSERT_GE(plaintext.size(), 24U + titleSize);
        std::memset(plaintext.data() + 24, ' ', titleSize);
        {
            auto access = key.readAccess();
            ASSERT_TRUE(access);
            ASSERT_EQ(passwall::core::CryptoEngine::encrypt({plaintext.data(), plaintext.size()}, aad,
                access.bytes(), encrypted), passwall::core::CryptoError::None);
            ASSERT_TRUE(access.finish());
        }
        sqlite3_finalize(raw); finalize.value = nullptr;
        raw = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(database,
            "UPDATE entries SET nonce=?,ciphertext=? WHERE entry_id=?;", -1, &raw, nullptr), SQLITE_OK);
        finalize.value = raw;
        ASSERT_EQ(sqlite3_bind_blob(raw, 1, encrypted.nonce.data(), encrypted.nonce.size(), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(raw, 2, encrypted.ciphertext.data(), encrypted.ciphertext.size(), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(raw, 3, id.data(), id.size(), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(raw), SQLITE_DONE);
        ASSERT_EQ(sqlite3_changes(database), 1);
        sourceBytes = bytes(source);
    }
    void authenticateCurrentInFreshProcess(std::size_t entries) {
        const auto before = bytes(principal), settingsBefore = bytes(config);
        QProcess child;
        child.start(QCoreApplication::applicationFilePath(), {"--authenticate-current", principal, QString::number(qulonglong(entries))});
        ASSERT_TRUE(child.waitForFinished(15000)); ASSERT_EQ(child.exitStatus(), QProcess::NormalExit);
        EXPECT_EQ(child.exitCode(), 0) << child.readAllStandardError().constData();
        EXPECT_EQ(bytes(principal), before); EXPECT_EQ(bytes(config), settingsBefore);
    }
    QString interruptedArtifact() const {
        const auto dirs = QDir(directory.path()).entryList({".passwall-restore-*"}, QDir::Dirs | QDir::Hidden | QDir::NoDotAndDotDot);
        EXPECT_EQ(dirs.size(), 1); if (dirs.size() != 1) return {};
        return directory.filePath(dirs.front() + "/candidate.db");
    }
    void crashAt(ReplacementCheckpoint point) {
        const auto settingsBefore = bytes(config);
        const pid_t child = ::fork(); ASSERT_GE(child, 0);
        if (child == 0) {
            auto authority = issueReadableReplacementEngineTest(principal, true, error);
            if (!authority.valid(error)) ::_exit(80);
            Control control{[&](ReplacementCheckpoint p) { if (p == point) ::_exit(71); return false; }};
            ReplacementResult r;
            const bool completed = authority.replacePrincipal(principal, source, password(), r, control.callback());
            ::_exit(completed ? 81 : 82);
        }
        int status = 0; ASSERT_EQ(::waitpid(child, &status, 0), child);
        ASSERT_TRUE(WIFEXITED(status)); ASSERT_EQ(WEXITSTATUS(status), 71);
        EXPECT_EQ(bytes(config), settingsBefore);
    }

};
} // namespace

extern "C" void* __real_sodium_malloc(std::size_t);
extern "C" void* __wrap_sodium_malloc(std::size_t size) {
    if (active && isEntryPlaintextSize(size)) {
        ++active->credentialAllocationAttempts;
        // Fail the second entry regardless of the random order of entry IDs.
        if (active->failCredentialAllocation && active->credentialAllocationAttempts == 2) {
            active->failCredentialAllocation = false;
            active->credentialAllocationInjected = true;
            return nullptr;
        }
    }
    void* pointer = __real_sodium_malloc(size);
    if (active && pointer) for (auto& item : active->allocations) if (!item.first) {
        item = {pointer, size}; ++active->liveSecrets; break;
    }
    return pointer;
}
extern "C" void __real_sodium_free(void*);
extern "C" void __wrap_sodium_free(void* pointer) {
    if (active && pointer) for (auto& item : active->allocations) if (item.first == pointer) {
        const bool zero = isZero(pointer, item.second);
        active->wiped &= zero;
        if (zero && isEntryPlaintextSize(item.second)) ++active->credentialBuffersWiped;
        --active->liveSecrets; item = {}; break;
    }
    __real_sodium_free(pointer);
}
extern "C" int __real_crypto_aead_xchacha20poly1305_ietf_decrypt(
    unsigned char*, unsigned long long*, unsigned char*, const unsigned char*, unsigned long long,
    const unsigned char*, unsigned long long, const unsigned char*, const unsigned char*);
extern "C" int __wrap_crypto_aead_xchacha20poly1305_ietf_decrypt(unsigned char* m, unsigned long long* ml,
    unsigned char* ns, const unsigned char* c, unsigned long long cl, const unsigned char* ad,
    unsigned long long al, const unsigned char* np, const unsigned char* k) {
    if (active) ++active->decryptions;
    return __real_crypto_aead_xchacha20poly1305_ietf_decrypt(m, ml, ns, c, cl, ad, al, np, k);
}
extern "C" int __real_sqlite3_step(sqlite3_stmt*);
extern "C" int __wrap_sqlite3_step(sqlite3_stmt* statement) {
    if (active && active->throwAuth && std::strcmp(sqlite3_sql(statement),
        "SELECT entry_id FROM entries ORDER BY entry_id;") == 0) {
        active->throwAuth = false; throw std::bad_alloc();
    }
    return __real_sqlite3_step(statement);
}
extern "C" int __real_fstatfs(int, struct statfs*);
extern "C" int __wrap_fstatfs(int fd, struct statfs* status) {
    const int code = __real_fstatfs(fd, status);
    if (code == 0 && active && active->unsupportedFs) status->f_type = 0x6969; // NFS, simulated only
    return code;
}
bool replacementEngineSyncFault(int) {
    if (active && active->candidatePublished && active->failCandidateDurability) {
        active->failCandidateDurability = false; return true;
    }
    if (active && active->exchanges && active->failDirectoryAfterExchange) {
        active->failDirectoryAfterExchange = false; return true;
    }
    return false;
}
extern "C" int __real_linkat(int, const char*, int, const char*, int);
extern "C" int __wrap_linkat(int a, const char* x, int b, const char* y, int flags) {
    const bool candidate = active && std::strcmp(y, "candidate.db") == 0;
    if (candidate && active->failCandidatePublication) { errno = EACCES; return -1; }
    const int code = __real_linkat(a, x, b, y, flags);
    if (candidate && code == 0) {
        active->candidatePublished = true;
        active->cleanAtCandidatePublication = active->liveSecrets == 0;
    }
    return code;
}
extern "C" int __real_sqlite3_backup_step(sqlite3_backup*, int);
extern "C" int __wrap_sqlite3_backup_step(sqlite3_backup* backup, int pages) {
    const int code = __real_sqlite3_backup_step(backup, pages);
    if (active && active->afterCopyStep) {
        auto callback = std::move(active->afterCopyStep); callback();
    }
    return code;
}
extern "C" int __real_renameat2(int, const char*, int, const char*, unsigned);
extern "C" int __wrap_renameat2(int a, const char* x, int b, const char* y, unsigned flags) {
    if (active) {
        ++active->exchanges; active->cleanAtExchange = active->liveSecrets == 0;
        if (active->assertReservations) {
            VaultOperationGuard first, second; std::string error;
            active->reservationsHeld = !first.tryAccess(active->principal.toStdString(), error)
                && !second.tryAccess(active->artifact.toStdString(), error);
        }
        if (active->failExchange) { errno = ENOSYS; return -1; }
    }
    return __real_renameat2(a, x, b, y, flags);
}

namespace {
TEST_F(VaultReplacementEngineTest, AuthenticatesEveryEntryAndReplacesWholeVault) {
    ASSERT_TRUE(run()); EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(probe.decryptions, 3); EXPECT_EQ(probe.exchanges, 1); EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_TRUE(probe.cleanAtCandidatePublication);
    EXPECT_TRUE(bytes(source) == sourceBytes); EXPECT_TRUE(bytes(result.recoveryArtifact) == original);
    EXPECT_TRUE(QFile::exists(principal));
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure));
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure));
    EXPECT_EQ(summaries.size(), 2u);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::Resolved);

}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalRestoresAuthenticatedSourceWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    ASSERT_FALSE(registry.isEmpty());
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    ASSERT_TRUE(runUnreadable(authority)) << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(probe.exchanges, 1);
    EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_FALSE(authority.valid(error));
    EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalRequiresExplicitConsent) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, false, error);
    EXPECT_FALSE(authority.valid(error));
    EXPECT_EQ(bytes(principal), original);
    EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, ReadablePrincipalCannotUseUnknownLineageAuthority) {
    // Refusal must come from the readable lineage proof.
    principal = directory.filePath("unregistered-readable.db");
    ASSERT_TRUE(QFile::copy(source, principal));
    original = bytes(principal);
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    EXPECT_TRUE(error.contains("Lignée lisible")) << error.toStdString();
    EXPECT_FALSE(authority.valid(error));
    unchanged();
    EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalWrongPasswordDoesNotExchange) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    EXPECT_FALSE(runUnreadable(authority, nullptr, "wrong-fictitious-master"));
    EXPECT_TRUE(result.sourceAuthenticationFailed);
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_EQ(probe.exchanges, 0);
    EXPECT_TRUE(authority.abandonPreparation(error)) << error.toStdString();
    unchanged();
    EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalChangedAfterPreparationIsNotExchanged) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    const QByteArray changed("different corrupt principal bytes");
    QFile file(principal);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(file.write(changed), changed.size());
    file.close();
    EXPECT_FALSE(runUnreadable(authority));
    EXPECT_EQ(probe.exchanges, 0);
    EXPECT_EQ(bytes(principal), changed);
    EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry);
    EXPECT_FALSE(authority.abandonPreparation(error));
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalDelegatedWorkerRestoresWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    const auto operation = authority.operationId();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    bool reservedAtResult = false;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases, master, false, &reservedAtResult));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced) << terminal.replacement.diagnostic.toStdString();
    EXPECT_EQ(terminal.replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(terminal.replacement.operationId, operation);
    EXPECT_TRUE(reservedAtResult);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalDelegatedWorkerWrongMasterDoesNotExchange) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases, "wrong-fictitious-master"));
    EXPECT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::SourceAuthenticationFailed);
    EXPECT_TRUE(terminal.replacement.sourceAuthenticationFailed);
    EXPECT_EQ(terminal.replacement.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(terminal.replacement.recoveryArtifact.isEmpty());
    unchanged(); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalDelegatedWorkerRejectsChangedBytesBeforeWork) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    const QByteArray changed("fictitious replacement of corrupt bytes");
    QFile file(principal);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(file.write(changed), changed.size()); file.close();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    EXPECT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::Refused);
    EXPECT_TRUE(phases.empty());
    EXPECT_EQ(terminal.replacement.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(terminal.replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(principal), changed);
    EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalDelegatedWorkerCancellationBeforeArm) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    const auto registry = bytes(config);
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases, master, true));
    EXPECT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    EXPECT_EQ(terminal.replacement.outcome, ReplacementOutcome::CancelledBeforeEngagement);
    ASSERT_FALSE(phases.empty()); EXPECT_EQ(phases.back(), ReplacementCheckpoint::BeforeArm);
    unchanged(); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalWithObsoleteRegistryRestoresWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(seedObsoleteRegistry());
    const auto registry = bytes(config);
    const QByteArray changed("fictitious unreadable registered principal");
    QFile file(principal);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(file.write(changed), changed.size()); file.close();
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    bool reservedAtResult = false;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases, master, false, &reservedAtResult));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced) << terminal.replacement.diagnostic.toStdString();
    EXPECT_EQ(terminal.replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_TRUE(reservedAtResult);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), changed);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, UnreadablePrincipalDelegatedWorkerIgnoresCorruptedRegistry) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    auto authority = issueUnreadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    { QSettings settings(config, QSettings::IniFormat);
      settings.setValue("vaultRegistry/data", QByteArray("not-json")); settings.sync();
      ASSERT_EQ(settings.status(), QSettings::NoError); }
    const auto registry = bytes(config);
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalRestoresWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    ASSERT_TRUE(runUnreadable(authority)) << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(probe.exchanges, 1);
    EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry);
    EXPECT_FALSE(authority.valid(error));
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
// These exercise the production (journal-free) path with real engine fault
// injection.
TEST_F(VaultReplacementEngineTest, TransientReservationsCoverBothNamesThroughExchange) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    probe.assertReservations = true;
    Control c{[&](auto p) {
        if (p == ReplacementCheckpoint::CandidateStaged) probe.artifact = result.recoveryArtifact;
        if (p == ReplacementCheckpoint::BeforeExchange || p == ReplacementCheckpoint::AfterExchange) {
            VaultOperationGuard a, b; std::string failure;
            EXPECT_FALSE(a.tryAccess(principal.toStdString(), failure));
            EXPECT_FALSE(b.tryAccess(result.recoveryArtifact.toStdString(), failure));
            EXPECT_EQ(bytes(config), registry);
        }
        return false;
    }};
    ASSERT_TRUE(runUnreadable(authority, &c)) << result.diagnostic.toStdString();
    EXPECT_TRUE(probe.reservationsHeld); EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_EQ(probe.exchanges, 1); EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(config), registry); EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, TransientRejectsReplacedCandidateBeforeExchange) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    Control c{[&](auto p) {
        if (p == ReplacementCheckpoint::BeforeExchange) {
            EXPECT_TRUE(QFile::rename(result.recoveryArtifact, result.recoveryArtifact + ".preserved"));
            EXPECT_TRUE(QFile::copy(source, result.recoveryArtifact));
        }
        return false;
    }};
    EXPECT_FALSE(runUnreadable(authority, &c)); EXPECT_EQ(probe.exchanges, 0);
    unchanged(); EXPECT_EQ(bytes(config), registry);
    EXPECT_TRUE(QFile::exists(result.recoveryArtifact + ".preserved"));
}
TEST_F(VaultReplacementEngineTest, TransientExchangeFailurePreservesBothFilesWithoutJournal) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    probe.failExchange = true;
    EXPECT_FALSE(runUnreadable(authority));
    EXPECT_EQ(result.outcome, ReplacementOutcome::EngagedRecoveryRequired);
    EXPECT_EQ(probe.exchanges, 1); unchanged();
    EXPECT_TRUE(QFile::exists(result.recoveryArtifact)); EXPECT_EQ(bytes(config), registry);
    EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, TransientDirectorySyncFailureNeverClaimsSuccess) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    probe.failDirectoryAfterExchange = true;
    EXPECT_FALSE(runUnreadable(authority));
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedDurabilityUnconfirmed);
    EXPECT_EQ(probe.exchanges, 1); EXPECT_NE(bytes(principal), original);
    EXPECT_EQ(bytes(result.recoveryArtifact), original); EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry); EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, FinalProofSyncFailureNeverConfirmsPublication) {
    Control c{[&](auto p) {
        if (p == ReplacementCheckpoint::AfterDirectorySync) probe.failDirectoryAfterExchange = true;
        return false;
    }};
    EXPECT_FALSE(run(&c));
    EXPECT_EQ(probe.exchanges, 1);
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedFinalizationPending);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::RecoveryRequired);
    EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
}
TEST_F(VaultReplacementEngineTest, TransientFinalizationRefusesChangedNewBytes) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    Control c{[&](auto p) {
        if (p == ReplacementCheckpoint::AfterDirectorySync) {
            QFile f(principal); EXPECT_TRUE(f.open(QIODevice::Append)); EXPECT_EQ(f.write("x"), 1);
        }
        return false;
    }};
    EXPECT_FALSE(runUnreadable(authority, &c)); EXPECT_EQ(probe.exchanges, 1);
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedFinalizationPending);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::RecoveryRequired);
    EXPECT_EQ(bytes(result.recoveryArtifact), original); EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_EQ(bytes(config), registry); EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, TransientFinalizationRefusesChangedOldBytes) {
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    Control c{[&](auto p) {
        if (p == ReplacementCheckpoint::AfterDirectorySync) {
            QFile f(result.recoveryArtifact); EXPECT_TRUE(f.open(QIODevice::Append)); EXPECT_EQ(f.write("x"), 1);
        }
        return false;
    }};
    EXPECT_FALSE(runUnreadable(authority, &c)); EXPECT_EQ(probe.exchanges, 1);
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedFinalizationPending);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::RecoveryRequired);
    EXPECT_EQ(bytes(result.recoveryArtifact), original + "x"); EXPECT_EQ(bytes(source), sourceBytes);
    EXPECT_NE(bytes(principal), original); EXPECT_EQ(bytes(config), registry);
    EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalRequiresExplicitConsent) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, false, error);
    EXPECT_TRUE(error.contains("non confirmé")) << error.toStdString();
    EXPECT_FALSE(authority.valid(error));
    unchanged(); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, ReadablePrincipalWithObsoleteRegistryRestoresWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(seedObsoleteRegistry());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    ASSERT_TRUE(runUnreadable(authority)) << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(probe.exchanges, 1); EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalRefusesDifferentLineageBeforeUnwrap) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    // A real independently created vault, with the same fictitious password.
    const auto foreign = directory.filePath("foreign.db");
    { SecureBuffer key(0); std::string failure;
      ASSERT_TRUE(VaultLifecycleService::createVault(foreign.toStdString(), std::string(master), key, failure)) << failure; }
    source = foreign; sourceBytes = bytes(source);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    EXPECT_FALSE(runUnreadable(authority));
    EXPECT_TRUE(result.diagnostic.contains("autre lignée")) << result.diagnostic.toStdString();
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_EQ(probe.decryptions, 0); EXPECT_EQ(probe.exchanges, 0);
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(authority.abandonPreparation(error)) << error.toStdString();
    unchanged(); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalDelegatedWorkerRestoresWithoutJournal) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    const auto operation = authority.operationId();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    bool reservedAtResult = false;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases, master, false, &reservedAtResult));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced) << terminal.replacement.diagnostic.toStdString();
    EXPECT_EQ(terminal.replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(terminal.replacement.operationId, operation);
    EXPECT_TRUE(reservedAtResult);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, TransientWorkerIgnoresObsoleteBackupFieldsChangedAfterIssuance) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    ASSERT_NO_FATAL_FAILURE(corruptOrdinaryBackupFields());
    const auto registry = bytes(config);
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced) << terminal.replacement.diagnostic.toStdString();
    EXPECT_EQ(terminal.replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, RegisteredTransientWorkerIgnoresMalformedBackupFields) {
    ASSERT_NO_FATAL_FAILURE(corruptOrdinaryBackupFields());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    ASSERT_EQ(terminal.replacement.outcome, ReplacementOutcome::Replaced) << terminal.replacement.diagnostic.toStdString();
    EXPECT_EQ(terminal.replacement.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(bytes(terminal.replacement.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), std::string(master), key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_EQ(summaries.size(), 2u);
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalDelegatedWorkerRejectsChangedLineage) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    // Mutate metadata in place, retaining the same physical inode.
    ASSERT_NO_FATAL_FAILURE(sql(principal, "UPDATE vault_metadata SET vault_id=randomblob(16);"));
    const auto changed = bytes(principal);
    ASSERT_NE(changed, original);
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    EXPECT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::Refused);
    EXPECT_TRUE(phases.empty());
    EXPECT_EQ(terminal.replacement.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(terminal.replacement.recoveryArtifact.isEmpty());
    EXPECT_EQ(bytes(principal), changed);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, ReadableTransientPrincipalDelegatedWorkerRefusesDifferentLineage) {
    ASSERT_NO_FATAL_FAILURE(makeReadableUnregisteredPrincipal());
    const auto registry = bytes(config);
    const auto foreign = directory.filePath("foreign-worker.db");
    { SecureBuffer key(0); std::string failure;
      ASSERT_TRUE(VaultLifecycleService::createVault(foreign.toStdString(), std::string(master), key, failure)) << failure; }
    source = foreign; sourceBytes = bytes(source);
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority), terminal, phases));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome, RestoreOutcome::EngineResult);
    EXPECT_EQ(terminal.replacement.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_FALSE(terminal.replacement.sourceAuthenticationFailed);
    EXPECT_TRUE(terminal.replacement.diagnostic.contains("autre lignée")) << terminal.replacement.diagnostic.toStdString();
    unchanged(); EXPECT_EQ(bytes(config), registry);
}
TEST_F(VaultReplacementEngineTest, WrongPasswordNeverArmsOrChangesPrincipal) {
    EXPECT_FALSE(run(nullptr, "wrong-fictitious-master"));
    SCOPED_TRACE(result.diagnostic.toStdString());
    unchanged();
    EXPECT_EQ(probe.exchanges, 0); EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(result.sourceAuthenticationFailed);
    EXPECT_TRUE(result.recoveryArtifact.isEmpty());
}
TEST_F(VaultReplacementEngineTest, EmptyOwnedPasswordRefused) {
    EXPECT_FALSE(run(nullptr, "")); unchanged(); EXPECT_EQ(probe.decryptions, 0);
}
TEST_F(VaultReplacementEngineTest, InvalidSqliteSourceRefused) {
    QFile f(source); ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate)); f.write("not-sqlite"); f.close();
    EXPECT_FALSE(run()); EXPECT_TRUE(bytes(principal) == original); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, UnsupportedFormatRefused) {
    sql(source, "UPDATE vault_metadata SET format_version=2;"); EXPECT_FALSE(run());
    EXPECT_TRUE(bytes(principal) == original); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, DifferentVaultLineageRefusedBeforeUnwrap) {
    sql(source, "UPDATE vault_metadata SET vault_id=randomblob(16);"); EXPECT_FALSE(run());
    EXPECT_EQ(probe.decryptions, 0); EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, LastCorruptedEntryAfterValidEntryPreventsExchange) {
    sql(source, "UPDATE entries SET ciphertext=zeroblob(length(ciphertext)) WHERE entry_id="
        "(SELECT entry_id FROM entries ORDER BY entry_id LIMIT 1 OFFSET 1);");
    EXPECT_FALSE(run());
    SCOPED_TRACE(result.diagnostic.toStdString());
    EXPECT_EQ(probe.decryptions, 3); EXPECT_EQ(probe.exchanges, 0);
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, AuthenticatedBusinessInvalidPlaintextNeverEngagesReplacement) {
    makeAuthenticatedBusinessInvalidSource();
    EXPECT_FALSE(run());
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_FALSE(result.sourceAuthenticationFailed); EXPECT_EQ(probe.exchanges, 0);
    EXPECT_TRUE(bytes(principal) == original); EXPECT_TRUE(bytes(source) == sourceBytes);
}
TEST_F(VaultReplacementEngineTest, FifoSourceIsRefusedWithoutBlockingOrOpeningAReplacement) {
    ASSERT_TRUE(QFile::remove(source));
    ASSERT_EQ(::mkfifo(source.toLocal8Bit().constData(), 0600), 0);
    EXPECT_FALSE(run());
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_FALSE(result.sourceAuthenticationFailed); EXPECT_EQ(probe.exchanges, 0);
    EXPECT_TRUE(bytes(principal) == original);
    EXPECT_TRUE(QFile::remove(source));
}
TEST_F(VaultReplacementEngineTest, ExceptionDuringAuthenticationCleansOwnedSecrets) {
    probe.throwAuth = true; EXPECT_FALSE(run()); EXPECT_EQ(probe.exchanges, 0);
    unchanged(); EXPECT_FALSE(result.diagnostic.isEmpty());
}
TEST_F(VaultReplacementEngineTest, CredentialAllocationFailureWipesDecryptedEntryAndAllowsSafeRetry) {
    probe.failCredentialAllocation = true;
    ASSERT_FALSE(run());
    EXPECT_TRUE(probe.credentialAllocationInjected);
    EXPECT_EQ(probe.credentialAllocationAttempts, 2);
    // One DEK unwrap and one entry decrypt succeeded before the second entry's
    // allocation was refused. Verify actual zero bytes before sodium_free.
    EXPECT_EQ(probe.decryptions, 2);
    EXPECT_EQ(probe.credentialBuffersWiped, 1);
    EXPECT_EQ(probe.liveSecrets, 0); EXPECT_TRUE(probe.wiped);
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_FALSE(probe.candidatePublished); EXPECT_EQ(probe.exchanges, 0);
    unchanged(); EXPECT_FALSE(result.diagnostic.isEmpty());
    // Explicit new authority and a new authentication; no recovery step.
    const auto principalPath = probe.principal;
    probe = Probe{}; probe.principal = principalPath;
    ASSERT_TRUE(run()); EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(probe.credentialAllocationAttempts, 2);
    EXPECT_EQ(probe.credentialBuffersWiped, 2);
    EXPECT_EQ(probe.decryptions, 3);
    EXPECT_TRUE(probe.cleanAtCandidatePublication); EXPECT_TRUE(probe.cleanAtExchange);
}
TEST_F(VaultReplacementEngineTest, SourceAliasOfPrincipalRefused) {
    source = principal; EXPECT_FALSE(run()); EXPECT_EQ(probe.decryptions, 0);
    EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, HardLinkedSourceRefused) {
    const auto link = directory.filePath("linked.db"); ASSERT_EQ(::link(source.toLocal8Bit(), link.toLocal8Bit()), 0);
    source = link; EXPECT_FALSE(run()); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, SymlinkSourceRefused) {
    const auto link = directory.filePath("symlink.db"); ASSERT_EQ(::symlink(source.toLocal8Bit(), link.toLocal8Bit()), 0);
    source = link; EXPECT_FALSE(run()); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, SymlinkParentRefused) {
    const auto link = directory.filePath("symlink-parent"); ASSERT_EQ(::symlink(directory.path().toLocal8Bit(), link.toLocal8Bit()), 0);
    source = link + "/selected.db"; EXPECT_FALSE(run()); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, ModifiedSourceAfterAuthenticationRefused) {
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::SourceAuthenticated) {
        QFile f(source); EXPECT_TRUE(f.open(QIODevice::Append)); f.write("x"); } return false; }};
    EXPECT_FALSE(run(&c)); EXPECT_EQ(probe.exchanges, 0); EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, SourceChangedDuringSqliteCopyIsRejected) {
    probe.afterCopyStep = [&] { QFile f(source); EXPECT_TRUE(f.open(QIODevice::Append)); f.write("x"); f.close(); };
    EXPECT_FALSE(run()); EXPECT_EQ(probe.exchanges, 0); EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, ModifiedCandidateAfterAuthenticationRefused) {
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::SourceAuthenticated) {
        const auto path = candidatePath(result.operationId);
        QFile f(path); EXPECT_TRUE(f.open(QIODevice::Append)); f.write("x"); } return false; }};
    EXPECT_FALSE(run(&c)); EXPECT_EQ(probe.exchanges, 0); EXPECT_TRUE(bytes(principal) == original);
}
TEST_F(VaultReplacementEngineTest, AutomaticEnabledDoesNotRequireExtraCopyOrUsualDestination) {
    ASSERT_NO_FATAL_FAILURE(automatic()); ASSERT_TRUE(run());
    EXPECT_FALSE(QFile::exists(precaution));
    EXPECT_TRUE(GlobalBackupPreferencesStore(globalConfig).load().valid());
}
TEST_F(VaultReplacementEngineTest, GenerationalPolicyRestoresWithoutAdditionalCopy) {
    ASSERT_FALSE(QFile::exists(globalConfig));
    ASSERT_TRUE(run())
        << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_FALSE(QFile::exists(precaution));
    EXPECT_EQ(probe.decryptions, 3); EXPECT_EQ(probe.exchanges, 1);
    EXPECT_TRUE(probe.cleanAtExchange); EXPECT_TRUE(probe.cleanAtCandidatePublication);
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(result.recoveryArtifact), original);
}
TEST_F(VaultReplacementEngineTest, GenerationalPolicyNeverTouchesUnusedPrecautionPath) {
    ASSERT_NO_FATAL_FAILURE(automatic());
    QFile file(precaution);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write("unrelated-existing-file"), 23);
    file.close();
    ASSERT_TRUE(run())
        << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(precaution), QByteArray("unrelated-existing-file"));
    EXPECT_EQ(bytes(source), sourceBytes); EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(probe.exchanges, 1);
}
TEST_F(VaultReplacementEngineTest, GenerationalPolicyStillRequiresSourceAuthentication) {
    EXPECT_FALSE(run(nullptr, "wrong-fictitious-master"));
    EXPECT_TRUE(result.sourceAuthenticationFailed);
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_EQ(probe.exchanges, 0);
    EXPECT_FALSE(QFile::exists(precaution));
    unchanged();
}
TEST_F(VaultReplacementEngineTest, CandidatePublicationFailurePreventsArm) {
    probe.failCandidatePublication = true;
    EXPECT_FALSE(run()); unchanged();
    EXPECT_FALSE(probe.candidatePublished); EXPECT_EQ(probe.exchanges, 0);
    EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(result.recoveryArtifact.isEmpty());
}
TEST_F(VaultReplacementEngineTest, UnconfirmedCandidateDurabilityPreventsArm) {
    probe.failCandidateDurability = true;
    EXPECT_FALSE(run()); unchanged();
    EXPECT_TRUE(probe.candidatePublished); EXPECT_FALSE(probe.failCandidateDurability);
    EXPECT_EQ(probe.exchanges, 0); EXPECT_EQ(result.outcome, ReplacementOutcome::NotReplaced);
    EXPECT_TRUE(result.recoveryArtifact.isEmpty());
}
TEST_F(VaultReplacementEngineTest, CandidatePrivateAndDurableBeforeArm) {
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::CandidateStaged) {
        EXPECT_FALSE(result.recoveryArtifact.isEmpty());
        EXPECT_EQ(probe.exchanges, 0);
        struct stat file {}, parent {};
        EXPECT_EQ(::stat(result.recoveryArtifact.toLocal8Bit(), &file), 0);
        EXPECT_EQ(::stat(QFileInfo(result.recoveryArtifact).absolutePath().toLocal8Bit(), &parent), 0);
        EXPECT_EQ(file.st_mode & 0777, 0600u); EXPECT_EQ(parent.st_mode & 0777, 0700u);
        EXPECT_EQ(quint64(file.st_dev), selected.device); } return false; }};
    ASSERT_TRUE(run(&c));
}
TEST_F(VaultReplacementEngineTest, ArmedReservationPrecedesRealExchangeWithoutJournal) {
    const auto before = bytes(config);
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::BeforeExchange) {
        VaultOperationGuard a, b; std::string failure;
        EXPECT_FALSE(a.tryAccess(principal.toStdString(), failure));
        EXPECT_FALSE(b.tryAccess(result.recoveryArtifact.toStdString(), failure));
        EXPECT_EQ(bytes(config), before); EXPECT_EQ(bytes(principal), original);
    } return false; }};
    ASSERT_TRUE(run(&c));
}
TEST_F(VaultReplacementEngineTest, ChangedPrincipalImmediatelyBeforeExchangeRefused) {
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::BeforeExchange) {
        QFile f(principal); EXPECT_TRUE(f.open(QIODevice::Append)); f.write("x"); } return false; }};
    EXPECT_FALSE(run(&c)); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, UnsupportedFilesystemRefusedWithoutSubstitution) {
    probe.unsupportedFs = true; EXPECT_FALSE(run()); unchanged(); EXPECT_EQ(probe.exchanges, 0);
}
TEST_F(VaultReplacementEngineTest, DirectorySyncFailureAfterExchangePreservesBothVaults) {
    probe.failDirectoryAfterExchange = true; EXPECT_FALSE(run());
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedDurabilityUnconfirmed);
    EXPECT_TRUE(bytes(result.recoveryArtifact) == original); EXPECT_TRUE(bytes(principal) != original);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
}
TEST_F(VaultReplacementEngineTest, GlobalPreferencesPreservedWithoutRotation) {
    ASSERT_NO_FATAL_FAILURE(automatic());
    const auto before = bytes(globalConfig); ASSERT_TRUE(run());
    EXPECT_EQ(bytes(globalConfig), before);
    EXPECT_FALSE(QFileInfo::exists(directory.filePath("absent-automatic-destination")));
}
TEST_F(VaultReplacementEngineTest, ExistingBackupFileSurvivesRealReplacementWithoutLegacyCatalogue) {
    ASSERT_NO_FATAL_FAILURE(automatic());
    const auto older = directory.filePath("older-automatic.db");
    ASSERT_TRUE(QFile::copy(source, older));
    // Seed an obsolete catalogue. The real replacement must leave both the
    // old backup file and the opaque configuration bytes untouched.
    ASSERT_NO_FATAL_FAILURE(seedObsoleteRegistry());
    QSettings settings(config, QSettings::IniFormat);
    auto root = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
    auto records = root["vaults"].toArray(); auto record = records[0].toObject();
    record["automaticVersions"] = QJsonArray{QJsonObject{{"kind", "automatic"}, {"publication", "published"},
        {"attempt", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"path", older},
        {"createdUtc", "2026-11-09T12:00:00.000Z"}, {"birthTime", ""}, {"durable", true},
        {"device", "1"}, {"inode", "2"}, {"size", "4096"}}};
    records[0] = record; root["vaults"] = records;
    settings.setValue("vaultRegistry/data", QJsonDocument(root).toJson(QJsonDocument::Compact)); settings.sync();
    const auto registry = bytes(config); ASSERT_TRUE(run()); EXPECT_EQ(bytes(config), registry);
    EXPECT_TRUE(bytes(older) == sourceBytes);
}
TEST_F(VaultReplacementEngineTest, OldArtifactRetainedAfterSuccessWithoutJournal) {
    const auto registry = bytes(config); ASSERT_TRUE(run());
    EXPECT_EQ(bytes(result.recoveryArtifact), original); EXPECT_EQ(bytes(config), registry);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
    EXPECT_EQ(bytes(result.recoveryArtifact), original);
}
TEST_F(VaultReplacementEngineTest, NoSecretInPersistentEvidenceOrDiagnostics) {
    EXPECT_FALSE(run(nullptr, "wrong-fictitious-master"));
    const auto persisted = bytes(config);
    EXPECT_FALSE(persisted.contains("fictitious-replacement-master"));
    EXPECT_FALSE(persisted.contains("fictitious-password")); EXPECT_FALSE(persisted.contains("fictitious-notes"));
    EXPECT_FALSE(result.diagnostic.contains("wrong-fictitious-master"));
}
TEST_F(VaultReplacementEngineTest, OtherIndependentVaultRemainsUsable) {
    const auto independent = directory.filePath("independent.db");
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::createVault(independent.toStdString(), std::string(master), key, failure));
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::Armed) {
        VaultKeyMetadata metadata;
        EXPECT_TRUE(passwall::storage::VaultStorage::readMetadata(independent.toStdString(), metadata, failure));
    } return false; }};
    ASSERT_TRUE(run(&c));
}
TEST_F(VaultReplacementEngineTest, InvalidCapabilityCannotBeReplacedByAnExclusiveReservation) {
    VaultReplacementAuthorization empty; VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(principal.toStdString(), failure));
    EXPECT_FALSE(empty.replacePrincipal(principal, source, password(), result, {})); unchanged();
}
TEST_F(VaultReplacementEngineTest, WrongBoundPrincipalRefused) {
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    EXPECT_FALSE(authority.replacePrincipal(source, source, password(), result, {})); unchanged();
}
TEST_F(VaultReplacementEngineTest, CallbackCannotRedirectExchangeByMutatingCallerPrincipalPath) {
    const auto bound = principal;
    const auto unrelated = directory.filePath("unrelated.db");
    ASSERT_TRUE(QFile::copy(source, unrelated)); const auto unrelatedBytes = bytes(unrelated);
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::BeforeWork) {
        principal = unrelated;
    } return false; }};
    ASSERT_TRUE(run(&c));
    EXPECT_TRUE(bytes(bound) != original);
    EXPECT_TRUE(bytes(unrelated) == unrelatedBytes); EXPECT_TRUE(bytes(result.recoveryArtifact) == original);
}
TEST_F(VaultReplacementEngineTest, RevocationBeforeArmNeverExchanges) {
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::BeforeArm) authority.reset(); return false; }};
    EXPECT_FALSE(authority.replacePrincipal(principal, source, password(), result, c.callback()));
    unchanged(); EXPECT_FALSE(authority.valid(error));
}
TEST_F(VaultReplacementEngineTest, CancellationBeforeArmIsNotAReplacement) {
    Control c{[](auto p) { return p == ReplacementCheckpoint::BeforeArm; }};
    EXPECT_FALSE(run(&c)); EXPECT_EQ(result.outcome, ReplacementOutcome::CancelledBeforeEngagement);
    unchanged();
}
TEST_F(VaultReplacementEngineTest, FailedAuthenticationRetainsLiveCapabilityForExplicitVerifiedAbandon) {
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    EXPECT_FALSE(authority.replacePrincipal(principal, source, password("wrong-fictitious-master"), result, {}));
    ASSERT_TRUE(authority.valid(error)); ASSERT_TRUE(authority.abandonPreparation(error));
 unchanged();
}
TEST_F(VaultReplacementEngineTest, WrongMasterAllowsExplicitNormalAuthenticationInFreshProcess) {
    ASSERT_FALSE(run(nullptr, "wrong-fictitious-master")); ASSERT_TRUE(result.sourceAuthenticationFailed);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(3)); unchanged();
}
TEST_F(VaultReplacementEngineTest, CancellationPreservesCandidateAndRequiresNewAuthentication) {
    Control cancellation{[](auto point) { return point == ReplacementCheckpoint::BeforeArm; }};
    ASSERT_FALSE(run(&cancellation)); ASSERT_EQ(result.outcome, ReplacementOutcome::CancelledBeforeEngagement);
    const auto artifact = result.recoveryArtifact; const auto artifactBytes = bytes(artifact);
    ASSERT_FALSE(artifactBytes.isEmpty()); unchanged();
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(3));
    EXPECT_EQ(bytes(artifact), artifactBytes); unchanged();
}
TEST_F(VaultReplacementEngineTest, LateCancellationAfterExchangeNeverClaimsCancellation) {
    Control c{[](auto p) { return p == ReplacementCheckpoint::AfterExchange; }};
    EXPECT_FALSE(run(&c)); EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedDurabilityUnconfirmed);
    EXPECT_TRUE(bytes(result.recoveryArtifact) == original); ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
}
TEST_F(VaultReplacementEngineTest, FailedAuthenticationCleansPrivateUnreferencedCandidate) {
    EXPECT_FALSE(run(nullptr, "wrong-fictitious-master"));
    EXPECT_TRUE(QDir(directory.path()).entryList({".passwall-restore-*"}, QDir::Dirs | QDir::Hidden | QDir::NoDotAndDotDot).isEmpty());
    VaultOperationGuard guard; std::string failure;
    EXPECT_TRUE(guard.tryReserve(principal.toStdString(), failure));
}

class VaultReplacementCrashTest : public VaultReplacementEngineTest,
    public ::testing::WithParamInterface<ReplacementCheckpoint> {};
TEST_P(VaultReplacementCrashTest, FreshProcessAuthenticatesCurrentPrincipalWithoutRepeatingExchange) {
    const auto point = GetParam(); ASSERT_NO_FATAL_FAILURE(crashAt(point));
    const auto artifact = interruptedArtifact(); ASSERT_FALSE(artifact.isEmpty());
    const auto retained = bytes(artifact), before = bytes(principal);
    ASSERT_FALSE(retained.isEmpty());
    const bool exchanged = point == ReplacementCheckpoint::AfterExchange || point == ReplacementCheckpoint::AfterDirectorySync;
    if (exchanged) { EXPECT_NE(before, original); EXPECT_EQ(retained, original); }
    else { EXPECT_EQ(before, original); EXPECT_NE(retained, original); }
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(exchanged ? 2 : 3));
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(exchanged ? 2 : 3));
    EXPECT_EQ(bytes(principal), before); EXPECT_EQ(bytes(artifact), retained); EXPECT_EQ(bytes(source), sourceBytes);
}
INSTANTIATE_TEST_SUITE_P(RealFiles, VaultReplacementCrashTest, ::testing::Values(
    ReplacementCheckpoint::SourceAuthenticated, ReplacementCheckpoint::CandidateStaged,
    ReplacementCheckpoint::BeforeArm, ReplacementCheckpoint::Armed, ReplacementCheckpoint::BeforeExchange,
    ReplacementCheckpoint::AfterExchange, ReplacementCheckpoint::AfterDirectorySync));

TEST_F(VaultReplacementEngineTest, MissingCandidateAfterArmedDoesNotCauseImplicitReplacement) {
    ASSERT_NO_FATAL_FAILURE(crashAt(ReplacementCheckpoint::Armed));
    const auto artifact = interruptedArtifact(); ASSERT_FALSE(artifact.isEmpty());
    ASSERT_TRUE(QFile::rename(artifact, artifact + ".kept")); const auto retained = bytes(artifact + ".kept");
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(3));
    EXPECT_EQ(bytes(artifact + ".kept"), retained); EXPECT_FALSE(QFile::exists(artifact)); unchanged();
}
TEST_F(VaultReplacementEngineTest, RevocationAfterExchangeCannotConfirmSuccessOrRepeatExchange) {
    auto authority = issueReadableReplacementEngineTest(principal, true, error);
    ASSERT_TRUE(authority.valid(error));
    Control c{[&](auto p) { if (p == ReplacementCheckpoint::AfterDirectorySync) authority.reset(); return false; }};
    EXPECT_FALSE(runUnreadable(authority, &c)); EXPECT_EQ(probe.exchanges, 1);
    EXPECT_EQ(result.outcome, ReplacementOutcome::ReplacedFinalizationPending);
    EXPECT_FALSE(authority.valid(error)); EXPECT_EQ(bytes(result.recoveryArtifact), original);
    EXPECT_EQ(bytes(source), sourceBytes);
    ASSERT_NO_FATAL_FAILURE(authenticateCurrentInFreshProcess(2));
}
} // namespace

namespace {
// Same real exchange engine and test-only issuer, but no V1 fixture or
// historical crypto service in the V2 setup or verification.
class VaultV2ReplacementTest : public VaultReplacementEngineTest {
protected:
    static constexpr std::string_view masterV2 = "fictitious-replacement-master-v2";
    passwall::storage::V2StateReference expected;
    passwall::models::EntryId oldId{};
    void SetUp() override {
        ASSERT_GE(sodium_init(),0);
        ASSERT_TRUE(directory.isValid());
        for (auto format : {QSettings::NativeFormat,QSettings::IniFormat})
            for (auto scope : {QSettings::UserScope,QSettings::SystemScope})
                QSettings::setPath(format,scope,directory.path());
        config=QSettings("PassWall","PassWall").fileName();
        globalConfig=GlobalBackupPreferencesStore().fileName();
        principal=directory.filePath("principal-v2.db");
        source=directory.filePath("selected-v2.db");
        probe.principal=principal;
        VaultV2Session session;
        std::string failure;
        ASSERT_TRUE(session.create(principal.toStdString(),masterV2,failure)) << failure;
        {
            passwall::models::Credential entry;
            entry.title="fictitious old title"; entry.username="fictitious-user";
            entry.password="fictitious-old-secret";
            ASSERT_TRUE(session.add(entry,failure)) << failure;
            oldId=entry.id;
        }
        ASSERT_TRUE(session.evidence());
        expected=session.evidence()->reference;
        ASSERT_TRUE(QFile::copy(principal,source));
        ASSERT_TRUE(QFile::setPermissions(source,QFileDevice::ReadOwner|QFileDevice::WriteOwner));
        {
            passwall::models::Credential entry;
            entry.title="fictitious new title"; entry.username="fictitious-user";
            entry.password="fictitious-new-secret";
            ASSERT_TRUE(session.add(entry,failure)) << failure;
        }
        session.lock();
        original=bytes(principal); sourceBytes=bytes(source);
    }
    bool replaceV2(bool readable=true, Control* control=nullptr, std::string_view value=masterV2) {
        auto authority=issueV2ReplacementEngineTest(principal,readable,true,error);
        if (!authority.valid(error)) { ADD_FAILURE() << error.toStdString(); return false; }
        active=&probe;
        const bool ok=authority.replacePrincipal(principal,source,password(value),result,
            control ? control->callback() : ReplacementControl{});
        EXPECT_EQ(probe.liveSecrets,0); EXPECT_TRUE(probe.wiped);
        active=nullptr;
        return ok;
    }
    void verifyRestored(const ReplacementResult& restored) {
        ASSERT_EQ(restored.outcome,ReplacementOutcome::Replaced) << restored.diagnostic.toStdString();
        EXPECT_EQ(restored.finalization.state,ReplacementFinalizationState::Resolved);
        EXPECT_EQ(bytes(restored.recoveryArtifact),original);
        EXPECT_EQ(bytes(source),sourceBytes);
        VaultV2Session session;
        std::string failure;
        ASSERT_TRUE(session.unlock(principal.toStdString(),masterV2,failure)) << failure;
        ASSERT_TRUE(session.evidence());
        // In particular, restoration does not mint a new state ID or proofs.
        EXPECT_EQ(session.evidence()->reference,expected);
        int count=0;
        ASSERT_TRUE(session.visitSummaries([&](const auto&) { ++count; return true; },failure)) << failure;
        EXPECT_EQ(count,1);
    }
    void expectRefused() {
        EXPECT_EQ(result.outcome,ReplacementOutcome::NotReplaced);
        EXPECT_EQ(probe.exchanges,0);
        EXPECT_FALSE(probe.candidatePublished);
        EXPECT_EQ(bytes(principal),original);
        EXPECT_EQ(bytes(source),sourceBytes);
    }
    void alterSource(const char* statement) {
        ASSERT_NO_FATAL_FAILURE(sql(source,statement));
        sourceBytes=bytes(source);
    }
};
TEST_F(VaultV2ReplacementTest, OldAuthenticStateRestoredWithoutNewProofsOrLiveSecrets) {
    ASSERT_TRUE(replaceV2()) << result.diagnostic.toStdString();
    EXPECT_TRUE(probe.cleanAtCandidatePublication);
    EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_EQ(probe.decryptions,2); // envelope + one entry
    ASSERT_NO_FATAL_FAILURE(verifyRestored(result));
}
TEST_F(VaultV2ReplacementTest, UnreadablePrincipalRestoredOnlyWithExplicitConsent) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    auto denied=issueV2ReplacementEngineTest(principal,false,false,error);
    EXPECT_FALSE(denied.valid(error));
    ASSERT_TRUE(replaceV2(false)) << result.diagnostic.toStdString();
    ASSERT_NO_FATAL_FAILURE(verifyRestored(result));
}
TEST_F(VaultV2ReplacementTest, ReadablePrincipalCannotBypassLineage) {
    auto denied=issueV2ReplacementEngineTest(principal,false,true,error);
    EXPECT_FALSE(denied.valid(error));
    EXPECT_EQ(bytes(principal),original);
}
TEST_F(VaultV2ReplacementTest, WrongMasterIsTypedAndDoesNotPublish) {
    EXPECT_FALSE(replaceV2(true,nullptr,"wrong-fictitious-master"));
    EXPECT_TRUE(result.sourceAuthenticationFailed);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, DeletedEntryDoesNotAuthenticate) {
    ASSERT_NO_FATAL_FAILURE(alterSource("DELETE FROM entries;"));
    EXPECT_FALSE(replaceV2());
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, ModifiedGlobalMacDoesNotAuthenticate) {
    ASSERT_NO_FATAL_FAILURE(alterSource("UPDATE vault_metadata SET global_mac=zeroblob(32);"));
    EXPECT_FALSE(replaceV2());
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, ModifiedSignatureDoesNotAuthenticate) {
    ASSERT_NO_FATAL_FAILURE(alterSource("UPDATE vault_metadata SET signature=zeroblob(64);"));
    EXPECT_FALSE(replaceV2());
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, ValidGlobalProofsOverMalformedAuthenticatedEntryStillRefused) {
    // Deliberately create a fictitious malformed entry with a valid tag AND
    // both valid global proofs. The actual engine must validate PWC2 itself.
    namespace v2=passwall::core::v2;
    using passwall::core::CryptoError;
    using passwall::storage::V2StoredContent;
    sqlite3* db=nullptr;
    ASSERT_EQ(sqlite3_open_v2(source.toStdString().c_str(),&db,SQLITE_OPEN_READWRITE,nullptr),SQLITE_OK);
    {
        std::unique_ptr<sqlite3,decltype(&sqlite3_close_v2)> connection(db,sqlite3_close_v2);
        std::string failure;
        ASSERT_EQ(sqlite3_exec(db,"BEGIN DEFERRED;",nullptr,nullptr,nullptr),SQLITE_OK);
        V2StoredContent stored;
        ASSERT_TRUE(passwall::storage::readV2StoredContent(db,stored,failure)) << failure;
        ASSERT_EQ(sqlite3_exec(db,"COMMIT;",nullptr,nullptr,nullptr),SQLITE_OK);
        SecureBuffer root(0), key(0), malformed(256);
        // All zeroes: valid bucket, invalid PWC2 header and fields.
        auto masterBytes=password(masterV2);
        ASSERT_EQ(v2::unlockEnvelope({masterBytes.data(),masterBytes.size()},stored.metadata,root),CryptoError::None);
        masterBytes=SecureBuffer(0);
        ASSERT_EQ(v2::deriveSubkey(root,v2::Subkey::EntryEncryption,key),CryptoError::None);
        passwall::core::EncryptedData encrypted;
        {
            auto loan=key.readAccess(); ASSERT_TRUE(loan);
            ASSERT_EQ(passwall::core::CryptoEngine::encrypt({malformed.data(),malformed.size()},
                v2::entryAad(stored.metadata.vaultId,oldId),loan.bytes(),encrypted),CryptoError::None);
            ASSERT_TRUE(loan.finish());
        }
        v2::ContentProof proof;
        v2::Proofs proofs;
        ASSERT_EQ(proof.beginCreate(stored.metadata,root),CryptoError::None);
        ASSERT_EQ(proof.append({oldId,2,encrypted.nonce,encrypted.ciphertext}),CryptoError::None);
        ASSERT_EQ(proof.finishCreate(proofs),CryptoError::None);
        ASSERT_EQ(sqlite3_exec(db,"BEGIN IMMEDIATE;",nullptr,nullptr,nullptr),SQLITE_OK);
        const auto write=[&](const char* statement, const auto& first, const auto& second) {
            sqlite3_stmt* raw=nullptr;
            ASSERT_EQ(sqlite3_prepare_v2(db,statement,-1,&raw,nullptr),SQLITE_OK);
            std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)> q(raw,sqlite3_finalize);
            ASSERT_EQ(sqlite3_bind_blob(raw,1,first.data(),int(first.size()),SQLITE_TRANSIENT),SQLITE_OK);
            ASSERT_EQ(sqlite3_bind_blob(raw,2,second.data(),int(second.size()),SQLITE_TRANSIENT),SQLITE_OK);
            ASSERT_EQ(sqlite3_step(raw),SQLITE_DONE);
            ASSERT_EQ(sqlite3_changes(db),1);
        };
        ASSERT_NO_FATAL_FAILURE(write("UPDATE entries SET nonce=?,ciphertext=?;",encrypted.nonce,encrypted.ciphertext));
        ASSERT_NO_FATAL_FAILURE(write("UPDATE vault_metadata SET global_mac=?,signature=?;",proofs.mac,proofs.signature));
        ASSERT_EQ(sqlite3_exec(db,"COMMIT;",nullptr,nullptr,nullptr),SQLITE_OK);
    }
    sourceBytes=bytes(source);
    EXPECT_FALSE(replaceV2());
    EXPECT_EQ(probe.decryptions,2); // both global proofs passed; entry decrypted then rejected
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, DifferentFamilyRefusedBeforeUnwrap) {
    source=directory.filePath("other-family.db");
    VaultV2Session other;
    std::string failure;
    ASSERT_TRUE(other.create(source.toStdString(),masterV2,failure)) << failure;
    other.lock(); sourceBytes=bytes(source);
    EXPECT_FALSE(replaceV2());
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_EQ(probe.decryptions,0);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, LegacySourceRefusedWithoutFallback) {
    source=directory.filePath("legacy-source.db");
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::createVault(source.toStdString(),std::string(masterV2),key,failure)) << failure;
    key=SecureBuffer(0); sourceBytes=bytes(source);
    EXPECT_FALSE(replaceV2());
    EXPECT_FALSE(result.sourceAuthenticationFailed);
    EXPECT_EQ(probe.decryptions,0);
    expectRefused();
}
TEST_F(VaultV2ReplacementTest, LegacyPrincipalCannotUseUnknownV2LineageGrant) {
    const auto legacy=directory.filePath("legacy-principal.db");
    SecureBuffer key(0); std::string failure;
    ASSERT_TRUE(VaultLifecycleService::createVault(legacy.toStdString(),std::string(masterV2),key,failure)) << failure;
    key=SecureBuffer(0);
    const auto before=bytes(legacy);
    auto denied=issueV2ReplacementEngineTest(legacy,false,true,error);
    EXPECT_FALSE(denied.valid(error));
    EXPECT_EQ(bytes(legacy),before);
}
TEST_F(VaultV2ReplacementTest, CancellationBeforeArmPreservesPrincipal) {
    Control control{[](ReplacementCheckpoint p) { return p==ReplacementCheckpoint::BeforeArm; }};
    EXPECT_FALSE(replaceV2(true,&control));
    EXPECT_EQ(result.outcome,ReplacementOutcome::CancelledBeforeEngagement);
    EXPECT_EQ(probe.exchanges,0);
    EXPECT_EQ(bytes(principal),original);
    EXPECT_EQ(bytes(source),sourceBytes);
    EXPECT_TRUE(probe.cleanAtCandidatePublication);
}
TEST_F(VaultV2ReplacementTest, SourceChangedAfterAuthenticationNeverExchanges) {
    Control control{[&](ReplacementCheckpoint p) {
        if (p==ReplacementCheckpoint::SourceAuthenticated) {
            QFile changed(source);
            if (!changed.open(QIODevice::Append) || changed.write("altered",7)!=7) ADD_FAILURE();
        }
        return false;
    }};
    EXPECT_FALSE(replaceV2(true,&control));
    EXPECT_EQ(result.outcome,ReplacementOutcome::NotReplaced);
    EXPECT_EQ(probe.exchanges,0);
    EXPECT_EQ(bytes(principal),original);
    EXPECT_EQ(bytes(source),sourceBytes+"altered");
}
TEST_F(VaultV2ReplacementTest, CandidateChangedAfterAuthenticationNeverExchanges) {
    Control control{[&](ReplacementCheckpoint p) {
        if (p==ReplacementCheckpoint::CandidateStaged) {
            QFile changed(result.recoveryArtifact);
            if (!changed.open(QIODevice::Append) || changed.write("altered",7)!=7) ADD_FAILURE();
        }
        return false;
    }};
    EXPECT_FALSE(replaceV2(true,&control));
    EXPECT_EQ(result.outcome,ReplacementOutcome::NotReplaced);
    EXPECT_EQ(probe.exchanges,0);
    EXPECT_EQ(bytes(principal),original);
    EXPECT_EQ(bytes(source),sourceBytes);
}
TEST_F(VaultV2ReplacementTest, DirectorySyncFailureAfterExchangeNeverConfirmsSuccess) {
    probe.failDirectoryAfterExchange=true;
    EXPECT_FALSE(replaceV2());
    EXPECT_EQ(result.outcome,ReplacementOutcome::ReplacedDurabilityUnconfirmed);
    EXPECT_EQ(probe.exchanges,1);
    EXPECT_TRUE(probe.cleanAtExchange);
    EXPECT_EQ(bytes(result.recoveryArtifact),original);
    EXPECT_EQ(bytes(source),sourceBytes);
}
TEST_F(VaultV2ReplacementTest, DelegatedWorkerRestoresExactStateAndKeepsReservations) {
    auto authority=issueV2ReplacementEngineTest(principal,true,true,error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    bool reserved=false;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority),terminal,phases,masterV2,false,&reserved));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome,RestoreOutcome::EngineResult);
    EXPECT_TRUE(reserved);
    ASSERT_NO_FATAL_FAILURE(verifyRestored(terminal.replacement));
}
TEST_F(VaultV2ReplacementTest, DelegatedWorkerRestoresUnreadablePrincipal) {
    ASSERT_NO_FATAL_FAILURE(makeUnreadablePrincipal());
    auto authority=issueV2ReplacementEngineTest(principal,false,true,error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority),terminal,phases,masterV2));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome,RestoreOutcome::EngineResult);
    ASSERT_NO_FATAL_FAILURE(verifyRestored(terminal.replacement));
}
TEST_F(VaultV2ReplacementTest, DelegatedWorkerRejectsWrongMasterWithoutExchange) {
    auto authority=issueV2ReplacementEngineTest(principal,true,true,error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    RestoreResult terminal; std::vector<ReplacementCheckpoint> phases;
    ASSERT_NO_FATAL_FAILURE(runDelegated(std::move(authority),terminal,phases,"wrong-fictitious-master"));
    ASSERT_TRUE(terminal.replacementStatusKnown) << terminal.diagnostic.toStdString();
    EXPECT_EQ(terminal.outcome,RestoreOutcome::SourceAuthenticationFailed);
    EXPECT_EQ(terminal.replacement.outcome,ReplacementOutcome::NotReplaced);
    EXPECT_EQ(bytes(principal),original);
    EXPECT_EQ(bytes(source),sourceBytes);
}
} // namespace
