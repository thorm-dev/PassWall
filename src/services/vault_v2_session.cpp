#include <limits>
#include "services/vault_v2_session.hpp"
#include "services/credential_transaction_internal.hpp"
#include "services/vault_creation_internal.hpp"
#include <utility>

namespace passwall::services {
namespace {
using namespace credential_internal;
namespace v2 = core::v2;
using storage::V2SqlResult;
using storage::V2VerifiedContent;
using storage::VaultCompanions;
using storage::VaultSchemaVersion;
using storage::VaultFilePin;

std::span<const unsigned char> passwordBytes(std::string_view password) noexcept {
    return {reinterpret_cast<const unsigned char*>(password.data()), password.size()};
}

bool envelopeError(core::CryptoError result, std::string& error) {
    switch (result) {
    case core::CryptoError::None: return true;
    case core::CryptoError::AuthenticationFailed:
        error = "Mot de passe maître incorrect ou données cryptographiques altérées."; break;
    case core::CryptoError::InvalidInput:
        error = "Format ou paramètres du coffre V2 invalides."; break;
    case core::CryptoError::MemoryProtectionFailed:
    case core::CryptoError::MemoryAccessProtectionFailed:
        error = "Protection de la mémoire sensible indisponible."; break;
    default: error = "Opération cryptographique V2 impossible."; break;
    }
    return false;
}

void classify(const V2SqlResult& result, const core::SecureBuffer& root,
              CredentialFailure& failure) noexcept {
    if (!root.sealed() || root.size() != core::KeySize) {
        failure = CredentialFailure::MemoryProtectionLost;
    } else if (result.failure == V2SqlResult::Failure::InvalidVault) {
        markUnsafe(&failure);
    } else if (result.sqliteCode != SQLITE_OK) {
        observeSqlFailure(result.sqliteCode, &failure);
    }
}

bool checkPhysical(const std::string& path, const Database& db, const VaultFilePin& expected,
                   VaultCompanions companions, std::string& error, bool newFile = false) {
    const bool managed = isManagedBackupZone(QString::fromStdString(path));
    return expected.unchanged(error)
        && storage::samePhysicalFile(expected.identity(), db.pin.identity())
        && db.access.matchesAccess(path,error)
        && storage::checkOpenedVault(db.handle,db.pin,managed,newFile,companions,error);
}

bool beginRead(Database& db, std::string& error, CredentialFailure& failure) {
    const int rc = sqlite3_exec(db.handle,"BEGIN DEFERRED;",nullptr,nullptr,nullptr);
    if (rc != SQLITE_OK) return sqlError(db.handle,rc,"BEGIN DEFERRED",error,&failure);
    const auto state = transactionState(db.handle);
    if (state.autocommit || state.main != SQLITE_TXN_NONE) {
        error = "Début de transaction de lecture V2 non confirmé.";
        return false;
    }
    return true;
}

// Never classify a read-only transaction as an uncertain BUSINESS write.
// A failed close or unconfirmed read boundary simply cannot release results.
bool finishRead(const std::string& path, Database& db, const VaultFilePin& expected,
                std::string& error, CredentialFailure& failure) {
    const auto before = transactionState(db.handle);
    if (before.autocommit || before.main != SQLITE_TXN_READ) {
        error = "Vue de lecture V2 non confirmée.";
        return false;
    }
    if (!checkPhysical(path,db,expected,db.companions,error)) {
        markUnsafe(&failure); return false;
    }
    const int rc = sqlite3_exec(db.handle,"COMMIT;",nullptr,nullptr,nullptr);
    if (rc != SQLITE_OK) return sqlError(db.handle,rc,"Fin de lecture V2",error,&failure);
    if (!transactionState(db.handle).ended()) {
        error = "Fin de lecture V2 non confirmée."; return false;
    }
    if (!checkPhysical(path,db,expected,db.companions,error)) {
        markUnsafe(&failure); return false;
    }
    if (sqlite3_next_stmt(db.handle,nullptr) != nullptr || db.close() != SQLITE_OK) {
        error = "Fermeture de la lecture V2 non confirmée."; return false;
    }
    if (!expected.companions(db.companions,error) || !db.access.matchesAccess(path,error)) {
        markUnsafe(&failure); return false;
    }
    return true;
}

bool verifyCandidate(const std::string& path, const VaultFilePin& pin,
    const core::SecureBuffer& root, const V2VerifiedContent& expected, std::string& error) {
    Database db;
    CredentialFailure failure = CredentialFailure::None;
    if (!openDatabase(path,db,error,true,&pin,&failure,VaultSchemaVersion::V2)
        || !beginRead(db,error,failure)) return false;
    const auto reference = expected.reference();
    V2VerifiedContent verified;
    if (!storage::verifyV2Content(db.handle,root,storage::V2VerificationScope::Admission,
        &reference,verified,error)) return false;
    if (verified.publicKey != expected.publicKey) {
        error = "Ancre publique du candidat V2 incohérente."; return false;
    }
    return finishRead(path,db,pin,error,failure);
}

// The exclusively created inode is independently pinned before cleanup may
// unlink it. Failure to establish ownership leaves the artifact untouched.
bool createPrivateFile(const std::string& path, vault_creation_internal::TemporaryFiles& temp,
    std::string& error) {
    storage::VaultPathDescriptor fd(::open(path.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600));
    if (fd.value < 0) return storage::fileCheckFailure(error,"Création exclusive du coffre temporaire refusée.");
    struct stat created {};
    const bool observed = ::fstat(fd.value,&created) == 0;
    if (!observed || !temp.pin.open(path,storage::VaultFileMode::Writable,error)
        || !storage::samePhysicalFile(created,temp.pin.identity()))
        return storage::fileCheckFailure(error,"Identité de création temporaire non confirmée.");
    temp.active = true;
    const int closed = ::close(std::exchange(fd.value,-1));
    if (closed != 0 || !temp.pin.companions(VaultCompanions::None,error))
        return storage::fileCheckFailure(error,"Fermeture ou identité temporaire non confirmée.");
    return true;
}
} // namespace

// Declared before MutationSafety / Database: these unwind before the session
// can be made available again, including on an exception escaping a mutation.
struct VaultV2Session::Operation {
    VaultV2Session& owner;
    CredentialFailure* failure;
    explicit Operation(VaultV2Session& s, CredentialFailure* f = nullptr) noexcept
        : owner(s), failure(f) { owner.busy_ = true; }
    ~Operation() noexcept {
        // If a diagnostic allocation threw after a root loan was revoked,
        // the missing key still has to be reported even without V2SqlResult.
        // A deliberate lock clears pin_ and is not a memory fault.
        if (owner.pin_ && !owner.unlocked() && failure && *failure == CredentialFailure::None)
            *failure = CredentialFailure::MemoryProtectionLost;
        if (!owner.unlocked()) owner.lock();
        owner.busy_ = false;
    }
};

bool VaultV2Session::unlocked() const noexcept {
    return pin_ && root_.sealed() && root_.size() == core::KeySize;
}
std::optional<VaultV2Session::Evidence> VaultV2Session::evidence() const noexcept {
    if (!unlocked() || busy_) return std::nullopt;
    return Evidence{reference_,publicKey_,static_cast<std::uint64_t>(pin_->identity().st_dev),
        static_cast<std::uint64_t>(pin_->identity().st_ino)};
}
std::optional<VaultV2Session::Evidence> VaultV2Session::evidenceForOrdinaryLock() const noexcept {
    if (!unlocked() || (busy_ && !verifiedReadCallback_)) return std::nullopt;
    return Evidence{reference_,publicKey_,static_cast<std::uint64_t>(pin_->identity().st_dev),
        static_cast<std::uint64_t>(pin_->identity().st_ino)};
}
void VaultV2Session::lock() noexcept {
    root_ = core::SecureBuffer(0);
    pin_.reset(); path_.clear(); reference_ = {}; publicKey_ = {};
}
void VaultV2Session::admit(std::string&& path, std::unique_ptr<VaultFilePin>&& pin,
    core::SecureBuffer&& root, const V2VerifiedContent& verified) noexcept {
    path_ = std::move(path); pin_ = std::move(pin);
    reference_ = verified.reference(); publicKey_ = verified.publicKey;
    root_ = std::move(root);
    ++admissionGeneration_;
}

bool VaultV2Session::create(const std::string& path, std::string_view master, std::string& error) {
    error.clear();
    if (busy_) return storage::fileCheckFailure(error,"Opération V2 déjà en cours.");
    lock(); Operation op(*this);
    if (admissionGeneration_ == std::numeric_limits<std::uint64_t>::max())
        return storage::fileCheckFailure(error,"Compteur des admissions V2 épuisé.");
    std::filesystem::path absolute;
    if (master.empty() || !storage::vaultAbsolutePath(path,absolute,error)) {
        if (error.empty()) error = "Mot de passe maître obligatoire.";
        return false;
    }
    auto finalPath = absolute.string();
    if (!checkIndependentVaultDestination(finalPath,error)) return false;
    storage::VaultOperationGuard access;
    if (!access.tryAccess(finalPath,error) || !storage::checkVaultCompanions(finalPath,VaultCompanions::None,error)) return false;
    v2::Metadata metadata;
    core::SecureBuffer root(0);
    if (!envelopeError(v2::createEnvelope(passwordBytes(master),metadata,root),error)) return false;
    const auto temporaryPath = vault_creation_internal::makeTemporaryPath(absolute);
    storage::VaultOperationGuard temporaryAccess;
    if (!temporaryAccess.tryAccess(temporaryPath,error)
        || !storage::checkVaultCompanions(temporaryPath,VaultCompanions::None,error)) return false;
    vault_creation_internal::TemporaryFiles temp(temporaryPath);
    if (!createPrivateFile(temporaryPath,temp,error)) return false;
    V2VerifiedContent initial;
    {
        Database db;
        CredentialFailure failure = CredentialFailure::None;
        if (!openDatabase(temporaryPath,db,error,false,&temp.pin,&failure,VaultSchemaVersion::V2,true)
            || !beginTransaction(db.handle,"Création V2",error,failure)) return false;
        const auto result = storage::initializeV2Content(db.handle,metadata,root,initial,error);
        if (!result || !checkPhysical(temporaryPath,db,temp.pin,VaultCompanions::AllowRollbackJournal,error,true)) {
            rollback(db.handle,"Création V2",error,failure); return false;
        }
        if (!commit(db.handle,"Création V2",error,failure)) return false;
        if (!checkPhysical(temporaryPath,db,temp.pin,VaultCompanions::None,error)
            || sqlite3_next_stmt(db.handle,nullptr) != nullptr
            || db.close() != SQLITE_OK || !temp.pin.companions(VaultCompanions::None,error)) {
            if (error.empty()) error = "Fermeture du candidat V2 non confirmée.";
            return false;
        }
    }
    if (!verifyCandidate(temporaryPath,temp.pin,root,initial,error)) return false;
    auto published = std::make_unique<VaultFilePin>();
    if (!vault_creation_internal::publish(finalPath,temporaryPath,absolute.parent_path(),temp,access,*published,error)) return false;
    // The creation guard predates the inode. verifyCandidate takes a new
    // ordinary access capability for the published name; do not admit on failure.
    if (!verifyCandidate(finalPath,*published,root,initial,error)) {
        error = "Coffre V2 publié mais admission finale refusée : " + error;
        return false;
    }
    admit(std::move(finalPath),std::move(published),std::move(root),initial);
    return true;
}

bool VaultV2Session::unlock(const std::string& path, std::string_view master, std::string& error) {
    error.clear();
    if (busy_) return storage::fileCheckFailure(error,"Opération V2 déjà en cours.");
    lock(); Operation op(*this);
    if (admissionGeneration_ == std::numeric_limits<std::uint64_t>::max())
        return storage::fileCheckFailure(error,"Compteur des admissions V2 épuisé.");
    std::filesystem::path absolute;
    if (master.empty() || !storage::vaultAbsolutePath(path,absolute,error)) {
        if (error.empty()) error = "Mot de passe maître obligatoire.";
        return false;
    }
    auto finalPath = absolute.string();
    const bool managed = isManagedBackupZone(QString::fromStdString(finalPath));
    auto pin = std::make_unique<VaultFilePin>();
    if (!pin->open(finalPath,managed ? storage::VaultFileMode::Readable : storage::VaultFileMode::Writable,error)) return false;
    Database db;
    CredentialFailure failure = CredentialFailure::None;
    if (!openDatabase(finalPath,db,error,true,pin.get(),&failure,VaultSchemaVersion::V2)
        || !beginRead(db,error,failure)) return false;
    storage::V2StoredContent untrusted;
    if (!storage::readV2StoredContent(db.handle,untrusted,error)) return false;
    core::SecureBuffer root(0);
    if (!envelopeError(v2::unlockEnvelope(passwordBytes(master),untrusted.metadata,root),error)) return false;
    V2VerifiedContent verified;
    if (!storage::verifyV2Content(db.handle,root,storage::V2VerificationScope::Admission,nullptr,verified,error)
        || !finishRead(finalPath,db,*pin,error,failure)) return false;
    admit(std::move(finalPath),std::move(pin),std::move(root),verified);
    return true;
}

bool VaultV2Session::read(const models::EntryId* id, models::Credential* output,
    const CredentialService::SummaryVisitor* visitor, std::string& error, CredentialFailure* failure,
    bool* memoryProtectionFailed) {
    if (memoryProtectionFailed) *memoryProtectionFailed = false;
    if (failure) *failure = CredentialFailure::None;
    if (output) output->clear();
    error.clear();
    if (busy_ || !unlocked()) return storage::fileCheckFailure(error,"Session V2 indisponible.");
    Operation op(*this,failure);
    MutationSafety safety(root_,failure); // same S03 revocation, no write pending
    Database db;
    if (!pin_->unchanged(error)) { markUnsafe(&safety.failure); return false; }
    if (!openDatabase(path_,db,error,true,pin_.get(),&safety.failure,VaultSchemaVersion::V2)) {
        if (!pin_->companions(db.companions,error)) markUnsafe(&safety.failure);
        return false;
    }
    if (!beginRead(db,error,safety.failure)) return false;
    const auto classifyRead = [&](const V2SqlResult& result) {
        classify(result,root_,safety.failure);
        if (memoryProtectionFailed && safety.failure == CredentialFailure::None
            && (result.cryptoError == core::CryptoError::MemoryProtectionFailed
                || result.cryptoError == core::CryptoError::MemoryAccessProtectionFailed))
            *memoryProtectionFailed = true;
    };
    V2VerifiedContent verified;
    auto result = storage::verifyV2Content(db.handle,root_,storage::V2VerificationScope::Proofs,&reference_,verified,error);
    if (!result) { classifyRead(result); return false; }
    models::Credential candidate;
    const auto visit = [&](const models::Credential& c) {
        const models::CredentialSummaryView view{c.id,c.version,c.title,c.url,c.username};
        struct CallbackScope {
            bool& active;
            explicit CallbackScope(bool& value) noexcept : active(value) { active = true; }
            ~CallbackScope() { active = false; }
        } scope(verifiedReadCallback_);
        return (*visitor)(view) && unlocked();
    };
    // Callback may stage summaries or explicitly request a lock. It must
    // never publish them before this operation's successful return.
    try {
        if (id) {
            result = storage::readV2Entry(db.handle,root_,verified,*id,candidate,error);
            if (result && visitor && !visit(candidate)) {
                error = "Entrée V2 non admise par la sélection."; return false;
            }
        } else {
            result = storage::visitV2Entries(db.handle,root_,verified,visit,error);
        }
    } catch (const core::MemoryProtectionError&) {
        if (memoryProtectionFailed) *memoryProtectionFailed = true;
        error = "Protection de la mémoire sensible indisponible."; return false;
    } catch (const std::bad_alloc&) {
        error = "Mémoire insuffisante pour la lecture V2."; return false;
    } catch (...) {
        error = "Lecture V2 interrompue."; return false;
    }
    if (!unlocked()) {
        // A callback may explicitly lock, which is not an S03 fault. A
        // protection failure of the DEK itself must nevertheless be typed.
        if (pin_ && !result) classifyRead(result);
        error = "Session V2 révoquée pendant la lecture."; return false;
    }
    if (!result) { classifyRead(result); return false; }
    if (!finishRead(path_,db,*pin_,error,safety.failure)) return false;
    if (output) *output = std::move(candidate);
    return true;
}

bool VaultV2Session::get(const models::EntryId& id, models::Credential& output,
    std::string& error, CredentialFailure* failure, bool* memoryProtectionFailed) {
    // The caller may use output.id as its input; retain it before clearing.
    const auto target = id;
    return read(&target,&output,nullptr,error,failure,memoryProtectionFailed);
}
bool VaultV2Session::getIf(const models::EntryId& id, const CredentialService::SummaryVisitor& predicate,
    models::Credential& output, std::string& error, CredentialFailure* failure, bool* memoryProtectionFailed) {
    const auto target = id;
    return read(&target,&output,&predicate,error,failure,memoryProtectionFailed);
}
bool VaultV2Session::visitSummaries(const CredentialService::SummaryVisitor& visitor,
    std::string& error, CredentialFailure* failure, bool* memoryProtectionFailed) {
    return read(nullptr,nullptr,&visitor,error,failure,memoryProtectionFailed);
}

bool VaultV2Session::mutate(storage::V2MutationKind kind, const models::EntryId& id,
    const models::Credential* input, std::string& error, CredentialFailure* failure) {
    if (failure) *failure = CredentialFailure::None;
    error.clear();
    if (busy_ || !unlocked()) return storage::fileCheckFailure(error,"Session V2 indisponible.");
    if (commitGeneration_ == std::numeric_limits<std::uint64_t>::max())
        return storage::fileCheckFailure(error,"Compteur de commits V2 épuisé.");
    if (!checkIndependentVaultDestination(path_,error)) return false;
    Operation op(*this,failure);
    MutationSafety safety(root_,failure);
    Database db;
    if (!pin_->unchanged(error)) { markUnsafe(&safety.failure); return false; }
    if (!openDatabase(path_,db,error,false,pin_.get(),&safety.failure,VaultSchemaVersion::V2)) {
        if (!pin_->companions(db.companions,error)) markUnsafe(&safety.failure);
        return false;
    }
    safety.transactionPending = true;
    if (!beginTransaction(db.handle,"Mutation V2",error,safety.failure)) return false;
    if (!checkPhysical(path_,db,*pin_,db.companions,error)) {
        markUnsafe(&safety.failure); rollback(db.handle,"Mutation V2",error,safety.failure); return false;
    }
    V2VerifiedContent next;
    const auto result = storage::mutateV2Content(db.handle,root_,reference_,kind,id,input,next,error);
    if (!result) {
        classify(result,root_,safety.failure);
        rollback(db.handle,"Mutation V2",error,safety.failure); return false;
    }
    if (!checkPhysical(path_,db,*pin_,db.companions,error)) {
        markUnsafe(&safety.failure); rollback(db.handle,"Mutation V2",error,safety.failure); return false;
    }
    if (!commit(db.handle,"Mutation V2",error,safety.failure)) return false;
    safety.failure = CredentialFailure::WriteUncertain;
    if (!checkPhysical(path_,db,*pin_,db.companions,error)
        || sqlite3_next_stmt(db.handle,nullptr) != nullptr || db.close() != SQLITE_OK
        || !pin_->companions(db.companions,error) || !db.access.matchesAccess(path_,error)) {
        if (error.empty()) error = "Fermeture après COMMIT V2 non confirmée.";
        return false;
    }
    // No allocating callback here. R5b integration will connect the existing
    // typed notification only AFTER the authoritative reference is updated.
    reference_ = next.reference(); publicKey_ = next.publicKey;
    ++commitGeneration_;
    safety.transactionPending = false; safety.failure = CredentialFailure::None;
    return true;
}

bool VaultV2Session::add(models::Credential& credential, std::string& error, CredentialFailure* failure) {
    if (failure) *failure = CredentialFailure::None;
    if (busy_ || !unlocked()) return storage::fileCheckFailure(error,"Session V2 indisponible.");
    models::EntryId id{};
    randombytes_buf(id.data(),id.size());
    if (!mutate(storage::V2MutationKind::Add,id,&credential,error,failure)) return false;
    credential.id = id; credential.version = v2::FormatVersion;
    return true;
}
bool VaultV2Session::update(const models::Credential& credential, std::string& error, CredentialFailure* failure) {
    if (credential.version != v2::FormatVersion) {
        if (failure) *failure = CredentialFailure::None;
        return storage::fileCheckFailure(error,"Version d'entrée V2 requise.");
    }
    return mutate(storage::V2MutationKind::Update,credential.id,&credential,error,failure);
}
bool VaultV2Session::remove(const models::EntryId& id, std::string& error, CredentialFailure* failure) {
    return mutate(storage::V2MutationKind::Remove,id,nullptr,error,failure);
}
} // namespace passwall::services
