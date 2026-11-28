#pragma once

#include "core/vault_v2.hpp"
#include <string>
#include <functional>

struct sqlite3;

namespace passwall::storage {

// Internal SQL boundary for V2. The caller must own the R3 file pin,
// operation guard, protected connection, session authorization and transaction.
// These functions never commit, publish, notify, open a path or acquire a key
// from a file. On failure of a write the caller MUST abort the transaction and
// use the existing S03 transaction/rollback classification. A successful write
// is only a candidate, not a confirmed COMMIT. Not a public business API.
struct V2SqlResult {
    enum class Failure { None, Boundary, InvalidVault, Sqlite, Crypto, NotFound };
    Failure failure = Failure::None;
    int sqliteCode = 0;
    core::CryptoError cryptoError = core::CryptoError::None;
    [[nodiscard]] explicit operator bool() const noexcept { return failure == Failure::None; }
};

struct V2StoredContent {
    core::v2::Metadata metadata;
    core::v2::Proofs proofs;
};
struct V2StateReference {
    core::v2::VaultId vaultId{};
    core::v2::StateId stateId{};
    core::v2::Mac mac{};
    bool operator==(const V2StateReference&) const = default;
};
struct V2VerifiedContent {
    V2StoredContent stored;
    core::v2::PublicKey publicKey{};
    [[nodiscard]] V2StateReference reference() const noexcept {
        return {stored.metadata.vaultId, stored.metadata.stateId, stored.proofs.mac};
    }
};

enum class V2VerificationScope { Proofs, Admission };

// Signature only: no DEK, no MAC verification, no secret allocation. The key
// and family MUST come from the parent, never from the file. Caller owns the
// explicit read transaction and physical identity checks. Output is public.
[[nodiscard]] V2SqlResult verifyV2PublicContent(sqlite3*, const core::v2::VaultId&,
    const core::v2::PublicKey&, V2StateReference&, std::string&,
    bool (*cancelled)(void*) noexcept = nullptr, void* context = nullptr);


// Untrusted metadata, solely for envelope admission on the SAME connection
// and explicit transaction as verifyV2Content. Neither result alone grants a
// session. An explicit DEFERRED read is established by the first schema read.
[[nodiscard]] V2SqlResult readV2StoredContent(sqlite3*, V2StoredContent&, std::string&);

// Global MAC and signature, and optional continuity. Admission additionally
// checks SQLite integrity and decrypts/validates every entry sequentially.
// All outputs are reset on failure; no partial entry results are returned.
[[nodiscard]] V2SqlResult verifyV2Content(sqlite3*, const core::SecureBuffer&,
    V2VerificationScope, const V2StateReference* expected, V2VerifiedContent&, std::string&,
    bool (*cancelled)(void*) noexcept = nullptr, void* context = nullptr);

// Internal consumption of an already authenticated view, within the SAME
// established read transaction. No visitor may publish outside the caller's
// staging boundary. A false visitor aborts the operation.
using V2EntryVisitor = std::function<bool(const models::Credential&)>;
[[nodiscard]] V2SqlResult visitV2Entries(sqlite3*, const core::SecureBuffer&,
    const V2VerifiedContent&, const V2EntryVisitor&, std::string&);
[[nodiscard]] V2SqlResult readV2Entry(sqlite3*, const core::SecureBuffer&,
    const V2VerifiedContent&, const models::EntryId&, models::Credential&, std::string&);

// Only the freshly exclusively created empty file, on a V2 Creation
// connection in a confirmed BEGIN IMMEDIATE. No IF NOT EXISTS, no repair.
// Metadata and root must be the candidate from createEnvelope. Caller owns
// COMMIT and full verification before/after physical publication.
[[nodiscard]] V2SqlResult initializeV2Content(sqlite3*, const core::v2::Metadata&,
    const core::SecureBuffer&, V2VerifiedContent&, std::string&);

// Ordinary mutation: authenticates the old state and mandatory continuity
// before any SQL write, verifies the prior target if present, writes the entry
// and the three proof columns in the same transaction. No arbitrary resign API.
// For Add/Update, input is required and must have the requested ID for Update;
// the caller supplies the fresh random ID for Add. Remove requires null input.
// The result is not a commit notification or session reference yet.
enum class V2MutationKind { Add, Update, Remove };
[[nodiscard]] V2SqlResult mutateV2Content(sqlite3*, const core::SecureBuffer&,
    const V2StateReference&, V2MutationKind, const models::EntryId&,
    const models::Credential*, V2VerifiedContent&, std::string&);

} // namespace passwall::storage
