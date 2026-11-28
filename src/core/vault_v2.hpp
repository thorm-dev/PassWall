#pragma once

#include "core/crypto_engine.hpp"
#include "models/credential.hpp"
#include <sodium.h>
#include <optional>

namespace passwall::core::v2 {

inline constexpr std::uint32_t FormatVersion = 2;
inline constexpr std::uint64_t CreationOperations = 3;
inline constexpr std::uint64_t CreationMemory = 268435456;
inline constexpr std::array<std::size_t, 7> PaddingBuckets{256,512,1024,2048,4096,8192,16384};
inline constexpr std::size_t MaxPlaintext = models::credential_limits::MaxPlaintext;
inline constexpr std::size_t MinPlaintext = 27;
using VaultId = std::array<unsigned char, 16>;
using StateId = std::array<unsigned char, 32>;
using Mac = std::array<unsigned char, 32>;
using PublicKey = std::array<unsigned char, 32>;
using Signature = std::array<unsigned char, 64>;
using WrapAad = std::array<unsigned char, 40>;
using EntryAad = std::array<unsigned char, 52>;
using ContentHeader = std::array<unsigned char, 173>;
using EntryHeader = std::array<unsigned char, 49>;
using ContentEnd = std::array<unsigned char, 9>;

// Typed logical values only. SQLite types, cardinality, physical identity and
// transaction/session boundaries must be checked by the caller in R5b-2.
struct Metadata {
    VaultId vaultId{};
    StateId stateId{};
    std::uint32_t formatVersion = FormatVersion;
    Salt salt{};
    std::uint64_t operations = CreationOperations;
    std::uint64_t memoryBytes = CreationMemory;
    Nonce wrapNonce{};
    std::array<unsigned char, 48> wrappedDek{};
};
struct EntryView {
    models::EntryId id{};
    std::uint32_t version = FormatVersion;
    Nonce nonce{};
    std::span<const unsigned char> ciphertext;
};
struct Proofs { Mac mac{}; Signature signature{}; };
enum class Subkey : std::uint64_t { EntryEncryption = 1, ContentMac = 2, SigningSeed = 3 };

[[nodiscard]] bool validMetadata(const Metadata&) noexcept;
[[nodiscard]] std::optional<std::size_t> paddedSize(std::size_t logical) noexcept;
[[nodiscard]] bool validCiphertextSize(std::size_t size) noexcept;
[[nodiscard]] WrapAad wrapAad(const VaultId&) noexcept;
[[nodiscard]] EntryAad entryAad(const VaultId&, const models::EntryId&) noexcept;
[[nodiscard]] std::optional<ContentHeader> encodeHeader(const Metadata&) noexcept;
[[nodiscard]] std::optional<EntryHeader> encodeEntryHeader(const EntryView&) noexcept;
[[nodiscard]] ContentEnd encodeEnd(std::uint64_t count) noexcept;

// Outputs are reset on error (an invalid root/output alias leaves the root intact).
// Root and derived keys are sealed SecureBuffers;
// the caller supplies the master's already-protected, scoped byte view.
[[nodiscard]] CryptoError deriveSubkey(const SecureBuffer& root, Subkey id, SecureBuffer& output) noexcept;
[[nodiscard]] CryptoError deriveWrappingKey(std::span<const unsigned char> master,
                                             const Metadata&, SecureBuffer& output) noexcept;
[[nodiscard]] CryptoError createEnvelope(std::span<const unsigned char> master,
                                         Metadata&, SecureBuffer& root) noexcept;
[[nodiscard]] CryptoError unlockEnvelope(std::span<const unsigned char> master,
                                         const Metadata&, SecureBuffer& root) noexcept;
[[nodiscard]] CryptoError derivePublicKey(const SecureBuffer& root, PublicKey&) noexcept;

// Scratch plaintext is protected but unsealed for direct adoption by the model.
// deserialize consumes the supplied authenticated plaintext even on failure.
[[nodiscard]] CryptoError serialize(const models::Credential&, SecureBuffer& plaintext) noexcept;
[[nodiscard]] CryptoError deserialize(SecureBuffer&& plaintext, const models::EntryId&,
                                      models::Credential& output) noexcept;
// Only the ID-1 KDF result can enter the entry AEAD API; the DEK cannot be
// passed accidentally as an encryption key. Derive once per operation.
class EntryKey final {
public:
    EntryKey() = default;
    EntryKey(const EntryKey&) = delete;
    EntryKey& operator=(const EntryKey&) = delete;
    EntryKey(EntryKey&&) noexcept = default;
    EntryKey& operator=(EntryKey&&) noexcept = default;
    [[nodiscard]] bool usable() const noexcept { return buffer_.sealed() && buffer_.size() == KeySize; }
private:
    SecureBuffer buffer_{0};
    friend CryptoError deriveEntryKey(const SecureBuffer&, EntryKey&) noexcept;
    friend CryptoError encryptEntry(const EntryKey&, const VaultId&, const models::EntryId&,
                                    const models::Credential&, EncryptedData&) noexcept;
    friend CryptoError decryptEntry(const EntryKey&, const VaultId&, const models::EntryId&,
                                    std::uint32_t, const EncryptedData&, models::Credential&) noexcept;
};
[[nodiscard]] CryptoError deriveEntryKey(const SecureBuffer& root, EntryKey&) noexcept;
[[nodiscard]] CryptoError encryptEntry(const EntryKey& encryptionKey, const VaultId&,
                                       const models::EntryId&, const models::Credential&,
                                       EncryptedData&) noexcept;
[[nodiscard]] CryptoError decryptEntry(const EntryKey& encryptionKey, const VaultId&,
                                       const models::EntryId&, std::uint32_t version,
                                       const EncryptedData&, models::Credential&) noexcept;

// One-shot proof stream. A creation/signing caller must already have
// authenticated the old state (or own an exclusive new-vault initialization).
// Feed all entries in strictly increasing binary ID
// order; a failing call poisons the stream. No cache or unbounded allocation.
// Public-only verification is deliberately a different completion API and
// never claims to authenticate the MAC. It is reserved for R5c integration.
class ContentProof final {
public:
    ContentProof() = default;
    ContentProof(const ContentProof&) = delete;
    ContentProof& operator=(const ContentProof&) = delete;
    [[nodiscard]] CryptoError beginCreate(const Metadata&, const SecureBuffer& root) noexcept;
    [[nodiscard]] CryptoError beginVerify(const Metadata&, const SecureBuffer& root) noexcept;
    [[nodiscard]] CryptoError beginPublicVerify(const Metadata&, const PublicKey& trustedKey) noexcept;
    [[nodiscard]] CryptoError append(const EntryView&) noexcept;
    [[nodiscard]] CryptoError finishCreate(Proofs&) noexcept;
    [[nodiscard]] CryptoError finishVerify(const Proofs&, PublicKey& verifiedKey) noexcept;
    [[nodiscard]] CryptoError finishPublicVerify(const Proofs&) noexcept;
private:
    enum class Mode { Fresh, Create, Verify, PublicVerify, Done };
    [[nodiscard]] CryptoError begin(const Metadata&, Mode, const SecureBuffer*, const PublicKey*) noexcept;
    [[nodiscard]] CryptoError feed(std::span<const unsigned char>, std::span<const unsigned char> = {}) noexcept;
    [[nodiscard]] CryptoError finishContent(Mac&) noexcept;
    [[nodiscard]] CryptoError verifySignature(const Proofs&) noexcept;
    [[nodiscard]] CryptoError close(CryptoError) noexcept;
    Mode mode_ = Mode::Fresh;
    SecureBuffer macState_{0};
    SecureBuffer signingKey_{0};
    crypto_sign_ed25519ph_state signatureState_{}; // prehash of public data only
    PublicKey publicKey_{};
    models::EntryId previous_{};
    std::uint64_t count_ = 0;
};

} // namespace passwall::core::v2
