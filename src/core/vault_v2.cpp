#include "core/vault_v2.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <memory>
#include <string_view>
#include <utility>

namespace passwall::core::v2 {
namespace {
using Byte = unsigned char;
constexpr std::string_view WrapDomain = "PassWall-DEK-wrap-v2";
constexpr std::string_view EntryDomain{"PW-ENTRY-ENC-v2\0", 16};
constexpr std::string_view ContentDomain = "PW-V2-CONTENT";
constexpr std::string_view SignDomain = "PW-V2-SIGN";
constexpr char KdfContext[8] = {'P','W','V','2','K','E','Y','S'};
static_assert(WrapDomain.size() == 20 && EntryDomain.size() == 16 &&
              ContentDomain.size() == 13 && SignDomain.size() == 10);
static_assert(crypto_kdf_CONTEXTBYTES == sizeof KdfContext && crypto_kdf_KEYBYTES == KeySize);
static_assert(crypto_sign_ed25519_PUBLICKEYBYTES == 32 && crypto_sign_ed25519_BYTES == 64 &&
              crypto_sign_ed25519_SEEDBYTES == KeySize);
static_assert(MaxPlaintext == 14560);
using HashState = crypto_generichash_state;
constexpr std::size_t HashAlignment = 64;
static_assert(sizeof(HashState) % HashAlignment == 0 && alignof(HashState) <= HashAlignment);

std::span<const Byte> bytes(std::string_view value) noexcept {
    return {reinterpret_cast<const Byte*>(value.data()), value.size()};
}
void put(Byte*& dest, std::span<const Byte> src) noexcept {
    if (!src.empty()) std::memcpy(dest, src.data(), src.size());
    dest += src.size();
}
template<class UInt> void le(Byte*& dest, UInt value) noexcept {
    static_assert(std::is_unsigned_v<UInt>);
    for (std::size_t i=0; i<sizeof(UInt); ++i) {
        *dest++ = static_cast<Byte>(value & 0xffu);
        value >>= 8;
    }
}
std::uint32_t read32(const Byte* src) noexcept {
    std::uint32_t result = 0;
    for (unsigned i=0; i<4; ++i) result |= std::uint32_t(src[i]) << (8*i);
    return result;
}
bool keyReady(const SecureBuffer& key) noexcept { return key.size() == KeySize && key.sealed(); }
CryptoError allocateSealed(std::size_t size, SecureBuffer& out) noexcept {
    try {
        SecureBuffer candidate(size);
        if (!candidate.seal()) return CryptoError::MemoryAccessProtectionFailed;
        out = std::move(candidate);
        return CryptoError::None;
    } catch (const MemoryProtectionError&) { return CryptoError::MemoryProtectionFailed; }
    catch (const std::bad_alloc&) { return CryptoError::AllocationFailed; }
}
CryptoError generateRoot(SecureBuffer& out) noexcept {
    SecureBuffer candidate(0);
    auto result = allocateSealed(KeySize, candidate);
    if (result != CryptoError::None) return result;
    auto access = candidate.writeAccess();
    if (!access) return CryptoError::MemoryAccessProtectionFailed;
    const bool generated = CryptoEngine::generateKey(std::span<Byte, KeySize>(access.bytes().data(), KeySize));
    if (!access.finish()) return CryptoError::MemoryAccessProtectionFailed;
    if (!generated) return CryptoError::InitializationFailed;
    out = std::move(candidate);
    return CryptoError::None;
}
CryptoError keypair(const SecureBuffer& root, PublicKey& pub, SecureBuffer& secret) noexcept {
    pub = {}; secret = SecureBuffer(0);
    SecureBuffer seed(0), candidate(0);
    auto result = deriveSubkey(root, Subkey::SigningSeed, seed);
    if (result != CryptoError::None) return result;
    result = allocateSealed(crypto_sign_ed25519_SECRETKEYBYTES, candidate);
    if (result != CryptoError::None) return result;
    PublicKey candidatePublic{};
    auto seedAccess = seed.readAccess();
    if (!seedAccess) return CryptoError::MemoryAccessProtectionFailed;
    auto secretAccess = candidate.writeAccess();
    if (!secretAccess) {
        (void)seedAccess.finish();
        return CryptoError::MemoryAccessProtectionFailed;
    }
    const int rc = crypto_sign_ed25519_seed_keypair(candidatePublic.data(), secretAccess.bytes().data(), seedAccess.bytes().data());
    const bool secretClosed = secretAccess.finish();
    const bool seedClosed = seedAccess.finish();
    seed = SecureBuffer(0);
    if (!secretClosed || !seedClosed) return CryptoError::MemoryAccessProtectionFailed;
    if (rc != 0) return CryptoError::KeyDerivationFailed;
    pub = candidatePublic;
    secret = std::move(candidate);
    return CryptoError::None;
}
// Do not use this pointer unless the loan is live and the alignment checked.
HashState* hashPointer(std::span<Byte> storage) noexcept {
    if (storage.size() != sizeof(HashState) ||
        reinterpret_cast<std::uintptr_t>(storage.data()) % HashAlignment != 0) return nullptr;
    return reinterpret_cast<HashState*>(storage.data());
}
bool validFields(const std::array<std::string_view,5>& fields) noexcept {
    using namespace models::credential_limits;
    for (std::size_t i=0; i<fields.size(); ++i)
        if (fields[i].size() > 4 * FieldCharacters[i] || !validUtf8(fields[i], FieldCharacters[i])) return false;
    return containsNonWhitespace(fields[0]) && containsNonWhitespace(fields[2]) && !fields[3].empty();
}
} // namespace

bool validMetadata(const Metadata& m) noexcept {
    return m.formatVersion == FormatVersion && m.operations >= 3 && m.operations <= 4 &&
           m.memoryBytes >= CreationMemory && m.memoryBytes <= 536870912 &&
           m.memoryBytes <= std::numeric_limits<std::size_t>::max();
}
std::optional<std::size_t> paddedSize(std::size_t logical) noexcept {
    if (logical < MinPlaintext || logical > MaxPlaintext) return std::nullopt;
    for (auto bucket : PaddingBuckets) if (logical <= bucket) return bucket;
    return std::nullopt;
}
bool validCiphertextSize(std::size_t size) noexcept {
    return std::any_of(PaddingBuckets.begin(), PaddingBuckets.end(),
        [size](std::size_t bucket) { return size == bucket + AuthenticationTagSize; });
}
WrapAad wrapAad(const VaultId& id) noexcept {
    WrapAad out{}; auto p=out.data(); put(p,id); le(p,FormatVersion); put(p,bytes(WrapDomain)); return out;
}
EntryAad entryAad(const VaultId& vault, const models::EntryId& entry) noexcept {
    EntryAad out{}; auto p=out.data(); put(p,vault); put(p,entry); le(p,FormatVersion); put(p,bytes(EntryDomain)); return out;
}
std::optional<ContentHeader> encodeHeader(const Metadata& m) noexcept {
    if (!validMetadata(m)) return std::nullopt;
    ContentHeader out{}; auto p=out.data();
    put(p,bytes(ContentDomain)); le(p,m.formatVersion); le(p,std::uint32_t{1});
    put(p,m.vaultId); put(p,m.stateId); put(p,m.salt); le(p,m.operations); le(p,m.memoryBytes);
    put(p,m.wrapNonce); put(p,m.wrappedDek); return out;
}
std::optional<EntryHeader> encodeEntryHeader(const EntryView& entry) noexcept {
    if (entry.version != FormatVersion || !validCiphertextSize(entry.ciphertext.size())) return std::nullopt;
    EntryHeader out{}; auto p=out.data(); *p++=1; put(p,entry.id); le(p,entry.version);
    put(p,entry.nonce); le(p,static_cast<std::uint32_t>(entry.ciphertext.size())); return out;
}
ContentEnd encodeEnd(std::uint64_t count) noexcept {
    ContentEnd out{}; auto p=out.data(); *p++=0; le(p,count); return out;
}
CryptoError deriveSubkey(const SecureBuffer& root, Subkey id, SecureBuffer& out) noexcept {
    if (&root == &out) return CryptoError::InvalidInput;
    out = SecureBuffer(0);
    if (!keyReady(root) || (id != Subkey::EntryEncryption && id != Subkey::ContentMac && id != Subkey::SigningSeed))
        return CryptoError::InvalidInput;
    if (!CryptoEngine::initialize()) return CryptoError::InitializationFailed;
    SecureBuffer candidate(0);
    auto result = allocateSealed(KeySize,candidate);
    if (result != CryptoError::None) return result;
    auto raw = root.readAccess();
    if (!raw) return CryptoError::MemoryAccessProtectionFailed;
    auto derived = candidate.writeAccess();
    if (!derived) { (void)raw.finish(); return CryptoError::MemoryAccessProtectionFailed; }
    const int rc = crypto_kdf_derive_from_key(derived.bytes().data(), KeySize, static_cast<std::uint64_t>(id), KdfContext, raw.bytes().data());
    const bool a = derived.finish(), b = raw.finish();
    if (!a || !b) return CryptoError::MemoryAccessProtectionFailed;
    if (rc != 0) return CryptoError::KeyDerivationFailed;
    out = std::move(candidate); return CryptoError::None;
}
CryptoError deriveWrappingKey(std::span<const Byte> master, const Metadata& m, SecureBuffer& out) noexcept {
    out = SecureBuffer(0);
    if (!validMetadata(m) || master.empty()) return CryptoError::InvalidInput;
    SecureBuffer candidate(0);
    auto result = allocateSealed(KeySize,candidate);
    if (result != CryptoError::None) return result;
    auto access = candidate.writeAccess();
    if (!access) return CryptoError::MemoryAccessProtectionFailed;
    result = CryptoEngine::deriveKey(master,m.salt,m.operations,static_cast<std::size_t>(m.memoryBytes),
                                    std::span<Byte,KeySize>(access.bytes().data(),KeySize));
    if (!access.finish()) return CryptoError::MemoryAccessProtectionFailed;
    if (result == CryptoError::None) out = std::move(candidate);
    return result;
}
CryptoError createEnvelope(std::span<const Byte> master, Metadata& metadata, SecureBuffer& root) noexcept {
    root = SecureBuffer(0); metadata = {};
    if (master.empty()) return CryptoError::InvalidInput;
    if (!CryptoEngine::initialize()) return CryptoError::InitializationFailed;
    Metadata candidate{};
    randombytes_buf(candidate.vaultId.data(),candidate.vaultId.size());
    randombytes_buf(candidate.stateId.data(),candidate.stateId.size());
    randombytes_buf(candidate.salt.data(),candidate.salt.size());
    SecureBuffer kek(0), dek(0);
    auto result = deriveWrappingKey(master,candidate,kek);
    if (result != CryptoError::None) return result;
    result = generateRoot(dek);
    if (result != CryptoError::None) return result;
    EncryptedData encrypted;
    auto wrapping = kek.readAccess();
    if (!wrapping) return CryptoError::MemoryAccessProtectionFailed;
    auto raw = dek.readAccess();
    if (!raw) { (void)wrapping.finish(); return CryptoError::MemoryAccessProtectionFailed; }
    result = CryptoEngine::encrypt(raw.bytes(),wrapAad(candidate.vaultId),wrapping.bytes(),encrypted);
    const bool a=raw.finish(), b=wrapping.finish();
    kek = SecureBuffer(0);
    if (!a || !b) return CryptoError::MemoryAccessProtectionFailed;
    if (result != CryptoError::None) return result;
    if (encrypted.ciphertext.size() != candidate.wrappedDek.size()) return CryptoError::EncryptionFailed;
    candidate.wrapNonce=encrypted.nonce;
    std::copy(encrypted.ciphertext.begin(),encrypted.ciphertext.end(),candidate.wrappedDek.begin());
    metadata=candidate; root=std::move(dek); return CryptoError::None;
}
CryptoError unlockEnvelope(std::span<const Byte> master, const Metadata& m, SecureBuffer& root) noexcept {
    root = SecureBuffer(0);
    if (!validMetadata(m) || master.empty()) return CryptoError::InvalidInput;
    SecureBuffer kek(0), candidate(0);
    auto result = deriveWrappingKey(master,m,kek);
    if (result != CryptoError::None) return result;
    EncryptedData encrypted;
    encrypted.nonce=m.wrapNonce;
    try { encrypted.ciphertext.assign(m.wrappedDek.begin(),m.wrappedDek.end()); }
    catch (const std::bad_alloc&) { return CryptoError::AllocationFailed; }
    auto wrapping=kek.readAccess();
    if (!wrapping) return CryptoError::MemoryAccessProtectionFailed;
    result=CryptoEngine::decrypt(encrypted,wrapAad(m.vaultId),wrapping.bytes(),candidate);
    const bool closed=wrapping.finish();
    kek=SecureBuffer(0);
    if (!closed) return CryptoError::MemoryAccessProtectionFailed;
    if (result != CryptoError::None) return result;
    if (candidate.size()!=KeySize) return CryptoError::DecryptionFailed;
    if (!candidate.seal()) return CryptoError::MemoryAccessProtectionFailed;
    root=std::move(candidate); return CryptoError::None;
}
CryptoError derivePublicKey(const SecureBuffer& root, PublicKey& out) noexcept {
    SecureBuffer secret(0);
    return keypair(root,out,secret);
}
CryptoError serialize(const models::Credential& credential, SecureBuffer& out) noexcept {
    out=SecureBuffer(0);
    const auto fields=credential.views();
    if (!validFields(fields)) return CryptoError::InvalidInput;
    std::size_t logical=24;
    for (auto field:fields) logical+=field.size(); // bounded by validFields
    const auto bucket=paddedSize(logical);
    if (!bucket) return CryptoError::InvalidInput;
    try {
        SecureBuffer candidate(*bucket); // zeroed, including all padding
        auto p=candidate.data(); put(p,bytes("PWC2"));
        for (auto field:fields) le(p,static_cast<std::uint32_t>(field.size()));
        for (auto field:fields) put(p,bytes(field));
        out=std::move(candidate); return CryptoError::None;
    } catch (const MemoryProtectionError&) { return CryptoError::MemoryProtectionFailed; }
    catch (const std::bad_alloc&) { return CryptoError::AllocationFailed; }
}
CryptoError deserialize(SecureBuffer&& input, const models::EntryId& id, models::Credential& out) noexcept {
    // Take ownership before clearing the output or inspecting data.
    SecureBuffer buffer(std::move(input));
    const auto entryId = id;
    out.clear();
    if (buffer.sealed() || buffer.size()<24 || buffer.size()>PaddingBuckets.back() ||
        !validCiphertextSize(buffer.size()+AuthenticationTagSize) || !buffer.data() ||
        std::memcmp(buffer.data(),"PWC2",4)!=0) return CryptoError::InvalidInput;
    std::array<std::uint32_t,5> lengths{};
    std::array<std::string_view,5> fields{};
    std::size_t offset=24;
    for (std::size_t i=0;i<lengths.size();++i) {
        lengths[i]=read32(buffer.data()+4+4*i);
        if (lengths[i]>4*models::credential_limits::FieldCharacters[i] || lengths[i]>buffer.size()-offset)
            return CryptoError::InvalidInput;
        fields[i]={reinterpret_cast<const char*>(buffer.data()+offset),lengths[i]};
        offset+=lengths[i];
    }
    const auto bucket=paddedSize(offset);
    if (!bucket || *bucket!=buffer.size() || !validFields(fields) ||
        !std::all_of(buffer.data()+offset,buffer.data()+buffer.size(),[](Byte b){return b==0;}))
        return CryptoError::InvalidInput;
    try {
        models::Credential candidate;
        candidate.adoptPaddedPlaintext(std::move(buffer),24,lengths,offset);
        candidate.id=entryId; candidate.version=FormatVersion;
        out=std::move(candidate); return CryptoError::None;
    } catch (const std::bad_alloc&) { return CryptoError::AllocationFailed; }
    catch (...) { return CryptoError::InvalidInput; }
}
CryptoError deriveEntryKey(const SecureBuffer& root, EntryKey& out) noexcept {
    return deriveSubkey(root,Subkey::EntryEncryption,out.buffer_);
}
CryptoError encryptEntry(const EntryKey& encryptionKey, const VaultId& vault, const models::EntryId& id,
                         const models::Credential& credential, EncryptedData& out) noexcept {
    out={};
    const auto& key=encryptionKey.buffer_;
    if (!keyReady(key)) return CryptoError::InvalidInput;
    SecureBuffer plain(0);
    auto result=serialize(credential,plain);
    if (result!=CryptoError::None) return result;
    EncryptedData candidate;
    auto access=key.readAccess();
    if (!access) return CryptoError::MemoryAccessProtectionFailed;
    auto plaintext=plain.readAccess();
    if (!plaintext) { (void)access.finish(); return CryptoError::MemoryAccessProtectionFailed; }
    result=CryptoEngine::encrypt(plaintext.bytes(),entryAad(vault,id),access.bytes(),candidate);
    const bool a=plaintext.finish(), b=access.finish();
    if (!a || !b) return CryptoError::MemoryAccessProtectionFailed;
    if (result==CryptoError::None) out=std::move(candidate);
    return result;
}
CryptoError decryptEntry(const EntryKey& encryptionKey, const VaultId& vault, const models::EntryId& id,
                         std::uint32_t version, const EncryptedData& encrypted, models::Credential& out) noexcept {
    const auto entryId = id;
    out.clear();
    const auto& key=encryptionKey.buffer_;
    if (!keyReady(key) || version!=FormatVersion || !validCiphertextSize(encrypted.ciphertext.size()))
        return CryptoError::InvalidInput;
    SecureBuffer plain(0);
    auto access=key.readAccess();
    if (!access) return CryptoError::MemoryAccessProtectionFailed;
    const auto result=CryptoEngine::decrypt(encrypted,entryAad(vault,entryId),access.bytes(),plain);
    if (!access.finish()) return CryptoError::MemoryAccessProtectionFailed;
    if (result!=CryptoError::None) return result;
    return deserialize(std::move(plain),entryId,out);
}

CryptoError ContentProof::close(CryptoError result) noexcept {
    macState_=SecureBuffer(0); signingKey_=SecureBuffer(0);
    sodium_memzero(&signatureState_,sizeof signatureState_);
    publicKey_={}; previous_={}; count_=0; mode_=Mode::Done;
    return result;
}
CryptoError ContentProof::beginCreate(const Metadata& m,const SecureBuffer& root) noexcept {
    return begin(m,Mode::Create,&root,nullptr);
}
CryptoError ContentProof::beginVerify(const Metadata& m,const SecureBuffer& root) noexcept {
    return begin(m,Mode::Verify,&root,nullptr);
}
CryptoError ContentProof::beginPublicVerify(const Metadata& m,const PublicKey& trusted) noexcept {
    return begin(m,Mode::PublicVerify,nullptr,&trusted);
}
CryptoError ContentProof::begin(const Metadata& m,Mode mode,const SecureBuffer* root,const PublicKey* trusted) noexcept {
    if (mode_!=Mode::Fresh) return close(CryptoError::InvalidInput);
    const auto header=encodeHeader(m);
    if (!header) return close(CryptoError::InvalidInput);
    if (!CryptoEngine::initialize()) return close(CryptoError::InitializationFailed);
    mode_=mode;
    if (mode==Mode::PublicVerify) publicKey_=*trusted;
    else {
        SecureBuffer macKey(0);
        auto result=deriveSubkey(*root,Subkey::ContentMac,macKey);
        if (result!=CryptoError::None) return close(result);
        result=allocateSealed(sizeof(HashState),macState_);
        if (result!=CryptoError::None) return close(result);
        // Both loans must end before close() can release their buffers.
        {
            auto key=macKey.readAccess();
            auto state=macState_.writeAccess();
            auto ptr=state ? hashPointer(state.bytes()) : nullptr;
            int rc=-1;
            if (key && ptr) {
                std::construct_at(ptr);
                rc=crypto_generichash_init(ptr,key.bytes().data(),KeySize,Mac{}.size());
            }
            const bool aligned=ptr!=nullptr;
            const bool a=state.finish(), b=key.finish();
            if (!a || !b || !aligned) return close(CryptoError::MemoryAccessProtectionFailed);
            if (rc!=0) return close(CryptoError::KeyDerivationFailed);
        }
        macKey=SecureBuffer(0);
        result=keypair(*root,publicKey_,signingKey_);
        if (result!=CryptoError::None) return close(result);
        if (mode==Mode::Verify) signingKey_=SecureBuffer(0);
    }
    if (crypto_sign_ed25519ph_init(&signatureState_)!=0 ||
        crypto_sign_ed25519ph_update(&signatureState_,bytes(SignDomain).data(),SignDomain.size())!=0)
        return close(CryptoError::InitializationFailed);
    return feed(*header);
}
CryptoError ContentProof::feed(std::span<const Byte> first,std::span<const Byte> second) noexcept {
    if (mode_!=Mode::PublicVerify) {
        auto state=macState_.writeAccess();
        auto ptr=state ? hashPointer(state.bytes()) : nullptr;
        int rc=-1;
        if (ptr) {
            rc=crypto_generichash_update(ptr,first.data(),first.size());
            if (rc==0 && !second.empty()) rc=crypto_generichash_update(ptr,second.data(),second.size());
        }
        const bool aligned=ptr!=nullptr;
        const bool closed=state.finish();
        if (!closed || !aligned) return close(CryptoError::MemoryAccessProtectionFailed);
        if (rc!=0) return close(CryptoError::AuthenticationFailed);
    }
    if (crypto_sign_ed25519ph_update(&signatureState_,first.data(),first.size())!=0 ||
        (!second.empty() && crypto_sign_ed25519ph_update(&signatureState_,second.data(),second.size())!=0))
        return close(CryptoError::AuthenticationFailed);
    return CryptoError::None;
}
CryptoError ContentProof::append(const EntryView& entry) noexcept {
    if (mode_==Mode::Fresh || mode_==Mode::Done || count_==std::numeric_limits<std::uint64_t>::max() ||
        (count_!=0 && !(previous_<entry.id))) return close(CryptoError::InvalidInput);
    const auto header=encodeEntryHeader(entry);
    if (!header) return close(CryptoError::InvalidInput);
    const auto result=feed(*header,entry.ciphertext);
    if (result==CryptoError::None) { previous_=entry.id; ++count_; }
    return result;
}
CryptoError ContentProof::finishContent(Mac& mac) noexcept {
    auto result=feed(encodeEnd(count_));
    if (result!=CryptoError::None || mode_==Mode::PublicVerify) return result;
    auto state=macState_.writeAccess();
    auto ptr=state ? hashPointer(state.bytes()) : nullptr;
    const int rc=ptr ? crypto_generichash_final(ptr,mac.data(),mac.size()) : -1;
    const bool aligned=ptr!=nullptr;
    const bool closed=state.finish();
    macState_=SecureBuffer(0);
    if (!closed || !aligned) return close(CryptoError::MemoryAccessProtectionFailed);
    if (rc!=0) return close(CryptoError::AuthenticationFailed);
    return CryptoError::None;
}
CryptoError ContentProof::finishCreate(Proofs& out) noexcept {
    out={};
    if (mode_!=Mode::Create) return close(CryptoError::InvalidInput);
    Proofs candidate;
    const auto result=finishContent(candidate.mac);
    if (result!=CryptoError::None) return result;
    if (crypto_sign_ed25519ph_update(&signatureState_,candidate.mac.data(),candidate.mac.size())!=0)
        return close(CryptoError::AuthenticationFailed);
    auto secret=signingKey_.readAccess();
    if (!secret) return close(CryptoError::MemoryAccessProtectionFailed);
    unsigned long long length=0;
    const int rc=crypto_sign_ed25519ph_final_create(&signatureState_,candidate.signature.data(),&length,secret.bytes().data());
    const bool closed=secret.finish();
    if (!closed) return close(CryptoError::MemoryAccessProtectionFailed);
    if (rc!=0 || length!=candidate.signature.size()) return close(CryptoError::AuthenticationFailed);
    (void)close(CryptoError::None); out=candidate; return CryptoError::None;
}
CryptoError ContentProof::verifySignature(const Proofs& proofs) noexcept {
    if (crypto_sign_ed25519ph_update(&signatureState_,proofs.mac.data(),proofs.mac.size())!=0 ||
        crypto_sign_ed25519ph_final_verify(&signatureState_,proofs.signature.data(),publicKey_.data())!=0)
        return close(CryptoError::AuthenticationFailed);
    return CryptoError::None;
}
CryptoError ContentProof::finishVerify(const Proofs& proofs,PublicKey& out) noexcept {
    out={};
    if (mode_!=Mode::Verify) return close(CryptoError::InvalidInput);
    Mac calculated{};
    auto result=finishContent(calculated);
    if (result!=CryptoError::None) return result;
    if (sodium_memcmp(calculated.data(),proofs.mac.data(),calculated.size())!=0)
        return close(CryptoError::AuthenticationFailed);
    result=verifySignature(proofs);
    if (result!=CryptoError::None) return result;
    out=publicKey_; return close(CryptoError::None);
}
CryptoError ContentProof::finishPublicVerify(const Proofs& proofs) noexcept {
    if (mode_!=Mode::PublicVerify) return close(CryptoError::InvalidInput);
    Mac unused{};
    auto result=finishContent(unused);
    if (result!=CryptoError::None) return result;
    result=verifySignature(proofs);
    return result==CryptoError::None ? close(result) : result;
}
} // namespace passwall::core::v2
