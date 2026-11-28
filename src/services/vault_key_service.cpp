
#include "services/vault_key_service.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <span>
#include <vector>

namespace passwall::services {
namespace {

using core::CryptoEngine;
using core::CryptoError;
using core::EncryptedData;
using core::SecureBuffer;

constexpr std::array<unsigned char, 20> WrapPurpose = {
    'P', 'a', 's', 's', 'W', 'a', 'l', 'l', '-',
    'D', 'E', 'K', '-', 'w', 'r', 'a', 'p', '-', 'v', '1'
};

using AssociatedData = std::array<unsigned char, 40>;

// Keep derived material inaccessible between operations, including the
// potentially allocating construction of the encrypted envelope.
CryptoError allocateKey(SecureBuffer& key)
{
    try {
        key = SecureBuffer(core::KeySize);
    } catch (const core::MemoryProtectionError&) {
        return CryptoError::MemoryProtectionFailed;
    } catch (const std::bad_alloc&) {
        return CryptoError::AllocationFailed;
    }
    return key.seal() ? CryptoError::None : CryptoError::MemoryAccessProtectionFailed;
}

CryptoError deriveWrappingKey(std::span<const unsigned char> password,
                              const VaultKeyMetadata& metadata, SecureBuffer& key)
{
    const auto allocated = allocateKey(key);
    if (allocated != CryptoError::None) return allocated;
    auto access = key.writeAccess();
    if (!access) return CryptoError::MemoryAccessProtectionFailed;
    const auto result = CryptoEngine::deriveKey(password, metadata.salt,
        metadata.operationsLimit, metadata.memoryLimit,
        std::span<unsigned char, core::KeySize>(access.bytes().data(), core::KeySize));
    return access.finish() ? result : CryptoError::MemoryAccessProtectionFailed;
}

AssociatedData makeAssociatedData(const VaultKeyMetadata& metadata)
{
    AssociatedData data{};

    std::copy(metadata.vaultId.begin(), metadata.vaultId.end(), data.begin());

    const auto version = static_cast<std::uint32_t>(metadata.formatVersion);

    data[16] = static_cast<unsigned char>(version & 0xFF);
    data[17] = static_cast<unsigned char>((version >> 8) & 0xFF);
    data[18] = static_cast<unsigned char>((version >> 16) & 0xFF);
    data[19] = static_cast<unsigned char>((version >> 24) & 0xFF);

    std::copy(WrapPurpose.begin(), WrapPurpose.end(), data.begin() + 20);

    return data;
}

bool validMetadata(const VaultKeyMetadata& metadata)
{
    if (metadata.formatVersion != VaultFormatVersion) {
        return false;
    }

    // Bornes applicatives : ne jamais accepter des paramètres
    // arbitrairement élevés provenant d'un fichier SQLite modifié.
    if (metadata.operationsLimit < 3 ||
        metadata.operationsLimit > 4) {
        return false;
    }

    if (metadata.memoryLimit < 256ULL * 1024 * 1024 ||
        metadata.memoryLimit > 512ULL * 1024 * 1024) {
        return false;
    }

    return true;
}

} // namespace

CryptoError VaultKeyService::create(
    std::span<const unsigned char> masterPassword,
    VaultKeyMetadata& metadata,
    SecureBuffer& dataKey)
{
    dataKey = SecureBuffer(0);
    metadata = VaultKeyMetadata{};

    if (masterPassword.empty() || masterPassword.data() == nullptr) {
        return CryptoError::InvalidInput;
    }

    if (!CryptoEngine::initialize()) {
        return CryptoError::InitializationFailed;
    }

    VaultKeyMetadata candidate{};
    SecureBuffer wrappingKey(0);
    SecureBuffer candidateDataKey(0);

    randombytes_buf(candidate.vaultId.data(), candidate.vaultId.size());
    randombytes_buf(candidate.salt.data(), candidate.salt.size());

    candidate.operationsLimit = VaultArgon2Operations;
    candidate.memoryLimit = VaultArgon2Memory;
    candidate.formatVersion = VaultFormatVersion;

    CryptoError result = deriveWrappingKey(masterPassword, candidate, wrappingKey);
    if (result != CryptoError::None) {
        return result;
    }

    result = allocateKey(candidateDataKey);
    if (result != CryptoError::None) return result;
    {
        auto access = candidateDataKey.writeAccess();
        if (!access) return CryptoError::MemoryAccessProtectionFailed;
        const bool generated = CryptoEngine::generateKey(
            std::span<unsigned char, core::KeySize>(access.bytes().data(), core::KeySize));
        if (!access.finish()) return CryptoError::MemoryAccessProtectionFailed;
        if (!generated) return CryptoError::InitializationFailed;
    }

    const AssociatedData associatedData = makeAssociatedData(candidate);
    EncryptedData encryptedDek{};
    {
        auto wrapping = wrappingKey.readAccess();
        if (!wrapping) return CryptoError::MemoryAccessProtectionFailed;
        auto raw = candidateDataKey.readAccess();
        if (!raw) return CryptoError::MemoryAccessProtectionFailed;
        result = CryptoEngine::encrypt(raw.bytes(), associatedData, wrapping.bytes(), encryptedDek);
        const bool rawClosed = raw.finish();
        const bool wrappingClosed = wrapping.finish();
        if (!rawClosed || !wrappingClosed) return CryptoError::MemoryAccessProtectionFailed;
    }
    wrappingKey = SecureBuffer(0);

    if (result != CryptoError::None) {
        return result;
    }

    if (encryptedDek.ciphertext.size() != candidate.wrappedDek.size()) {
        return CryptoError::EncryptionFailed;
    }

    candidate.wrapNonce = encryptedDek.nonce;

    std::copy(
        encryptedDek.ciphertext.begin(),
        encryptedDek.ciphertext.end(),
        candidate.wrappedDek.begin());

    metadata = candidate;
    dataKey = std::move(candidateDataKey);

    return CryptoError::None;
}

CryptoError VaultKeyService::unlock(
    std::span<const unsigned char> masterPassword,
    const VaultKeyMetadata& metadata,
    SecureBuffer& dataKey)
{
    dataKey = SecureBuffer(0);

    if (masterPassword.empty() || masterPassword.data() == nullptr ||
        !validMetadata(metadata)) {
        return CryptoError::InvalidInput;
    }

    if (!CryptoEngine::initialize()) {
        return CryptoError::InitializationFailed;
    }

    SecureBuffer wrappingKey(0);
    const CryptoError deriveResult = deriveWrappingKey(masterPassword, metadata, wrappingKey);

    if (deriveResult != CryptoError::None) {
        return deriveResult;
    }

    EncryptedData encryptedDek{};
    encryptedDek.nonce = metadata.wrapNonce;

    try {
        encryptedDek.ciphertext.assign(
            metadata.wrappedDek.begin(),
            metadata.wrappedDek.end());
    } catch (...) {
        return CryptoError::AllocationFailed;
    }

    const AssociatedData associatedData = makeAssociatedData(metadata);

    SecureBuffer decryptedDek(0);

    CryptoError decryptResult;
    {
        auto access = wrappingKey.readAccess();
        if (!access) return CryptoError::MemoryAccessProtectionFailed;
        decryptResult = CryptoEngine::decrypt(encryptedDek, associatedData,
                                               access.bytes(), decryptedDek);
        if (!access.finish()) return CryptoError::MemoryAccessProtectionFailed;
    }
    wrappingKey = SecureBuffer(0);

    if (decryptResult != CryptoError::None) {
        return decryptResult;
    }

    if (decryptedDek.size() != core::KeySize) {
        return CryptoError::AuthenticationFailed;
    }

    if (!decryptedDek.seal()) return CryptoError::MemoryAccessProtectionFailed;
    dataKey = std::move(decryptedDek);

    return CryptoError::None;
}

} // namespace passwall::services
