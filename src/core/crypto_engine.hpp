#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <new>
#include <vector>
#include <type_traits>

namespace passwall::core
{

    inline constexpr std::size_t KeySize = 32;
    inline constexpr std::size_t NonceSize = 24;
    inline constexpr std::size_t SaltSize = 16;
    inline constexpr std::size_t AuthenticationTagSize = 16;

    using Key = std::array<unsigned char, KeySize>;
    using Salt = std::array<unsigned char, SaltSize>;
    using Nonce = std::array<unsigned char, NonceSize>;

    struct EncryptedData
    {
        Nonce nonce{};
        std::vector<unsigned char> ciphertext;
    };

    enum class CryptoError
    {
        None,
        InitializationFailed,
        InvalidInput,
        AllocationFailed,
        KeyDerivationFailed,
        EncryptionFailed,
        DecryptionFailed,
        AuthenticationFailed,
        MemoryProtectionFailed,
        MemoryAccessProtectionFailed
    };

    // A resource failure, distinct from an authentication failure. Existing
    // allocation-failure handlers may still catch std::bad_alloc.
    class MemoryProtectionError final : public std::bad_alloc
    {
    public:
        const char* what() const noexcept override { return "Secure memory locking failed"; }
    };

    class SecureBuffer
    {
    public:
        explicit SecureBuffer(std::size_t size);
        ~SecureBuffer();

        SecureBuffer(const SecureBuffer &) = delete;
        SecureBuffer &operator=(const SecureBuffer &) = delete;

        SecureBuffer(SecureBuffer &&other) noexcept;
        SecureBuffer &operator=(SecureBuffer &&other) noexcept;

        // Unsealed scratch buffers retain direct access during the R4 migration.
        // A sealed buffer never exposes a pointer outside a scoped loan.
        // Like the existing buffer, loans require exclusive, single-threaded
        // ownership. The owner must outlive the loan and may not move while lent.
        [[nodiscard]] bool seal() noexcept;
        [[nodiscard]] bool sealed() const noexcept { return sealed_; }

        template<bool Writable>
        class Access final
        {
        public:
            using Byte = std::conditional_t<Writable, unsigned char, const unsigned char>;
            Access(const Access&) = delete;
            Access& operator=(const Access&) = delete;
            Access(Access&&) = delete;
            Access& operator=(Access&&) = delete;
            ~Access() noexcept { (void)finish(); }

            [[nodiscard]] explicit operator bool() const noexcept { return owner_ != nullptr; }
            [[nodiscard]] std::span<Byte> bytes() const & noexcept {
                return owner_ ? std::span<Byte>(owner_->data_, owner_->size_) : std::span<Byte>{};
            }
            std::span<Byte> bytes() const && = delete;
            // Call before publishing results. On failure the owner has been
            // erased; the destructor is the fallback during unwinding.
            [[nodiscard]] bool finish() noexcept {
                if (owner_) {
                    result_ = owner_->endAccess();
                    owner_ = nullptr;
                }
                return result_;
            }
        private:
            friend class SecureBuffer;
            explicit Access(const SecureBuffer& owner) noexcept
                : owner_(owner.beginAccess(Writable) ? &owner : nullptr) {}
            const SecureBuffer* owner_ = nullptr;
            bool result_ = false;
        };
        using ReadAccess = Access<false>;
        using WriteAccess = Access<true>;
        [[nodiscard]] ReadAccess readAccess() const & noexcept { return ReadAccess(*this); }
        ReadAccess readAccess() const && = delete;
        [[nodiscard]] WriteAccess writeAccess() & noexcept { return WriteAccess(*this); }
        WriteAccess writeAccess() && = delete;

        [[nodiscard]] unsigned char *data() noexcept;
        [[nodiscard]] const unsigned char *data() const noexcept;
        [[nodiscard]] std::size_t size() const noexcept;
        [[nodiscard]] bool empty() const noexcept;

    private:
        [[nodiscard]] bool beginAccess(bool writable) const noexcept;
        [[nodiscard]] bool endAccess() const noexcept;
        void release() const noexcept;
        // Logical constness: read-only access may change page permissions;
        // a protection failure must be able to revoke the allocation.
        mutable unsigned char *data_ = nullptr;
        mutable std::size_t size_ = 0;
        mutable bool sealed_ = false;
        mutable bool borrowed_ = false;
    };

    class CryptoEngine
    {
    public:
        [[nodiscard]] static bool initialize() noexcept;

        [[nodiscard]] static bool generateKey(std::span<unsigned char, KeySize> key) noexcept;

        [[nodiscard]] static CryptoError deriveKey(
            std::span<const unsigned char> password,
            const Salt &salt,
            std::uint64_t operationsLimit,
            std::size_t memoryLimit,
            std::span<unsigned char, KeySize> key) noexcept;

        [[nodiscard]] static CryptoError encrypt(
            std::span<const unsigned char> plaintext,
            std::span<const unsigned char> associatedData,
            std::span<const unsigned char> key,
            EncryptedData &output) noexcept;

        [[nodiscard]] static CryptoError decrypt(
            const EncryptedData &input,
            std::span<const unsigned char> associatedData,
            std::span<const unsigned char> key,
            SecureBuffer &plaintext) noexcept;
    };

} // namespace passwall::core