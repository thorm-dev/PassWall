#include <sys/stat.h>
#ifdef __linux__
#include <sys/resource.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <csignal>
#include <cerrno>
#include <bit>
#endif
#include <gtest/gtest.h>
#include <sodium.h>
#include <sqlite3.h>

#include "core/crypto_engine.hpp"
#include "storage/vault_storage.hpp"
#include "services/vault_key_service.hpp"
#include "services/vault_lifecycle_service.hpp"

#include <chrono>
#include <array>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <utility>
#include <span>
#include <string>
#include <vector>

TEST(EnvironmentTest, SodiumInitializesSuccessfully)
{
    EXPECT_GE(sodium_init(), 0);
}

TEST(EnvironmentTest, SodiumProvidesVersion)
{
    ASSERT_GE(sodium_init(), 0);
    EXPECT_NE(sodium_version_string(), nullptr);
}

TEST(EnvironmentTest, SQLiteProvidesVersion)
{
    EXPECT_GT(sqlite3_libversion_number(), 0);
    EXPECT_NE(sqlite3_libversion(), nullptr);
}

TEST(CryptoTest, XChaCha20EncryptsAndDecrypts)
{
    ASSERT_GE(sodium_init(), 0);

    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> key{};
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};

    randombytes_buf(key.data(), key.size());
    randombytes_buf(nonce.data(), nonce.size());

    const std::string message = "Test cryptographique PassWall";
    std::vector<unsigned char> ciphertext(message.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ciphertext_size = 0;

    ASSERT_EQ(crypto_aead_xchacha20poly1305_ietf_encrypt(
        ciphertext.data(), &ciphertext_size,
        reinterpret_cast<const unsigned char*>(message.data()), message.size(),
        nullptr, 0, nullptr, nonce.data(), key.data()), 0);

    ciphertext.resize(ciphertext_size);

    std::vector<unsigned char> plaintext(message.size());
    unsigned long long plaintext_size = 0;

    ASSERT_EQ(crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext.data(), &plaintext_size, nullptr,
        ciphertext.data(), ciphertext.size(),
        nullptr, 0, nonce.data(), key.data()), 0);

    EXPECT_EQ(std::string(plaintext.begin(), plaintext.begin() + plaintext_size), message);

    sodium_memzero(key.data(), key.size());
    sodium_memzero(plaintext.data(), plaintext.size());
}

TEST(CryptoTest, XChaCha20RejectsModifiedCiphertext)
{
    ASSERT_GE(sodium_init(), 0);

    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> key{};
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};

    randombytes_buf(key.data(), key.size());
    randombytes_buf(nonce.data(), nonce.size());

    const std::string message = "Donnee a proteger";
    std::vector<unsigned char> ciphertext(message.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long ciphertext_size = 0;

    ASSERT_EQ(crypto_aead_xchacha20poly1305_ietf_encrypt(
        ciphertext.data(), &ciphertext_size,
        reinterpret_cast<const unsigned char*>(message.data()), message.size(),
        nullptr, 0, nullptr, nonce.data(), key.data()), 0);

    ciphertext.resize(ciphertext_size);
    ciphertext[0] ^= 0x01;

    std::vector<unsigned char> plaintext(message.size());
    unsigned long long plaintext_size = 0;

    EXPECT_EQ(crypto_aead_xchacha20poly1305_ietf_decrypt(
        plaintext.data(), &plaintext_size, nullptr,
        ciphertext.data(), ciphertext.size(),
        nullptr, 0, nonce.data(), key.data()), -1);

    sodium_memzero(key.data(), key.size());
    sodium_memzero(plaintext.data(), plaintext.size());
}

TEST(CryptoEngineTest, InitializesSuccessfully)
{
    EXPECT_TRUE(passwall::core::CryptoEngine::initialize());
}

TEST(CryptoEngineTest, GeneratesNonzeroKey)
{
    passwall::core::Key key{};

    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    EXPECT_NE(std::all_of(key.begin(), key.end(), [](unsigned char byte) { return byte == 0; }), true);

    sodium_memzero(key.data(), key.size());
}

TEST(SecureBufferTest, AllocatesAndInitializesMemory)
{
    ASSERT_GE(sodium_init(), 0);

    passwall::core::SecureBuffer buffer(32);

    ASSERT_EQ(buffer.size(), 32U);
    ASSERT_NE(buffer.data(), nullptr);

    for (std::size_t i = 0; i < buffer.size(); ++i) {
        EXPECT_EQ(buffer.data()[i], 0);
    }
}

TEST(SecureBufferTest, SupportsMoveConstruction)
{
    ASSERT_GE(sodium_init(), 0);

    passwall::core::SecureBuffer original(32);
    original.data()[0] = 42;

    passwall::core::SecureBuffer moved(std::move(original));

    EXPECT_TRUE(original.empty());
    ASSERT_EQ(moved.size(), 32U);
    EXPECT_EQ(moved.data()[0], 42);
}

TEST(SecureBufferTest, SupportsMoveAssignment)
{
    ASSERT_GE(sodium_init(), 0);

    passwall::core::SecureBuffer original(32);
    original.data()[0] = 42;

    passwall::core::SecureBuffer destination(16);
    destination = std::move(original);

    EXPECT_TRUE(original.empty());
    ASSERT_EQ(destination.size(), 32U);
    EXPECT_EQ(destination.data()[0], 42);
}

TEST(SecureBufferTest, SealedBufferSupportsExclusiveScopedReadsWritesAndMoves)
{
    using passwall::core::SecureBuffer;
    static_assert(!std::is_copy_constructible_v<SecureBuffer::ReadAccess>);
    static_assert(!std::is_move_constructible_v<SecureBuffer::ReadAccess>);
    static_assert(!std::is_move_constructible_v<SecureBuffer::WriteAccess>);
    ASSERT_GE(sodium_init(), 0);
    SecureBuffer buffer(32);
    buffer.data()[0] = 42;
    ASSERT_TRUE(buffer.seal());
    EXPECT_TRUE(buffer.seal());
    EXPECT_EQ(buffer.data(), nullptr);
    {
        auto read = std::as_const(buffer).readAccess();
        ASSERT_TRUE(read);
        static_assert(std::is_same_v<decltype(read.bytes()), std::span<const unsigned char>>);
        EXPECT_EQ(read.bytes()[0], 42);
        EXPECT_EQ(buffer.data(), nullptr);
        auto nested = buffer.writeAccess();
        EXPECT_FALSE(nested);
        EXPECT_TRUE(nested.bytes().empty());
        EXPECT_FALSE(buffer.seal());
        EXPECT_TRUE(read.finish());
        EXPECT_TRUE(read.finish());
        EXPECT_TRUE(read.bytes().empty());
    }
    {
        auto write = buffer.writeAccess();
        ASSERT_TRUE(write);
        write.bytes()[0] = 73;
    }
    SecureBuffer moved(std::move(buffer));
    EXPECT_TRUE(buffer.empty()); EXPECT_FALSE(buffer.sealed());
    SecureBuffer replaced(32);
    replaced = std::move(moved);
    EXPECT_TRUE(moved.empty()); EXPECT_TRUE(replaced.sealed());
    EXPECT_EQ(replaced.data(), nullptr);
    auto read = replaced.readAccess();
    ASSERT_TRUE(read);
    EXPECT_EQ(read.bytes()[0], 73);
    EXPECT_TRUE(read.finish());
    replaced = SecureBuffer(0);
    EXPECT_TRUE(replaced.empty());
    EXPECT_FALSE(replaced.seal());
    auto empty = replaced.readAccess();
    EXPECT_FALSE(empty);
}

#ifdef __linux__
namespace {
// Lower only the soft limit. Restore it even after a fatal GTest assertion.
struct ScopedMemlockRefusal {
    rlimit original{};
    bool active = false;
    bool begin() {
        if (::getrlimit(RLIMIT_MEMLOCK, &original) != 0) return false;
        auto limited = original;
        limited.rlim_cur = 0;
        active = ::setrlimit(RLIMIT_MEMLOCK, &limited) == 0;
        return active;
    }
    ~ScopedMemlockRefusal() {
        if (active) EXPECT_EQ(::setrlimit(RLIMIT_MEMLOCK, &original), 0);
    }
};

long lockedKiB() {
    std::ifstream status("/proc/self/status");
    std::string label;
    while (status >> label) {
        if (label == "VmLck:") {
            long value = -1;
            return status >> value ? value : -1;
        }
        std::string line;
        std::getline(status, line);
    }
    return -1;
}
}

TEST(SecureBufferTest, LocksMultiplePagesAndReleasesThemAfterMoveAndDestruction)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    const long page = ::sysconf(_SC_PAGESIZE);
    ASSERT_GT(page, 0);
    const long before = lockedKiB();
    ASSERT_GE(before, 0);
    {
        SecureBuffer buffer(static_cast<std::size_t>(page) + 1);
        const long during = lockedKiB();
        EXPECT_GE(during - before, 2 * page / 1024);
        auto moved = std::move(buffer);
        EXPECT_TRUE(buffer.empty());
        EXPECT_EQ(lockedKiB(), during);
        moved.data()[0] = 42;
    }
    EXPECT_EQ(lockedKiB(), before);
}

TEST(SecureBufferTest, RealKernelMemlockRefusalRejectsNonemptyButAllowsEmptyAndRecovery)
{
    using namespace passwall::core;
    ASSERT_GE(sodium_init(), 0);
    const long before = lockedKiB();
    ASSERT_GE(before, 0);
    {
        ScopedMemlockRefusal refusal;
        ASSERT_TRUE(refusal.begin());
        EXPECT_NO_THROW({ SecureBuffer empty(0); EXPECT_TRUE(empty.empty()); });
        for (int i = 0; i < 8; ++i)
            EXPECT_THROW({ SecureBuffer refused(32); }, MemoryProtectionError);
        EXPECT_EQ(lockedKiB(), before);
    }
    SecureBuffer recovered(32);
    EXPECT_EQ(recovered.size(), 32u);
}

namespace {
// Real kernel fault injection, limited to a child with fictitious data.
// Install only after sodium_malloc: its own guard-page setup is not the
// operation under test. All read-write cleanup remains allowed.
bool denyMprotectMode(int mode)
{
    constexpr unsigned modeOffset = offsetof(seccomp_data, args) + 2 * sizeof(std::uint64_t)
        + (std::endian::native == std::endian::little ? 0u : 4u);
    sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, modeOffset),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(mode), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    sock_fprog filter{static_cast<unsigned short>(sizeof(instructions) / sizeof(instructions[0])), instructions};
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == 0
        && ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0;
}

template<class F>
void checkProtectionChild(F operation, int signalExpected = 0)
{
    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0) {
        const rlimit noCore{0, 0};
        if (::setrlimit(RLIMIT_CORE, &noCore) != 0 || ::prctl(PR_SET_DUMPABLE, 0UL) != 0) ::_exit(76);
        std::signal(SIGSEGV, SIG_DFL);
        std::signal(SIGABRT, SIG_DFL);
        try { ::_exit(operation()); } catch (...) { ::_exit(75); }
    }
    int status = 0;
    pid_t waited;
    do { waited = ::waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    ASSERT_EQ(waited, child);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
        ADD_FAILURE() << "Kernel did not allow the isolated seccomp fault injection";
        return;
    }
    if (signalExpected != 0) {
        ASSERT_TRUE(WIFSIGNALED(status)) << status;
        EXPECT_EQ(WTERMSIG(status), signalExpected);
    } else {
        ASSERT_TRUE(WIFEXITED(status)) << status;
        EXPECT_EQ(WEXITSTATUS(status), 0);
    }
}
}

TEST(SecureBufferTest, SealedPagesRejectReadsAtRestAndWritesDuringReadLoan)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    checkProtectionChild([] {
        SecureBuffer buffer(32);
        volatile unsigned char* address = buffer.data();
        *address = 42;
        if (!buffer.seal()) return 1;
        return static_cast<int>(*address); // Must fault on the live mapping.
    }, SIGSEGV);
    checkProtectionChild([] {
        SecureBuffer buffer(32);
        volatile unsigned char* address = buffer.data();
        *address = 42;
        if (!buffer.seal()) return 1;
        auto read = buffer.readAccess();
        if (!read || read.bytes()[0] != 42) return 2;
        *address = 73; // Must fault even though reading succeeds.
        return 3;
    }, SIGSEGV);
}

TEST(SecureBufferTest, ExceptionRestoresNoaccessAtKernelLevel)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    checkProtectionChild([] {
        SecureBuffer buffer(32);
        volatile unsigned char* address = buffer.data();
        *address = 42;
        if (!buffer.seal()) return 1;
        try {
            auto read = buffer.readAccess();
            if (!read || read.bytes()[0] != 42) return 2;
            throw 42;
        } catch (int) {}
        return static_cast<int>(*address);
    }, SIGSEGV);
}

TEST(SecureBufferTest, RealKernelAccessProtectionRefusalErasesBuffer)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    // Initial seal, opening a read-only loan, and restoring noaccess after it.
    for (int step = 0; step < 3; ++step) {
        SCOPED_TRACE(step);
        checkProtectionChild([step] {
            const long before = lockedKiB();
            if (before < 0) return 1;
            SecureBuffer buffer(32);
            buffer.data()[0] = 42;
            if (step != 0 && !buffer.seal()) return 2;
            if (step == 0) {
                if (!denyMprotectMode(PROT_NONE)) return 77;
                if (buffer.seal()) return 3;
            } else if (step == 1) {
                if (!denyMprotectMode(PROT_READ)) return 77;
                auto read = buffer.readAccess();
                if (read) return 4;
            } else {
                auto read = buffer.readAccess();
                if (!read || read.bytes()[0] != 42) return 5;
                if (!denyMprotectMode(PROT_NONE)) return 77;
                if (read.finish() || !read.bytes().empty()) return 6;
            }
            return buffer.empty() && buffer.data() == nullptr && !buffer.sealed()
                && lockedKiB() == before ? 0 : 7;
        });
    }
}

TEST(SecureBufferTest, RealKernelCleanupRefusalStopsProcess)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    checkProtectionChild([] {
        SecureBuffer buffer(32);
        buffer.data()[0] = 42;
        if (!buffer.seal()) return 1;
        if (!denyMprotectMode(PROT_READ | PROT_WRITE)) return 77;
        buffer = SecureBuffer(0); // Cannot safely wipe; process must stop.
        return 2;
    }, SIGABRT);
}

TEST(SecureBufferTest, LiveLoanCannotMoveItsOwner)
{
    using passwall::core::SecureBuffer;
    ASSERT_GE(sodium_init(), 0);
    checkProtectionChild([] {
        SecureBuffer buffer(32);
        if (!buffer.seal()) return 1;
        auto read = buffer.readAccess();
        if (!read) return 2;
        SecureBuffer moved(std::move(buffer));
        return 3;
    }, SIGABRT);
}

TEST(CryptoEngineTest, RealMemlockRefusalClearsPreviousPlaintextWithoutAuthenticationError)
{
    using namespace passwall::core;
    ASSERT_TRUE(CryptoEngine::initialize());
    Key key{};
    const std::array<unsigned char, 3> message{1, 2, 3};
    EncryptedData encrypted;
    ASSERT_EQ(CryptoEngine::encrypt(message, {}, key, encrypted), CryptoError::None);
    SecureBuffer plaintext(32);
    plaintext.data()[0] = 42;
    {
        ScopedMemlockRefusal refusal;
        ASSERT_TRUE(refusal.begin());
        EXPECT_EQ(CryptoEngine::decrypt(encrypted, {}, key, plaintext), CryptoError::MemoryProtectionFailed);
        EXPECT_TRUE(plaintext.empty());
        EXPECT_EQ(plaintext.data(), nullptr);
    }
    ASSERT_EQ(CryptoEngine::decrypt(encrypted, {}, key, plaintext), CryptoError::None);
    ASSERT_EQ(plaintext.size(), message.size());
    EXPECT_TRUE(std::equal(message.begin(), message.end(), plaintext.data()));
}
#endif

TEST(Argon2idTest, SamePasswordAndSaltProduceSameKey)
{
    ASSERT_GE(sodium_init(), 0);

    const std::string password = "MotDePasseDeTest";
    const auto passwordBytes = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(password.data()), password.size());

    passwall::core::Salt salt{};
    randombytes_buf(salt.data(), salt.size());

    passwall::core::Key firstKey{};
    passwall::core::Key secondKey{};

    const auto firstResult = passwall::core::CryptoEngine::deriveKey(passwordBytes, salt, crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN, firstKey);
    const auto secondResult = passwall::core::CryptoEngine::deriveKey(passwordBytes, salt, crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN, secondKey);

    ASSERT_EQ(firstResult, passwall::core::CryptoError::None);
    ASSERT_EQ(secondResult, passwall::core::CryptoError::None);
    EXPECT_EQ(sodium_memcmp(firstKey.data(), secondKey.data(), firstKey.size()), 0);

    sodium_memzero(firstKey.data(), firstKey.size());
    sodium_memzero(secondKey.data(), secondKey.size());
}

TEST(Argon2idTest, DifferentSaltsProduceDifferentKeys)
{
    ASSERT_GE(sodium_init(), 0);

    const std::string password = "MotDePasseDeTest";
    const auto passwordBytes = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(password.data()), password.size());

    passwall::core::Salt firstSalt{};
    passwall::core::Salt secondSalt{};
    randombytes_buf(firstSalt.data(), firstSalt.size());
    randombytes_buf(secondSalt.data(), secondSalt.size());

    passwall::core::Key firstKey{};
    passwall::core::Key secondKey{};

    ASSERT_EQ(passwall::core::CryptoEngine::deriveKey(passwordBytes, firstSalt, crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN, firstKey), passwall::core::CryptoError::None);
    ASSERT_EQ(passwall::core::CryptoEngine::deriveKey(passwordBytes, secondSalt, crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN, secondKey), passwall::core::CryptoError::None);

    EXPECT_NE(sodium_memcmp(firstKey.data(), secondKey.data(), firstKey.size()), 0);

    sodium_memzero(firstKey.data(), firstKey.size());
    sodium_memzero(secondKey.data(), secondKey.size());
}

TEST(Argon2idTest, RejectsInvalidParametersAndClearsOutputKey)
{
    ASSERT_GE(sodium_init(), 0);

    const std::string password = "MotDePasseDeTest";
    const auto passwordBytes = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(password.data()), password.size());

    passwall::core::Salt salt{};
    passwall::core::Key key{};
    key.fill(42);

    const auto result = passwall::core::CryptoEngine::deriveKey(passwordBytes, salt, 0, crypto_pwhash_MEMLIMIT_MIN, key);

    EXPECT_EQ(result, passwall::core::CryptoError::InvalidInput);
    EXPECT_TRUE(std::all_of(key.begin(), key.end(), [](unsigned char byte) { return byte == 0; }));
}

TEST(CryptoEngineTest, EncryptsAndDecryptsWithAssociatedData)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    const std::string message = "Secret PassWall";
    const std::string context = "vault-id:entry-id:format-v1";
    const auto plaintext = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(message.data()), message.size());
    const auto associatedData = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(context.data()), context.size());

    passwall::core::EncryptedData encrypted;
    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, associatedData, key, encrypted), passwall::core::CryptoError::None);

    passwall::core::SecureBuffer decrypted(0);
    ASSERT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, associatedData, key, decrypted), passwall::core::CryptoError::None);
    ASSERT_EQ(decrypted.size(), message.size());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(decrypted.data()), decrypted.size()), message);

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, RejectsModifiedCiphertext)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    const std::string message = "Secret PassWall";
    const auto plaintext = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(message.data()), message.size());

    passwall::core::EncryptedData encrypted;
    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, {}, key, encrypted), passwall::core::CryptoError::None);

    encrypted.ciphertext[0] ^= 0x01;

    passwall::core::SecureBuffer decrypted(0);
    EXPECT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, {}, key, decrypted), passwall::core::CryptoError::AuthenticationFailed);
    EXPECT_TRUE(decrypted.empty());

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, RejectsWrongKey)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key encryptionKey{};
    passwall::core::Key wrongKey{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(encryptionKey));
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(wrongKey));

    const std::string message = "Secret PassWall";
    const auto plaintext = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(message.data()), message.size());

    passwall::core::EncryptedData encrypted;
    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, {}, encryptionKey, encrypted), passwall::core::CryptoError::None);

    passwall::core::SecureBuffer decrypted(0);
    EXPECT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, {}, wrongKey, decrypted), passwall::core::CryptoError::AuthenticationFailed);
    EXPECT_TRUE(decrypted.empty());

    sodium_memzero(encryptionKey.data(), encryptionKey.size());
    sodium_memzero(wrongKey.data(), wrongKey.size());
}

TEST(CryptoEngineTest, RejectsModifiedAssociatedData)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    const std::string message = "Secret PassWall";
    const std::string originalContext = "vault-A:entry-1:v1";
    const std::string modifiedContext = "vault-B:entry-1:v1";
    const auto plaintext = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(message.data()), message.size());
    const auto originalData = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(originalContext.data()), originalContext.size());
    const auto modifiedData = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(modifiedContext.data()), modifiedContext.size());

    passwall::core::EncryptedData encrypted;
    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, originalData, key, encrypted), passwall::core::CryptoError::None);

    passwall::core::SecureBuffer decrypted(0);
    EXPECT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, modifiedData, key, decrypted), passwall::core::CryptoError::AuthenticationFailed);
    EXPECT_TRUE(decrypted.empty());

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, EncryptsAndDecryptsEmptyPlaintext)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    passwall::core::EncryptedData encrypted;
    EXPECT_EQ(passwall::core::CryptoEngine::encrypt({}, {}, key, encrypted), passwall::core::CryptoError::None);
    ASSERT_EQ(encrypted.ciphertext.size(), crypto_aead_xchacha20poly1305_ietf_ABYTES);

    passwall::core::SecureBuffer decrypted(0);
    EXPECT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, {}, key, decrypted), passwall::core::CryptoError::None);
    EXPECT_TRUE(decrypted.empty());

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, UsesDifferentNoncesForRepeatedEncryption)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    const std::string message = "Même message";
    const auto plaintext = std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(message.data()), message.size());

    passwall::core::EncryptedData first;
    passwall::core::EncryptedData second;

    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, {}, key, first), passwall::core::CryptoError::None);
    ASSERT_EQ(passwall::core::CryptoEngine::encrypt(plaintext, {}, key, second), passwall::core::CryptoError::None);

    EXPECT_NE(sodium_memcmp(first.nonce.data(), second.nonce.data(), first.nonce.size()), 0);

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, RejectsCiphertextShorterThanAuthenticationTag)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    passwall::core::EncryptedData encrypted;
    encrypted.ciphertext.resize(crypto_aead_xchacha20poly1305_ietf_ABYTES - 1);

    passwall::core::SecureBuffer decrypted(0);
    EXPECT_EQ(passwall::core::CryptoEngine::decrypt(encrypted, {}, key, decrypted), passwall::core::CryptoError::InvalidInput);
    EXPECT_TRUE(decrypted.empty());

    sodium_memzero(key.data(), key.size());
}

TEST(CryptoEngineTest, ReplacesPreviousEncryptedOutputOnSuccess)
{
    ASSERT_TRUE(passwall::core::CryptoEngine::initialize());

    passwall::core::Key key{};
    ASSERT_TRUE(passwall::core::CryptoEngine::generateKey(key));

    passwall::core::EncryptedData output;
    output.ciphertext = {1, 2, 3, 4};

    const auto result = passwall::core::CryptoEngine::encrypt({}, {}, key, output);

    EXPECT_EQ(result, passwall::core::CryptoError::None);
    EXPECT_EQ(output.ciphertext.size(), crypto_aead_xchacha20poly1305_ietf_ABYTES);

    sodium_memzero(key.data(), key.size());
}

TEST(VaultStorageTest, CreatesSchemaWithoutPlaintextCredentialColumns)
{
    ASSERT_GE(sodium_init(), 0);

    const auto databasePath = std::filesystem::temp_directory_path() / ("passwall-test-" + std::to_string(randombytes_random()) + ".db");
    const std::string path = databasePath.string();
    std::string error;

    ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(path, error)) << error;

    sqlite3* database = nullptr;
    ASSERT_EQ(sqlite3_open_v2(path.c_str(), &database, SQLITE_OPEN_READONLY, nullptr), SQLITE_OK);

    sqlite3_stmt* statement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(database, "PRAGMA table_info(entries);", -1, &statement, nullptr), SQLITE_OK);

    std::vector<std::string> columns;

    while (sqlite3_step(statement) == SQLITE_ROW) {
        const auto* columnName = reinterpret_cast<const char*>(sqlite3_column_text(statement, 1));
        ASSERT_NE(columnName, nullptr);
        columns.emplace_back(columnName);
    }

    sqlite3_finalize(statement);
    sqlite3_close_v2(database);

    EXPECT_EQ(columns.size(), 4U);
    EXPECT_NE(std::find(columns.begin(), columns.end(), "entry_id"), columns.end());
    EXPECT_NE(std::find(columns.begin(), columns.end(), "entry_version"), columns.end());
    EXPECT_NE(std::find(columns.begin(), columns.end(), "nonce"), columns.end());
    EXPECT_NE(std::find(columns.begin(), columns.end(), "ciphertext"), columns.end());

    EXPECT_EQ(std::find(columns.begin(), columns.end(), "username"), columns.end());
    EXPECT_EQ(std::find(columns.begin(), columns.end(), "password"), columns.end());
    EXPECT_EQ(std::find(columns.begin(), columns.end(), "website"), columns.end());
    EXPECT_EQ(std::find(columns.begin(), columns.end(), "notes"), columns.end());

    std::error_code removeError;
    std::filesystem::remove(databasePath, removeError);
}

TEST(VaultStorageTest, RefusesToOverwriteExistingFile)
{
    const auto databasePath = std::filesystem::temp_directory_path() / ("passwall-existing-" + std::to_string(randombytes_random()) + ".db");

    {
        std::ofstream file(databasePath);
        ASSERT_TRUE(file.is_open());
        file << "Fichier existant à préserver";
    }

    std::string error;
    EXPECT_FALSE(passwall::storage::VaultStorage::createSchema(databasePath.string(), error));
    EXPECT_FALSE(error.empty());

    std::ifstream file(databasePath);
    ASSERT_TRUE(file.is_open());

    std::string content;
    std::getline(file, content);
    EXPECT_EQ(content, "Fichier existant à préserver");

    file.close();

    std::error_code removeError;
    std::filesystem::remove(databasePath, removeError);
}

TEST(VaultStorageTest, CreatesDatabaseWithRestrictivePermissions)
{
    const auto databasePath = std::filesystem::temp_directory_path() / ("passwall-permissions-" + std::to_string(randombytes_random()) + ".db");

    std::string error;
    ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(databasePath.string(), error)) << error;

    struct stat fileStatus {};
    ASSERT_EQ(::stat(databasePath.c_str(), &fileStatus), 0);

    EXPECT_EQ(fileStatus.st_mode & 0777, 0600);

    std::error_code removeError;
    std::filesystem::remove(databasePath, removeError);
}


namespace {

std::span<const unsigned char> asPasswordBytes(const std::string& password)
{
    return {
        reinterpret_cast<const unsigned char*>(password.data()),
        password.size()
    };
}

} // namespace

TEST(VaultKeyServiceTest, CreatesVaultAndUnlocksWithCorrectPassword)
{
    const std::string password = "Mot-de-passe-de-test-42";

    passwall::services::VaultKeyMetadata metadata;
    passwall::core::SecureBuffer originalKey(0);

    const auto createResult = passwall::services::VaultKeyService::create(
        asPasswordBytes(password),
        metadata,
        originalKey);

    ASSERT_EQ(createResult, passwall::core::CryptoError::None);
    ASSERT_EQ(originalKey.size(), passwall::core::KeySize);
    ASSERT_EQ(metadata.operationsLimit, 3);
    ASSERT_EQ(metadata.memoryLimit, 256ULL * 1024 * 1024);

    passwall::core::SecureBuffer unlockedKey(0);

    const auto unlockResult = passwall::services::VaultKeyService::unlock(
        asPasswordBytes(password),
        metadata,
        unlockedKey);

    ASSERT_EQ(unlockResult, passwall::core::CryptoError::None);
    ASSERT_EQ(unlockedKey.size(), originalKey.size());

    ASSERT_TRUE(originalKey.sealed());
    ASSERT_TRUE(unlockedKey.sealed());
    EXPECT_EQ(originalKey.data(), nullptr);
    EXPECT_EQ(unlockedKey.data(), nullptr);
    auto originalAccess = originalKey.readAccess();
    auto unlockedAccess = unlockedKey.readAccess();
    ASSERT_TRUE(originalAccess); ASSERT_TRUE(unlockedAccess);
    EXPECT_EQ(sodium_memcmp(originalAccess.bytes().data(), unlockedAccess.bytes().data(), originalKey.size()), 0);
    EXPECT_TRUE(originalAccess.finish()); EXPECT_TRUE(unlockedAccess.finish());
}

#ifdef __linux__
TEST(VaultKeyServiceTest, RealMemlockRefusalPublishesNeitherKeyNorMetadataAndAllowsRetry)
{
    using namespace passwall;
    const std::string password = "fictitious-master-password";
    services::VaultKeyMetadata metadata;
    core::SecureBuffer key(0);
    ASSERT_EQ(services::VaultKeyService::create(asPasswordBytes(password), metadata, key), core::CryptoError::None);
    const auto validMetadata = metadata;
    {
        ScopedMemlockRefusal refusal;
        ASSERT_TRUE(refusal.begin());
        EXPECT_EQ(services::VaultKeyService::create(asPasswordBytes(password), metadata, key), core::CryptoError::MemoryProtectionFailed);
        EXPECT_TRUE(key.empty());
        EXPECT_EQ(metadata.vaultId, services::VaultKeyMetadata{}.vaultId);
        EXPECT_EQ(metadata.wrappedDek, services::VaultKeyMetadata{}.wrappedDek);
        EXPECT_EQ(services::VaultKeyService::unlock(asPasswordBytes(password), validMetadata, key), core::CryptoError::MemoryProtectionFailed);
        EXPECT_TRUE(key.empty());
    }
    EXPECT_EQ(services::VaultKeyService::unlock(asPasswordBytes(password), validMetadata, key), core::CryptoError::None);
    EXPECT_EQ(key.size(), core::KeySize);
}
#endif

TEST(VaultKeyServiceTest, RejectsIncorrectPassword)
{
    const std::string password = "Mot-de-passe-de-test-42";
    const std::string wrongPassword = "Mauvais-mot-de-passe";

    passwall::services::VaultKeyMetadata metadata;
    passwall::core::SecureBuffer originalKey(0);

    ASSERT_EQ(
        passwall::services::VaultKeyService::create(
            asPasswordBytes(password),
            metadata,
            originalKey),
        passwall::core::CryptoError::None);

    passwall::core::SecureBuffer unlockedKey(0);

    EXPECT_EQ(
        passwall::services::VaultKeyService::unlock(
            asPasswordBytes(wrongPassword),
            metadata,
            unlockedKey),
        passwall::core::CryptoError::AuthenticationFailed);

    EXPECT_EQ(unlockedKey.size(), 0);
}

TEST(VaultKeyServiceTest, RejectsUnsupportedArgon2Parameters)
{
    const std::string password = "Mot-de-passe-de-test-42";

    passwall::services::VaultKeyMetadata metadata;
    passwall::core::SecureBuffer originalKey(0);

    ASSERT_EQ(
        passwall::services::VaultKeyService::create(
            asPasswordBytes(password),
            metadata,
            originalKey),
        passwall::core::CryptoError::None);

    metadata.memoryLimit = 1024ULL * 1024 * 1024;

    passwall::core::SecureBuffer unlockedKey(0);

    EXPECT_EQ(
        passwall::services::VaultKeyService::unlock(
            asPasswordBytes(password),
            metadata,
            unlockedKey),
        passwall::core::CryptoError::InvalidInput);

    EXPECT_EQ(unlockedKey.size(), 0);
}


TEST(VaultStorageTest, PersistsMetadataAndUnlocksAfterReopening)
{
    const std::string password = "Mot-de-passe-de-test-42";

    const auto uniqueValue =
        std::chrono::steady_clock::now().time_since_epoch().count();

    const auto databasePath =
        std::filesystem::temp_directory_path() /
        ("passwall_metadata_test_" + std::to_string(uniqueValue) + ".db");

    const std::string path = databasePath.string();
    std::string error;

    passwall::services::VaultKeyMetadata originalMetadata;
    passwall::core::SecureBuffer originalKey(0);

    ASSERT_EQ(
        passwall::services::VaultKeyService::create(
            asPasswordBytes(password),
            originalMetadata,
            originalKey),
        passwall::core::CryptoError::None);

    ASSERT_TRUE(
        passwall::storage::VaultStorage::createSchema(path, error))
        << error;

    ASSERT_TRUE(
        passwall::storage::VaultStorage::writeMetadata(
            path, originalMetadata, error))
        << error;

    // La lecture rouvre le fichier SQLite après son écriture.
    passwall::services::VaultKeyMetadata loadedMetadata;

    ASSERT_TRUE(
        passwall::storage::VaultStorage::readMetadata(
            path, loadedMetadata, error))
        << error;

    EXPECT_EQ(loadedMetadata.vaultId, originalMetadata.vaultId);
    EXPECT_EQ(loadedMetadata.salt, originalMetadata.salt);
    EXPECT_EQ(loadedMetadata.operationsLimit, originalMetadata.operationsLimit);
    EXPECT_EQ(loadedMetadata.memoryLimit, originalMetadata.memoryLimit);
    EXPECT_EQ(loadedMetadata.wrapNonce, originalMetadata.wrapNonce);
    EXPECT_EQ(loadedMetadata.wrappedDek, originalMetadata.wrappedDek);
    EXPECT_EQ(loadedMetadata.formatVersion, originalMetadata.formatVersion);

    // Le mot de passe permet de retrouver la DEK après relecture.
    passwall::core::SecureBuffer reopenedKey(0);

    EXPECT_EQ(
        passwall::services::VaultKeyService::unlock(
            asPasswordBytes(password),
            loadedMetadata,
            reopenedKey),
        passwall::core::CryptoError::None);

    ASSERT_EQ(reopenedKey.size(), originalKey.size());

    ASSERT_TRUE(reopenedKey.sealed()); ASSERT_TRUE(originalKey.sealed());
    auto firstAccess = reopenedKey.readAccess();
    auto secondAccess = originalKey.readAccess();
    ASSERT_TRUE(firstAccess); ASSERT_TRUE(secondAccess);
    EXPECT_EQ(sodium_memcmp(firstAccess.bytes().data(), secondAccess.bytes().data(), originalKey.size()), 0);
    EXPECT_TRUE(firstAccess.finish()); EXPECT_TRUE(secondAccess.finish());

    std::error_code removeError;
    std::filesystem::remove(databasePath, removeError);
}


TEST(VaultLifecycleServiceTest, CreatesUnlocksAndRefusesOverwrite)
{
    const std::string password = "Mot-de-passe-de-test-42";

    const auto uniqueValue =
        std::chrono::steady_clock::now().time_since_epoch().count();

    const auto databasePath =
        std::filesystem::temp_directory_path() /
        ("passwall_lifecycle_test_" +
         std::to_string(uniqueValue) + ".db");

    const std::string path = databasePath.string();
    std::string error;

    passwall::core::SecureBuffer originalKey(0);

    ASSERT_TRUE(
        passwall::services::VaultLifecycleService::createVault(
            path, password, originalKey, error))
        << error;

    ASSERT_EQ(originalKey.size(), passwall::core::KeySize);
    ASSERT_TRUE(std::filesystem::exists(databasePath));

    // Le coffre doit rester intact après une tentative d'écrasement.
    passwall::core::SecureBuffer rejectedKey(0);

    EXPECT_FALSE(
        passwall::services::VaultLifecycleService::createVault(
            path, "Autre-mot-de-passe", rejectedKey, error));

    EXPECT_EQ(rejectedKey.size(), 0);

    // On rouvre le coffre original depuis son fichier SQLite.
    passwall::core::SecureBuffer reopenedKey(0);

    ASSERT_TRUE(
        passwall::services::VaultLifecycleService::unlockVault(
            path, password, reopenedKey, error))
        << error;

    ASSERT_EQ(reopenedKey.size(), originalKey.size());

    ASSERT_TRUE(originalKey.sealed()); ASSERT_TRUE(reopenedKey.sealed());
    auto firstAccess = originalKey.readAccess();
    auto secondAccess = reopenedKey.readAccess();
    ASSERT_TRUE(firstAccess); ASSERT_TRUE(secondAccess);
    EXPECT_EQ(sodium_memcmp(firstAccess.bytes().data(), secondAccess.bytes().data(), originalKey.size()), 0);
    EXPECT_TRUE(firstAccess.finish()); EXPECT_TRUE(secondAccess.finish());

    std::error_code ignored;
    std::filesystem::remove(databasePath, ignored);
}


TEST(VaultLifecycleServiceTest, RejectsIncorrectPassword)
{
    const std::string password = "Mot-de-passe-de-test-42";
    const std::string wrongPassword = "Mauvais-mot-de-passe";

    const auto uniqueValue =
        std::chrono::steady_clock::now().time_since_epoch().count();

    const auto databasePath =
        std::filesystem::temp_directory_path() /
        ("passwall_wrong_password_" +
         std::to_string(uniqueValue) + ".db");

    const std::string path = databasePath.string();
    std::string error;

    passwall::core::SecureBuffer originalKey(0);

    ASSERT_TRUE(
        passwall::services::VaultLifecycleService::createVault(
            path, password, originalKey, error))
        << error;

    passwall::core::SecureBuffer rejectedKey(0);

    EXPECT_FALSE(
        passwall::services::VaultLifecycleService::unlockVault(
            path, wrongPassword, rejectedKey, error));

    EXPECT_FALSE(error.empty());
    EXPECT_EQ(rejectedKey.size(), 0);

    std::error_code ignored;
    std::filesystem::remove(databasePath, ignored);
}


TEST(VaultLifecycleServiceTest, RejectsTamperedArgon2Parameters)
{
    const std::string password = "Mot-de-passe-de-test-42";

    const auto uniqueValue =
        std::chrono::steady_clock::now().time_since_epoch().count();

    const auto databasePath =
        std::filesystem::temp_directory_path() /
        ("passwall_tampered_metadata_" +
         std::to_string(uniqueValue) + ".db");

    const std::string path = databasePath.string();
    std::string error;

    passwall::core::SecureBuffer originalKey(0);

    ASSERT_TRUE(
        passwall::services::VaultLifecycleService::createVault(
            path, password, originalKey, error))
        << error;

    sqlite3* database = nullptr;

    ASSERT_EQ(
        sqlite3_open(path.c_str(), &database),
        SQLITE_OK);

    const int updateResult = sqlite3_exec(
        database,
        "UPDATE vault_metadata "
        "SET argon2_memory = 1073741824 WHERE id = 1;",
        nullptr,
        nullptr,
        nullptr);

    EXPECT_EQ(updateResult, SQLITE_OK);
    EXPECT_EQ(sqlite3_close(database), SQLITE_OK);

    passwall::core::SecureBuffer rejectedKey(0);

    EXPECT_FALSE(
        passwall::services::VaultLifecycleService::unlockVault(
            path, password, rejectedKey, error));

    EXPECT_FALSE(error.empty());
    EXPECT_EQ(rejectedKey.size(), 0);

    std::error_code ignored;
    std::filesystem::remove(databasePath, ignored);
}


TEST(VaultLifecycleServiceTest, PreservesExistingFileAndCleansTemporaryFile)
{
    const auto uniqueValue =
        std::chrono::steady_clock::now().time_since_epoch().count();

    const auto databasePath =
        std::filesystem::temp_directory_path() /
        ("passwall_existing_file_" +
         std::to_string(uniqueValue) + ".db");

    const std::string path = databasePath.string();
    const std::string originalContent = "Fichier existant a conserver";

    {
        std::ofstream file(path, std::ios::binary);
        ASSERT_TRUE(file.is_open());
        file << originalContent;
        ASSERT_TRUE(file.good());
    }

    std::string error;
    passwall::core::SecureBuffer dataKey(0);

    EXPECT_FALSE(
        passwall::services::VaultLifecycleService::createVault(
            path, "Mot-de-passe-de-test-42", dataKey, error));

    EXPECT_FALSE(error.empty());
    EXPECT_EQ(dataKey.size(), 0);

    {
        std::ifstream file(path, std::ios::binary);
        ASSERT_TRUE(file.is_open());

        const std::string actualContent(
            (std::istreambuf_iterator<char>(file)),
            std::istreambuf_iterator<char>());

        EXPECT_EQ(actualContent, originalContent);
    }

    const std::string temporaryPrefix =
        "." + databasePath.filename().string() + ".tmp-";

    for (const auto& entry :
         std::filesystem::directory_iterator(databasePath.parent_path())) {
        EXPECT_FALSE(
            entry.path().filename().string().starts_with(temporaryPrefix))
            << "Fichier temporaire restant : " << entry.path().string();
    }

    std::error_code ignored;
    std::filesystem::remove(databasePath, ignored);
}
