#include "secure_model_test_helpers.hpp"
#include "models/credential.hpp"
#include "services/credential_service.hpp"
#include "services/managed_backup_zone.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_key_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "storage/vault_storage.hpp"

#include <gtest/gtest.h>
#include <sodium.h>
#include <sqlite3.h>
#ifdef __linux__
#include <sys/resource.h>
#include <cerrno>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>
#include <type_traits>

#include <QString>
#include <QMetaObject>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#ifdef __linux__
namespace {
// Fault injection only in the test executable. The actual kernel refusal and
// cleanup are exercised separately in SecureBufferTest.
thread_local int denyNoaccessCountdown = 0;
struct ScopedNoaccessRefusal {
    explicit ScopedNoaccessRefusal(int call) { denyNoaccessCountdown = call; }
    ~ScopedNoaccessRefusal() { denyNoaccessCountdown = 0; }
};
}
extern "C" int __real_sodium_mprotect_noaccess(void*);
extern "C" int __wrap_sodium_mprotect_noaccess(void* memory) {
    if (denyNoaccessCountdown > 0 && --denyNoaccessCountdown == 0) {
        errno = EPERM;
        return -1;
    }
    return __real_sodium_mprotect_noaccess(memory);
}
#endif

namespace {

namespace fs = std::filesystem;

struct CredentialEventProbe {
    std::vector<std::pair<QString, passwall::services::CredentialMutation>> events;
    QMetaObject::Connection connection;

    CredentialEventProbe()
    {
        connection = QObject::connect(
            &passwall::services::CredentialService::events(),
            &passwall::services::CredentialEvents::committed,
            [this](const QString& path, passwall::services::CredentialMutation mutation, quint64) {
                events.emplace_back(path, mutation);
            });
    }

    ~CredentialEventProbe() { QObject::disconnect(connection); }
};

template <typename T>
concept HasPasswordMember = requires(T value) {
    value.password;
};

template <typename T>
concept HasNotesMember = requires(T value) {
    value.notes;
};

static_assert(!HasPasswordMember<passwall::models::CredentialSummary>);
static_assert(!HasNotesMember<passwall::models::CredentialSummary>);

class CredentialServiceTest : public ::testing::Test {
protected:
    fs::path databasePath;
    passwall::services::VaultFileIdentity identity;
    passwall::services::VaultKeyMetadata metadata;
    std::unique_ptr<passwall::core::SecureBuffer> dataKey;

    void SetUp() override {
        const auto timestamp =
            std::chrono::steady_clock::now().time_since_epoch().count();

        databasePath =
            fs::temp_directory_path() /
            ("passwall_credential_test_" +
             std::to_string(timestamp) + ".db");

        std::string error;

        ASSERT_TRUE(
            passwall::storage::VaultStorage::createSchema(
                databasePath.string(), error))
            << error;

        dataKey = std::make_unique<passwall::core::SecureBuffer>(0);

        const std::string masterPassword = "test-master-password";

        const auto result = passwall::services::VaultKeyService::create(
            std::span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(
                    masterPassword.data()),
                masterPassword.size()),
            metadata,
            *dataKey);

        ASSERT_EQ(static_cast<int>(result), 0)
            << "La création de la clé du coffre a échoué.";

        ASSERT_TRUE(
            passwall::storage::VaultStorage::writeMetadata(
                databasePath.string(), metadata, error))
            << error;
        QString identityError;
        ASSERT_TRUE(passwall::services::VaultPreferencesStore::inspectVault(
            QString::fromStdString(databasePath.string()), identity, identityError))
            << identityError.toStdString();
    }

    void TearDown() override {
        dataKey.reset();

        std::error_code error;
        fs::remove(databasePath, error);
        fs::remove(databasePath.string() + "-journal", error);
        fs::remove(databasePath.string() + "-wal", error);
        fs::remove(databasePath.string() + "-shm", error);
    }

    std::string persistentBytes() const {
        std::ifstream file(databasePath, std::ios::binary);
        EXPECT_TRUE(file.is_open());
        return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    }
};

passwall::models::Credential validationCredential()
{
    passwall::models::Credential credential;
    credential.id.fill(0x71);
    credential.version = 97;
    credential.title = "Titre fictif";
    credential.username = "utilisateur-fictif";
    credential.password = "fictitious-validation-password";
    return credential;
}

bool sameCredential(const passwall::models::Credential& first,
                    const passwall::models::Credential& second)
{
    return first.id == second.id && first.version == second.version
        && first.title == second.title && first.username == second.username
        && first.password == second.password && first.url == second.url
        && first.notes == second.notes;
}

struct InvalidRequiredField {
    passwall::models::Credential::Field passwall::models::Credential::* member;
    std::string value;
};

std::array<InvalidRequiredField, 7> invalidRequiredFields()
{
    using passwall::models::Credential;
    return {{{&Credential::title, ""}, {&Credential::username, ""},
             {&Credential::password, ""}, {&Credential::title, " \t\r\n "},
             {&Credential::username, " \t\r\n "},
             {&Credential::title, "\xC2\xA0\xE3\x80\x80"},
             {&Credential::username, "\xE2\x80\xAF\xE2\x80\xA8"}}};
}

TEST(CredentialValidationTest, RejectsEveryUnicodeWhitespaceWithoutMutatingFields)
{
    const std::array<const char*, 26> whitespace = {
        " ", "\t", "\n", "\v", "\f", "\r", "\xC2\x85", "\xC2\xA0",
        "\xE1\x9A\x80", "\xE2\x80\x80", "\xE2\x80\x81", "\xE2\x80\x82",
        "\xE2\x80\x83", "\xE2\x80\x84", "\xE2\x80\x85", "\xE2\x80\x86",
        "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89", "\xE2\x80\x8A",
        "\xE2\x80\xA8", "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F",
        "\xE3\x80\x80", " \t\xC2\xA0\xE3\x80\x80"
    };
    std::size_t qtWhitespaceCount = 0;
    for (char32_t codepoint = 0; codepoint <= 0xffff; ++codepoint)
        if (QChar::isSpace(codepoint))
            ++qtWhitespaceCount;
    EXPECT_EQ(qtWhitespaceCount, whitespace.size() - 1);
    for (const auto* space : whitespace) {
        // Référence Qt indépendante pour la classification des blancs.
        EXPECT_TRUE(QString::fromUtf8(space).trimmed().isEmpty());
        for (const auto member : {&passwall::models::Credential::title,
                                  &passwall::models::Credential::username}) {
            auto credential = validationCredential();
            credential.*member = space;
            const auto before = passwall::test::clone(credential);
            std::string error;
            EXPECT_FALSE(passwall::services::CredentialService::validate(credential, error));
            EXPECT_FALSE(error.empty());
            EXPECT_TRUE(error.find(credential.password) == std::string::npos);
            EXPECT_TRUE(sameCredential(credential, before));
        }
    }
}

TEST_F(CredentialServiceTest, RequiredFieldsRejectAdditionWithoutWritingAndAllowRetry)
{
    using passwall::services::CredentialService;
    const auto before = persistentBytes();
    for (const auto& invalid : invalidRequiredFields()) {
        auto credential = validationCredential();
        credential.*(invalid.member) = invalid.value;
        const auto sourceBefore = passwall::test::clone(credential);
        std::string validationError;
        EXPECT_FALSE(CredentialService::validate(credential, validationError));
        std::string error;
        EXPECT_FALSE(CredentialService::add(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_FALSE(error.empty());
        EXPECT_TRUE(error == validationError);
        EXPECT_TRUE(sameCredential(credential, sourceBefore));
        EXPECT_TRUE(persistentBytes() == before);
    }
    auto valid = validationCredential();
    std::string error;
    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, valid, error, passwall::services::BackupTriggerMode::Generational, &identity));
    EXPECT_TRUE(error.empty());
}

TEST_F(CredentialServiceTest, RequiredFieldsRejectUpdateWithoutWritingAndAllowRetry)
{
    using passwall::services::CredentialService;
    auto original = validationCredential();
    std::string error;
    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity));
    const auto before = persistentBytes();
    for (const auto& invalid : invalidRequiredFields()) {
        auto credential = passwall::test::clone(original);
        credential.*(invalid.member) = invalid.value;
        const auto sourceBefore = passwall::test::clone(credential);
        std::string validationError;
        EXPECT_FALSE(CredentialService::validate(credential, validationError));
        EXPECT_FALSE(CredentialService::update(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_FALSE(error.empty());
        EXPECT_TRUE(error == validationError);
        EXPECT_TRUE(sameCredential(credential, sourceBefore));
        EXPECT_TRUE(persistentBytes() == before);
    }
    original.title = "Titre fictif modifié";
    const auto sourceBefore = passwall::test::clone(original);
    ASSERT_TRUE(CredentialService::update(databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity));
    EXPECT_TRUE(error.empty());
    EXPECT_TRUE(sameCredential(original, sourceBefore));
}

#ifdef __linux__
TEST_F(CredentialServiceTest, KeyProtectionFailurePreventsPublicationAtCreationAndUnlock)
{
    using namespace passwall;
    const std::string master = "test-master-password";
    const std::span<const unsigned char> password(
        reinterpret_cast<const unsigned char*>(master.data()), master.size());
    core::SecureBuffer output(32);
    services::VaultKeyMetadata candidate = metadata;
    for (int stage = 1; stage <= 6; ++stage) {
        ScopedNoaccessRefusal refusal(stage);
        EXPECT_EQ(services::VaultKeyService::create(password, candidate, output),
            core::CryptoError::MemoryAccessProtectionFailed);
        EXPECT_EQ(denyNoaccessCountdown, 0);
        EXPECT_TRUE(output.empty());
        EXPECT_EQ(candidate.vaultId, (services::VaultKeyMetadata{}.vaultId));
        EXPECT_EQ(candidate.wrappedDek, (services::VaultKeyMetadata{}.wrappedDek));
    }
    for (int stage = 1; stage <= 4; ++stage) {
        ScopedNoaccessRefusal refusal(stage);
        EXPECT_EQ(services::VaultKeyService::unlock(password, metadata, output),
            core::CryptoError::MemoryAccessProtectionFailed);
        EXPECT_EQ(denyNoaccessCountdown, 0);
        EXPECT_TRUE(output.empty());
    }
    ASSERT_EQ(services::VaultKeyService::unlock(password, metadata, output), core::CryptoError::None);
    EXPECT_TRUE(output.sealed());
}

TEST_F(CredentialServiceTest, KeyProtectionFailureDiscardsReadAndPartialSummaryResults)
{
    using namespace passwall::services;
    auto first = validationCredential();
    auto second = validationCredential();
    second.title = "Second fictitious entry";
    std::string error;
    const auto path = databasePath.string();
    ASSERT_TRUE(CredentialService::add(path, *dataKey, first, error, BackupTriggerMode::Generational, &identity)) << error;
    ASSERT_TRUE(CredentialService::add(path, *dataKey, second, error, BackupTriggerMode::Generational, &identity)) << error;
    const auto before = persistentBytes();
    CredentialEventProbe probe;
    CredentialFailure failure{};
    auto loaded = passwall::test::clone(first);
    {
        ScopedNoaccessRefusal refusal(1);
        EXPECT_FALSE(CredentialService::get(path, *dataKey, first.id, loaded, error, &failure));
        EXPECT_EQ(denyNoaccessCountdown, 0);
        EXPECT_EQ(failure, CredentialFailure::MemoryProtectionLost);
        EXPECT_TRUE(dataKey->empty());
        EXPECT_TRUE(loaded.password.empty()); EXPECT_TRUE(loaded.username.empty());
    }
    EXPECT_FALSE(CredentialService::get(path, *dataKey, first.id, loaded, error));
    ASSERT_TRUE(VaultLifecycleService::unlockVault(path, "test-master-password", *dataKey, error)) << error;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(path, *dataKey, summaries, error));
    ASSERT_EQ(summaries.size(), 2u);
    {
        ScopedNoaccessRefusal refusal(2); // First decrypted summary succeeds.
        EXPECT_FALSE(CredentialService::listSummaries(path, *dataKey, summaries, error, &failure));
        EXPECT_EQ(denyNoaccessCountdown, 0);
        EXPECT_EQ(failure, CredentialFailure::MemoryProtectionLost);
        EXPECT_TRUE(dataKey->empty()); EXPECT_TRUE(summaries.empty());
    }
    EXPECT_EQ(persistentBytes(), before);
    EXPECT_TRUE(probe.events.empty());
}

TEST_F(CredentialServiceTest, KeyProtectionFailureBeforeCommitRevokesKeyAndPreservesDatabase)
{
    using namespace passwall::services;
    auto existing = validationCredential();
    std::string error;
    const auto path = databasePath.string();
    ASSERT_TRUE(CredentialService::add(path, *dataKey, existing, error, BackupTriggerMode::Generational, &identity)) << error;
    const auto before = persistentBytes();
    CredentialEventProbe probe;
    for (int operation = 0; operation < 3; ++operation) {
        SCOPED_TRACE(operation);
        auto incoming = validationCredential();
        const auto initial = passwall::test::clone(incoming);
        auto changed = passwall::test::clone(existing);
        changed.password = "fictitious-replacement-password";
        CredentialFailure failure{};
        {
            // For update, fail after encryption, not the initial authenticated
            // read of the previous entry. The transaction is already active.
            ScopedNoaccessRefusal refusal(operation == 1 ? 2 : 1);
            const bool success = operation == 0
                ? CredentialService::add(path, *dataKey, incoming, error, BackupTriggerMode::Generational, &identity, &failure)
                : operation == 1
                    ? CredentialService::update(path, *dataKey, changed, error, BackupTriggerMode::Generational, &identity, &failure)
                    : CredentialService::remove(path, *dataKey, existing.id, error, BackupTriggerMode::Generational, &identity, &failure);
            EXPECT_FALSE(success);
            EXPECT_EQ(denyNoaccessCountdown, 0);
            EXPECT_EQ(failure, CredentialFailure::MemoryProtectionLost) << error;
            EXPECT_TRUE(dataKey->empty());
            EXPECT_TRUE(sameCredential(incoming, initial));
        }
        EXPECT_EQ(persistentBytes(), before);
        EXPECT_TRUE(probe.events.empty());
        ASSERT_TRUE(VaultLifecycleService::unlockVault(path, "test-master-password", *dataKey, error)) << error;
        passwall::models::Credential loaded;
        ASSERT_TRUE(CredentialService::get(path, *dataKey, existing.id, loaded, error)) << error;
        EXPECT_TRUE(sameCredential(loaded, existing));
    }
}

TEST_F(CredentialServiceTest, RealMemlockRefusalPreservesCommittedEntriesAndAllowsRetry)
{
    using namespace passwall::services;
    auto existing = validationCredential();
    std::string error;
    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, existing, error, BackupTriggerMode::Generational, &identity)) << error;
    const auto before = persistentBytes();
    CredentialEventProbe probe;
    auto incoming = validationCredential();
    const auto incomingBefore = passwall::test::clone(incoming);
    auto changed = passwall::test::clone(existing);
    changed.password = "fictitious-new-password";
    auto deniedOutput = passwall::test::clone(incomingBefore);
    {
        struct RestoreLimit {
            rlimit saved{};
            bool active = false;
            ~RestoreLimit() { if (active) EXPECT_EQ(::setrlimit(RLIMIT_MEMLOCK, &saved), 0); }
        } limit;
        ASSERT_EQ(::getrlimit(RLIMIT_MEMLOCK, &limit.saved), 0);
        auto denied = limit.saved;
        denied.rlim_cur = 0;
        ASSERT_EQ(::setrlimit(RLIMIT_MEMLOCK, &denied), 0);
        limit.active = true;
        CredentialFailure failure{};
        EXPECT_FALSE(CredentialService::add(databasePath.string(), *dataKey, incoming, error, BackupTriggerMode::Generational, &identity, &failure));
        EXPECT_NE(error.find("verrouiller la mémoire"), std::string::npos) << error;
        EXPECT_EQ(failure, CredentialFailure::None);
        EXPECT_TRUE(sameCredential(incoming, incomingBefore));
        ASSERT_FALSE(dataKey->empty());
        EXPECT_FALSE(CredentialService::update(databasePath.string(), *dataKey, changed, error, BackupTriggerMode::Generational, &identity, &failure));
        EXPECT_NE(error.find("verrouiller la mémoire"), std::string::npos) << error;
        EXPECT_EQ(failure, CredentialFailure::None);
        ASSERT_FALSE(dataKey->empty());
        EXPECT_FALSE(CredentialService::remove(databasePath.string(), *dataKey, existing.id, error, BackupTriggerMode::Generational, &identity, &failure));
        EXPECT_NE(error.find("verrouiller la mémoire"), std::string::npos) << error;
        EXPECT_EQ(failure, CredentialFailure::None);
        ASSERT_FALSE(dataKey->empty());
        EXPECT_FALSE(CredentialService::get(databasePath.string(), *dataKey, existing.id, deniedOutput, error, &failure));
        EXPECT_TRUE(deniedOutput.password.empty());
        EXPECT_NE(error.find("verrouiller la mémoire"), std::string::npos) << error;
        EXPECT_EQ(failure, CredentialFailure::None);
        EXPECT_TRUE(probe.events.empty());
        EXPECT_EQ(persistentBytes(), before);
    }
    passwall::models::Credential loaded;
    ASSERT_TRUE(CredentialService::get(databasePath.string(), *dataKey, existing.id, loaded, error)) << error;
    EXPECT_TRUE(sameCredential(loaded, existing));
    ASSERT_TRUE(CredentialService::update(databasePath.string(), *dataKey, changed, error, BackupTriggerMode::Generational, &identity)) << error;
    EXPECT_EQ(probe.events.size(), 1u);
}
#endif

TEST_F(CredentialServiceTest, EmitsOneTypedNotificationAfterEachConfirmedCommit)
{
    using passwall::services::CredentialMutation;
    using passwall::services::CredentialService;

    CredentialEventProbe probe;
    auto credential = validationCredential();
    std::string error;

    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
    credential.title = "Titre fictif modifié après ajout";
    ASSERT_TRUE(CredentialService::update(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
    ASSERT_TRUE(CredentialService::remove(databasePath.string(), *dataKey, credential.id, error, passwall::services::BackupTriggerMode::Generational, &identity));

    ASSERT_EQ(probe.events.size(), 3u);
    const QString expectedPath = QString::fromStdString(databasePath.string());
    EXPECT_EQ(probe.events[0], std::make_pair(expectedPath, CredentialMutation::Added));
    EXPECT_EQ(probe.events[1], std::make_pair(expectedPath, CredentialMutation::Updated));
    EXPECT_EQ(probe.events[2], std::make_pair(expectedPath, CredentialMutation::Removed));
}

TEST_F(CredentialServiceTest, RejectedMutationDoesNotNotify)
{
    CredentialEventProbe probe;
    auto credential = validationCredential();
    credential.password.clear();
    std::string error;

    EXPECT_FALSE(passwall::services::CredentialService::add(
        databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
    EXPECT_TRUE(probe.events.empty());
}

TEST_F(CredentialServiceTest, RequiredFieldsPreserveExactPasswordsAndOptionalFields)
{
    using passwall::services::CredentialService;
    const std::array<std::string, 4> passwords = {
        " ", " \t\n ", "  fictitious-exact-password  ", "\xC2\xA0"
    };
    for (const auto& password : passwords) {
        auto credential = validationCredential();
        credential.title = "  Titre fictif  ";
        credential.username = "\xC2\xA0utilisateur-fictif\xC2\xA0";
        credential.password = password;
        const auto sourceBefore = passwall::test::clone(credential);
        std::string error;
        ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_TRUE(credential.title == sourceBefore.title);
        EXPECT_TRUE(credential.username == sourceBefore.username);
        EXPECT_TRUE(credential.password == password);
        passwall::models::Credential loaded;
        ASSERT_TRUE(CredentialService::get(databasePath.string(), *dataKey, credential.id, loaded, error));
        EXPECT_TRUE(sameCredential(loaded, credential));
        credential.password = password + " ";
        const auto beforeUpdate = passwall::test::clone(credential);
        ASSERT_TRUE(CredentialService::update(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_TRUE(sameCredential(credential, beforeUpdate));
        ASSERT_TRUE(CredentialService::get(databasePath.string(), *dataKey, credential.id, loaded, error));
        EXPECT_TRUE(sameCredential(loaded, credential));
        EXPECT_TRUE(loaded.url.empty());
        EXPECT_TRUE(loaded.notes.empty());
    }
}

TEST_F(CredentialServiceTest, R034FieldLimitsRejectAddAndUpdateWithoutWriting)
{
    using passwall::models::Credential;
    using passwall::services::CredentialService;
    auto original = validationCredential();
    std::string error;
    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity));
    const auto before = persistentBytes();
    CredentialEventProbe events;
    struct Field { Credential::Field Credential::*member; std::size_t maximum; };
    constexpr Field fields[]{{&Credential::title, 50}, {&Credential::url, 2048},
        {&Credential::username, 256}, {&Credential::password, 256}, {&Credential::notes, 1024}};
    for (const auto& field : fields) {
        auto credential = passwall::test::clone(original);
        (credential.*field.member).assign(field.maximum + 1, 'x');
        const auto sourceBefore = passwall::test::clone(credential);
        std::string validationError;
        ASSERT_FALSE(CredentialService::validate(credential, validationError));
        EXPECT_FALSE(CredentialService::add(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_EQ(error, validationError);
        EXPECT_FALSE(CredentialService::update(databasePath.string(), *dataKey, credential, error, passwall::services::BackupTriggerMode::Generational, &identity));
        EXPECT_EQ(error, validationError);
        EXPECT_TRUE(sameCredential(credential, sourceBefore));
        EXPECT_TRUE(persistentBytes() == before);
        EXPECT_TRUE(events.events.empty());
    }
    original.notes.assign(1024, 'x');
    ASSERT_TRUE(CredentialService::update(databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity));
}

TEST(CredentialValidationTest, R034CountsUnicodeScalarsAndRejectsMalformedUtf8InEveryField)
{
    using passwall::models::Credential;
    using passwall::services::CredentialService;
    struct Field { Credential::Field Credential::*member; std::size_t maximum; };
    constexpr Field fields[]{{&Credential::title, 50}, {&Credential::url, 2048},
        {&Credential::username, 256}, {&Credential::password, 256}, {&Credential::notes, 1024}};
    std::string error;
    for (const auto& field : fields) {
        for (const char* scalar : {"x", "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x94\x91"}) {
            auto credential = validationCredential();
            auto& text = credential.*field.member;
            text.clear();
            for (std::size_t i = 0; i < field.maximum; ++i) text += scalar;
            const auto before = passwall::test::clone(credential);
            ASSERT_TRUE(CredentialService::validate(credential, error)) << error;
            EXPECT_TRUE(sameCredential(credential, before));
            text += scalar;
            EXPECT_FALSE(CredentialService::validate(credential, error));
        }
        for (const char* malformed : {"\x80", "\xC0\xAF", "\xE0\x80\x80", "\xED\xA0\x80",
                                     "\xF0\x80\x80\x80", "\xF4\x90\x80\x80", "\xF0\x9F", "\xFF"}) {
            auto credential = validationCredential();
            credential.*field.member = malformed;
            const auto before = passwall::test::clone(credential);
            EXPECT_FALSE(CredentialService::validate(credential, error));
            EXPECT_TRUE(sameCredential(credential, before));
        }
    }
    auto credential = validationCredential();
    credential.password = std::string("a\0b", 3); // no normalization/truncation of secret bytes
    EXPECT_TRUE(CredentialService::validate(credential, error));
    credential.password = "e\xCC\x81"; // two code points, not one grapheme
    EXPECT_TRUE(CredentialService::validate(credential, error));
}

TEST_F(CredentialServiceTest, R034MaximumSerializedEntryRoundTripsWithoutTruncation)
{
    using namespace passwall;
    const auto repeat = [](std::size_t count) {
        std::string result;
        for (std::size_t i = 0; i < count; ++i) result += "\xF0\x9F\x94\x91";
        return result;
    };
    models::Credential entry;
    entry.title = repeat(50); entry.url = repeat(2048); entry.username = repeat(256);
    entry.password = repeat(256); entry.notes = repeat(1024);
    std::string error;
    ASSERT_TRUE(services::CredentialService::add(databasePath.string(), *dataKey, entry, error,
        services::BackupTriggerMode::Generational, &identity)) << error;
    models::Credential loaded;
    ASSERT_TRUE(services::CredentialService::get(databasePath.string(), *dataKey, entry.id, loaded, error)) << error;
    EXPECT_TRUE(sameCredential(loaded, entry));
    ASSERT_TRUE(services::CredentialService::update(databasePath.string(), *dataKey, entry, error,
        services::BackupTriggerMode::Generational, &identity)) << error;
    sqlite3* raw = nullptr;
    ASSERT_EQ(sqlite3_open_v2(databasePath.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr), SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db(raw, sqlite3_close_v2);
    sqlite3_stmt* statement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(raw, "SELECT length(ciphertext) FROM entries;", -1, &statement, nullptr), SQLITE_OK);
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(statement, sqlite3_finalize);
    ASSERT_EQ(sqlite3_step(statement), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(statement, 0), 14576);
    query.reset(); db.reset();
    core::SecureBuffer unlocked(0);
    ASSERT_TRUE(services::VaultLifecycleService::unlockVault(databasePath.string(), "test-master-password", unlocked, error)) << error;
    ASSERT_TRUE(services::CredentialService::get(databasePath.string(), unlocked, entry.id, loaded, error));
    EXPECT_TRUE(sameCredential(loaded, entry));
}

TEST_F(CredentialServiceTest, R034AuthenticatedButInvalidPlaintextIsRefused)
{
    using namespace passwall;
    auto entry = validationCredential();
    std::string error;
    ASSERT_TRUE(services::CredentialService::add(databasePath.string(), *dataKey, entry, error,
        services::BackupTriggerMode::Generational, &identity)) << error;
    // Independently construct V1 plaintext + AAD. A valid AEAD tag is not
    // sufficient to accept a malformed or out-of-policy entry.
    std::array<unsigned char, 52> aad{};
    std::copy(metadata.vaultId.begin(), metadata.vaultId.end(), aad.begin());
    std::copy(entry.id.begin(), entry.id.end(), aad.begin() + 16);
    aad[32] = 1;
    constexpr char purpose[] = "PW-ENTRY-ENC-v1";
    static_assert(sizeof(purpose) == 16);
    std::copy_n(purpose, sizeof(purpose), aad.begin() + 36);
    for (const std::string title : {std::string(51, 't'), std::string("\xED\xA0\x80"), std::string(" ")}) {
        const std::array<std::string, 5> fields{title, "", "u", "p", ""};
        std::vector<unsigned char> plain{'P','W','C','1'};
        for (const auto& field : fields) {
            const auto length = static_cast<std::uint32_t>(field.size());
            for (unsigned shift = 0; shift < 32; shift += 8)
                plain.push_back(static_cast<unsigned char>(length >> shift));
        }
        for (const auto& field : fields) plain.insert(plain.end(), field.begin(), field.end());
        core::EncryptedData encrypted;
        auto access = dataKey->readAccess();
        ASSERT_TRUE(access);
        ASSERT_EQ(core::CryptoEngine::encrypt(plain, aad,
            access.bytes(), encrypted), core::CryptoError::None);
        ASSERT_TRUE(access.finish());
        sqlite3* raw = nullptr;
        ASSERT_EQ(sqlite3_open(databasePath.c_str(), &raw), SQLITE_OK);
        std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db(raw, sqlite3_close_v2);
        sqlite3_stmt* statement = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(raw, "UPDATE entries SET nonce=?,ciphertext=?;", -1, &statement, nullptr), SQLITE_OK);
        std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(statement, sqlite3_finalize);
        ASSERT_EQ(sqlite3_bind_blob(statement, 1, encrypted.nonce.data(), static_cast<int>(encrypted.nonce.size()), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_bind_blob(statement, 2, encrypted.ciphertext.data(), static_cast<int>(encrypted.ciphertext.size()), SQLITE_TRANSIENT), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(statement), SQLITE_DONE);
        query.reset(); db.reset();
        auto rejected = validationCredential();
        services::CredentialFailure failure{};
        EXPECT_FALSE(services::CredentialService::get(databasePath.string(), *dataKey, entry.id, rejected, error, &failure));
        EXPECT_EQ(failure, services::CredentialFailure::UnsafeVault);
        EXPECT_TRUE(rejected.title.empty()); EXPECT_TRUE(rejected.password.empty());
        core::SecureBuffer unlocked(0);
        EXPECT_FALSE(services::VaultLifecycleService::unlockVault(databasePath.string(), "test-master-password", unlocked, error));
        EXPECT_TRUE(unlocked.empty());
    }
}

TEST_F(CredentialServiceTest, CompleteCredentialLifecycle) {
    using passwall::models::Credential;
    using passwall::services::CredentialService;

    std::string error;

    // 1. Ajouter un identifiant.
    Credential original;
    original.title = "Compte de test";
    original.url = "https://example.test";
    original.username = "utilisateur-test";
    original.password = "secret-test-93x";
    original.notes = "Note confidentielle";

    ASSERT_TRUE(
        CredentialService::add(
            databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity))
        << error;

    EXPECT_NE(
        original.id,
        passwall::models::EntryId{});

    // 2. Lire l'identifiant ajouté.
    Credential loaded;

    ASSERT_TRUE(
        CredentialService::get(
            databasePath.string(),
            *dataKey,
            original.id,
            loaded,
            error))
        << error;

    EXPECT_EQ(loaded.id, original.id);
    EXPECT_EQ(loaded.title, original.title);
    EXPECT_EQ(loaded.url, original.url);
    EXPECT_EQ(loaded.username, original.username);
    EXPECT_EQ(loaded.password, original.password);
    EXPECT_EQ(loaded.notes, original.notes);

    // 3. Vérifier la liste des identifiants.
    std::vector<Credential> credentials;

    ASSERT_TRUE(
        CredentialService::list(
            databasePath.string(), *dataKey, credentials, error))
        << error;

    ASSERT_EQ(credentials.size(), 1U);
    EXPECT_EQ(credentials.front().id, original.id);

    // 4. Une mauvaise clé ne doit pas déchiffrer l'identifiant.
    passwall::core::SecureBuffer wrongKey(32);
    sodium_memzero(wrongKey.data(), wrongKey.size());
    wrongKey.data()[0] = 0xA5;

    Credential rejected;
    std::string wrongKeyError;

    EXPECT_FALSE(
        CredentialService::get(
            databasePath.string(),
            wrongKey,
            original.id,
            rejected,
            wrongKeyError));

    // 5. Modifier l'identifiant.
    Credential updated = passwall::test::clone(loaded);
    updated.title = "Compte modifié";
    updated.password = "nouveau-secret-74z";
    updated.notes = "Note mise à jour";

    ASSERT_TRUE(
        CredentialService::update(
            databasePath.string(), *dataKey, updated, error, passwall::services::BackupTriggerMode::Generational, &identity))
        << error;

    Credential reloaded;

    ASSERT_TRUE(
        CredentialService::get(
            databasePath.string(),
            *dataKey,
            original.id,
            reloaded,
            error))
        << error;

    EXPECT_EQ(reloaded.title, updated.title);
    EXPECT_EQ(reloaded.password, updated.password);
    EXPECT_EQ(reloaded.notes, updated.notes);

    // 6. Vérifier que les secrets ne sont pas stockés en clair.
    std::ifstream file(databasePath, std::ios::binary);

    ASSERT_TRUE(file.is_open());

const std::string databaseContents{
    std::istreambuf_iterator<char>(file),
    std::istreambuf_iterator<char>()
};

    EXPECT_EQ(
        databaseContents.find("nouveau-secret-74z"),
        std::string::npos);

    EXPECT_EQ(
        databaseContents.find("utilisateur-test"),
        std::string::npos);

    // 7. Supprimer l'identifiant.
    ASSERT_TRUE(
        CredentialService::remove(
            databasePath.string(),
            *dataKey,
            original.id,
            error, passwall::services::BackupTriggerMode::Generational, &identity))
        << error;

    credentials.clear();

    ASSERT_TRUE(
        CredentialService::list(
            databasePath.string(), *dataKey, credentials, error))
        << error;

    EXPECT_TRUE(credentials.empty());

    Credential deleted;
    std::string deletedError;

    EXPECT_FALSE(
        CredentialService::get(
            databasePath.string(),
            *dataKey,
            original.id,
            deleted,
            deletedError));
}


TEST_F(CredentialServiceTest, GetClearsPreviousOutputWhenUnlockKeyIsInvalid) {
    using namespace passwall;

    std::string error;
    models::Credential stored;
    stored.title = "Compte de test";
    stored.url = "https://example.test";
    stored.username = "test-user";
    stored.password = "stored-secret";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, stored, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    models::Credential output;
    output.title = "Ancien titre";
    output.url = "https://old.example";
    output.username = "old-user";
    output.password = "old-secret";
    output.notes = "Anciennes notes";

    core::SecureBuffer wrongKey(32);
    sodium_memzero(wrongKey.data(), wrongKey.size());
    wrongKey.data()[0] = 0xA5;

    std::string getError;
    EXPECT_FALSE(services::CredentialService::get(
        databasePath.string(), wrongKey, stored.id, output, getError));

    EXPECT_TRUE(output.title.empty());
    EXPECT_TRUE(output.url.empty());
    EXPECT_TRUE(output.username.empty());
    EXPECT_TRUE(output.password.empty());
    EXPECT_TRUE(output.notes.empty());
    EXPECT_EQ(output.id, models::EntryId{});
}

TEST_F(CredentialServiceTest, ListClearsPreviousResultsWhenUnlockKeyIsInvalid) {
    using namespace passwall;

    // Il faut au moins une entrée pour que list() tente un déchiffrement.
    std::string error;
    models::Credential stored;
    stored.title = "Compte de test";
    stored.url = "https://list-wrong-key.example";
    stored.username = "test-user";
    stored.password = "stored-secret";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, stored, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    std::vector<models::Credential> output(1);
    output.front().title = "Ancien titre";
    output.front().username = "old-user";
    output.front().password = "old-secret";
    output.front().notes = "Anciennes notes";

    core::SecureBuffer wrongKey(32);
    sodium_memzero(wrongKey.data(), wrongKey.size());
    wrongKey.data()[0] = 0xA5;

    std::string listError;
    EXPECT_FALSE(services::CredentialService::list(
        databasePath.string(), wrongKey, output, listError));
    EXPECT_TRUE(output.empty());
}

TEST_F(CredentialServiceTest, ListsSummariesWithoutSecrets) {
    using namespace passwall;

    std::string error;
    models::Credential first;
    first.title = "Premier compte";
    first.url = "https://first.example";
    first.username = "first-user";
    first.password = "first-secret";
    first.notes = "Premières notes";

    models::Credential second;
    second.title = "Second compte";
    second.url = "https://second.example";
    second.username = "second-user";
    second.password = "second-secret";
    second.notes = "Secondes notes";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, first, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;
    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, second, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    std::vector<models::CredentialSummary> summaries;
    ASSERT_TRUE(services::CredentialService::listSummaries(
        databasePath.string(), *dataKey, summaries, error)) << error;

    ASSERT_EQ(summaries.size(), 2U);

    const auto findSummary = [&summaries](const models::EntryId& id)
        -> const models::CredentialSummary* {
        for (const auto& summary : summaries) {
            if (summary.id == id) {
                return &summary;
            }
        }
        return nullptr;
    };

    const auto* firstSummary = findSummary(first.id);
    ASSERT_NE(firstSummary, nullptr);
    EXPECT_EQ(firstSummary->version, first.version);
    EXPECT_EQ(firstSummary->title.view(), first.title.view());
    EXPECT_EQ(firstSummary->url.view(), first.url.view());
    EXPECT_EQ(firstSummary->username.view(), first.username.view());

    const auto* secondSummary = findSummary(second.id);
    ASSERT_NE(secondSummary, nullptr);
    EXPECT_EQ(secondSummary->version, second.version);
    EXPECT_EQ(secondSummary->title.view(), second.title.view());
    EXPECT_EQ(secondSummary->url.view(), second.url.view());
    EXPECT_EQ(secondSummary->username.view(), second.username.view());
}

TEST_F(CredentialServiceTest, ListSummariesClearsPreviousResultsWhenUnlockKeyIsInvalid) {
    using namespace passwall;

    std::string error;
    models::Credential stored;
    stored.title = "Compte de test";
    stored.url = "https://summary-wrong-key.example";
    stored.username = "test-user";
    stored.password = "stored-secret";
    stored.notes = "Notes confidentielles";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, stored, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    std::vector<models::CredentialSummary> output(1);
    output.front().title = "Ancien titre";
    output.front().url = "https://old.example";
    output.front().username = "old-user";

    core::SecureBuffer wrongKey(32);
    sodium_memzero(wrongKey.data(), wrongKey.size());
    wrongKey.data()[0] = 0xA5;

    std::string listError;
    EXPECT_FALSE(services::CredentialService::listSummaries(
        databasePath.string(), wrongKey, output, listError));
    EXPECT_TRUE(output.empty());
    EXPECT_FALSE(listError.empty());
}

TEST_F(CredentialServiceTest,
       ListSummariesRejectsTamperedEntryWithoutReturningPartialResults) {
    using namespace passwall;

    std::string error;
    models::Credential first;
    first.title = "Premier compte";
    first.url = "https://first-tamper.example";
    first.username = "first-user";
    first.password = "first-secret";

    models::Credential second;
    second.title = "Second compte";
    second.url = "https://second-tamper.example";
    second.username = "second-user";
    second.password = "second-secret";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, first, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;
    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, second, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    sqlite3* database = nullptr;
    ASSERT_EQ(sqlite3_open(databasePath.c_str(), &database), SQLITE_OK);
    ASSERT_NE(database, nullptr);

    sqlite3_stmt* orderedEntriesStatement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(
        database,
        "SELECT entry_id FROM entries ORDER BY entry_id;",
        -1,
        &orderedEntriesStatement,
        nullptr), SQLITE_OK);

    std::vector<models::EntryId> orderedEntryIds;

    while (true) {
        const int stepResult = sqlite3_step(orderedEntriesStatement);

        if (stepResult == SQLITE_DONE) {
            break;
        }

        ASSERT_EQ(stepResult, SQLITE_ROW);
        ASSERT_EQ(sqlite3_column_type(orderedEntriesStatement, 0), SQLITE_BLOB);
        ASSERT_EQ(
            sqlite3_column_bytes(orderedEntriesStatement, 0),
            static_cast<int>(models::EntryIdSize));

        const auto* entryId = static_cast<const unsigned char*>(
            sqlite3_column_blob(orderedEntriesStatement, 0));
        ASSERT_NE(entryId, nullptr);

        models::EntryId orderedEntryId{};
        std::copy_n(entryId, orderedEntryId.size(), orderedEntryId.begin());
        orderedEntryIds.push_back(orderedEntryId);
    }

    sqlite3_finalize(orderedEntriesStatement);

    ASSERT_EQ(orderedEntryIds.size(), 2U);

    sqlite3_stmt* updateStatement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(
        database,
        "UPDATE entries SET ciphertext = "
        "substr(ciphertext, 1, length(ciphertext) - 1) "
        "WHERE entry_id = ?1",
        -1,
        &updateStatement,
        nullptr), SQLITE_OK);

    ASSERT_EQ(sqlite3_bind_blob(
        updateStatement, 1, orderedEntryIds[1].data(),
        static_cast<int>(orderedEntryIds[1].size()), SQLITE_TRANSIENT), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(updateStatement), SQLITE_DONE);
    ASSERT_EQ(sqlite3_changes(database), 1);
    sqlite3_finalize(updateStatement);
    sqlite3_close(database);

    std::vector<models::CredentialSummary> summaries(1);
    summaries.front().title = "Résumé précédent";

    std::string listError;
    EXPECT_FALSE(services::CredentialService::listSummaries(
        databasePath.string(), *dataKey, summaries, listError));
    EXPECT_TRUE(summaries.empty());
    EXPECT_FALSE(listError.empty());
}

TEST_F(CredentialServiceTest, ManagedCopiesAreReadableButNeverMutatedByBusinessServices) {
    using namespace passwall;
    using services::CredentialService;
    std::string error;
    auto original = validationCredential();
    ASSERT_TRUE(CredentialService::add(databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;
    QTemporaryDir root;
    ASSERT_TRUE(root.isValid());
    const QString series = root.filePath(QString(32, QChar('a')) + '/' + QString(64, QChar('b')));
    ASSERT_TRUE(QDir().mkpath(series));
    const QString managed = series + "/generation_1_2026-11-25_00-00-00.pwdb";
    const auto path = managed.toStdString();
    ASSERT_TRUE(QFile::copy(QString::fromStdString(databasePath.string()), managed));
    ASSERT_TRUE(QFile::setPermissions(managed, QFileDevice::ReadOwner));
    const auto contents = persistentBytes();
    const auto unchanged = [&] {
        QFile file(managed);
        EXPECT_TRUE(file.open(QIODevice::ReadOnly));
        EXPECT_EQ(file.readAll().toStdString(), contents);
    };
    core::SecureBuffer opened(0);
    services::VaultFileIdentity managedIdentity;
    ASSERT_TRUE(services::VaultLifecycleService::unlockVault(path, "test-master-password", opened, error, &managedIdentity)) << error;
    ASSERT_FALSE(managedIdentity.vaultId.isEmpty());
    std::vector<models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(path, opened, summaries, error)) << error;
    ASSERT_EQ(summaries.size(), 1u);
    models::Credential read;
    ASSERT_TRUE(CredentialService::get(path, opened, original.id, read, error)) << error;
    EXPECT_EQ(read.password, original.password);
    ASSERT_TRUE(CredentialService::authenticateAll(path, opened, error)) << error;
    CredentialEventProbe events;
    {
        auto changed = passwall::test::clone(original); changed.title = "Refused change";
        EXPECT_FALSE(CredentialService::update(path, opened, changed, error, services::BackupTriggerMode::Generational, &managedIdentity));
        EXPECT_FALSE(CredentialService::add(path, opened, changed, error, services::BackupTriggerMode::Generational, &managedIdentity));
        EXPECT_FALSE(CredentialService::remove(path, opened, original.id, error, services::BackupTriggerMode::Generational, &managedIdentity));
    }
    EXPECT_FALSE(storage::VaultStorage::writeMetadata(path, metadata, error));
    EXPECT_FALSE(storage::VaultStorage::createSchema((series + "/new.pwdb").toStdString(), error));
    core::SecureBuffer refusedKey(0);
    EXPECT_FALSE(services::VaultLifecycleService::createVault((series + "/new-vault.pwdb").toStdString(),
        "test-master-password", refusedKey, error));
    EXPECT_FALSE(QFile::exists(series + "/new-vault.pwdb"));
    EXPECT_FALSE(QFile::exists(series + "/new.pwdb"));
    EXPECT_TRUE(events.events.empty());
    unchanged();
    // Refusal is enforced even if the managed file is OS-writable.
    ASSERT_TRUE(QFile::setPermissions(managed, QFileDevice::ReadOwner | QFileDevice::WriteOwner));
    EXPECT_FALSE(CredentialService::remove(path, opened, original.id, error, services::BackupTriggerMode::Generational, &managedIdentity));
    EXPECT_TRUE(events.events.empty()); unchanged();
#ifdef Q_OS_UNIX
    // A second physical name outside the managed zone must not allow an ordinary
    // read-write connection to the same backup, even for a logical read.
    const auto alias = root.filePath("alias.pwdb");
    std::error_code linkError;
    fs::create_hard_link(fs::path(path), fs::path(alias.toStdString()), linkError);
    ASSERT_FALSE(linkError) << linkError.message();
    services::VaultKeyMetadata aliasedMetadata;
    EXPECT_FALSE(storage::VaultStorage::readMetadata(alias.toStdString(), aliasedMetadata, error));
    EXPECT_FALSE(CredentialService::remove(alias.toStdString(), opened, original.id, error,
        services::BackupTriggerMode::Generational, &managedIdentity));
    EXPECT_TRUE(events.events.empty()); unchanged();
    ASSERT_TRUE(QFile::remove(alias));
#endif
    const auto copy = root.filePath("working.pwdb");
    ASSERT_TRUE(QFile::copy(managed, copy));
    core::SecureBuffer copyKey(0);
    services::VaultFileIdentity copyIdentity;
    ASSERT_TRUE(services::VaultLifecycleService::unlockVault(copy.toStdString(),
        "test-master-password", copyKey, error, &copyIdentity)) << error;
    auto changed = passwall::test::clone(original); changed.title = "Independent working copy";
    ASSERT_TRUE(CredentialService::update(copy.toStdString(), copyKey, changed, error,
        services::BackupTriggerMode::Generational, &copyIdentity)) << error;
    EXPECT_EQ(events.events.size(), 1u); unchanged();
}
TEST_F(CredentialServiceTest, ManagedConsultationRefusesSQLiteCompanionsWithoutDeletingThem) {
    using namespace passwall;
    QTemporaryDir root;
    ASSERT_TRUE(root.isValid());
    const QString series = root.filePath(QString(32, QChar('a')) + '/' + QString(64, QChar('b')));
    ASSERT_TRUE(QDir().mkpath(series));
    const QString managed = series + "/generation_2_2026-11-25_00-00-00.pwdb";
    ASSERT_TRUE(QFile::copy(QString::fromStdString(databasePath.string()), managed));
    for (const auto* suffix : {"-journal", "-wal", "-shm"}) {
        const QString path = managed + suffix;
        QFile companion(path);
        ASSERT_TRUE(companion.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        ASSERT_EQ(companion.write("keep", 4), 4); companion.close();
        std::string error;
        services::VaultKeyMetadata output;
        EXPECT_FALSE(storage::VaultStorage::readMetadata(managed.toStdString(), output, error));
        ASSERT_TRUE(companion.open(QIODevice::ReadOnly));
        EXPECT_EQ(companion.readAll(), QByteArray("keep")); companion.close();
        ASSERT_TRUE(companion.remove());
    }
    QFile file(managed); ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    EXPECT_EQ(file.readAll().toStdString(), persistentBytes());
}
TEST_F(CredentialServiceTest, ManagedConsultationRejectsWalHeaderBeforeOpeningSQLite) {
    using namespace passwall;
    QTemporaryDir root;
    ASSERT_TRUE(root.isValid());
    const QString series = root.filePath(QString(32, QChar('a')) + '/' + QString(64, QChar('b')));
    ASSERT_TRUE(QDir().mkpath(series));
    const QString managed = series + "/generation_3_2026-11-25_00-00-00.pwdb";
    ASSERT_TRUE(QFile::copy(QString::fromStdString(databasePath.string()), managed));
    QFile file(managed);
    ASSERT_TRUE(file.open(QIODevice::ReadWrite));
    ASSERT_TRUE(file.seek(18));
    ASSERT_EQ(file.write(QByteArray(2, '\x02')), 2);
    ASSERT_TRUE(file.flush());
    ASSERT_TRUE(file.seek(0));
    const auto before = file.readAll();
    file.close();
    std::string error;
    services::VaultKeyMetadata output;
    EXPECT_FALSE(storage::VaultStorage::readMetadata(managed.toStdString(), output, error));
    EXPECT_FALSE(QFile::exists(managed + "-wal"));
    EXPECT_FALSE(QFile::exists(managed + "-shm"));
    EXPECT_FALSE(QFile::exists(managed + "-journal"));
    ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    EXPECT_EQ(file.readAll(), before);
}
TEST(ManagedBackupZoneTest, RecognizesOldRootsAndRenamedFilesInsideSeriesWithoutRegistry) {
    const auto family = QString(32, QChar('a'));
    const auto series = QString(64, QChar('B'));
    const auto relative = family + '/' + series;
    EXPECT_TRUE(passwall::services::isManagedBackupZone("/old-root/" + relative + "/renamed.pwdb"));
    EXPECT_TRUE(passwall::services::isManagedBackupZone("/new-root/" + relative + "/nested/copy.pwdb"));
    EXPECT_FALSE(passwall::services::isManagedBackupZone("/outside/working.pwdb"));
    EXPECT_FALSE(passwall::services::isManagedBackupZone("/outside/" + family + "/bad-series/copy.pwdb"));
}

TEST_F(CredentialServiceTest, PersistsCredentialAfterVaultReopen) {
    using namespace passwall;

    std::string error;
    models::Credential original;
    original.title = "Compte persistant";
    original.url = "https://persistence.example";
    original.username = "persist-user";
    original.password = "persist-secret";
    original.notes = "Donnée conservée";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    // Relire les métadonnées depuis le fichier SQLite.
    services::VaultKeyMetadata reopenedMetadata;
    ASSERT_TRUE(storage::VaultStorage::readMetadata(
        databasePath.string(), reopenedMetadata, error)) << error;

    // Simuler un nouveau déverrouillage du coffre.
    const std::string masterPassword = "test-master-password";
    core::SecureBuffer reopenedKey(0);

    const auto unlockResult = services::VaultKeyService::unlock(
        std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(masterPassword.data()),
            masterPassword.size()),
        reopenedMetadata,
        reopenedKey);

    ASSERT_EQ(static_cast<int>(unlockResult), 0);

    models::Credential loaded;
    ASSERT_TRUE(services::CredentialService::get(
        databasePath.string(), reopenedKey, original.id, loaded, error))
        << error;

    EXPECT_EQ(loaded.title, original.title);
    EXPECT_EQ(loaded.url, original.url);
    EXPECT_EQ(loaded.username, original.username);
    EXPECT_EQ(loaded.password, original.password);
    EXPECT_EQ(loaded.notes, original.notes);
}

TEST_F(CredentialServiceTest, RejectsTamperedCiphertext) {
    using namespace passwall;

    std::string error;
    models::Credential original;
    original.title = "Compte à protéger";
    original.url = "https://tamper.example";
    original.username = "tamper-user";
    original.password = "tamper-secret";

    ASSERT_TRUE(services::CredentialService::add(
        databasePath.string(), *dataKey, original, error, passwall::services::BackupTriggerMode::Generational, &identity)) << error;

    sqlite3* database = nullptr;
    ASSERT_EQ(sqlite3_open(databasePath.c_str(), &database), SQLITE_OK);
    ASSERT_NE(database, nullptr);

    sqlite3_stmt* selectStatement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(
        database,
        "SELECT ciphertext FROM entries WHERE entry_id = ?1",
        -1,
        &selectStatement,
        nullptr), SQLITE_OK);

    ASSERT_EQ(sqlite3_bind_blob(
        selectStatement, 1, original.id.data(),
        static_cast<int>(original.id.size()), SQLITE_TRANSIENT), SQLITE_OK);

    ASSERT_EQ(sqlite3_step(selectStatement), SQLITE_ROW);

    const auto* blob = static_cast<const unsigned char*>(
        sqlite3_column_blob(selectStatement, 0));
    const int blobSize = sqlite3_column_bytes(selectStatement, 0);

    ASSERT_NE(blob, nullptr);
    ASSERT_GT(blobSize, 0);

    std::vector<unsigned char> modified(blob, blob + blobSize);
    sqlite3_finalize(selectStatement);
    selectStatement = nullptr;

    // Modifier le dernier octet du ciphertext.
    modified.back() ^= 0x01;

    sqlite3_stmt* updateStatement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(
        database,
        "UPDATE entries SET ciphertext = ?1 WHERE entry_id = ?2",
        -1,
        &updateStatement,
        nullptr), SQLITE_OK);

    ASSERT_EQ(sqlite3_bind_blob(
        updateStatement, 1, modified.data(),
        static_cast<int>(modified.size()), SQLITE_TRANSIENT), SQLITE_OK);

    ASSERT_EQ(sqlite3_bind_blob(
        updateStatement, 2, original.id.data(),
        static_cast<int>(original.id.size()), SQLITE_TRANSIENT), SQLITE_OK);

    ASSERT_EQ(sqlite3_step(updateStatement), SQLITE_DONE);
    EXPECT_EQ(sqlite3_changes(database), 1);

    sqlite3_finalize(updateStatement);
    sqlite3_close(database);

    // L'authentification AEAD doit détecter l'altération.
    models::Credential rejected;
    std::string tamperError;

    services::CredentialFailure failure{};
    EXPECT_FALSE(services::CredentialService::get(
        databasePath.string(), *dataKey, original.id, rejected, tamperError, &failure));
    EXPECT_EQ(failure, services::CredentialFailure::UnsafeVault);
    EXPECT_FALSE(services::CredentialService::update(databasePath.string(), *dataKey,
        original, tamperError, services::BackupTriggerMode::Generational, &identity, &failure));
    EXPECT_EQ(failure, services::CredentialFailure::UnsafeVault);
    EXPECT_TRUE(dataKey->empty());
    EXPECT_FALSE(services::VaultLifecycleService::unlockVault(databasePath.string(),
        "test-master-password", *dataKey, tamperError));
    EXPECT_TRUE(dataKey->empty());
}


TEST_F(CredentialServiceTest, R033UnlockRefusesStructuralIntegrityFailure) {
    using namespace passwall;
    std::string error;
    models::Credential entry;
    entry.title = "Fictitious"; entry.username = "test"; entry.password = "fictitious";
    ASSERT_TRUE(services::CredentialService::add(databasePath.string(), *dataKey,
        entry, error, services::BackupTriggerMode::Generational, &identity)) << error;
    sqlite3* raw = nullptr;
    ASSERT_EQ(sqlite3_open(databasePath.c_str(), &raw), SQLITE_OK);
    const int result = sqlite3_exec(raw,
        "PRAGMA ignore_check_constraints=ON; UPDATE entries SET entry_version=0;",
        nullptr, nullptr, nullptr);
    ASSERT_EQ(sqlite3_close(raw), SQLITE_OK);
    ASSERT_EQ(result, SQLITE_OK);
    core::SecureBuffer reopened(0);
    EXPECT_FALSE(services::VaultLifecycleService::unlockVault(databasePath.string(),
        "test-master-password", reopened, error));
    EXPECT_TRUE(reopened.empty());
    EXPECT_NE(error.find("integrity_check"), std::string::npos) << error;
}


} // namespace

#ifdef __linux__
TEST(CredentialValidationTest, PackedRecordOwnsLockedBytesAndRejectsReplacementWithoutLosingOldRecord)
{
    using passwall::models::Credential;
    static_assert(!std::is_copy_constructible_v<Credential>);
    static_assert(!std::is_copy_assignable_v<Credential>);
    auto lockedKiB = []() -> long {
        std::ifstream status("/proc/self/status");
        std::string label;
        while (status >> label) {
            if (label == "VmLck:") { long value = -1; return status >> value ? value : -1; }
            std::string line; std::getline(status, line);
        }
        return -1;
    };
    const auto baseline = lockedKiB();
    ASSERT_GE(baseline, 0);
    {
        Credential entry;
        entry.assignFields({"fictitious-title", "https://example.test", "fictitious-user", "fictitious-secret", "fictitious-notes"});
        const auto allocated = lockedKiB();
        ASSERT_GT(allocated, baseline);
        EXPECT_EQ(entry.url.data(), entry.title.data()+entry.title.size());
        EXPECT_EQ(entry.username.data(), entry.url.data()+entry.url.size());
        EXPECT_EQ(entry.password.data(), entry.username.data()+entry.username.size());
        EXPECT_EQ(entry.notes.data(), entry.password.data()+entry.password.size());
        auto moved = std::move(entry);
        EXPECT_TRUE(entry.password.empty());
        EXPECT_EQ(lockedKiB(), allocated);
        struct Limit {
            rlimit old{};
            bool changed = false;
            ~Limit() { if (changed) EXPECT_EQ(::setrlimit(RLIMIT_MEMLOCK, &old), 0); }
        } limit;
        ASSERT_EQ(::getrlimit(RLIMIT_MEMLOCK, &limit.old), 0);
        auto denied = limit.old; denied.rlim_cur = 0;
        ASSERT_EQ(::setrlimit(RLIMIT_MEMLOCK, &denied), 0);
        limit.changed = true;
        EXPECT_THROW(moved.password = "fictitious-replacement", passwall::core::MemoryProtectionError);
        EXPECT_EQ(moved.password.view(), "fictitious-secret");
        EXPECT_EQ(lockedKiB(), allocated);
    }
    EXPECT_EQ(lockedKiB(), baseline);
}
#endif
