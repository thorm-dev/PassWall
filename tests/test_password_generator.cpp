
#include "core/password_generator.hpp"

#include <gtest/gtest.h>

#include <string>
#include <string_view>
#include <type_traits>

using passwall::core::PasswordGenerator;
using passwall::core::PasswordOptions;

TEST(PasswordGenerator, GeneratesPasswordOfRequestedLength)
{
    PasswordOptions options;
    options.length = 32;

    passwall::core::SecureBuffer buffer(0);
    std::string error;

    ASSERT_TRUE(PasswordGenerator::generate(options, buffer, error))
        << error;
    const std::string_view password(reinterpret_cast<const char*>(buffer.data()), buffer.size());

    EXPECT_EQ(password.size(), 32);
}

TEST(PasswordGenerator, IncludesEverySelectedCharacterType)
{
    PasswordOptions options;
    options.length = 32;

    passwall::core::SecureBuffer buffer(0);
    std::string error;

    ASSERT_TRUE(PasswordGenerator::generate(options, buffer, error))
        << error;
    const std::string_view password(reinterpret_cast<const char*>(buffer.data()), buffer.size());

    EXPECT_TRUE(password.find_first_of("abcdefghijkmnopqrstuvwxyz")
                != std::string::npos);
    EXPECT_TRUE(password.find_first_of("ABCDEFGHJKLMNPQRSTUVWXYZ")
                != std::string::npos);
    EXPECT_TRUE(password.find_first_of("23456789")
                != std::string::npos);
    EXPECT_TRUE(password.find_first_of("!@#$%^&*()-_=+[]{}:,.?")
                != std::string::npos);
}

TEST(PasswordGenerator, SupportsOnlySelectedCharacterTypes)
{
    PasswordOptions options;
    options.length = 20;
    options.lowercase = false;
    options.uppercase = false;
    options.digits = true;
    options.symbols = false;

    passwall::core::SecureBuffer buffer(0);
    std::string error;

    ASSERT_TRUE(PasswordGenerator::generate(options, buffer, error))
        << error;
    const std::string_view password(reinterpret_cast<const char*>(buffer.data()), buffer.size());

    EXPECT_EQ(password.size(), 20);

    for (const char c : password) {
        EXPECT_NE(std::string("23456789").find(c), std::string::npos);
    }
}

TEST(PasswordGenerator, RejectsInvalidLength)
{
    PasswordOptions options;
    options.length = 4;

    passwall::core::SecureBuffer buffer(0);
    std::string error;

    EXPECT_FALSE(PasswordGenerator::generate(options, buffer, error));
    EXPECT_FALSE(error.empty());
    EXPECT_TRUE(buffer.empty());
}

TEST(PasswordGenerator, RejectsEmptyCharacterSelection)
{
    PasswordOptions options;
    options.length = 20;
    options.lowercase = false;
    options.uppercase = false;
    options.digits = false;
    options.symbols = false;

    passwall::core::SecureBuffer buffer(0);
    std::string error;

    EXPECT_FALSE(PasswordGenerator::generate(options, buffer, error));
    EXPECT_FALSE(error.empty());
    EXPECT_TRUE(buffer.empty());
}

#ifdef __linux__
#include <sys/resource.h>
TEST(PasswordGenerator, RefusesUnprotectedOutputAndAllowsRetry)
{
    using passwall::core::SecureBuffer;
    SecureBuffer output(32);
    PasswordOptions options;
    std::string error;
    struct Limit {
        rlimit old{};
        bool changed = false;
        ~Limit() { if (changed) EXPECT_EQ(::setrlimit(RLIMIT_MEMLOCK, &old), 0); }
    } limit;
    ASSERT_EQ(::getrlimit(RLIMIT_MEMLOCK, &limit.old), 0);
    auto denied = limit.old;
    denied.rlim_cur = 0;
    ASSERT_EQ(::setrlimit(RLIMIT_MEMLOCK, &denied), 0);
    limit.changed = true;
    EXPECT_FALSE(PasswordGenerator::generate(options, output, error));
    EXPECT_TRUE(output.empty());
    EXPECT_NE(error.find("verrouiller la mémoire"), std::string::npos);
    ASSERT_EQ(::setrlimit(RLIMIT_MEMLOCK, &limit.old), 0);
    limit.changed = false;
    EXPECT_TRUE(PasswordGenerator::generate(options, output, error)) << error;
    EXPECT_EQ(output.size(), options.length);
}
#endif
