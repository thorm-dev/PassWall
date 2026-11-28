
#pragma once

#include "core/crypto_engine.hpp"

#include <string>
#include <string_view>

namespace passwall::services {

struct VaultFileIdentity;

class VaultLifecycleService {
public:
    // Optional local evidence for the authenticated session, never a registration.
    // Empty on failure or when the physical identity cannot be confirmed.
    [[nodiscard]] static bool createVault(
        const std::string& databasePath,
        std::string_view masterPassword,
        core::SecureBuffer& dataKey,
        std::string& error,
        VaultFileIdentity* authenticatedIdentity = nullptr);

    [[nodiscard]] static bool unlockVault(
        const std::string& databasePath,
        std::string_view masterPassword,
        core::SecureBuffer& dataKey,
        std::string& error,
        VaultFileIdentity* authenticatedIdentity = nullptr);
};

} // namespace passwall::services
