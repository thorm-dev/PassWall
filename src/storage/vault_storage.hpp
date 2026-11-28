
#pragma once

#include "services/vault_key_service.hpp"
#include "storage/vault_operation_guard.hpp"

#include <string>

namespace passwall::storage {

class VaultFilePin;

class VaultStorage {
public:
    [[nodiscard]] static bool createSchema(
        const std::string& databasePath,
        std::string& error,
        VaultFilePin* createdIdentity = nullptr);

    [[nodiscard]] static bool writeMetadata(
        const std::string& databasePath,
        const services::VaultKeyMetadata& metadata,
        std::string& error,
        const VaultFilePin* expectedCreatedIdentity = nullptr);

    [[nodiscard]] static bool readMetadata(
        const std::string& databasePath,
        services::VaultKeyMetadata& metadata,
        std::string& error, bool* invalidVault = nullptr);
    // The caller has already passed mutation admission and keeps this
    // exact business capability alive through the operation.
    [[nodiscard]] static bool readMetadataAdmitted(
        const std::string& databasePath,
        const VaultOperationGuard& admittedAccess,
        services::VaultKeyMetadata& metadata,
        std::string& error, bool* invalidVault = nullptr);
};

} // namespace passwall::storage
