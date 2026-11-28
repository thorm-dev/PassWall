#pragma once

#include <QByteArray>
#include <QString>
#include "storage/sqlite_connection_config.hpp"

namespace passwall::storage { class VaultOperationGuard; }

namespace passwall::services {

// Local evidence, NOT a cryptographic proof of file identity. No machine ID.
struct VaultFileIdentity {
    QString path;
    QByteArray vaultId;
    quint64 device = 0;
    quint64 inode = 0;
    QString birthTime; // Optional statx birth time; unlike ctime, survives CRUD.
    bool operator==(const VaultFileIdentity&) const = default;
};

// Physical evidence alone does NOT establish a vault, its family, or authenticity.
// This separate type is needed when the old principal has no readable metadata.
struct VaultPhysicalFileIdentity {
    QString path;
    quint64 device = 0;
    quint64 inode = 0;
    QString birthTime;
    bool operator==(const VaultPhysicalFileIdentity&) const = default;
};

class VaultPreferencesStore;
class VaultReplacementAuthorization;
class ManualBackupOperationAdmission;

// Read-only local file evidence, independent of persistence. The raw inspection
// remains private: callers must already enforce their operation policy.
// An exclusive reservation is NOT in itself an authorization to bypass it.
class VaultFileIdentityInspector final {
private:
    friend class VaultPreferencesStore;
    friend class VaultReplacementAuthorization;
    friend class ManualBackupOperationAdmission;
#ifdef PASSWALL_REPLACEMENT_TESTING
    friend class ReplacementTestAccess;
#endif
    // Restore-only evidence. No SQLite open, no invented vault_id. An exclusive
    // reservation is required, and SQLite companions forbid this route.
    [[nodiscard]] static bool inspectPhysicalReserved(const QString& path,
        const storage::VaultOperationGuard& reservation,
        VaultPhysicalFileIdentity& output, QString& error);
    // Low-level physical observation, not an admission. The reserved inspector
    // validates its lock; the exchanged-pair proof validates BOTH locks.
    [[nodiscard]] static bool inspectPhysicalPath(const QString& path,
        VaultPhysicalFileIdentity& output, QString& error);
    [[nodiscard]] static bool inspect(const QString& path,
        const storage::VaultOperationGuard* reservation, VaultFileIdentity& output, QString& error,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
    [[nodiscard]] static bool inspectReserved(const QString& path,
        const storage::VaultOperationGuard& reservation, VaultFileIdentity& output, QString& error,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);
};

} // namespace passwall::services
