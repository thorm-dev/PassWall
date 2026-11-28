#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QObject>
#include <string>
#include "services/backup_protocol.hpp"
#include "services/vault_file_identity.hpp"

namespace passwall::storage { class VaultOperationGuard; }

namespace passwall::services {

// Physical admission and read-only identity inspection. The settings path is
// retained for callers that inspect ordinary application preferences; no vault
// registry is read or written by this service.
class VaultPreferencesStore {
public:
    VaultPreferencesStore();
    // Explicit configuration filename, primarily for isolated tests. No
    // configuration is read, written or created by this constructor.
    explicit VaultPreferencesStore(QString settingsFile);

    [[nodiscard]] QString fileName() const { return settingsFile_; }
    // A confirmed authenticated-session identity and a live business guard
    // are mandatory before SQL mutation. Metadata alone is not authorization.
    [[nodiscard]] bool admitGenerationalMutation(const QString& path,
        storage::VaultOperationGuard& access, QString& error,
        const VaultFileIdentity* expected = nullptr) const;
    // Read-only SQLite inspection, not authentication. Rejects symlink paths
    // and hard links on Unix. Caller must not treat metadata as authorization.
    [[nodiscard]] static bool inspectVault(const QString& path,
        VaultFileIdentity& output, QString& error,
        storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1);

private:
  QString settingsFile_;
};

} // namespace passwall::services
