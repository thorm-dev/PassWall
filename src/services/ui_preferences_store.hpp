#pragma once
#include <QString>
#include <QVariant>

namespace passwall::services {
// Convenience settings only: no registry, vault admission or secret storage.
// Refuses a malformed physical INI rather than normalizing it. A successful
// write is Qt's atomic settings publication, not a vault durability receipt.
[[nodiscard]] bool writeUiPreference(const QString& key, const QVariant& value, QString& error);
} // namespace passwall::services
