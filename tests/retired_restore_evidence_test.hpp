#pragma once

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>

namespace passwall::tests {
// No retired state has been created in a test starting without it. This says
// nothing about the result of an earlier restoration or interruption.
inline bool registryAbsent(const QString& config)
{
    QSettings settings(config, QSettings::IniFormat);
    settings.setFallbacksEnabled(false);
    settings.sync();
    const bool present = settings.contains("vaultRegistry/data");
    return settings.status() == QSettings::NoError && !present;
}

// Test-only inspection of the raw retired fields in the remaining registry
// fixtures. Missing/malformed data is not evidence that a fixture survived.
// Never used for business admission.
inline bool noRetiredRestoreEvidence(const QString& config)
{
    QSettings settings(config, QSettings::IniFormat);
    settings.setFallbacksEnabled(false);
    const auto raw = settings.value("vaultRegistry/data");
    if (settings.status() != QSettings::NoError) return false;
    if (!raw.isValid()) return false;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(raw.toByteArray(), &error);
    if (error.error != QJsonParseError::NoError || !document.isObject()
        || !document.object().value("vaults").isArray()) return false;
    const auto records = document.object().value("vaults").toArray();
    if (records.isEmpty()) return false;
    for (const auto& record : records) {
        if (!record.isObject() || record.toObject().contains("replacement")
            || record.toObject().contains("resolvedReplacement")) return false;
    }
    return true;
}
}
