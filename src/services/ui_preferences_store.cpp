#include "services/ui_preferences_store.hpp"
#include "services/settings_file_internal.hpp"

namespace passwall::services {
bool writeUiPreference(const QString& key, const QVariant& value, QString& error)
{
    using namespace settings_file_detail;
    error.clear();
    // This boundary cannot publish or erase legacy registry values (or any
    // other arbitrary settings). It only serves the two existing UI options.
    if (key != QStringLiteral("vault/lastPath") && key != QStringLiteral("security/autoLockMinutes"))
        return fail(error, "Préférence d’interface inconnue.");
    QSettings settings("PassWall", "PassWall");
    settings.setFallbacksEnabled(false);
    settings.setAtomicSyncRequired(true);
    const QString path = settings.fileName();
    QByteArray bytes;
    if (!prepareSettings(path, error) || !readSettingsBytes(path, bytes, error)
        || !inspectIniSnapshot(path, bytes, error, [](QSettings&) {})) return false;
    // No historical JSON parser or .registry-lock: unrelated keys, including
    // obsolete opaque registry data, are left to Qt's normal atomic merge.
    settings.sync();
    (void)settings.allKeys();
    if (settings.status() != QSettings::NoError)
        return fail(error, "Lecture de configuration impossible ou fichier corrompu.");
    settings.setValue(key, value);
    settings.sync();
    if (settings.status() != QSettings::NoError)
        return fail(error, "Échec de synchronisation atomique de la configuration.");
    return prepareSettings(path, error);
}
} // namespace passwall::services
