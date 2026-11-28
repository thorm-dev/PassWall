#pragma once

#include <QByteArray>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaType>
#include <QString>
#include "services/vault_snapshot_service.hpp"
#include "services/backup_file_evidence.hpp"
#include <optional>

namespace passwall::services {

enum class BackupOutcome { FailedBeforePublication, Published, DurabilityUnconfirmed,
                           CancelledBeforePublication, Unknown };
struct BackupResult {
    BackupOutcome outcome = BackupOutcome::Unknown;
    QString diagnostic;
    std::optional<BackupFileEvidence> receipt;
    QString publishedPath;
};

namespace backup_protocol {
inline constexpr qsizetype requestLimit = 32768;
inline constexpr qsizetype resultLimit = 4096;
inline constexpr int cooperativeCancelMs = 1000;
inline constexpr int terminateMs = 1000;
inline constexpr int killReportMs = 1000;

inline bool validPath(const QString& path)
{
    return !path.isEmpty() && !path.contains(QChar::Null) && QDir::isAbsolutePath(path)
        && path.toUtf8().size() <= 4096;
}
inline QByteArray request(const QString& source, const QString& destination,
    const std::optional<SnapshotDirectoryIdentity>& directory = {}, bool receipt = false)
{
    QJsonObject object{{"v", 1}, {"source", source}, {"destination", destination}};
    if (directory) object.insert("directoryIdentity", QJsonObject{
        {"device", QString::number(directory->device)}, {"inode", QString::number(directory->inode)}});
    if (receipt) object.insert("receipt", true);
    return QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n';
}
inline bool parseRequest(const QByteArray& bytes, QString& source, QString& destination,
    std::optional<SnapshotDirectoryIdentity>* directory = nullptr, bool* receipt = nullptr)
{
    if (directory) directory->reset();
    if (receipt) *receipt = false;
    if (bytes.size() > requestLimit) return false;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(bytes, &error);
    const auto object = document.object();
    if (error.error != QJsonParseError::NoError || !document.isObject()
        || object.size() < 3 || object.size() > 5
        || object.value("v") != QJsonValue(1) || !object.value("source").isString()
        || !object.value("destination").isString()) return false;
    for (auto it = object.begin(); it != object.end(); ++it)
        if (it.key() != "v" && it.key() != "source" && it.key() != "destination"
            && it.key() != "directoryIdentity" && it.key() != "receipt") return false;
    if (object.contains("receipt")) {
        if (object["receipt"] != QJsonValue(true)) return false;
        if (receipt) *receipt = true;
    }
    if (object.contains("directoryIdentity")) {
        const auto identity = object.value("directoryIdentity").toObject();
        if (identity.size() != 2 || !identity["device"].isString() || !identity["inode"].isString()) return false;
        bool a = false, b = false;
        const auto device = identity["device"].toString().toULongLong(&a);
        const auto inode = identity["inode"].toString().toULongLong(&b);
        if (!a || !b || inode == 0 || QString::number(device) != identity["device"].toString()
            || QString::number(inode) != identity["inode"].toString()) return false;
        if (directory) *directory = SnapshotDirectoryIdentity{device, inode};
    }
    source = object.value("source").toString();
    destination = object.value("destination").toString();
    return validPath(source) && validPath(destination);
}
inline QString name(BackupOutcome outcome)
{
    switch (outcome) {
    case BackupOutcome::FailedBeforePublication: return QStringLiteral("failed");
    case BackupOutcome::Published: return QStringLiteral("published");
    case BackupOutcome::DurabilityUnconfirmed: return QStringLiteral("durability-unconfirmed");
    case BackupOutcome::CancelledBeforePublication: return QStringLiteral("cancelled");
    default: return QStringLiteral("unknown");
    }
}
inline QByteArray result(const BackupResult& value)
{
    QJsonObject object{{"v", 1}, {"outcome", name(value.outcome)},
        {"diagnostic", value.diagnostic.left(1024)}};
    if (value.receipt) {
        object.insert("receipt", encodeBackupEvidence(*value.receipt));
        object.insert("publishedPath", value.publishedPath);
    }
    return QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n';
}
inline bool parseResult(const QByteArray& bytes, BackupResult& value, qsizetype limit = resultLimit)
{
    if (bytes.isEmpty() || bytes.size() > limit) return false;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(bytes, &error);
    const auto object = document.object();
    if (error.error != QJsonParseError::NoError || !document.isObject()
        || (object.size() != 3 && object.size() != 5)
        || object.value("v") != QJsonValue(1) || !object.value("outcome").isString()
        || !object.value("diagnostic").isString()
        || object.value("diagnostic").toString().size() > 1024) return false;
    for (auto outcome : {BackupOutcome::FailedBeforePublication, BackupOutcome::Published,
             BackupOutcome::DurabilityUnconfirmed, BackupOutcome::CancelledBeforePublication}) {
        if (object.value("outcome").toString() == name(outcome)) {
            value = {outcome, object.value("diagnostic").toString()};
            if (object.size() == 5) {
                BackupFileEvidence evidence;
                if ((outcome != BackupOutcome::Published && outcome != BackupOutcome::DurabilityUnconfirmed)
                    || !decodeBackupEvidence(object.value("receipt"), evidence)
                    || !object.value("publishedPath").isString()
                    || !validPath(object.value("publishedPath").toString())
                    || QDir::cleanPath(object.value("publishedPath").toString())
                        != object.value("publishedPath").toString()) return false;
                value.receipt = std::move(evidence);
                value.publishedPath = object.value("publishedPath").toString();
            }
            return true;
        }
    }
    return false;
}

} // namespace backup_protocol
} // namespace passwall::services

Q_DECLARE_METATYPE(passwall::services::BackupResult)
