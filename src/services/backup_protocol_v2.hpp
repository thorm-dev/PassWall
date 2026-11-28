#pragma once

#include "services/backup_protocol.hpp"
#include "storage/vault_v2_content.hpp"
#include <algorithm>

namespace passwall::services::backup_protocol_v2 {
// Single request, at most one candidate/authorization exchange, one terminal
// record. Every frame is canonical compact JSON + LF on the existing pipes.
// Public data only. Strict round-trip rejects duplicates, extras, alternate
// encodings and concatenated records. V1 and V2 are never negotiated.
inline constexpr qsizetype frameLimit = 32768;
inline constexpr int authorizationMs = 10000;
struct Request {
    QString source, destination;
    SnapshotSourceIdentity sourceIdentity;
    SnapshotDirectoryIdentity directory;
    core::v2::VaultId family{};
    core::v2::PublicKey publicKey{};
    quint64 token = 0;
    bool snapshotAccess = false;
};
struct Candidate {
    quint64 token = 0;
    storage::V2StateReference reference;
    BackupFileEvidence material;
    bool operator==(const Candidate&) const = default;
};
inline QByteArray frame(const QJsonObject& o) {
    return QJsonDocument(o).toJson(QJsonDocument::Compact) + '\n';
}
inline bool decodeFrame(const QByteArray& bytes, QJsonObject& o) {
    if (bytes.isEmpty() || bytes.size() > frameLimit || !bytes.endsWith('\n')) return false;
    QJsonParseError error;
    const auto doc = QJsonDocument::fromJson(bytes,&error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) return false;
    o = doc.object();
    return o["v"] == QJsonValue(2) && frame(o) == bytes;
}
inline bool number(const QJsonValue& value, quint64& output) {
    bool ok = false;
    output = value.toString().toULongLong(&ok);
    return value.isString() && ok && QString::number(output) == value.toString();
}
template<std::size_t N> QString hex(const std::array<unsigned char,N>& a) {
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(a.data()),N).toHex());
}
template<std::size_t N> bool unhex(const QJsonValue& value, std::array<unsigned char,N>& a) {
    const auto text = value.toString().toLatin1();
    if (!value.isString() || text.size() != 2*static_cast<qsizetype>(N)) return false;
    const auto raw = QByteArray::fromHex(text);
    if (raw.size() != static_cast<qsizetype>(N) || raw.toHex() != text) return false;
    std::copy_n(reinterpret_cast<const unsigned char*>(raw.constData()),N,a.begin());
    return true;
}
inline bool path(const QString& value) {
    return backup_protocol::validPath(value) && QDir::cleanPath(value) == value;
}
inline QByteArray request(const Request& r) {
    return frame({{"v",2},{"kind","request"},{"source",r.source},{"destination",r.destination},
        {"sourceDevice",QString::number(r.sourceIdentity.device)},{"sourceInode",QString::number(r.sourceIdentity.inode)},
        {"directoryDevice",QString::number(r.directory.device)},{"directoryInode",QString::number(r.directory.inode)},
        {"family",hex(r.family)},{"publicKey",hex(r.publicKey)},{"token",QString::number(r.token)},
        {"snapshot",r.snapshotAccess}});
}
inline bool parseRequest(const QByteArray& bytes, Request& output) {
    output = {};
    QJsonObject o; Request r;
    quint64 sd=0,si=0,dd=0,di=0;
    if (!decodeFrame(bytes,o) || o.size()!=12 || o["kind"]!=QJsonValue(QStringLiteral("request"))
        || !o["source"].isString() || !o["destination"].isString() || !o["snapshot"].isBool()
        || !number(o["sourceDevice"],sd) || !number(o["sourceInode"],si) || !si
        || !number(o["directoryDevice"],dd) || !number(o["directoryInode"],di) || !di
        || !number(o["token"],r.token) || !r.token || !unhex(o["family"],r.family)
        || !unhex(o["publicKey"],r.publicKey)) return false;
    r.source=o["source"].toString(); r.destination=o["destination"].toString();
    r.sourceIdentity={sd,si}; r.directory={dd,di}; r.snapshotAccess=o["snapshot"].toBool();
    if (!path(r.source) || !path(r.destination) || r.source==r.destination || request(r)!=bytes) return false;
    output=std::move(r); return true;
}
inline QJsonObject candidateObject(const Candidate& c, bool authorize) {
    return {{"v",2},{"kind",authorize ? QStringLiteral("authorize") : QStringLiteral("candidate")},
        {"token",QString::number(c.token)},{"family",hex(c.reference.vaultId)},
        {"state",hex(c.reference.stateId)},{"mac",hex(c.reference.mac)},
        {"material",encodeBackupEvidence(c.material)}};
}
inline QByteArray candidate(const Candidate& c) { return frame(candidateObject(c,false)); }
inline QByteArray authorization(const Candidate& c) { return frame(candidateObject(c,true)); }
inline bool parseCandidate(const QByteArray& bytes, Candidate& output, bool authorize = false) {
    output={}; QJsonObject o; Candidate c;
    if (!decodeFrame(bytes,o) || o.size()!=7 || o["kind"]!=QJsonValue(authorize ? QStringLiteral("authorize") : QStringLiteral("candidate"))
        || !number(o["token"],c.token) || !c.token || !unhex(o["family"],c.reference.vaultId)
        || !unhex(o["state"],c.reference.stateId) || !unhex(o["mac"],c.reference.mac)
        || !decodeBackupEvidence(o["material"],c.material) || !c.material.permitsPublication()
        || frame(candidateObject(c,authorize))!=bytes) return false;
    output=std::move(c); return true;
}
// rename/link changes ctime and the enclosing directory. All other material
// attributes must agree; the destination directory is independently pinned.
inline bool matchesPublished(const Candidate& c, const BackupFileEvidence& e,
    const SnapshotDirectoryIdentity& directory) noexcept {
    const auto& m=c.material;
    return m.permitsPublication() && e.permitsPublication() && m.device==e.device && m.inode==e.inode
        && m.birth==e.birth && m.size==e.size && m.modified==e.modified && m.sha256==e.sha256
        && m.mount==e.mount && m.directoryMount==e.directoryMount
        && e.directoryDevice==directory.device && e.directoryInode==directory.inode;
}
// Parent-only evidence after actual worker termination and material/authority
// confirmation. The state and anchor remain public; not a persistent record.
struct ConfirmedPublication {
    storage::V2StateReference reference;
    core::v2::PublicKey publicKey{};
    std::uint64_t coveredGeneration = 0;
    quint64 token = 0;
    bool operator==(const ConfirmedPublication&) const = default;
};
struct Completion {
    quint64 token=0;
    BackupResult result;
    std::optional<Candidate> selected;
};
inline QByteArray completion(const Completion& c) {
    auto payload=QJsonDocument::fromJson(backup_protocol::result(c.result)).object();
    QJsonObject o{{"v",2},{"kind","result"},{"token",QString::number(c.token)},{"result",payload}};
    if (c.selected) o.insert("selected",candidateObject(*c.selected,false));
    return frame(o);
}
inline bool parseCompletion(const QByteArray& bytes, const Request& r, Completion& output) {
    output={}; QJsonObject o; Completion c;
    if (!decodeFrame(bytes,o) || (o.size()!=4 && o.size()!=5) || o["kind"]!=QJsonValue(QStringLiteral("result"))
        || !number(o["token"],c.token) || c.token!=r.token || !o["result"].isObject()
        || !backup_protocol::parseResult(frame(o["result"].toObject()),c.result,frameLimit)) return false;
    const bool published=c.result.outcome==BackupOutcome::Published || c.result.outcome==BackupOutcome::DurabilityUnconfirmed;
    if (published) {
        Candidate selected;
        if (!o["selected"].isObject() || !parseCandidate(frame(o["selected"].toObject()),selected)
            || selected.token!=r.token || selected.reference.vaultId!=r.family
            || !c.result.receipt || c.result.publishedPath!=r.destination
            || !matchesPublished(selected,*c.result.receipt,r.directory)) return false;
        c.selected=std::move(selected);
    } else if (o.contains("selected") || c.result.receipt) return false;
    if (completion(c)!=bytes) return false;
    output=std::move(c); return true;
}
} // namespace passwall::services::backup_protocol_v2
