#include "storage/vault_file_checks.hpp"
#include "services/vault_file_identity.hpp"
#include "services/managed_backup_zone.hpp"
#include "services/vault_file_identity_internal.hpp"
#include "services/vault_replacement_authorization.hpp"
#include "services/vault_replacement_service.hpp"
#include "storage/vault_operation_guard.hpp"

#include <QCryptographicHash>
#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QUuid>
#include <utility>
#include <atomic>
#include <optional>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace passwall::services {
namespace {
bool fail(QString& error, const char* text) { error = QString::fromUtf8(text); return false; }
template<class Identity>
bool digest(const Identity& expected, QByteArray& output, QString& error)
{
    output.clear();
    const auto name = QFile::encodeName(expected.path);
    struct Fd { int value; ~Fd() noexcept { if (value >= 0) ::close(value); } };
    Fd owned{::open(name.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    const int fd = owned.value;
    if (fd < 0) return fail(error, "Lecture de l'empreinte du coffre impossible.");
    QFile file;
    if (!file.open(fd, QIODevice::ReadOnly, QFileDevice::DontCloseHandle)) {
        return fail(error, "Lecture de l'empreinte du coffre impossible.");
    }
    struct stat before {}, after {}, named {};
    if (::fstat(fd, &before) != 0 || !storage::privateVaultFile(before, storage::VaultFileMode::Writable)
        || quint64(before.st_dev) != expected.device || quint64(before.st_ino) != expected.inode)
        return fail(error, "Identité du coffre changée avant préparation.");
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&file) || file.error() != QFile::NoError
        || ::fstat(fd, &after) != 0 || ::lstat(name.constData(), &named) != 0
        || !storage::samePhysicalFile(named, before)
        || !storage::privateVaultFile(named, storage::VaultFileMode::Writable)
        || !storage::privateVaultFile(after, storage::VaultFileMode::Writable)
        || before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec
        || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
        || before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)
        return fail(error, "Empreinte du coffre non confirmée.");
    output = hash.result();
    return true;
}

template<class Identity>
bool syncIdentity(const Identity& expected, QString& error)
{
    // No followed parent components, no new SQLite connection, no allocation
    // in descriptor destructors. This does not promise a hardware flush beyond fsync.
    struct Fd { int value; ~Fd() noexcept { if (value >= 0) ::close(value); } };
    Fd parent{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    for (const auto& part : QFileInfo(expected.path).absolutePath().split('/', Qt::SkipEmptyParts)) {
        const auto name = QFile::encodeName(part);
        const int next = parent.value < 0 ? -1 : ::openat(parent.value, name.constData(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (parent.value >= 0) ::close(parent.value);
        parent.value = next;
    }
    const auto name = QFile::encodeName(QFileInfo(expected.path).fileName());
    Fd file{parent.value < 0 ? -1 : ::openat(parent.value, name.constData(),
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat information {};
    if (file.value < 0 || ::fstat(file.value, &information) != 0
        || !storage::privateVaultFile(information, storage::VaultFileMode::Writable)
        || quint64(information.st_dev) != expected.device || quint64(information.st_ino) != expected.inode
        || ::fsync(file.value) != 0 || ::fsync(parent.value) != 0)
        return fail(error, "Identité ou synchronisation du coffre non confirmée ; récupération requise.");
    return true;
}

}
// Live proof of a single operation. It is not a registry record and is
// never serialized or used as a persistent recovery record.
namespace {
enum class LiveReplacementPhase { Prepared, Armed };
struct LiveReplacementProof {
    QString operationId;
    VaultFileIdentity previous;
    QByteArray previousDigest;
    std::optional<VaultFileIdentity> candidate;
    QByteArray candidateDigest;
    LiveReplacementPhase phase = LiveReplacementPhase::Prepared;
};
} // namespace
struct VaultReplacementAuthorization::State {
    QString transientConfig; // V5 grant binding only; no registry lookup.
    // Only the fields needed to bind the consent and V5 grant.
    VaultFileIdentity principal;
    LiveReplacementProof proof;
    storage::VaultOperationGuard reservation, candidateReservation;
    std::function<bool()> cleanupStillValid;
    std::atomic<bool> live{true};
    bool preparing = false, delegated = false, acknowledged = false, preparedProof = false;
    storage::VaultSchemaVersion version = storage::VaultSchemaVersion::V1;
    State(const VaultPhysicalFileIdentity& file, QString config)
        : transientConfig(std::move(config)), principal{file.path, {}, file.device, file.inode, file.birthTime} {}
};

VaultReplacementAuthorization::VaultReplacementAuthorization(std::shared_ptr<State> state) noexcept
    : state_(std::move(state)) {}
VaultReplacementAuthorization::~VaultReplacementAuthorization() noexcept { reset(); }
VaultReplacementAuthorization::VaultReplacementAuthorization(VaultReplacementAuthorization&& other) noexcept
    : state_(std::move(other.state_)) {}
VaultReplacementAuthorization& VaultReplacementAuthorization::operator=(VaultReplacementAuthorization&& other) noexcept
{
    if (this != &other) { reset(); state_ = std::move(other.state_); }
    return *this;
}
void VaultReplacementAuthorization::revoke(const std::shared_ptr<State>& state) noexcept
{
    if (!state) return;
    state->live = false;
    // The owner can revoke during secretless I/O, but must not close descriptors
    // underneath that I/O. The task retains the state until finishPreparation.
    if (state->preparing || state->delegated) return;
    state->reservation.reset();
    state->candidateReservation.reset();
}
void VaultReplacementAuthorization::reset() noexcept { revoke(state_); state_.reset(); }
bool VaultReplacementAuthorization::active(const std::shared_ptr<State>& state) noexcept
{ return state && state->live; }
bool VaultReplacementAuthorization::targetsSession(const std::shared_ptr<State>& state, const QString& path)
{
    return state && (path.isEmpty()
        || QDir::cleanPath(QFileInfo(path).absoluteFilePath()) == state->principal.path);
}
storage::VaultSchemaVersion VaultReplacementAuthorization::schemaVersion() const noexcept
{ return state_ ? state_->version : storage::VaultSchemaVersion::V1; }
QString VaultReplacementAuthorization::operationId() const
{ return state_ ? state_->proof.operationId : QString{}; }
bool VaultReplacementAuthorization::matchesSelection(const std::shared_ptr<State>& state,
    const VaultFileIdentity& expected) noexcept
{
    return state && state->principal == expected;
}
bool VaultReplacementAuthorization::delegationCurrent() const noexcept
{
    try {
        return active(state_) && state_->acknowledged && state_->preparedProof
            && state_->cleanupStillValid && state_->cleanupStillValid() && active(state_);
    } catch (...) { return false; }
}
std::array<int, 2> VaultReplacementAuthorization::delegationHandles() const noexcept
{ return state_ ? state_->reservation.inheritedHandles() : std::array<int, 2>{-1, -1}; }
QJsonObject VaultReplacementAuthorization::delegate(QString& error)
{
    if (!delegationCurrent() || state_->delegated || state_->proof.phase != LiveReplacementPhase::Prepared
        || state_->proof.candidate || state_->proof.previousDigest.size() != 32) {
        fail(error, "Autorisation non délégable ou déjà consommée."); return {};
    }
    const auto& f = state_->principal;
    QJsonObject result{{"operation", operationId()}, {"principal", f.path},
        {"device", QString::number(f.device)}, {"inode", QString::number(f.inode)},
        {"birthTime", f.birthTime}, {"digest", QString::fromLatin1(state_->proof.previousDigest.toHex())}};
    {
        if ((!f.vaultId.isEmpty() && f.vaultId.size() != 16) || state_->transientConfig.isEmpty()) {
            fail(error, "Preuves transitoires incohérentes."); return {};
        }
        // Distinct schema: no fabricated local identifier or vault_id. The
        // private grant can only have been issued after the owner's consent
        // and cleanup. Preserve the V5 config field during this transition.
        // Distinct grant kinds bind the chosen format, with no format probing or fallback.
        const bool v2 = state_->version == storage::VaultSchemaVersion::V2;
        result["kind"] = f.vaultId.isEmpty()
            ? (v2 ? QStringLiteral("unreadable-principal-v2") : QStringLiteral("unreadable-principal"))
            : (v2 ? QStringLiteral("readable-principal-v2") : QStringLiteral("readable-principal"));
        if (!f.vaultId.isEmpty()) result["vault"] = QString::fromLatin1(f.vaultId.toHex());
        result["config"] = state_->transientConfig;
    }
    state_->delegated = true; // Only this session may now consume the grant.
    return result;
}
VaultReplacementAuthorization VaultReplacementAuthorization::receiveDelegation(
    const QJsonObject& message, std::array<int, 2> handles, std::function<bool()> check, QString& error)
{
    // Called only AFTER RestoreWorker verifies its OS parent/channel provenance.
    // Reconstruct the volatile proof from the private grant, not a registry.
    // Reprove the selected principal under its inherited reservation and
    // verify the live owner protection before asking for secrets.
    if (!check || !check()) return {};
    const auto number = [&](const char* key, quint64& value) {
        const auto text = message[key].toString();
        bool ok = false;
        value = text.toULongLong(&ok);
        return message[key].isString() && ok && QString::number(value) == text;
    };
    const auto hex = [&](const char* key, QByteArray& value, qsizetype size) {
        const auto text = message[key].toString();
        value = QByteArray::fromHex(text.toLatin1());
        return message[key].isString() && value.size() == size
            && QString::fromLatin1(value.toHex()) == text;
    };
    const auto uuid = [&](const char* key) {
        const auto text = message[key].toString();
        const QUuid id(text);
        return message[key].isString() && !id.isNull()
            && id.toString(QUuid::WithoutBraces) == text;
    };
    VaultFileIdentity principal;
    principal.path = message["principal"].toString();
    principal.birthTime = message["birthTime"].toString();
    QByteArray previousDigest;
    const bool unreadableV2 = message["kind"] == QJsonValue(QStringLiteral("unreadable-principal-v2"));
    const bool readableV2 = message["kind"] == QJsonValue(QStringLiteral("readable-principal-v2"));
    const bool unreadable = unreadableV2 || message["kind"] == QJsonValue(QStringLiteral("unreadable-principal"));
    const bool readable = readableV2 || message["kind"] == QJsonValue(QStringLiteral("readable-principal"));
    const bool transient = unreadable || readable;
    if (!transient) {
        fail(error, "Délégation historique interdite ; autorisation transitoire requise.");
        return {};
    }
    const auto config = message["config"].toString();
    if (!message["config"].isString() || !file_identity_detail::absolutePath(config)
        || !message["principal"].isString() || !file_identity_detail::absolutePath(principal.path)
        || !message["birthTime"].isString() || !uuid("operation")
        || !number("device", principal.device) || !number("inode", principal.inode)
        || principal.inode == 0 || !hex("digest", previousDigest, 32)
        || (
            (message.size() != (readable ? 9 : 8) || message.contains("local")
                || (readable ? !hex("vault", principal.vaultId, 16) : message.contains("vault"))
                || config != VaultPreferencesStore().fileName() || isManagedBackupZone(principal.path)))) {
        fail(error, "Délégation de remplacement invalide."); return {};
    }
    auto state =
        std::make_shared<State>(VaultPhysicalFileIdentity{principal.path, principal.device,
            principal.inode, principal.birthTime}, config);
    if (readableV2 || unreadableV2) state->version = storage::VaultSchemaVersion::V2;
    if (readable) state->principal = principal;
    state->proof.operationId = message["operation"].toString();
    state->proof.previous = state->principal;
    state->proof.previousDigest = std::move(previousDigest);
    state->proof.phase = LiveReplacementPhase::Prepared;
    state->cleanupStillValid = std::move(check);
    std::string failure;
    if (!state->reservation.adoptReservation(state->principal.path.toStdString(), handles, failure)) {
        error = QString::fromStdString(failure); return {};
    }
    if (transient) {
        QByteArray observed;
        if (!proveTransientPrincipal(state->principal, state->reservation, observed, error, state->version)) return {};
        if (observed != state->proof.previousDigest) {
            fail(error, "Principal modifié depuis la préparation ; délégation refusée."); return {};
        }
    }
    state->acknowledged = state->preparedProof = state->delegated = true;
    VaultReplacementAuthorization authority(std::move(state));
    if (authority.valid(error)) return authority;
    return {};
}

bool VaultReplacementAuthorization::observePhysicalSelection(const QString& path,
    VaultPhysicalFileIdentity& observed, QString& error)
{
    observed = {};
    if (isManagedBackupZone(path))
        return fail(error, "Une sauvegarde gérée ne peut pas être le principal à remplacer.");
    VaultPhysicalFileIdentity physical;
    if (!VaultFileIdentityInspector::inspectPhysicalPath(path, physical, error)) return false;
    // Selection is not an authority. The physical inspector above and the
    // subsequent reservation, preparation and delegation remain mandatory.
    observed = std::move(physical);
    return true;
}

bool VaultReplacementAuthorization::observeReadableSelection(const QString& path,
    VaultFileIdentity& observed, QString& error, storage::VaultSchemaVersion version)
{
    observed = {};
    storage::VaultOperationGuard access;
    std::string failure;
    if (!access.tryAccess(path.toStdString(), failure)) {
        error = QString::fromStdString(failure);
        return false;
    }
    VaultPhysicalFileIdentity before, after;
    if (!observePhysicalSelection(path, before, error)) return false;
    // Recheck physical evidence on both sides of the SQLite metadata read.
    VaultFileIdentity readable;
    if (!VaultFileIdentityInspector::inspect(path, &access, readable, error, version)) return false;
    if (!observePhysicalSelection(path, after, error)) return false;
    if (before != after || readable.path != before.path || readable.device != before.device
        || readable.inode != before.inode || readable.birthTime != before.birthTime
        || readable.vaultId.size() != 16)
        return fail(error, "Identité ou lignée du principal modifiée pendant la sélection.");
    if (!access.matchesAccess(path.toStdString(), failure))
        return fail(error, "Accès au principal devenu invalide pendant la sélection.");
    observed = std::move(readable);
    return true;
}

std::shared_ptr<VaultReplacementAuthorization::State> VaultReplacementAuthorization::reserveUnreadablePrincipal(
    const VaultPhysicalFileIdentity& selected, bool unknownLineageConfirmed,
    std::function<bool()> cleanupStillValid, storage::VaultOperationGuard reservation, QString& error, storage::VaultSchemaVersion version)
{
    if ((version != storage::VaultSchemaVersion::V1 && version != storage::VaultSchemaVersion::V2)
        || !unknownLineageConfirmed || !file_identity_detail::absolutePath(selected.path)
        || selected.inode == 0 || isManagedBackupZone(selected.path)) {
        fail(error, "Principal illisible non admissible ou lignée inconnue non confirmée."); return {};
    }
    std::string failure;
    if (!reservation.matchesReservation(selected.path.toStdString(), failure)) {
        fail(error, "Réservation exclusive du principal non confirmée."); return {};
    }
    auto state = std::make_shared<State>(selected, VaultPreferencesStore().fileName());
    state->version = version;
    state->reservation = std::move(reservation);
    state->cleanupStillValid = std::move(cleanupStillValid);
    state->proof.operationId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    state->proof.previous = state->principal;
    state->proof.phase = LiveReplacementPhase::Prepared;
    return state;
}

std::shared_ptr<VaultReplacementAuthorization::State> VaultReplacementAuthorization::reserveReadablePrincipal(
    const VaultFileIdentity& selected, bool replacementConfirmed,
    std::function<bool()> cleanupStillValid, storage::VaultOperationGuard reservation, QString& error, storage::VaultSchemaVersion version)
{
    if ((version != storage::VaultSchemaVersion::V1 && version != storage::VaultSchemaVersion::V2)
        || !replacementConfirmed || selected.vaultId.size() != 16
        || !file_identity_detail::absolutePath(selected.path) || selected.inode == 0
        || isManagedBackupZone(selected.path)) {
        fail(error, "Principal de lignée lisible non admissible ou remplacement non confirmé."); return {};
    }
    std::string failure;
    if (!reservation.matchesReservation(selected.path.toStdString(), failure)) {
        fail(error, "Réservation exclusive du principal non confirmée."); return {};
    }
    auto state = std::make_shared<State>(VaultPhysicalFileIdentity{selected.path, selected.device,
        selected.inode, selected.birthTime}, VaultPreferencesStore().fileName());
    state->principal = selected;
    state->version = version;
    state->reservation = std::move(reservation);
    state->cleanupStillValid = std::move(cleanupStillValid);
    state->proof.operationId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    state->proof.previous = selected;
    state->proof.phase = LiveReplacementPhase::Prepared;
    return state;
}

VaultReplacementAuthorization VaultReplacementAuthorization::acknowledge(
    std::shared_ptr<State> state, QString& error)
{
    if (!beginPreparation(state, error)) return {};
    try { prepare(state, error); }
    catch (...) { state->preparing = false; revoke(state); throw; }
    return finishPreparation(std::move(state), error);
}
bool VaultReplacementAuthorization::beginPreparation(const std::shared_ptr<State>& state, QString& error)
{
    if (!active(state) || state->preparing || state->acknowledged || state->preparedProof
        || !state->cleanupStillValid || !state->cleanupStillValid()) {
        revoke(state); return fail(error, "Préparation de remplacement invalidée.");
    }
    state->preparing = true;
    return true;
}
bool VaultReplacementAuthorization::proveTransientPrincipal(const VaultFileIdentity& expected,
    const storage::VaultOperationGuard& reservation, QByteArray& observedDigest, QString& error,
    storage::VaultSchemaVersion version)
{
    observedDigest.clear();
    const VaultPhysicalFileIdentity selected{expected.path, expected.device, expected.inode, expected.birthTime};
    VaultPhysicalFileIdentity observed;
    VaultFileIdentity readable;
    QByteArray before, after;
    if ((!expected.vaultId.isEmpty() && expected.vaultId.size() != 16) || isManagedBackupZone(expected.path))
        return fail(error, "Preuve de principal transitoire incompatible.");
    if (!VaultFileIdentityInspector::inspectPhysicalReserved(expected.path, reservation, observed, error)) return false;
    if (observed != selected) return fail(error, "Identité physique du principal modifiée.");
    if (!digest(observed, before, error)) return false;
    const bool lineageReadable = VaultFileIdentityInspector::inspectReserved(expected.path, reservation, readable, error, version);
    if (expected.vaultId.isEmpty()) {
        if (lineageReadable)
            return fail(error, "Lignée lisible : autorisation de principal illisible refusée.");
        // A recognized legacy principal is incompatible, not an unknown V2
        // lineage. This is a refusal-only structural check, never a V1 fallback.
        if (version == storage::VaultSchemaVersion::V2) {
            VaultFileIdentity legacy; QString ignored;
            if (VaultFileIdentityInspector::inspectReserved(expected.path, reservation, legacy, ignored,
                    storage::VaultSchemaVersion::V1))
                return fail(error, "Format V1 incompatible avec le remplacement V2.");
        }
    } else if (!lineageReadable || readable != expected) {
        return fail(error, "Identité ou lignée du principal modifiée depuis la sélection.");
    }
    if (!VaultFileIdentityInspector::inspectPhysicalReserved(expected.path, reservation, observed, error)
        || observed != selected || !digest(observed, after, error) || before != after)
        return fail(error, "Principal modifié pendant la préparation.");
    error.clear();
    observedDigest = std::move(after);
    return true;
}
bool VaultReplacementAuthorization::prepare(const std::shared_ptr<State>& state, QString& error)
{
    if (!active(state)) return fail(error, "Préparation de remplacement révoquée.");
    {
        if (!proveTransientPrincipal(state->principal, state->reservation, state->proof.previousDigest, error, state->version))
            return false;
    }
    // Potentially slow SQL/hash I/O happens only AFTER the real cleanup ack,
    // never while an old GUI session still owns its data key.
    // Only MainWindow can reach this boundary after real cleanup in production.
    // Retain only the live proof in memory. Failure never yields a capability.
    if (!active(state)) return fail(error, "Préparation de remplacement révoquée.");
    state->preparedProof = true;
    return true;
}
VaultReplacementAuthorization VaultReplacementAuthorization::finishPreparation(
    std::shared_ptr<State> state, QString& error)
{
    if (!state) return {};
    state->preparing = false;
    // Last owner-thread physical check, no SQL/hash/fsync. Full proofs are
    // checked again by the execution context before publication.
    struct stat identity {};
    const auto named = QFile::encodeName(state->principal.path);
    const bool sameFile = ::lstat(named.constData(), &identity) == 0 && storage::privateVaultFile(identity, storage::VaultFileMode::Writable)
        && quint64(identity.st_dev) == state->principal.device
        && quint64(identity.st_ino) == state->principal.inode;
    if (!sameFile || !active(state) || !state->preparedProof || !state->cleanupStillValid || !state->cleanupStillValid()) {
        revoke(state);
        if (error.isEmpty()) fail(error, "Protection ou nettoyage devenus invalides ; récupération requise.");
        return {};
    }
    state->acknowledged = true;
    return VaultReplacementAuthorization(std::move(state));
}
bool VaultReplacementAuthorization::valid(QString& error) const
{
    if (!active(state_) || !state_->acknowledged || !state_->preparedProof)
        return fail(error, "Autorisation de remplacement absente ou révoquée.");
    bool cleaned = false;
    try { cleaned = state_->cleanupStillValid && state_->cleanupStillValid(); } catch (...) {}
    if (!cleaned) { revoke(state_); return fail(error, "Protection ou nettoyage non confirmés."); }
    std::string failure;
    const bool reserved = (state_->proof.phase == LiveReplacementPhase::Armed
       )
        ? ((state_->proof.candidate
            && state_->reservation.matchesReservation(state_->principal.path.toStdString(), failure)
            && state_->candidateReservation.matchesReservation(state_->proof.candidate->path.toStdString(), failure))
            || state_->reservation.matchesReplacement(state_->principal.path.toStdString(),
                state_->candidateReservation, failure))
        : state_->reservation.matchesReservation(state_->principal.path.toStdString(), failure);
    if (!reserved) { revoke(state_); return fail(error, "Réservation de remplacement non confirmée."); }
    {
        try {
            if (active(state_) && state_->cleanupStillValid && state_->cleanupStillValid() && active(state_)) return true;
        } catch (...) {}
        revoke(state_); return fail(error, "Protection ou nettoyage non confirmés.");
    }
}
bool VaultReplacementAuthorization::abandonPreparation(QString& error)
{
    if (!valid(error)) return false;
    if (state_->proof.phase != LiveReplacementPhase::Prepared)
        return fail(error, "Substitution potentielle : abandon automatique interdit.");
    VaultFileIdentity current;
    QByteArray currentDigest;
    bool identified = false;
    {
        const auto& expected = state_->principal;
        VaultPhysicalFileIdentity observed;
        identified = VaultFileIdentityInspector::inspectPhysicalReserved(expected.path, state_->reservation, observed, error)
            && observed == VaultPhysicalFileIdentity{expected.path, expected.device, expected.inode, expected.birthTime};
        current = expected;
    }
    if (!identified || !digest(current, currentDigest, error) || currentDigest != state_->proof.previousDigest)
        return fail(error, "Intégrité initiale non démontrée ; récupération requise.");
    reset(); return true;
}
bool VaultReplacementAuthorization::stageCandidate(const QString& path, QString& error,
    const QByteArray& authenticatedDigest)
{
    if (!valid(error) || state_->proof.phase != LiveReplacementPhase::Prepared || state_->proof.candidate) return false;
    if (path == state_->principal.path)
        return fail(error, "Le candidat ne peut pas être le coffre principal.");
    storage::VaultOperationGuard reserved;
    std::string failure;
    if (!reserved.tryReserve(path.toStdString(), failure)) {
        error = QString::fromStdString(failure); return false;
    }
    VaultFileIdentity candidate;
    if (!VaultFileIdentityInspector::inspectReserved(path, reserved, candidate, error, state_->version)) return false;
    if (authenticatedDigest.size() != 32 || candidate.vaultId.size() != 16
        || (!state_->principal.vaultId.isEmpty() && candidate.vaultId != state_->principal.vaultId)
        || (candidate.device == state_->principal.device && candidate.inode == state_->principal.inode)) {
        return fail(error, "Candidat transitoire non authentifié ou alias du principal.");
    }
    auto next = state_->proof;
    next.candidate = candidate;
    if (!digest(candidate, next.candidateDigest, error)) return false;
    if (!authenticatedDigest.isEmpty() && next.candidateDigest != authenticatedDigest)
        return fail(error, "Le candidat diffère de la copie intégralement authentifiée.");

    state_->proof = std::move(next);
    state_->candidateReservation = std::move(reserved);
    return true;
}
bool VaultReplacementAuthorization::preparedPrincipal(VaultFileIdentity& principal,
    QString& operation, QString& error) const
{
    principal = {};
    operation.clear();
    if (!valid(error) || state_->proof.phase != LiveReplacementPhase::Prepared || state_->proof.candidate)
        return fail(error, "Autorisation préparée sans candidat requise.");
    if (isManagedBackupZone(state_->principal.path))
        return fail(error, "Une sauvegarde gérée ne peut pas être le principal à remplacer.");
    principal = state_->principal;
    operation = state_->proof.operationId;
    return true;
}
bool VaultReplacementAuthorization::verifyPhysicalReplacementFiles(const VaultPhysicalFileIdentity& previous,
    const QByteArray& previousDigest, const storage::VaultOperationGuard& reservation,
    const VaultFileIdentity& candidate, const QByteArray& candidateDigest,
    const storage::VaultOperationGuard& candidateReservation, bool exchanged, QString& error,
    storage::VaultSchemaVersion version)
{
    error.clear();
    if (previous.path == candidate.path || previous.inode == 0 || candidate.inode == 0
        || (previous.device == candidate.device && previous.inode == candidate.inode)
        || previousDigest.size() != 32 || candidateDigest.size() != 32 || candidate.vaultId.size() != 16
        || isManagedBackupZone(previous.path) || isManagedBackupZone(candidate.path))
        return fail(error, "Preuves physiques de remplacement incomplètes ou incompatibles.");
    const auto locksMatch = [&] {
        std::string failure;
        return exchanged
            ? reservation.matchesReplacement(previous.path.toStdString(), candidateReservation, failure)
                && candidateReservation.matchesReplacement(candidate.path.toStdString(), reservation, failure)
            : reservation.matchesReservation(previous.path.toStdString(), failure)
                && candidateReservation.matchesReservation(candidate.path.toStdString(), failure);
    };
    if (!locksMatch()) return fail(error, "Réservations exclusives du remplacement non confirmées.");
    auto expectedOld = previous;
    auto expectedNew = candidate;
    if (exchanged) {
        expectedOld.path = candidate.path;
        expectedNew.path = previous.path;
    }
    const VaultPhysicalFileIdentity expectedNewPhysical{expectedNew.path, expectedNew.device,
        expectedNew.inode, expectedNew.birthTime};
    const auto physicalMatches = [&] {
        VaultPhysicalFileIdentity oldFile, newFile;
        return VaultFileIdentityInspector::inspectPhysicalPath(expectedOld.path, oldFile, error)
            && oldFile == expectedOld
            && VaultFileIdentityInspector::inspectPhysicalPath(expectedNew.path, newFile, error)
            && newFile == expectedNewPhysical;
    };
    VaultFileIdentity observedNew;
    QByteArray oldHash, newHash;
    // Both inode locks remain held across renameat2. The old file is never
    // opened by SQLite; only the candidate has readable cryptographic metadata.
    if (!physicalMatches()
        || !VaultFileIdentityInspector::inspect(expectedNew.path, &candidateReservation, observedNew, error, version)
        || observedNew != expectedNew
        || !digest(expectedOld, oldHash, error) || oldHash != previousDigest
        || !digest(expectedNew, newHash, error) || newHash != candidateDigest
        || !syncIdentity(expectedOld, error) || !syncIdentity(expectedNew, error)
        || !physicalMatches() || !locksMatch()) {
        if (error.isEmpty()) fail(error, "Identité, empreinte ou durabilité du remplacement non confirmée.");
        return false;
    }
    return true;
}

bool VaultReplacementAuthorization::verifyBeforeExchange(QString& error) const
{
    if (!valid(error) || !state_->proof.candidate || state_->proof.candidateDigest.size() != 32)
        return fail(error, "Preuves de publication incomplètes.");
    const auto& previous = state_->proof.previous;
    const bool verified =
        verifyPhysicalReplacementFiles({previous.path, previous.device, previous.inode, previous.birthTime},
            state_->proof.previousDigest, state_->reservation, *state_->proof.candidate,
            state_->proof.candidateDigest, state_->candidateReservation, false, error, state_->version);
    if (!verified) return false;
    return valid(error);
}
bool VaultReplacementAuthorization::armPublication(QString& error)
{
    if (!valid(error) || state_->proof.phase != LiveReplacementPhase::Prepared || !state_->proof.candidate)
        return fail(error, "Candidat de remplacement non préparé.");
    std::string failure;
    if (!state_->candidateReservation.matchesReservation(state_->proof.candidate->path.toStdString(), failure))
        return fail(error, "Réservation du candidat non confirmée.");
    auto next = state_->proof;
    next.phase = LiveReplacementPhase::Armed;
    state_->proof = std::move(next);
    return true;
}
ReplacementFinalizationResult VaultReplacementAuthorization::finalizePublication()
{
    ReplacementFinalizationResult result;
    auto& error = result.diagnostic;
    try {
        if (!state_) { fail(error, "Autorisation de finalisation absente."); return result; }
        result.state = ReplacementFinalizationState::RecoveryRequired;
        if (!valid(error) || state_->proof.phase != LiveReplacementPhase::Armed
            || !state_->proof.candidate) {
            if (error.isEmpty()) fail(error, "Phase de publication non autorisée.");
            return result;
        }
        {
            const auto& previous = state_->proof.previous;
            if (!verifyPhysicalReplacementFiles({previous.path, previous.device, previous.inode, previous.birthTime},
                state_->proof.previousDigest, state_->reservation, *state_->proof.candidate,
                state_->proof.candidateDigest, state_->candidateReservation, true, error, state_->version) || !valid(error)) return result;
            result.state = ReplacementFinalizationState::Resolved;
            reset(); return result;
        }
    } catch (...) {
        try { error = "Finalisation interrompue ; consulter son état et les preuves de récupération."; }
        catch (...) { error.clear(); }
    }
    return result;
}


} // namespace passwall::services
