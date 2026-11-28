#include "services/credential_service.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_preferences_store.hpp"
#include "services/ui_preferences_store.hpp"
#include "services/vault_replacement_authorization.hpp"
#include "services/vault_replacement_service.hpp"
#include "services/vault_snapshot_service.hpp"
#include "storage/vault_operation_guard.hpp"
#include "storage/vault_storage.hpp"

#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QUuid>
#include <cstring>
#include <utility>
#include <unistd.h>

using namespace passwall::services;
using passwall::core::SecureBuffer;
using passwall::models::Credential;
using passwall::storage::VaultOperationGuard;

namespace passwall::services {
// Deliberately confined to this separate test binary. The simulated owner
// acknowledgement is NOT a test of real GUI session cleanup. The underlying
// transient engine is shared with the direct restoration tests.
class ReplacementTestAccess {
public:
    static VaultReplacementAuthorization readable(const QString& path, bool confirmed, QString& error) {
        VaultFileIdentity selected;
        if (!VaultReplacementAuthorization::observeReadableSelection(path, selected, error)) return {};
        VaultOperationGuard reservation;
        std::string failure;
        if (!reservation.tryReserve(path.toStdString(), failure)) {
            error = QString::fromStdString(failure); return {};
        }
        auto state = VaultReplacementAuthorization::reserveReadablePrincipal(selected, confirmed,
            [] { return true; }, std::move(reservation), error);
        return state ? VaultReplacementAuthorization::acknowledge(std::move(state), error)
                     : VaultReplacementAuthorization{};
    }
    static VaultReplacementAuthorization unreadable(const QString& path, bool confirmed, QString& error) {
        VaultPhysicalFileIdentity selected;
        if (!VaultReplacementAuthorization::observePhysicalSelection(path, selected, error)) return {};
        VaultOperationGuard reservation;
        std::string failure;
        if (!reservation.tryReserve(path.toStdString(), failure)) {
            error = QString::fromStdString(failure); return {};
        }
        auto state = VaultReplacementAuthorization::reserveUnreadablePrincipal(selected, confirmed,
            [] { return true; }, std::move(reservation), error);
        return state ? VaultReplacementAuthorization::acknowledge(std::move(state), error)
                     : VaultReplacementAuthorization{};
    }
};
}

namespace {
constexpr auto Master = "fictitious-production-admission-master";
QByteArray bytes(const QString& path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        ADD_FAILURE() << "Cannot read test fixture"; return {};
    }
    return file.readAll();
}
QJsonObject identityJson(const VaultFileIdentity& file) {
    return {{"path", file.path}, {"vaultId", QString::fromLatin1(file.vaultId.toHex())},
        {"device", QString::number(file.device)}, {"inode", QString::number(file.inode)},
        {"birthTime", file.birthTime}};
}
SecureBuffer password(const char* value = Master) {
    SecureBuffer result(std::strlen(value));
    std::memcpy(result.data(), value, result.size()); return result;
}
Credential entry() {
    Credential result;
    result.title = "test-title"; result.username = "test-user"; result.password = "test-password";
    return result;
}
class ProductionAdmissionTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    QString principal, source, config, diagnostic;
    std::string failure;
    VaultFileIdentity identity;
    SecureBuffer key{0};
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat})
            for (auto scope : {QSettings::UserScope, QSettings::SystemScope})
                QSettings::setPath(format, scope, directory.path());
        principal = directory.filePath("principal.db");
        source = directory.filePath("source.db");
        config = VaultPreferencesStore().fileName();
    }
    void create() {
        ASSERT_TRUE(VaultLifecycleService::createVault(principal.toStdString(), Master,
            key, failure, &identity)) << failure;
        ASSERT_FALSE(key.empty()); ASSERT_EQ(identity.path, principal);
        ASSERT_EQ(identity.vaultId.size(), 16); ASSERT_NE(identity.inode, 0u);
    }
    void rawRegistry(const QByteArray& value) {
        QSettings settings(config, QSettings::IniFormat);
        settings.setFallbacksEnabled(false);
        settings.setValue("vaultRegistry/data", value);
        settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError);
    }
    void evidence(bool resolved = false, const QString& candidate = {}) {
        const auto file = identityJson(identity);
        QJsonObject proof{{"version", 1},
            {"operation", QUuid::createUuid().toString(QUuid::WithoutBraces)},
            {"previous", file}, {"previousDigest", QString::fromLatin1(
                QCryptographicHash::hash(bytes(principal), QCryptographicHash::Sha256).toHex())},
            {"phase", resolved ? QStringLiteral("abandoned") : QStringLiteral("prepared")},
            {"artifacts", QJsonArray{}}};
        if (resolved) proof.insert("confirmed", file);
        if (!candidate.isEmpty()) {
            VaultFileIdentity observed;
            ASSERT_TRUE(VaultPreferencesStore::inspectVault(candidate, observed, diagnostic)) << diagnostic.toStdString();
            proof.insert("candidate", identityJson(observed));
            proof.insert("artifacts", QJsonArray{candidate});
        }
        QJsonObject record{{"localId", QUuid::createUuid().toString(QUuid::WithoutBraces)},
            {"file", file}, {"backup", QJsonObject{{"automatic", false}, {"directory", QString{}}, {"retainedVersions", 7}}}};
        record.insert(resolved ? "resolvedReplacement" : "replacement", proof);
        ASSERT_NO_FATAL_FAILURE(rawRegistry(QJsonDocument(QJsonObject{{"version", 1},
            {"vaults", QJsonArray{record}}}).toJson(QJsonDocument::Compact)));
        // The historical registry reader is no longer linked in production.
        // Verify the exact fixture fields on disk, without authorizing them.
        QSettings settings(config, QSettings::IniFormat);
        settings.setFallbacksEnabled(false);
        const auto stored = QJsonDocument::fromJson(settings.value("vaultRegistry/data").toByteArray()).object();
        ASSERT_EQ(stored.value("vaults").toArray().size(), 1);
        EXPECT_EQ(stored.value("vaults").toArray().first().toObject(), record);
    }
};

TEST_F(ProductionAdmissionTest, UiPreferencesIgnoreOpaqueRegistryAndItsLock)
{
    const QByteArray obsolete("invalid historical registry");
    ASSERT_NO_FATAL_FAILURE(rawRegistry(obsolete));
    QSettings settings(config, QSettings::IniFormat);
    settings.setFallbacksEnabled(false);
    settings.setValue("unrelated/value", "keep"); settings.sync();
    QLockFile occupied(config + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    ASSERT_TRUE(writeUiPreference("security/autoLockMinutes", 5, diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(writeUiPreference("vault/lastPath", principal, diagnostic)) << diagnostic.toStdString();
    settings.sync();
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 5);
    EXPECT_EQ(settings.value("vault/lastPath").toString(), principal);
    EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), obsolete);
    EXPECT_EQ(settings.value("unrelated/value").toString(), "keep");
    EXPECT_TRUE(occupied.isLocked());
    EXPECT_FALSE(writeUiPreference("vaultRegistry/data", QByteArray("different"), diagnostic));
    settings.sync(); EXPECT_EQ(settings.value("vaultRegistry/data").toByteArray(), obsolete);
}

TEST_F(ProductionAdmissionTest, UiPreferencesRefuseMalformedIniWithoutRewritingIt)
{
    ASSERT_TRUE(QDir().mkpath(QFileInfo(config).absolutePath()));
    const QByteArray malformed("[broken section\nvalue=untouched\n");
    QFile file(config); ASSERT_TRUE(file.open(QIODevice::WriteOnly));
    ASSERT_EQ(file.write(malformed), malformed.size()); file.close();
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 1, diagnostic));
    EXPECT_FALSE(diagnostic.isEmpty()); EXPECT_EQ(bytes(config), malformed);
}

TEST_F(ProductionAdmissionTest, UiPreferencesRejectSymlinkAndDoNotCreateRegistry)
{
    ASSERT_TRUE(QDir().mkpath(QFileInfo(config).absolutePath()));
    QFile target(directory.filePath("unrelated.ini"));
    ASSERT_TRUE(target.open(QIODevice::WriteOnly));
    const QByteArray content("[General]\nkeep=true\n");
    ASSERT_EQ(target.write(content), content.size()); target.close();
    const auto original = bytes(target.fileName());
    ASSERT_TRUE(QFile::link(target.fileName(), config));
    EXPECT_FALSE(writeUiPreference("security/autoLockMinutes", 1, diagnostic));
    EXPECT_EQ(bytes(target.fileName()), original);
    ASSERT_TRUE(QFile::remove(config));
    ASSERT_TRUE(writeUiPreference("security/autoLockMinutes", 1, diagnostic)) << diagnostic.toStdString();
    QSettings settings(config, QSettings::IniFormat); settings.setFallbacksEnabled(false);
    EXPECT_EQ(settings.value("security/autoLockMinutes").toInt(), 1);
    EXPECT_FALSE(settings.contains("vaultRegistry/data"));
    EXPECT_FALSE(QFile::exists(config + ".registry-lock"));
}

TEST_F(ProductionAdmissionTest, CreatesAndAuthenticatesDespiteInvalidLockedRegistry) {
    ASSERT_NO_FATAL_FAILURE(rawRegistry("invalid historical registry"));
    const auto before = bytes(config);
    QLockFile occupied(config + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    ASSERT_NO_FATAL_FAILURE(create());
    key = SecureBuffer(0);
    EXPECT_FALSE(VaultLifecycleService::unlockVault(principal.toStdString(), "wrong-master", key, failure));
    EXPECT_TRUE(key.empty());
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), Master, key, failure, &identity)) << failure;
    EXPECT_NE(identity.inode, 0u);
    EXPECT_EQ(bytes(config), before);
}

TEST_F(ProductionAdmissionTest, CrudIgnoresPreparedEvidenceButRequiresLivePhysicalIdentity) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(evidence());
    const auto before = bytes(config);
    QLockFile occupied(config + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    auto value = entry();
    EXPECT_FALSE(CredentialService::add(principal.toStdString(), key, value, failure, BackupTriggerMode::Generational));
    EXPECT_FALSE(CredentialService::add(principal.toStdString(), key, value, failure, static_cast<BackupTriggerMode>(0), &identity));
    ASSERT_TRUE(CredentialService::add(principal.toStdString(), key, value, failure,
        BackupTriggerMode::Generational, &identity)) << failure;
    value.title = "updated-title";
    ASSERT_TRUE(CredentialService::update(principal.toStdString(), key, value, failure,
        BackupTriggerMode::Generational, &identity)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    ASSERT_EQ(summaries.size(), 1u); EXPECT_EQ(summaries.front().title, "updated-title");
    ASSERT_TRUE(CredentialService::remove(principal.toStdString(), key, value.id, failure,
        BackupTriggerMode::Generational, &identity)) << failure;
    ASSERT_TRUE(QFile::copy(principal, source));
    ASSERT_TRUE(QFile::rename(principal, principal + ".original"));
    ASSERT_TRUE(QFile::rename(source, principal));
    const auto substituted = bytes(principal);
    auto another = entry();
    EXPECT_FALSE(CredentialService::add(principal.toStdString(), key, another, failure,
        BackupTriggerMode::Generational, &identity));
    EXPECT_EQ(bytes(principal), substituted);
    EXPECT_EQ(bytes(config), before);
}

TEST_F(ProductionAdmissionTest, SnapshotIgnoresOldReceiptButNotExclusiveReservation) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(evidence(true));
    const auto before = bytes(config), original = bytes(principal);
    QLockFile occupied(config + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    VaultOperationGuard reservation;
    ASSERT_TRUE(reservation.tryReserve(principal.toStdString(), failure)) << failure;
    SnapshotResult result;
    EXPECT_FALSE(VaultSnapshotService::createSnapshot(principal.toStdString(), source.toStdString(), result));
    EXPECT_EQ(result.publication, SnapshotPublication::NotPublished); EXPECT_FALSE(QFile::exists(source));
    reservation.reset();
    ASSERT_TRUE(VaultSnapshotService::createSnapshot(principal.toStdString(), source.toStdString(), result)) << result.diagnostic;
    EXPECT_EQ(result.publication, SnapshotPublication::Published);
    VaultFileIdentity observed;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(source, observed, diagnostic)) << diagnostic.toStdString();
    EXPECT_EQ(observed.vaultId, identity.vaultId);
    EXPECT_EQ(bytes(principal), original); EXPECT_EQ(bytes(config), before);
}

TEST_F(ProductionAdmissionTest, ReadableReplacementIgnoresPreparedEvidenceAndPreservesAllArtifacts) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(QFile::copy(principal, source));
    auto value = entry();
    ASSERT_TRUE(CredentialService::add(principal.toStdString(), key, value, failure,
        BackupTriggerMode::Generational, &identity)) << failure;
    key = SecureBuffer(0);
    const auto retained = directory.filePath("historical-candidate.db");
    ASSERT_TRUE(QFile::copy(principal, retained));
    ASSERT_NO_FATAL_FAILURE(evidence(false, retained));
    const auto previous = bytes(principal), selected = bytes(source), registry = bytes(config), artifact = bytes(retained);
    QLockFile occupied(config + ".registry-lock"); ASSERT_TRUE(occupied.tryLock(0));
    auto refused = ReplacementTestAccess::readable(principal, false, diagnostic);
    EXPECT_FALSE(refused.valid(diagnostic));
    auto authority = ReplacementTestAccess::readable(principal, true, diagnostic);
    ASSERT_TRUE(authority.valid(diagnostic)) << diagnostic.toStdString();
    ReplacementResult result;
    ASSERT_TRUE(authority.replacePrincipal(principal, source, password(), result, {})) << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(result.finalization.state, ReplacementFinalizationState::Resolved);
    EXPECT_EQ(bytes(result.recoveryArtifact), previous);
    EXPECT_EQ(bytes(source), selected); EXPECT_EQ(bytes(config), registry); EXPECT_EQ(bytes(retained), artifact);
    ASSERT_TRUE(VaultLifecycleService::unlockVault(principal.toStdString(), Master, key, failure)) << failure;
    std::vector<passwall::models::CredentialSummary> summaries;
    ASSERT_TRUE(CredentialService::listSummaries(principal.toStdString(), key, summaries, failure)) << failure;
    EXPECT_TRUE(summaries.empty());
}

TEST_F(ProductionAdmissionTest, UnreadableReplacementStillNeedsConsentAndSourceAuthentication) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_TRUE(QFile::copy(principal, source)); key = SecureBuffer(0);
    QFile damaged(principal);
    ASSERT_TRUE(damaged.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(damaged.write("fictitious damaged principal"), 28); damaged.close();
    ASSERT_NO_FATAL_FAILURE(rawRegistry("unreadable historical registry"));
    const auto previous = bytes(principal), selected = bytes(source), registry = bytes(config);
    auto refused = ReplacementTestAccess::unreadable(principal, false, diagnostic);
    EXPECT_FALSE(refused.valid(diagnostic));
    auto authority = ReplacementTestAccess::unreadable(principal, true, diagnostic);
    ASSERT_TRUE(authority.valid(diagnostic)) << diagnostic.toStdString();
    ReplacementResult result;
    EXPECT_FALSE(authority.replacePrincipal(principal, source, password("wrong-master"), result, {}));
    EXPECT_TRUE(result.sourceAuthenticationFailed);
    EXPECT_EQ(bytes(principal), previous); EXPECT_EQ(bytes(source), selected); EXPECT_EQ(bytes(config), registry);
    authority.reset();
    authority = ReplacementTestAccess::unreadable(principal, true, diagnostic);
    ASSERT_TRUE(authority.valid(diagnostic)) << diagnostic.toStdString();
    ASSERT_TRUE(authority.replacePrincipal(principal, source, password(), result, {})) << result.diagnostic.toStdString();
    EXPECT_EQ(result.outcome, ReplacementOutcome::Replaced);
    EXPECT_EQ(bytes(result.recoveryArtifact), previous);
    EXPECT_EQ(bytes(source), selected); EXPECT_EQ(bytes(config), registry);
}

TEST_F(ProductionAdmissionTest, OrdinaryOperationsDoNotCreateRegistryAndManagedCopiesRemainReadOnly) {
    ASSERT_NO_FATAL_FAILURE(create());
    auto value = entry();
    ASSERT_TRUE(CredentialService::add(principal.toStdString(), key, value, failure,
        BackupTriggerMode::Generational, &identity)) << failure;
    const auto managed = directory.filePath(QString(32, 'a') + '/' + QString(64, 'b'));
    ASSERT_TRUE(QDir().mkpath(managed));
    const auto copy = managed + "/generation_1.pwdb";
    ASSERT_TRUE(QFile::copy(principal, copy));
    VaultFileIdentity managedIdentity;
    SecureBuffer readOnlyKey(0);
    ASSERT_TRUE(VaultLifecycleService::unlockVault(copy.toStdString(), Master, readOnlyKey, failure, &managedIdentity)) << failure;
    auto another = entry();
    EXPECT_FALSE(CredentialService::add(copy.toStdString(), readOnlyKey, another, failure,
        BackupTriggerMode::Generational, &managedIdentity));
    auto refused = ReplacementTestAccess::readable(copy, true, diagnostic);
    EXPECT_FALSE(refused.valid(diagnostic));
    const auto hardlink = directory.filePath("alias.db");
    ASSERT_EQ(::link(QFile::encodeName(principal).constData(), QFile::encodeName(hardlink).constData()), 0);
    EXPECT_FALSE(CredentialService::add(principal.toStdString(), key, another, failure,
        BackupTriggerMode::Generational, &identity));
    EXPECT_FALSE(QFile::exists(config)); EXPECT_FALSE(QFile::exists(config + ".registry-lock"));
}
}

int main(int argc, char** argv) {
    QCoreApplication application(argc, argv);
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
