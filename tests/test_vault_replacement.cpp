#include "secure_model_test_helpers.hpp"
#include "services/vault_replacement_authorization.hpp"
#include "services/vault_replacement_service.hpp"
#include "services/vault_lifecycle_service.hpp"
#include "services/vault_snapshot_service.hpp"
#include <utility>
#include <functional>
#include <algorithm>
#include <cstdlib>
#include <vector>
#include "services/credential_service.hpp"
#include "storage/vault_storage.hpp"
#include "storage/vault_operation_guard.hpp"
#include "posix_test_io.hpp"
#include <gtest/gtest.h>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QProcess>
#include <QLockFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QUuid>
#include <type_traits>
#include <climits>
#include <cerrno>
#include <cstdarg>
#include <cstring>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sodium.h>
#include <sqlite3.h>

using namespace passwall::services;
using passwall::storage::VaultOperationGuard;

namespace passwall::services {
// A simulated acknowledgement, NOT evidence of real MainWindow cleanup. This
// class is not declared/friended in any production target.
class ReplacementTestAccess {
public:
    static bool inspectPhysical(const QString& path, const VaultOperationGuard& reservation,
        VaultPhysicalFileIdentity& identity, QString& error) {
        return VaultFileIdentityInspector::inspectPhysicalReserved(path, reservation, identity, error);
    }
    static VaultReplacementAuthorization issueUnreadable(const QString& path, bool confirmed, QString& error,
        passwall::storage::VaultSchemaVersion version = passwall::storage::VaultSchemaVersion::V1) {
        VaultOperationGuard reservation;
        std::string failure;
        if (!reservation.tryReserve(path.toStdString(), failure)) {
            error = QString::fromStdString(failure); return {};
        }
        VaultPhysicalFileIdentity selected;
        if (!VaultFileIdentityInspector::inspectPhysicalReserved(path, reservation, selected, error)) return {};
        auto state = VaultReplacementAuthorization::reserveUnreadablePrincipal(selected, confirmed,
            [] { return true; }, std::move(reservation), error, version);
        // Like the GUI owner, stop after a refused reservation. Acknowledging
        // a null state would replace the specific refusal diagnostic.
        if (!state) return {};
        return VaultReplacementAuthorization::acknowledge(std::move(state), error);
    }
    static VaultReplacementAuthorization issueReadable(const QString& path, bool confirmed, QString& error,
        passwall::storage::VaultSchemaVersion version = passwall::storage::VaultSchemaVersion::V1) {
        VaultOperationGuard reservation;
        std::string failure;
        if (!reservation.tryReserve(path.toStdString(), failure)) {
            error = QString::fromStdString(failure); return {};
        }
        VaultFileIdentity selected;
        if (!VaultFileIdentityInspector::inspectReserved(path, reservation, selected, error, version)) return {};
        auto state = VaultReplacementAuthorization::reserveReadablePrincipal(selected, confirmed,
            [] { return true; }, std::move(reservation), error, version);
        if (!state) return {};
        return VaultReplacementAuthorization::acknowledge(std::move(state), error);
    }
    static bool verifyPhysicalPair(const VaultPhysicalFileIdentity& previous, const QByteArray& oldDigest,
        const VaultOperationGuard& reservation, const VaultFileIdentity& candidate, const QByteArray& newDigest,
        const VaultOperationGuard& candidateReservation, bool exchanged, QString& error) {
        return VaultReplacementAuthorization::verifyPhysicalReplacementFiles(previous, oldDigest, reservation,
            candidate, newDigest, candidateReservation, exchanged, error);
    }
    static auto reserve(const VaultFileIdentity& selected, VaultOperationGuard reservation,
        std::function<bool()> check, QString& error) {
        return VaultReplacementAuthorization::reserveReadablePrincipal(selected, true,
            std::move(check), std::move(reservation), error);
    }
    static VaultReplacementAuthorization acknowledge(auto state, QString& error) {
        return state ? VaultReplacementAuthorization::acknowledge(std::move(state), error)
                     : VaultReplacementAuthorization{};
    }
    static void revoke(auto state) { VaultReplacementAuthorization::revoke(state); }
    static bool context(const VaultReplacementAuthorization& a, VaultFileIdentity& principal,
        QString& operation, QString& error) { return a.preparedPrincipal(principal, operation, error); }
    static bool matchesSelection(const VaultReplacementAuthorization& a, const VaultFileIdentity& selected) {
        return VaultReplacementAuthorization::matchesSelection(a.state_, selected);
    }
    // Inject a digest of a fictitious test candidate, NOT a production authentication shortcut.
    static bool stage(VaultReplacementAuthorization& a, const QString& path, const QByteArray& digest, QString& error) {
        return a.stageCandidate(path, error, digest);
    }
    static bool arm(VaultReplacementAuthorization& a, QString& error) { return a.armPublication(error); }
    static bool finish(VaultReplacementAuthorization& a, QString& error) {
        const auto result = a.finalizePublication(); error = result.diagnostic;
        return result.state == ReplacementFinalizationState::Resolved;
    }
};
}
namespace {
using Authorization = VaultReplacementAuthorization;
static_assert(!std::is_copy_constructible_v<Authorization>);
static_assert(!std::is_copy_assignable_v<Authorization>);
static_assert(std::is_nothrow_move_constructible_v<Authorization>);
static_assert(std::is_nothrow_move_assignable_v<Authorization>);
static_assert(!std::is_constructible_v<Authorization, bool>);
static_assert(!std::is_constructible_v<Authorization, QString, bool>);
template<class A>
constexpr bool CanIssueUnreadablePublicly = requires(const VaultPhysicalFileIdentity& selected,
    VaultOperationGuard reservation, QString& error) {
    A::reserveUnreadablePrincipal(selected, true, std::function<bool()>{}, std::move(reservation), error);
};
static_assert(!CanIssueUnreadablePublicly<Authorization>);
template<class A>
constexpr bool CanIssueReadablePublicly = requires(const VaultFileIdentity& selected,
    VaultOperationGuard reservation, QString& error) {
    A::reserveReadablePrincipal(selected, true, std::function<bool()>{}, std::move(reservation), error);
};
static_assert(!CanIssueReadablePublicly<Authorization>);
template<class Inspector>
constexpr bool CanInspectWithoutPolicy = requires(const QString& path, VaultOperationGuard& guard,
    VaultFileIdentity& identity, QString& error) {
    Inspector::inspect(path, &guard, identity, error);
};
template<class Inspector>
constexpr bool CanInspectReservedWithoutPolicy = requires(const QString& path, VaultOperationGuard& guard,
    VaultFileIdentity& identity, QString& error) {
    Inspector::inspectReserved(path, guard, identity, error);
};
static_assert(!CanInspectWithoutPolicy<VaultFileIdentityInspector>);
static_assert(!CanInspectReservedWithoutPolicy<VaultFileIdentityInspector>);
template<class Inspector>
constexpr bool CanInspectPhysicalWithoutPolicy = requires(const QString& path, VaultOperationGuard& guard,
    VaultPhysicalFileIdentity& identity, QString& error) {
    Inspector::inspectPhysicalReserved(path, guard, identity, error);
};
static_assert(!CanInspectPhysicalWithoutPolicy<VaultFileIdentityInspector>);


class VaultReplacementTest : public ::testing::Test {
protected:
    QTemporaryDir directory;
    QString path, candidate, config, error;
    VaultFileIdentity selected;
    QByteArray initialConfig;
    void SetUp() override {
        ASSERT_GE(sodium_init(), 0);
        ASSERT_TRUE(directory.isValid());
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat}) {
            QSettings::setPath(format, QSettings::UserScope, directory.path());
            QSettings::setPath(format, QSettings::SystemScope, directory.path());
        }
        config = QSettings("PassWall", "PassWall").fileName();
        { QSettings settings(config, QSettings::IniFormat); settings.setValue("unrelated/value", "keep");
          settings.sync(); ASSERT_EQ(settings.status(), QSettings::NoError); }
        initialConfig = bytes(config);
        path = directory.filePath("principal.db"); candidate = directory.filePath("private-candidate.db");
        makeVault(path, 0x41); makeVault(candidate, 0x41);
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, selected, error));
    }
    void TearDown() override { EXPECT_EQ(bytes(config), initialConfig); }
    void makeVault(const QString& file, unsigned char id) {
        std::string failure;
        ASSERT_TRUE(passwall::storage::VaultStorage::createSchema(file.toStdString(), failure));
        VaultKeyMetadata metadata; metadata.vaultId.fill(id);
        ASSERT_TRUE(passwall::storage::VaultStorage::writeMetadata(file.toStdString(), metadata, failure));
    }
    QByteArray bytes(const QString& file) {
        QFile value(file); EXPECT_TRUE(value.open(QIODevice::ReadOnly)); return value.readAll();
    }
    auto reserve(std::function<bool()> check = [] { return true; }) {
        VaultOperationGuard reservation; std::string failure;
        if (!reservation.tryReserve(path.toStdString(), failure)) {
            error = QString::fromStdString(failure);
            // A default guard cannot issue an authority.
        }
        return ReplacementTestAccess::reserve(selected, std::move(reservation), std::move(check), error);
    }
    Authorization issue(std::function<bool()> check = [] { return true; }) {
        return ReplacementTestAccess::acknowledge(reserve(std::move(check)), error);
    }
    bool stage(Authorization& authority, const QString& file) {
        return ReplacementTestAccess::stage(authority, file,
            QCryptographicHash::hash(bytes(file), QCryptographicHash::Sha256), error);
    }
    struct PhysicalPair {
        VaultPhysicalFileIdentity oldFile;
        VaultFileIdentity newFile;
        VaultOperationGuard oldLock, newLock;
        QByteArray oldBytes, newBytes, oldDigest, newDigest;
    };
    void preparePhysicalPair(PhysicalPair& pair) {
        QFile damaged(path);
        ASSERT_TRUE(damaged.open(QIODevice::WriteOnly | QIODevice::Truncate));
        ASSERT_EQ(damaged.write("not SQLite", 10), 10); damaged.close();
        ASSERT_TRUE(VaultPreferencesStore::inspectVault(candidate, pair.newFile, error)) << error.toStdString();
        std::string failure;
        ASSERT_TRUE(pair.oldLock.tryReserve(path.toStdString(), failure)) << failure;
        ASSERT_TRUE(pair.newLock.tryReserve(candidate.toStdString(), failure)) << failure;
        ASSERT_TRUE(ReplacementTestAccess::inspectPhysical(path, pair.oldLock, pair.oldFile, error)) << error.toStdString();
        pair.oldBytes = bytes(path); pair.newBytes = bytes(candidate);
        pair.oldDigest = QCryptographicHash::hash(pair.oldBytes, QCryptographicHash::Sha256);
        pair.newDigest = QCryptographicHash::hash(pair.newBytes, QCryptographicHash::Sha256);
    }
    bool verifyPhysicalPair(const PhysicalPair& pair, bool exchanged) {
        return ReplacementTestAccess::verifyPhysicalPair(pair.oldFile, pair.oldDigest, pair.oldLock,
            pair.newFile, pair.newDigest, pair.newLock, exchanged, error);
    }
    void exchangePhysicalPair() {
        ASSERT_EQ(::renameat2(AT_FDCWD, QFile::encodeName(path).constData(), AT_FDCWD,
            QFile::encodeName(candidate).constData(), RENAME_EXCHANGE), 0) << std::strerror(errno);
    }
};
} // namespace
VaultReplacementAuthorization issueUnreadableReplacementEngineTest(const QString& path,
    bool confirmed, QString& error) {
    return ReplacementTestAccess::issueUnreadable(path, confirmed, error);
}
VaultReplacementAuthorization issueReadableReplacementEngineTest(const QString& path,
    bool confirmed, QString& error) {
    return ReplacementTestAccess::issueReadable(path, confirmed, error);
}
VaultReplacementAuthorization issueV2ReplacementEngineTest(const QString& path,
    bool readable, bool confirmed, QString& error) {
    constexpr auto version = passwall::storage::VaultSchemaVersion::V2;
    return readable ? ReplacementTestAccess::issueReadable(path, confirmed, error, version)
                    : ReplacementTestAccess::issueUnreadable(path, confirmed, error, version);
}
bool replacementEngineSyncFault(int fd);
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
    if (replacementEngineSyncFault(fd)) { errno = EIO; return -1; }
    return __real_fsync(fd);
}
namespace {
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalEvidenceDoesNotInventVaultIdentity) {
    const QByteArray contents("not a SQLite vault");
    QFile damaged(path);
    ASSERT_TRUE(damaged.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(damaged.write(contents), contents.size()); damaged.close();
    VaultFileIdentity logical;
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(path, logical, error));
    EXPECT_TRUE(logical.vaultId.isEmpty());
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(path.toStdString(), failure)) << failure;
    VaultPhysicalFileIdentity physical;
    ASSERT_TRUE(ReplacementTestAccess::inspectPhysical(path, reservation, physical, error)) << error.toStdString();
    EXPECT_EQ(physical.path, path);
    EXPECT_EQ(physical.device, selected.device);
    EXPECT_EQ(physical.inode, selected.inode);
    EXPECT_EQ(physical.birthTime, selected.birthTime);
    EXPECT_EQ(bytes(path), contents);
}
TEST_F(VaultReplacementTest, PhysicalEvidenceRequiresTheExactExclusiveReservation) {
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(candidate.toStdString(), failure));
    VaultPhysicalFileIdentity physical{path, 1, 2, "stale"};
    EXPECT_FALSE(ReplacementTestAccess::inspectPhysical(path, reservation, physical, error));
    EXPECT_EQ(physical, VaultPhysicalFileIdentity{});
    reservation.reset();
    ASSERT_TRUE(reservation.tryAccess(path.toStdString(), failure));
    EXPECT_FALSE(ReplacementTestAccess::inspectPhysical(path, reservation, physical, error));
    EXPECT_EQ(physical, VaultPhysicalFileIdentity{});
}
TEST_F(VaultReplacementTest, PhysicalEvidenceRefusesEverySQLiteCompanionWithoutRemovingIt) {
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(path.toStdString(), failure));
    const auto original = bytes(path);
    for (const auto* suffix : {"-journal", "-wal", "-shm"}) {
        const auto companion = path + suffix;
        QFile file(companion);
        ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        ASSERT_EQ(file.write("keep", 4), 4); file.close();
        VaultPhysicalFileIdentity physical;
        EXPECT_FALSE(ReplacementTestAccess::inspectPhysical(path, reservation, physical, error));
        EXPECT_EQ(physical, VaultPhysicalFileIdentity{});
        EXPECT_EQ(bytes(companion), QByteArray("keep"));
        ASSERT_TRUE(QFile::remove(companion));
    }
    EXPECT_EQ(bytes(path), original);
}
TEST_F(VaultReplacementTest, PhysicalEvidenceRefusesAdditionalHardLink) {
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(path.toStdString(), failure));
    const auto link = directory.filePath("alias.db");
    ASSERT_EQ(::link(QFile::encodeName(path).constData(), QFile::encodeName(link).constData()), 0);
    VaultPhysicalFileIdentity physical;
    EXPECT_FALSE(ReplacementTestAccess::inspectPhysical(path, reservation, physical, error));
    EXPECT_EQ(physical, VaultPhysicalFileIdentity{});
    EXPECT_EQ(bytes(path), bytes(link));
}
// These tests exercise physical proofs, not issuance or source authentication.
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalProofSurvivesRealAtomicExchange) {
    PhysicalPair pair; ASSERT_NO_FATAL_FAILURE(preparePhysicalPair(pair));
    const auto registryBefore = bytes(config);
    ASSERT_TRUE(verifyPhysicalPair(pair, false)) << error.toStdString();
    EXPECT_FALSE(verifyPhysicalPair(pair, true));
    ASSERT_NO_FATAL_FAILURE(exchangePhysicalPair());
    ASSERT_TRUE(verifyPhysicalPair(pair, true)) << error.toStdString();
    EXPECT_FALSE(verifyPhysicalPair(pair, false));
    EXPECT_EQ(bytes(path), pair.newBytes);
    EXPECT_EQ(bytes(candidate), pair.oldBytes);
    EXPECT_EQ(bytes(config), registryBefore);
}
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalProofRefusesChangedOriginalBeforeExchange) {
    PhysicalPair pair; ASSERT_NO_FATAL_FAILURE(preparePhysicalPair(pair));
    QFile damaged(path); ASSERT_TRUE(damaged.open(QIODevice::WriteOnly | QIODevice::Append));
    ASSERT_EQ(damaged.write("!", 1), 1); damaged.close();
    EXPECT_FALSE(verifyPhysicalPair(pair, false));
    EXPECT_EQ(bytes(path), pair.oldBytes + "!");
    EXPECT_EQ(bytes(candidate), pair.newBytes);
}
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalProofRefusesChangedOldArtifactAfterExchange) {
    PhysicalPair pair; ASSERT_NO_FATAL_FAILURE(preparePhysicalPair(pair));
    ASSERT_NO_FATAL_FAILURE(exchangePhysicalPair());
    QFile damaged(candidate); ASSERT_TRUE(damaged.open(QIODevice::WriteOnly | QIODevice::Append));
    ASSERT_EQ(damaged.write("!", 1), 1); damaged.close();
    EXPECT_FALSE(verifyPhysicalPair(pair, true));
    EXPECT_EQ(bytes(path), pair.newBytes);
    EXPECT_EQ(bytes(candidate), pair.oldBytes + "!");
}
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalProofRefusesChangedCandidateAfterExchange) {
    PhysicalPair pair; ASSERT_NO_FATAL_FAILURE(preparePhysicalPair(pair));
    ASSERT_NO_FATAL_FAILURE(exchangePhysicalPair());
    QFile changed(path); ASSERT_TRUE(changed.open(QIODevice::WriteOnly | QIODevice::Append));
    ASSERT_EQ(changed.write("!", 1), 1); changed.close();
    EXPECT_FALSE(verifyPhysicalPair(pair, true));
    EXPECT_EQ(bytes(path), pair.newBytes + "!");
    EXPECT_EQ(bytes(candidate), pair.oldBytes);
}
TEST_F(VaultReplacementTest, CorruptPrincipalPhysicalProofRefusesCompanionsAndLostReservation) {
    PhysicalPair pair; ASSERT_NO_FATAL_FAILURE(preparePhysicalPair(pair));
    ASSERT_NO_FATAL_FAILURE(exchangePhysicalPair());
    const auto companion = candidate + "-wal";
    QFile file(companion); ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::NewOnly));
    ASSERT_EQ(file.write("keep", 4), 4); file.close();
    EXPECT_FALSE(verifyPhysicalPair(pair, true));
    EXPECT_EQ(bytes(companion), QByteArray("keep"));
    ASSERT_TRUE(QFile::remove(companion));
    ASSERT_TRUE(verifyPhysicalPair(pair, true)) << error.toStdString();
    pair.newLock.reset();
    EXPECT_FALSE(verifyPhysicalPair(pair, true));
    EXPECT_EQ(bytes(path), pair.newBytes);
    EXPECT_EQ(bytes(candidate), pair.oldBytes);
}
TEST_F(VaultReplacementTest, ManagedBackupCannotBecomeReplacementPrincipal) {
    const auto series = directory.filePath(QString(32, QChar('a')) + '/' + QString(64, QChar('b')));
    ASSERT_TRUE(QDir().mkpath(series));
    const auto managed = series + "/generation_1_2026-11-25_00-00-00.pwdb";
    ASSERT_TRUE(QFile::copy(candidate, managed)); const auto before = bytes(managed);
    auto authority = ReplacementTestAccess::issueReadable(managed, true, error);
    EXPECT_FALSE(authority.valid(error)); EXPECT_EQ(bytes(managed), before);
}
TEST_F(VaultReplacementTest, DefaultAuthorityIsNotADeclarationOfCleanup) {
    Authorization empty; EXPECT_FALSE(empty.valid(error)); EXPECT_FALSE(error.isEmpty());
}
TEST_F(VaultReplacementTest, OwnerProtectionIsRevalidatedAfterReservationInspection) {
    int calls = 0, rejectOn = INT_MAX;
    auto authority = issue(
        [&] { return ++calls < rejectOn; });
    ASSERT_TRUE(authority.valid(error));
    rejectOn = calls + 2; // First check is healthy, final post-I/O check is not.
    EXPECT_FALSE(authority.valid(error)); EXPECT_FALSE(error.isEmpty());
}
TEST_F(VaultReplacementTest, BoundToOnePhysicalSelectionAndUniqueOperation) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    EXPECT_TRUE(ReplacementTestAccess::matchesSelection(a, selected));
    const auto operation = a.operationId(); ASSERT_FALSE(QUuid(operation).isNull());
    ASSERT_TRUE(a.abandonPreparation(error)); auto b = issue(); ASSERT_TRUE(b.valid(error));
    EXPECT_NE(operation, b.operationId());
}
TEST_F(VaultReplacementTest, ReservationRefusedWhileBusinessAccessLives) {
    VaultOperationGuard access; std::string failure;
    ASSERT_TRUE(access.tryAccess(path.toStdString(), failure));
    auto a = issue(); EXPECT_FALSE(a.valid(error));
}
TEST_F(VaultReplacementTest, ReservationRefusedWhileAnotherReservationLives) {
    VaultOperationGuard access; std::string failure;
    ASSERT_TRUE(access.tryReserve(path.toStdString(), failure));
    auto a = issue(); EXPECT_FALSE(a.valid(error));
}
TEST_F(VaultReplacementTest, MoveTransfersExclusiveOwnershipAndInvalidatesSource) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); Authorization b(std::move(a));
    EXPECT_FALSE(a.valid(error)); ASSERT_TRUE(b.valid(error));
    Authorization c; c = std::move(b); EXPECT_FALSE(b.valid(error)); EXPECT_TRUE(c.valid(error));
}
TEST_F(VaultReplacementTest, AnotherVaultRemainsAccessible) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    VaultKeyMetadata metadata; std::string failure;
    EXPECT_TRUE(passwall::storage::VaultStorage::readMetadata(candidate.toStdString(), metadata, failure));
}
TEST_F(VaultReplacementTest, ScopedAbortVerifiesOriginalAndAllowsFreshOperation) {
    const auto before = bytes(path); auto a = issue(); ASSERT_TRUE(a.valid(error));
    ASSERT_TRUE(a.abandonPreparation(error)); EXPECT_FALSE(a.valid(error));
    EXPECT_EQ(bytes(path), before); auto b = issue(); EXPECT_TRUE(b.valid(error));
}
TEST_F(VaultReplacementTest, ChangedContentCannotBeClearedByAnOldPreparation) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    QFile changed(path); ASSERT_TRUE(changed.open(QIODevice::Append)); ASSERT_EQ(changed.write("x"), 1); changed.close();
    EXPECT_FALSE(a.abandonPreparation(error));
}
TEST_F(VaultReplacementTest, PrincipalCannotBeItsOwnCandidate) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); EXPECT_FALSE(stage(a, path));
}
TEST_F(VaultReplacementTest, FinalizationRefusesUnchangedPrincipalWithoutReleasingReservation) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); ASSERT_TRUE(stage(a, candidate));
    ASSERT_TRUE(ReplacementTestAccess::arm(a, error)); EXPECT_FALSE(ReplacementTestAccess::finish(a, error));
    EXPECT_TRUE(a.valid(error)); VaultOperationGuard access; std::string failure;
    EXPECT_FALSE(access.tryAccess(path.toStdString(), failure));
}
TEST_F(VaultReplacementTest, LiveRestorationAuthorityDoesNotAllowAnOrdinarySnapshot) {
    const auto before = bytes(path); auto a = issue(); ASSERT_TRUE(a.valid(error));
    SnapshotResult result; const auto output = directory.filePath("refused.db");
    EXPECT_FALSE(VaultSnapshotService::createSnapshot(path.toStdString(), output.toStdString(), result));
    EXPECT_EQ(result.publication, SnapshotPublication::NotPublished);
    EXPECT_FALSE(QFile::exists(output)); EXPECT_EQ(bytes(path), before);
    EXPECT_TRUE(a.valid(error));
}
TEST_F(VaultReplacementTest, OrdinarySnapshotAllowedAfterConfirmedAbandonment) {
    const auto before = bytes(path); auto a = issue(); ASSERT_TRUE(a.valid(error));
    ASSERT_TRUE(a.abandonPreparation(error)) << error.toStdString();
    SnapshotResult result; const auto output = directory.filePath("ordinary.db");
    ASSERT_TRUE(VaultSnapshotService::createSnapshot(path.toStdString(), output.toStdString(), result)) << result.diagnostic;
    EXPECT_EQ(result.publication, SnapshotPublication::Published);
    EXPECT_TRUE(QFile::exists(output)); EXPECT_EQ(bytes(path), before);
    VaultKeyMetadata original, copy; std::string failure;
    ASSERT_TRUE(passwall::storage::VaultStorage::readMetadata(path.toStdString(), original, failure));
    ASSERT_TRUE(passwall::storage::VaultStorage::readMetadata(output.toStdString(), copy, failure));
    EXPECT_EQ(original.vaultId, copy.vaultId);
}
TEST_F(VaultReplacementTest, ReservationAloneDoesNotIssueAuthority) {
    auto state = reserve(); ASSERT_NE(state, nullptr);
    ReplacementTestAccess::revoke(state);
    auto a = ReplacementTestAccess::acknowledge(state, error); EXPECT_FALSE(a.valid(error));
}
TEST_F(VaultReplacementTest, ExistingReservationKeepsPhysicalSelectionAndConsentBound) {
    auto state = reserve(); ASSERT_NE(state, nullptr);
    auto authority = ReplacementTestAccess::acknowledge(std::move(state), error);
    ASSERT_TRUE(authority.valid(error)) << error.toStdString();
    VaultFileIdentity principal; QString operation;
    ASSERT_TRUE(ReplacementTestAccess::context(authority, principal, operation, error));
    EXPECT_EQ(principal, selected); EXPECT_EQ(operation, authority.operationId());
    EXPECT_TRUE(ReplacementTestAccess::matchesSelection(authority, selected));
    auto changed = selected; changed.path = candidate;
    EXPECT_FALSE(ReplacementTestAccess::matchesSelection(authority, changed));
    changed = selected; ++changed.inode;
    EXPECT_FALSE(ReplacementTestAccess::matchesSelection(authority, changed));
    changed = selected; changed.vaultId[0] = char(changed.vaultId.at(0) ^ 1);
    EXPECT_FALSE(ReplacementTestAccess::matchesSelection(authority, changed));
    ASSERT_TRUE(authority.abandonPreparation(error));
    EXPECT_FALSE(ReplacementTestAccess::context(authority, principal, operation, error));
    EXPECT_TRUE(principal.path.isEmpty()); EXPECT_TRUE(operation.isEmpty());
}
TEST_F(VaultReplacementTest, PreparedContextCannotBeReusedAfterStagingOrArming) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    VaultFileIdentity principal; QString operation;
    ASSERT_TRUE(ReplacementTestAccess::context(a, principal, operation, error));
    ASSERT_TRUE(stage(a, candidate));
    EXPECT_FALSE(ReplacementTestAccess::context(a, principal, operation, error));
    EXPECT_TRUE(principal.path.isEmpty()); EXPECT_TRUE(operation.isEmpty());
    ASSERT_TRUE(ReplacementTestAccess::arm(a, error));
    EXPECT_FALSE(ReplacementTestAccess::context(a, principal, operation, error));
    EXPECT_TRUE(principal.path.isEmpty()); EXPECT_TRUE(operation.isEmpty());
    EXPECT_FALSE(a.abandonPreparation(error));
}
TEST_F(VaultReplacementTest, ExistingReservationForAnotherVaultCannotIssueAuthority) {
    VaultOperationGuard reservation; std::string failure;
    ASSERT_TRUE(reservation.tryReserve(candidate.toStdString(), failure));
    auto state = ReplacementTestAccess::reserve(selected, std::move(reservation), [] { return true; }, error);
    EXPECT_EQ(state, nullptr); EXPECT_FALSE(error.isEmpty());
    VaultOperationGuard retry; EXPECT_TRUE(retry.tryReserve(candidate.toStdString(), failure));
}
TEST_F(VaultReplacementTest, ChangedSelectedLineageCannotReceiveAuthority) {
    sqlite3* raw = nullptr;
    const int opened = sqlite3_open_v2(path.toStdString().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> database(raw, sqlite3_close_v2);
    ASSERT_EQ(opened, SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(raw, "UPDATE vault_metadata SET vault_id=randomblob(16)", nullptr, nullptr, nullptr), SQLITE_OK);
    database.reset();
    auto a = issue(); EXPECT_FALSE(a.valid(error));
}
TEST_F(VaultReplacementTest, ResetRevokesWithoutWritingJournalAndAllowsFreshAuthority) {
    const auto before = bytes(path);
    auto a = issue(); ASSERT_TRUE(a.valid(error)); const auto op = a.operationId();
    a.reset(); EXPECT_FALSE(a.valid(error)); EXPECT_EQ(bytes(path), before);
    auto next = issue(); ASSERT_TRUE(next.valid(error)); EXPECT_NE(next.operationId(), op);
}
TEST_F(VaultReplacementTest, PublicIdentityInspectionCannotBypassLiveReservation) {
    VaultFileIdentity observed;
    ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, observed, error)); EXPECT_EQ(observed, selected);
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    EXPECT_FALSE(VaultPreferencesStore::inspectVault(path, observed, error)); EXPECT_TRUE(observed.path.isEmpty());
    a.reset(); ASSERT_TRUE(VaultPreferencesStore::inspectVault(path, observed, error)); EXPECT_EQ(observed, selected);
}
TEST_F(VaultReplacementTest, LiveAuthorityPreventsDirectSqlAndAuthentication) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); const auto before = bytes(path);
    std::string failure; VaultKeyMetadata metadata;
    EXPECT_FALSE(passwall::storage::VaultStorage::readMetadata(path.toStdString(), metadata, failure));
    EXPECT_FALSE(passwall::storage::VaultStorage::writeMetadata(path.toStdString(), metadata, failure));
    passwall::core::SecureBuffer key(0);
    EXPECT_FALSE(VaultLifecycleService::unlockVault(path.toStdString(), "fictitious-password", key, failure));
    EXPECT_TRUE(key.empty()); EXPECT_EQ(bytes(path), before); EXPECT_TRUE(a.valid(error));
}
TEST_F(VaultReplacementTest, LiveAuthorityPreventsDirectCrudWithoutChangingCaller) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); const auto before = bytes(path);
    passwall::core::SecureBuffer key(32); std::fill_n(key.data(), 32, 0x42);
    passwall::models::Credential credential; credential.title = "Fictitious";
    credential.username = "fictitious"; credential.password = "fictitious-password";
    const auto original = passwall::test::clone(credential); std::string failure;
    EXPECT_FALSE(CredentialService::add(path.toStdString(), key, credential, failure, BackupTriggerMode::Generational, &selected));
    EXPECT_FALSE(CredentialService::update(path.toStdString(), key, credential, failure, BackupTriggerMode::Generational, &selected));
    EXPECT_FALSE(CredentialService::remove(path.toStdString(), key, credential.id, failure, BackupTriggerMode::Generational, &selected));
    EXPECT_EQ(credential.password, original.password); EXPECT_EQ(credential.id, original.id);
    EXPECT_EQ(bytes(path), before); EXPECT_TRUE(a.valid(error));
}
TEST_F(VaultReplacementTest, StageRequiresAuthenticatedDigestAndSameLineage) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    const auto before = bytes(candidate);
    EXPECT_FALSE(ReplacementTestAccess::stage(a, candidate, {}, error));
    EXPECT_FALSE(ReplacementTestAccess::stage(a, candidate, QByteArray(32, 'x'), error));
    const auto foreign = directory.filePath("foreign.db"); makeVault(foreign, 0x42);
    EXPECT_FALSE(stage(a, foreign));
    EXPECT_EQ(bytes(candidate), before); ASSERT_TRUE(stage(a, candidate));
}
TEST_F(VaultReplacementTest, StagedCandidateDoesNotChangePrincipalOrGrantCrud) {
    const auto before = bytes(path), staged = bytes(candidate);
    auto a = issue(); ASSERT_TRUE(a.valid(error)); ASSERT_TRUE(stage(a, candidate));
    VaultOperationGuard guard; std::string failure;
    EXPECT_FALSE(guard.tryAccess(candidate.toStdString(), failure));
    EXPECT_EQ(bytes(path), before); EXPECT_TRUE(a.abandonPreparation(error));
    EXPECT_EQ(bytes(candidate), staged); EXPECT_EQ(bytes(path), before);
}
TEST_F(VaultReplacementTest, ArmedAuthorityCannotAbandonOrFinalizeMissingCandidate) {
    auto a = issue(); ASSERT_TRUE(a.valid(error)); ASSERT_TRUE(stage(a, candidate));
    ASSERT_TRUE(ReplacementTestAccess::arm(a, error)); const auto before = bytes(path);
    ASSERT_TRUE(QFile::rename(candidate, candidate + ".kept"));
    EXPECT_FALSE(a.abandonPreparation(error)); EXPECT_FALSE(ReplacementTestAccess::finish(a, error));
    EXPECT_EQ(bytes(path), before); EXPECT_TRUE(QFile::exists(candidate + ".kept"));
}
TEST_F(VaultReplacementTest, ChildRetainsReservationUntilActualExit) {
    auto a = issue(); ASSERT_TRUE(a.valid(error));
    int ready[2], release[2]; ASSERT_EQ(::pipe2(ready, O_CLOEXEC), 0); ASSERT_EQ(::pipe2(release, O_CLOEXEC), 0);
    const auto child = ::fork(); ASSERT_GE(child, 0);
    if (child == 0) {
        ::close(ready[0]); ::close(release[1]);
        if (!passwall::test_io::writeAll(ready[1], "r", 1)) ::_exit(80);
        char command = 0; const auto received = passwall::test_io::readSome(release[0], &command, 1);
        ::_exit(received == 1 && command == 'x' ? 0 : 81);
    }
    ::close(ready[1]); ::close(release[0]); char response = 0;
    const auto received = passwall::test_io::readSome(ready[0], &response, 1); ::close(ready[0]);
    EXPECT_EQ(received, 1); EXPECT_EQ(response, 'r');
    a.reset(); auto refused = issue(); EXPECT_FALSE(refused.valid(error));
    EXPECT_TRUE(passwall::test_io::writeAll(release[1], "x", 1)); ::close(release[1]);
    int status = 0; ASSERT_EQ(::waitpid(child, &status, 0), child); ASSERT_TRUE(WIFEXITED(status)); ASSERT_EQ(WEXITSTATUS(status), 0);
    auto fresh = issue(); EXPECT_TRUE(fresh.valid(error));
}
} // namespace
int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    if (argc == 4 && std::strcmp(argv[1], "--authenticate-current") == 0) {
        if (sodium_init() < 0) return 10;
        // Only fictitious test data. Never pass a real master via argv.
        passwall::core::SecureBuffer key(0); std::string failure;
        const auto path = QString::fromLocal8Bit(argv[2]);
        for (auto format : {QSettings::NativeFormat, QSettings::IniFormat})
            for (auto scope : {QSettings::UserScope, QSettings::SystemScope})
                QSettings::setPath(format, scope, QFileInfo(path).absolutePath());
        if (VaultLifecycleService::unlockVault(path.toStdString(), "wrong-fictitious-master", key, failure)
            || !key.empty()) return 11;
        if (!VaultLifecycleService::unlockVault(path.toStdString(), "fictitious-replacement-master-v1", key, failure)) return 12;
        std::vector<passwall::models::CredentialSummary> summaries;
        if (!CredentialService::listSummaries(path.toStdString(), key, summaries, failure)) return 13;
        return summaries.size() == std::size_t(std::atoi(argv[3])) ? 0 : 14;
    }
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
