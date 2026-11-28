#include "services/backup_protocol_v2.hpp"
#include "services/backup_job.hpp"
#include "services/backup_publication_verifier.hpp"
#include "services/v2_backup_authority.hpp"
#include "storage/vault_operation_guard.hpp"
#include <gtest/gtest.h>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QThread>
#include <QPointer>
#include <QScopeGuard>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>
#include <sqlite3.h>
#include <sys/stat.h>

namespace {
// Model an unconfirmed stop without blocking a real kernel task. Only the
// supervisor test opts in; all other QProcess stops remain real.
thread_local bool suppressV2Stops=false;
}
extern "C" void realV2Kill(QProcess*) asm("__real__ZN8QProcess4killEv");
extern "C" void wrapV2Kill(QProcess*) asm("__wrap__ZN8QProcess4killEv");
extern "C" void wrapV2Kill(QProcess* process) {
    if (!suppressV2Stops) realV2Kill(process);
}
extern "C" void realV2Terminate(QProcess*) asm("__real__ZN8QProcess9terminateEv");
extern "C" void wrapV2Terminate(QProcess*) asm("__wrap__ZN8QProcess9terminateEv");
extern "C" void wrapV2Terminate(QProcess* process) {
    if (!suppressV2Stops) realV2Terminate(process);
}
namespace {
using namespace passwall::services;
namespace p = backup_protocol_v2;
using Mode = V2BackupAuthority::Mode;
using passwall::models::Credential;
constexpr auto Master="fictitious V2 backup worker master";

class VaultV2BackupWorkerTest : public testing::Test {
protected:
    QTemporaryDir directory{QStringLiteral("/tmp/passwall-v2-worker-XXXXXX")};
    VaultV2Session session;
    V2BackupAuthority authority;
    QProcess process;
    p::Request request;
    p::Candidate candidate;
    QString source,destination;
    std::string error;
    void SetUp() override {
        ASSERT_TRUE(directory.isValid());
        source=directory.filePath("source.pwdb");
        destination=directory.filePath("destination.pwdb");
        process.setStandardErrorFile(QProcess::nullDevice());
    }
    void create(const QString& name=QStringLiteral("source.pwdb")) {
        source=directory.filePath(name);
        ASSERT_TRUE(session.create(source.toStdString(),Master,error)) << error;
        ASSERT_TRUE(authority.admit(session));
    }
    void commit() {
        Credential c;
        c.assignFields({"Example","https://example.test/","alice","fictitious password","note"});
        ASSERT_TRUE(session.add(c,error)) << error;
        ASSERT_TRUE(session.evidence());
        ASSERT_TRUE(authority.observeCommit(session,session.commitGeneration(),*session.evidence()));
    }
    void prepare(Mode mode=Mode::ConcurrentSnapshot) {
        const auto anchor=authority.begin(7,session.commitGeneration(),mode,session);
        ASSERT_TRUE(anchor);
        request.source=QString::fromStdString(anchor->sourcePath);
        request.destination=destination;
        request.sourceIdentity={anchor->device,anchor->inode};
        ASSERT_TRUE(VaultSnapshotService::inspectDestinationDirectory(directory.path().toStdString(),request.directory,error)) << error;
        request.family=anchor->family;
        request.publicKey=anchor->publicKey;
        request.token=anchor->requestId;
        request.snapshotAccess=mode==Mode::ConcurrentSnapshot;
    }
    void send(const QByteArray& bytes) {
        ASSERT_EQ(process.write(bytes),bytes.size());
        while (process.bytesToWrite()>0) ASSERT_TRUE(process.waitForBytesWritten(3000));
    }
    void start(const char* worker=V2_REAL_WORKER) {
        process.start(QString::fromLatin1(worker),{request.snapshotAccess ? QStringLiteral("--snapshot-v2") : QStringLiteral("--protocol-v2")});
        ASSERT_TRUE(process.waitForStarted(3000));
        ASSERT_NO_FATAL_FAILURE(send(p::request(request)));
    }
    void readFrame(QByteArray& output) {
        QElapsedTimer timer; timer.start();
        while (!process.canReadLine() && timer.elapsed()<20000) {
            ASSERT_LE(process.bytesAvailable(),p::frameLimit);
            if (process.state()==QProcess::NotRunning) break;
            process.waitForReadyRead(100);
        }
        ASSERT_TRUE(process.canReadLine());
        output=process.readLine(p::frameLimit+1);
        ASSERT_TRUE(output.endsWith('\n'));
        ASSERT_LE(output.size(),p::frameLimit);
    }
    void readCandidate() {
        QByteArray bytes;
        ASSERT_NO_FATAL_FAILURE(readFrame(bytes));
        ASSERT_TRUE(p::parseCandidate(bytes,candidate));
        EXPECT_EQ(candidate.token,request.token);
        EXPECT_EQ(candidate.reference.vaultId,request.family);
        EXPECT_FALSE(QFile::exists(destination));
        EXPECT_TRUE(candidate.material.permitsPublication());
    }
    void stopped() {
        if (process.state()!=QProcess::NotRunning) ASSERT_TRUE(process.waitForFinished(20000));
        ASSERT_EQ(process.state(),QProcess::NotRunning);
    }
    void readCompletion(p::Completion& result) {
        QByteArray bytes;
        ASSERT_NO_FATAL_FAILURE(readFrame(bytes));
        ASSERT_TRUE(p::parseCompletion(bytes,request,result));
        ASSERT_NO_FATAL_FAILURE(stopped());
        EXPECT_EQ(process.exitStatus(),QProcess::NormalExit);
        EXPECT_EQ(process.exitCode(),0);
        EXPECT_TRUE(process.readAllStandardOutput().isEmpty());
    }
    void refusal(BackupOutcome outcome=BackupOutcome::FailedBeforePublication) {
        p::Completion result;
        ASSERT_NO_FATAL_FAILURE(readCompletion(result));
        EXPECT_EQ(result.result.outcome,outcome);
        EXPECT_FALSE(result.result.receipt);
        EXPECT_FALSE(result.selected);
        EXPECT_FALSE(QFile::exists(destination));
        EXPECT_TRUE(QFile::exists(source));
        EXPECT_FALSE(authority.settle(request.token,true,{},session));
    }
    void rawSql(const QString& path,const char* sql) {
        struct Db { sqlite3* p=nullptr; ~Db(){if(p) sqlite3_close_v2(p);} } db;
        ASSERT_EQ(sqlite3_open_v2(path.toUtf8().constData(),&db.p,SQLITE_OPEN_READWRITE,nullptr),SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(db.p,sql,nullptr,nullptr,nullptr),SQLITE_OK);
    }
    void verifyReceipt(const p::Completion& result) {
        ASSERT_TRUE(result.selected);
        EXPECT_EQ(*result.selected,candidate);
        ASSERT_TRUE(result.result.receipt);
        BackupFileEvidence actual;
        QString diagnostic;
        ASSERT_TRUE(BackupPublicationVerifier::inspectEncryptedFile(destination,actual,diagnostic));
        EXPECT_EQ(actual,*result.result.receipt);
        EXPECT_TRUE(p::matchesPublished(candidate,actual,request.directory));
    }
};

TEST_F(VaultV2BackupWorkerTest, ConcurrentCommitAfterCandidateRemainsUncovered) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    EXPECT_EQ(candidate.reference,session.evidence()->reference);
    // Real worker is waiting for authorization, with its source snapshot
    // access retained. Another CRUD may commit, but not replacement.
    passwall::storage::VaultOperationGuard exclusive;
    EXPECT_FALSE(exclusive.tryReserve(source.toStdString(),error));
    ASSERT_NO_FATAL_FAILURE(commit());
    EXPECT_EQ(authority.select(request.token,candidate.reference,session),std::optional<std::uint64_t>(1));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    p::Completion result;
    ASSERT_NO_FATAL_FAILURE(readCompletion(result));
    ASSERT_EQ(result.result.outcome,BackupOutcome::Published);
    ASSERT_NO_FATAL_FAILURE(verifyReceipt(result));
    EXPECT_EQ(authority.settle(request.token,true,candidate.reference,session),std::optional<std::uint64_t>(1));
    EXPECT_EQ(session.commitGeneration(),2u);
    EXPECT_TRUE(exclusive.tryReserve(source.toStdString(),error));
}
TEST_F(VaultV2BackupWorkerTest, ExactExportAfterOrdinaryLockHasMandatoryReceipt) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(prepare(Mode::ExactExport));
    const auto expected=session.evidence()->reference;
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    EXPECT_EQ(candidate.reference,expected);
    EXPECT_EQ(authority.select(request.token,candidate.reference,session),std::optional<std::uint64_t>(1));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    p::Completion result;
    ASSERT_NO_FATAL_FAILURE(readCompletion(result));
    ASSERT_EQ(result.result.outcome,BackupOutcome::Published);
    ASSERT_NO_FATAL_FAILURE(verifyReceipt(result));
    EXPECT_EQ(authority.settle(request.token,true,candidate.reference,session),std::optional<std::uint64_t>(1));
    VaultV2Session reopened;
    ASSERT_TRUE(reopened.unlock(destination.toStdString(),Master,error)) << error;
    EXPECT_EQ(reopened.evidence()->reference,expected);
}
TEST_F(VaultV2BackupWorkerTest, ManagedReadOnlySourceCanBeExportedWithoutModification) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    const auto managed=directory.filePath(QString(32,QChar('a'))+"/"+QString(64,QChar('b')));
    ASSERT_TRUE(QDir().mkpath(managed));
    const auto copy=managed+"/generation_1.pwdb";
    ASSERT_TRUE(QFile::copy(source,copy));
    ASSERT_EQ(::chmod(copy.toUtf8().constData(),0400),0);
    source=copy;
    ASSERT_TRUE(session.unlock(source.toStdString(),Master,error)) << error;
    ASSERT_TRUE(authority.admit(session));
    ASSERT_NO_FATAL_FAILURE(prepare(Mode::ExactExport));
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_TRUE(authority.select(request.token,candidate.reference,session));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    p::Completion result;
    ASSERT_NO_FATAL_FAILURE(readCompletion(result));
    ASSERT_EQ(result.result.outcome,BackupOutcome::Published);
    ASSERT_NO_FATAL_FAILURE(verifyReceipt(result));
    EXPECT_TRUE(authority.settle(request.token,true,candidate.reference,session));
    struct stat status{};
    ASSERT_EQ(::stat(source.toUtf8().constData(),&status),0);
    EXPECT_EQ(status.st_mode & 0777,0400);
    EXPECT_FALSE(QFile::exists(source+"-journal"));
}
TEST_F(VaultV2BackupWorkerTest, V2EngineRefusesMissingVerificationEvenWithCorrectIdentities) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    SnapshotResult result;
    EXPECT_FALSE(VaultSnapshotService::createSnapshot(source.toStdString(),destination.toStdString(),result,
        {},{},nullptr,&request.directory,&request.sourceIdentity));
    EXPECT_EQ(result.publication,SnapshotPublication::NotPublished);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(VaultV2BackupWorkerTest, WrongPublicKeyRefusesBeforeCandidate) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    request.publicKey[0]^=1;
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, WrongFamilyRefusesBeforeCandidate) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    request.family[0]^=1;
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, SourcePhysicalIdentityMismatchRefusesBeforeCandidate) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    request.sourceIdentity.inode=request.sourceIdentity.inode==1 ? 2 : 1;
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, AlteredMacIsNotAcceptedAsSignedContent) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(rawSql(source,"UPDATE vault_metadata SET global_mac=zeroblob(32)"));
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, AuthenticOldStateNeedsParentCoverageApproval) {
    ASSERT_NO_FATAL_FAILURE(create());
    QFile original(source);
    ASSERT_TRUE(original.open(QIODevice::ReadOnly));
    const auto old=original.readAll(); original.close();
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(prepare());
    // Replay old signed bytes on same inode (only in this fictitious fixture).
    ASSERT_TRUE(original.open(QIODevice::WriteOnly|QIODevice::Truncate));
    ASSERT_EQ(original.write(old),old.size()); original.close();
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    EXPECT_NE(candidate.reference,session.evidence()->reference);
    EXPECT_FALSE(authority.select(request.token,candidate.reference,session));
    ASSERT_NO_FATAL_FAILURE(send("!"));
    ASSERT_NO_FATAL_FAILURE(refusal(BackupOutcome::CancelledBeforePublication));
}
TEST_F(VaultV2BackupWorkerTest, AuthorizationMustBindExactTokenAndEvidence) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    auto wrong=candidate; ++wrong.token;
    wrong.material.sha256[0]=char(wrong.material.sha256.at(0)^1);
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(wrong)));
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, ExtraAuthorizationBytesCannotPublish) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)+"!"));
    ASSERT_NO_FATAL_FAILURE(refusal(BackupOutcome::CancelledBeforePublication));
}
TEST_F(VaultV2BackupWorkerTest, AuthorizationTimeoutCannotPublish) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, ParentEofWhileAwaitingAuthorizationCannotPublish) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    process.closeWriteChannel();
    ASSERT_NO_FATAL_FAILURE(refusal(BackupOutcome::CancelledBeforePublication));
}
TEST_F(VaultV2BackupWorkerTest, PrivateCandidateChangedWhileWaitingCannotPublish) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start());
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    const auto names=QDir(directory.path()).entryList({QStringLiteral(".passwall-snapshot-*")},QDir::Dirs|QDir::Hidden|QDir::NoDotAndDotDot);
    ASSERT_EQ(names.size(),1);
    ASSERT_NO_FATAL_FAILURE(rawSql(directory.filePath(names.front()+"/snapshot.pwdb"),"UPDATE vault_metadata SET signature=zeroblob(64)"));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    ASSERT_NO_FATAL_FAILURE(refusal());
}
TEST_F(VaultV2BackupWorkerTest, DurabilityFailureCarriesReceiptButDoesNotConfirmCoverage) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("durability.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start(V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_TRUE(authority.select(request.token,candidate.reference,session));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    p::Completion result;
    ASSERT_NO_FATAL_FAILURE(readCompletion(result));
    ASSERT_EQ(result.result.outcome,BackupOutcome::DurabilityUnconfirmed);
    ASSERT_NO_FATAL_FAILURE(verifyReceipt(result));
    EXPECT_FALSE(authority.settle(request.token,true,{},session));
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupWorkerTest, ChildCrashAfterPublicationCannotReturnReceipt) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("crash.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    ASSERT_NO_FATAL_FAILURE(start(V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_TRUE(authority.select(request.token,candidate.reference,session));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    ASSERT_NO_FATAL_FAILURE(stopped());
    EXPECT_NE(process.exitCode(),0);
    EXPECT_TRUE(process.readAllStandardOutput().isEmpty());
    EXPECT_TRUE(QFile::exists(destination));
    EXPECT_FALSE(authority.settle(request.token,true,{},session));
}
TEST_F(VaultV2BackupWorkerTest, PhysicalSubstitutionAfterLinkCannotReturnReceipt) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    QFile marker(directory.filePath(".publication-swap"));
    ASSERT_TRUE(marker.open(QIODevice::WriteOnly));
    ASSERT_EQ(marker.write("swap"),4);
    marker.close();
    ASSERT_NO_FATAL_FAILURE(start(V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(readCandidate());
    ASSERT_TRUE(authority.select(request.token,candidate.reference,session));
    ASSERT_NO_FATAL_FAILURE(send(p::authorization(candidate)));
    ASSERT_NO_FATAL_FAILURE(stopped());
    EXPECT_NE(process.exitCode(),0);
    EXPECT_TRUE(process.readAllStandardOutput().isEmpty());
    EXPECT_TRUE(QFile::exists(destination));
    EXPECT_FALSE(authority.settle(request.token,true,{},session));
}
TEST_F(VaultV2BackupWorkerTest, LegacyProtocolCannotPublishV2Source) {
    ASSERT_NO_FATAL_FAILURE(create());
    process.start(QString::fromLatin1(V2_REAL_WORKER),{"--protocol-v1"});
    ASSERT_TRUE(process.waitForStarted(3000));
    ASSERT_NO_FATAL_FAILURE(send(backup_protocol::request(source,destination)));
    QByteArray bytes;
    ASSERT_NO_FATAL_FAILURE(readFrame(bytes));
    BackupResult result;
    ASSERT_TRUE(backup_protocol::parseResult(bytes,result));
    ASSERT_NO_FATAL_FAILURE(stopped());
    EXPECT_EQ(result.outcome,BackupOutcome::FailedBeforePublication);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST(VaultV2BackupProtocolTest, StrictVersionShapeAndCanonicalFrames) {
    p::Request r; r.source="/tmp/source.pwdb"; r.destination="/tmp/destination.pwdb";
    r.sourceIdentity={1,2}; r.directory={3,4}; r.token=5; r.snapshotAccess=true;
    p::Request decoded;
    const auto encoded=p::request(r);
    ASSERT_TRUE(p::parseRequest(encoded,decoded));
    EXPECT_EQ(decoded.token,r.token);
    EXPECT_EQ(decoded.sourceIdentity,r.sourceIdentity);
    EXPECT_EQ(decoded.directory,r.directory);
    EXPECT_FALSE(p::parseRequest(encoded+encoded,decoded));
    EXPECT_FALSE(p::parseRequest(encoded.chopped(1),decoded));
    EXPECT_FALSE(p::parseRequest(QByteArray("{\"v\":2,")+encoded.mid(1),decoded));
    EXPECT_FALSE(p::parseRequest(QByteArray(p::frameLimit+1,'x'),decoded));
    EXPECT_FALSE(p::parseRequest(backup_protocol::request(r.source,r.destination),decoded));
    auto o=QJsonDocument::fromJson(encoded).object(); o.insert("secret",QStringLiteral("not permitted"));
    EXPECT_FALSE(p::parseRequest(p::frame(o),decoded));
    r.source="/tmp/../tmp/source.pwdb";
    EXPECT_FALSE(p::parseRequest(p::request(r),decoded));
}
// Same real session, authority and worker as above, now through the actual
// asynchronous production driver and its inherited reservation. No fake
// authorization logic or direct QProcess framing in these scenarios.
class VaultV2BackupSupervisorTest : public VaultV2BackupWorkerTest {
protected:
    std::unique_ptr<BackupJob> job;
    std::optional<BackupResult> result;
    std::optional<std::uint64_t> coverage, settlement;
    std::optional<passwall::storage::V2StateReference> settledReference;
    int authorizations=0, settlements=0, reports=0;
    bool terminated=false;
    QObject callbackLifetime; // destroyed before the borrowed session/authority
    using Guard = passwall::storage::VaultOperationGuard;
    static bool until(const std::function<bool()>& condition, int ms=20000) {
        QElapsedTimer timer; timer.start();
        while (!condition() && timer.elapsed()<ms) {
            QCoreApplication::processEvents(QEventLoop::AllEvents,5);
            QThread::msleep(1);
        }
        return condition();
    }
    void acquire(Guard& guard, bool snapshot=true) {
        ASSERT_TRUE(snapshot ? guard.trySnapshotAccess(source.toStdString(),error)
                             : guard.tryReserve(source.toStdString(),error)) << error;
    }
    void launch(Guard guard, const char* executable=V2_REAL_WORKER,
        std::function<void()> beforeSelect={}) {
        job=std::make_unique<BackupJob>(QString::fromLatin1(executable));
        QObject::connect(job.get(),&BackupJob::finished,&callbackLifetime,[this](BackupResult r) {
            ++reports; result=std::move(r); coverage=job->confirmedV2Generation();
            if (job->isActive()) {
                EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
                EXPECT_TRUE(authority.attemptActive());
                EXPECT_EQ(settlements,0);
            } else {
                EXPECT_FALSE(authority.attemptActive());
                EXPECT_EQ(settlements,1);
            }
        });
        QObject::connect(job.get(),&BackupJob::processTerminated,&callbackLifetime,[this] {
            terminated=true;
        });
        QPointer<QObject> alive(&callbackLifetime);
        BackupJob::V2Callbacks callbacks;
        callbacks.authorize=[this,alive,beforeSelect=std::move(beforeSelect)](const p::Candidate& c)
            -> std::optional<std::uint64_t> {
            if (!alive) return {};
            ++authorizations;
            EXPECT_FALSE(QFile::exists(destination));
            EXPECT_TRUE(job->isActive());
            if (beforeSelect) beforeSelect();
            return authority.select(request.token,c.reference,session);
        };
        callbacks.settle=[this,alive](const std::optional<passwall::storage::V2StateReference>& reference)
            -> std::optional<std::uint64_t> {
            if (!alive) return {};
            ++settlements;
            settledReference=reference;
            Guard competing; std::string diagnostic;
            EXPECT_FALSE(competing.tryReserve(source.toStdString(),diagnostic));
            settlement=authority.settle(request.token,true,reference,session);
            return settlement;
        };
        ASSERT_TRUE(job->startV2Reserved(request,std::move(guard),std::move(callbacks)))
            << job->startError().toStdString();
    }
    void finish() {
        ASSERT_TRUE(until([&]{return terminated;}));
        ASSERT_TRUE(result);
        EXPECT_EQ(reports,1);
        EXPECT_EQ(settlements,1);
        EXPECT_FALSE(job->isActive());
        EXPECT_FALSE(authority.attemptActive());
        Guard competing;
        EXPECT_TRUE(competing.tryReserve(source.toStdString(),error));
    }
};
TEST_F(VaultV2BackupSupervisorTest, RealJobConfirmsExactOlderGenerationAfterConcurrentCommit) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(commit());
    ASSERT_NO_FATAL_FAILURE(prepare());
    const auto expected=session.evidence()->reference;
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_REAL_WORKER,[&] { commit(); }));
    ASSERT_NO_FATAL_FAILURE(finish());
    ASSERT_EQ(result->outcome,BackupOutcome::Published);
    EXPECT_EQ(authorizations,1);
    EXPECT_EQ(settledReference,expected);
    EXPECT_EQ(coverage,std::optional<std::uint64_t>(1));
    EXPECT_EQ(session.commitGeneration(),2u);
    EXPECT_TRUE(result->receipt);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, ExactExportAfterLockWithMandatoryReceipt) {
    ASSERT_NO_FATAL_FAILURE(create());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard,false));
    ASSERT_NO_FATAL_FAILURE(prepare(Mode::ExactExport));
    ASSERT_TRUE(authority.ordinaryLock(session));
    session.lock();
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard)));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::Published);
    EXPECT_EQ(coverage,std::optional<std::uint64_t>(0));
    EXPECT_TRUE(result->receipt);
    EXPECT_FALSE(session.unlocked());
}
TEST_F(VaultV2BackupSupervisorTest, RevocationBeforeAuthorizationPreventsPublication) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_REAL_WORKER,[&] { authority.revoke(); }));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::CancelledBeforePublication);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, RevocationAfterLinkPreventsCoverageWithoutDeletingFile) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("after.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    EXPECT_TRUE(QFile::exists(destination));
    EXPECT_FALSE(result);
    authority.revoke();
    QFile resume(source+".resume");
    ASSERT_TRUE(resume.open(QIODevice::WriteOnly)); resume.close();
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(coverage);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, DestinationContentionPreventsFinalConfirmation) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("after.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    Guard destinationUse;
    ASSERT_TRUE(destinationUse.tryAccess(destination.toStdString(),error));
    QFile resume(source+".resume");
    ASSERT_TRUE(resume.open(QIODevice::WriteOnly)); resume.close();
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, EarlyUnknownRetainsAuthorityAndReservationUntilActualExit) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("held-after.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_TRUE(until([&]{return QFile::exists(source+".checkpoint");}));
    // The test child is alive at a real post-link barrier; suppress only the
    // two escalation signals until the parent reports Unknown.
    suppressV2Stops=true;
    const auto reset=qScopeGuard([&] {
        suppressV2Stops=false;
        QFile resume(source+".resume");
        if (resume.open(QIODevice::WriteOnly)) resume.close();
    });
    job->cancel();
    ASSERT_TRUE(until([&]{return result.has_value();},7000));
    EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
    EXPECT_TRUE(job->isActive());
    EXPECT_TRUE(authority.attemptActive());
    EXPECT_FALSE(terminated);
    EXPECT_EQ(settlements,0);
    Guard competing;
    EXPECT_FALSE(competing.tryReserve(source.toStdString(),error));
    QFile resume(source+".resume");
    ASSERT_TRUE(resume.open(QIODevice::WriteOnly)); resume.close();
    suppressV2Stops=false;
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, CancelDuringAuthorizationCannotSendApproval) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_REAL_WORKER,[&] { job->cancel(); }));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::CancelledBeforePublication);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, ParentDetectsChangeAfterGenuineTerminalReceipt) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("postreceipt.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_TRUE(QFile::exists(destination));
    QFile file(destination);
    ASSERT_TRUE(file.open(QIODevice::ReadOnly));
    ASSERT_TRUE(file.seek(file.size()-1));
    EXPECT_EQ(file.read(1),QByteArray("!"));
}
TEST_F(VaultV2BackupSupervisorTest, DurabilityUnconfirmedDoesNotCoverEvenWithMatchingReceipt) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("durability.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::DurabilityUnconfirmed);
    EXPECT_TRUE(result->receipt);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, CrashAfterLinkIsUnknownWithoutCoverage) {
    ASSERT_NO_FATAL_FAILURE(create(QStringLiteral("crash.pwdb")));
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),V2_PROBE_WORKER));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::Unknown);
    EXPECT_FALSE(coverage);
    EXPECT_FALSE(settledReference);
    EXPECT_TRUE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, CancelBeforeLaunchSettlesWithoutAuthorization) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard)));
    job->cancel();
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::CancelledBeforePublication);
    EXPECT_EQ(authorizations,0);
    EXPECT_FALSE(settledReference);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, FailedLaunchSettlesAndReleasesWithoutAuthorization) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    const auto missing=directory.filePath("absent-worker").toUtf8();
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard),missing.constData()));
    ASSERT_NO_FATAL_FAILURE(finish());
    EXPECT_EQ(result->outcome,BackupOutcome::FailedBeforePublication);
    EXPECT_EQ(authorizations,0);
    EXPECT_FALSE(settledReference);
    EXPECT_FALSE(QFile::exists(destination));
}
TEST_F(VaultV2BackupSupervisorTest, DestroyedFacadeDoesNotLoseAuthoritySettlement) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    ASSERT_NO_FATAL_FAILURE(launch(std::move(guard)));
    job.reset();
    EXPECT_TRUE(authority.attemptActive());
    ASSERT_TRUE(until([&]{return settlements==1;}));
    EXPECT_FALSE(authority.attemptActive());
    EXPECT_FALSE(settledReference);
    EXPECT_EQ(authorizations,0);
    EXPECT_FALSE(QFile::exists(destination));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error));
}
TEST_F(VaultV2BackupSupervisorTest, RefusesMissingAuthorityCallbackWithoutLaunch) {
    ASSERT_NO_FATAL_FAILURE(create());
    ASSERT_NO_FATAL_FAILURE(prepare());
    Guard guard;
    ASSERT_NO_FATAL_FAILURE(acquire(guard));
    BackupJob incomplete(QString::fromLatin1(V2_REAL_WORKER));
    EXPECT_FALSE(incomplete.startV2Reserved(request,std::move(guard),{}));
    EXPECT_FALSE(incomplete.isActive());
    EXPECT_TRUE(authority.attemptActive()); // caller owns unstarted settlement
    EXPECT_FALSE(authority.settle(request.token,true,{},session));
    Guard competing;
    EXPECT_TRUE(competing.tryReserve(source.toStdString(),error));
    EXPECT_FALSE(QFile::exists(destination));
}
TEST(VaultV2BackupProtocolTest, PublishedCompletionRequiresSelectedStateAndMaterial) {
    p::Request r; r.source="/source"; r.destination="/destination"; r.token=9;
    r.sourceIdentity={1,2}; r.directory={1,3};
    p::Candidate c; c.token=9; c.reference.vaultId=r.family;
    c.material.device=1; c.material.inode=20; c.material.size=4096;
    c.material.mount=5; c.material.directoryDevice=1; c.material.directoryInode=4;
    c.material.directoryMount=5; c.material.modified="1:2"; c.material.changed="1:3";
    c.material.sha256=QByteArray(32,'a');
    auto published=c.material; published.directoryInode=3; published.changed="1:4";
    p::Completion result{9,{BackupOutcome::Published,{},published,r.destination},c}, parsed;
    ASSERT_TRUE(p::parseCompletion(p::completion(result),r,parsed));
    EXPECT_EQ(parsed.selected,result.selected);
    EXPECT_EQ(parsed.result.receipt,result.result.receipt);
    result.result.receipt.reset();
    EXPECT_FALSE(p::parseCompletion(p::completion(result),r,parsed));
    result.result.receipt=published; result.selected.reset();
    EXPECT_FALSE(p::parseCompletion(p::completion(result),r,parsed));
    result.selected=c; result.result.receipt->sha256[0]='b';
    EXPECT_FALSE(p::parseCompletion(p::completion(result),r,parsed));
}
} // namespace
int main(int argc,char** argv) {
    QCoreApplication app(argc,argv);
    testing::InitGoogleTest(&argc,argv);
    return RUN_ALL_TESTS();
}
