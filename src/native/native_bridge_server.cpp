#include "native_bridge_server.hpp"
#include "native/native_deadline.hpp"
#include "native/native_message_limits.hpp"

#include <QDir>
#include <QDebug>
#include <QFile>
#include <QPointer>
#include <QScopeGuard>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <QThread>
#include <QTimer>
#include <sodium.h>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <optional>
#include <utility>

namespace passwall::native {
namespace {
constexpr std::size_t WriteChunkBytes = 64 * 1024;
QPointer<NativeBridgeServer> currentBridge;

bool configureSocket(int fd) noexcept
{
    const int flags = ::fcntl(fd, F_GETFL);
    const int descriptorFlags = ::fcntl(fd, F_GETFD);
    return flags >= 0 && descriptorFlags >= 0
        && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
        && ::fcntl(fd, F_SETFD, descriptorFlags | FD_CLOEXEC) == 0;
}

// Once one complete request has been received, any further input or closure
// makes the exchange inadmissible. Never read a second request into memory.
bool peerWaiting(int fd) noexcept
{
    if (fd < 0) return false;
    pollfd p{fd, POLLIN | POLLRDHUP, 0};
    const int r = ::poll(&p, 1, 0);
    return r == 0;
}

std::string_view publicError(const char* error) noexcept
{
    const std::string_view code = error ? error : "";
    if (code == "memory_protection_failed") return R"({"ok":false,"error":"memory_protection_failed"})";
    if (code == "invalid_credential_id") return R"({"ok":false,"error":"invalid_credential_id"})";
    if (code == "invalid_url") return R"({"ok":false,"error":"invalid_url"})";
    if (code == "unsupported_request") return R"({"ok":false,"error":"unsupported_request"})";
    if (code == "invalid_request") return R"({"ok":false,"error":"invalid_request"})";
    return R"({"ok":false,"error":"Message JSON invalide"})";
}
} // namespace

class NativeBridgeServer::ConnectionState final : public QObject {
public:
    explicit ConnectionState(int descriptor, std::uint64_t generation)
        : fd(descriptor), readNotifier(descriptor, QSocketNotifier::Read),
          writeNotifier(descriptor, QSocketNotifier::Write), admittedGeneration(generation)
    {
        readNotifier.setEnabled(false);
        writeNotifier.setEnabled(false);
        timer.setSingleShot(true);
        timer.setTimerType(Qt::PreciseTimer);
    }
    ~ConnectionState() override { close(); }
    void close() noexcept {
        readNotifier.setEnabled(false);
        writeNotifier.setEnabled(false);
        timer.stop();
        if (fd >= 0) { ::close(fd); fd = -1; }
    }
    int fd;
    QSocketNotifier readNotifier, writeNotifier;
    QTimer timer;
    std::array<unsigned char, NativeRequestHeaderBytes> incomingHeader{};
    std::array<unsigned char, NativeMessageFrameHeaderBytes> outgoingHeader{};
    std::size_t headerRead = 0, inputRead = 0, headerWritten = 0, payloadWritten = 0, payloadSize = 0;
    core::SecureBuffer input{0}, payload{0};
    std::optional<NativeRequest> request;
    std::string_view publicPayload;
    Deadline phaseDeadline = 0, exchangeDeadline = 0;
    std::uint64_t admittedGeneration = 0, responseGeneration = 0;
    bool processing = false, writing = false, pumping = false, closing = false;
};

void NativeBridgeServer::Listener::incomingConnection(quintptr descriptor)
{
    owner_.handleConnection(static_cast<int>(descriptor));
}
NativeBridgeServer::NativeBridgeServer(QObject* parent) : QObject(parent)
{
    currentBridge = this;
    server_.setSocketOptions(QLocalServer::UserAccessOption);
}
NativeBridgeServer::~NativeBridgeServer()
{
    stop();
    if (currentBridge == this) currentBridge.clear();
}
void NativeBridgeServer::invalidateCurrentSession(std::uint64_t generation) noexcept
{
    const QPointer<NativeBridgeServer> bridge = currentBridge;
    if (bridge && QThread::currentThread() == bridge->thread()) bridge->invalidateSession(generation);
}
void NativeBridgeServer::invalidateSession(std::uint64_t generation) noexcept
{
    if (QThread::currentThread() != thread()) return;
    activeSessionGeneration_ = generation;
    if (active_ && active_->admittedGeneration != generation) abortConnection(active_);
}
void NativeBridgeServer::setActivationHandler(std::function<void()> handler)
{
    activationHandler_ = std::move(handler);
}
void NativeBridgeServer::setRequestHandler(std::function<NativeRequestResponse(const NativeRequest&)> handler)
{
    requestHandler_ = std::move(handler);
}
void NativeBridgeServer::setPayloadSegmentAcceptedHandlerForTesting(std::function<void(std::uint64_t, std::size_t)> handler)
{
    payloadSegmentAcceptedHandlerForTesting_ = std::move(handler);
}
bool NativeBridgeServer::start(QString& error)
{
    const auto directory = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (directory.isEmpty() || !QDir(directory).exists()) {
        error = QStringLiteral("Répertoire d'exécution utilisateur indisponible."); return false;
    }
    return startAtPath(directory + QStringLiteral("/passwall-native-bridge.sock"), error);
}
bool NativeBridgeServer::startAtPath(const QString& path, QString& error)
{
    if (path.isEmpty()) { error = QStringLiteral("Le chemin du socket ne peut pas être vide."); return false; }
    if (server_.isListening() || !socketPath_.isEmpty() || active_) {
        error = QStringLiteral("Le serveur PassWall est déjà démarré."); return false;
    }
    if (QFile::exists(path)) {
        error = QStringLiteral("Un chemin de socket existe déjà. Vérifie qu'aucune instance de PassWall n'est active."); return false;
    }
    if (!server_.listen(path)) { error = server_.errorString(); return false; }
    socketPath_ = path;
    return true;
}
void NativeBridgeServer::stop()
{
    if (active_) abortConnection(active_);
    server_.close();
    if (!socketPath_.isEmpty()) { QFile::remove(socketPath_); socketPath_.clear(); }
}

void NativeBridgeServer::handleConnection(int fd) noexcept
{
    if (fd < 0) return;
    if (active_ || !configureSocket(fd) || !core::CryptoEngine::initialize()) { ::close(fd); return; }
    Connection connection;
    try {
        // Delete the QObject only after its current Qt event has unwound.
        // close()/abortConnection() revoke the fd and buffers synchronously.
        auto* raw = new ConnectionState(fd, activeSessionGeneration_);
        fd = -1; // raw now owns it, including on shared_ptr allocation failure
        connection = Connection(raw, [](ConnectionState* state) { state->close(); state->deleteLater(); });
        active_ = connection;
        const std::weak_ptr<ConnectionState> weak = connection;
        connect(&connection->readNotifier, &QSocketNotifier::activated, this,
            [this, weak] { if (auto c = weak.lock()) readyRead(c); });
        connect(&connection->writeNotifier, &QSocketNotifier::activated, this,
            [this, weak] { if (auto c = weak.lock()) pumpWrite(c); });
        connect(&connection->timer, &QTimer::timeout, this, [this, weak] {
            if (auto c = weak.lock()) {
                if (const int left = remainingMs(c->phaseDeadline); left > 0) c->timer.start(left);
                else abortConnection(c);
            }
        });
        connection->phaseDeadline = deadlineAfter(FrameTimeoutMs);
        const int left = remainingMs(connection->phaseDeadline);
        if (!left) { abortConnection(connection); return; }
        connection->timer.start(left);
        connection->readNotifier.setEnabled(true);
    } catch (...) {
        if (fd >= 0) ::close(fd);
        if (connection) abortConnection(connection);
    }
}

void NativeBridgeServer::readyRead(Connection c) noexcept
{
    if (c->closing) return;
    const QPointer<NativeBridgeServer> self(this);
    if (c->processing || c->writing) { if (!peerWaiting(c->fd)) abortConnection(c); return; }
    try {
        while (!c->closing && remainingMs(c->phaseDeadline)) {
            if (c->headerRead < c->incomingHeader.size()) {
                const ssize_t n = ::recv(c->fd, c->incomingHeader.data() + c->headerRead,
                    c->incomingHeader.size() - c->headerRead, MSG_DONTWAIT);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
                if (n <= 0) { abortConnection(c); return; }
                c->headerRead += static_cast<std::size_t>(n);
                if (c->headerRead != c->incomingHeader.size()) continue;
                const auto length = decodeLe(c->incomingHeader.data(), 4);
                c->exchangeDeadline = decodeLe(c->incomingHeader.data() + 4, 8);
                if (!length || length > NativeMessageMaxPayloadBytes || !validPeerDeadline(c->exchangeDeadline)) {
                    abortConnection(c); return;
                }
                c->phaseDeadline = std::min(c->phaseDeadline, c->exchangeDeadline);
                const int left = remainingMs(c->phaseDeadline);
                if (!left) { abortConnection(c); return; }
                c->timer.start(left);
                c->input = core::SecureBuffer(static_cast<std::size_t>(length));
                if (!c->input.seal()) { abortConnection(c); qWarning("PassWall Native Messaging: memory protection failed"); return; }
            }
            ssize_t n;
            int error;
            {
                auto access = c->input.writeAccess();
                if (!access) { abortConnection(c); qWarning("PassWall Native Messaging: memory protection failed"); return; }
                n = ::recv(c->fd, access.bytes().data() + c->inputRead,
                    access.bytes().size() - c->inputRead, MSG_DONTWAIT);
                error = errno;
                if (!access.finish()) { abortConnection(c); qWarning("PassWall Native Messaging: memory protection failed"); return; }
            }
            if (n < 0 && error == EINTR) continue;
            if (n < 0 && (error == EAGAIN || error == EWOULDBLOCK)) return;
            if (n <= 0) { abortConnection(c); return; }
            c->inputRead += static_cast<std::size_t>(n);
            if (c->inputRead == c->input.size()) {
                if (!remainingMs(c->phaseDeadline) || !peerWaiting(c->fd)) { abortConnection(c); return; }
                processFrame(c); return;
            }
        }
        abortConnection(c);
    } catch (const core::MemoryProtectionError&) {
        if (self) abortConnection(c);
        qWarning("PassWall Native Messaging: memory locking refused");
    } catch (...) { if (self) abortConnection(c); }
}

void NativeBridgeServer::processFrame(Connection c)
{
    c->readNotifier.setEnabled(false);
    c->processing = true;
    c->phaseDeadline = c->exchangeDeadline;
    const QPointer<NativeBridgeServer> self(this);
    const auto cleanup = qScopeGuard([self, c] {
        c->request.reset();
        if (self) self->releaseProcessing(c);
    });
    const int left = remainingMs(c->phaseDeadline);
    if (!left) { abortConnection(c); return; }
    c->timer.start(left);
    const std::weak_ptr<ConnectionState> weak = c;
    c->request.emplace(NativeRequest::parse(std::move(c->input), c->exchangeDeadline, [weak]() noexcept {
        const auto state = weak.lock();
        return state && !state->closing && peerWaiting(state->fd);
    }));
    const auto& request = *c->request;
    if (!request.current()) { abortConnection(c); return; }
    if (request.error()) {
        queuePublicResponse(c, publicError(request.error())); return;
    }
    if (request.type() == RequestType::Ping) {
        queuePublicResponse(c, R"({"ok":true,"message":"PassWall Qt bridge opérationnel","receivedType":"ping"})"); return;
    }
    if (request.type() == RequestType::Activate) {
        const auto activate = activationHandler_;
        if (activate) activate();
        if (!self) return;
        queuePublicResponse(c, activate
            ? R"({"ok":true,"message":"Demande d'activation traitée","receivedType":"activate"})"
            : R"({"ok":false,"error":"Gestionnaire d'activation indisponible"})");
        return;
    }
    const auto handler = requestHandler_;
    if (!handler) {
        queuePublicResponse(c, R"({"ok":false,"error":"Gestionnaire de requêtes indisponible"})"); return;
    }
    auto response = handler(request);
    if (!self) return;
    if (!request.current()) { abortConnection(c); return; }
    // The request owner is no longer needed before the first response byte.
    c->request.reset();
    queueProcessorResponse(c, std::move(response));
}

void NativeBridgeServer::releaseProcessing(Connection c) noexcept
{
    c->processing = false;
    if (c->closing && active_ == c) active_.reset();
}
void NativeBridgeServer::queuePublicResponse(Connection c, std::string_view payload)
{
    // Static, non-sensitive protocol diagnostics only. No fallback plaintext
    // copy of a sensitive response is ever generated.
    c->publicPayload = payload;
    beginWrite(c, payload.size(), 0);
}
void NativeBridgeServer::queueProcessorResponse(Connection c, NativeRequestResponse&& response)
{
    const auto generation = response.sessionGeneration();
    if (c->closing || !isResponseSessionCurrent(generation)) { response.wipePayload(); abortConnection(c); return; }
    if (response.requestVaultActivation && activationHandler_) {
        const auto activate = activationHandler_;
        const QPointer<NativeBridgeServer> self(this);
        activate();
        if (!self) return;
    }
    if (c->closing || !isResponseSessionCurrent(generation)) { response.wipePayload(); abortConnection(c); return; }
    if (!response.hasPayload()) {
        queuePublicResponse(c, response.memoryProtectionFailed()
            ? R"({"ok":false,"error":"memory_protection_failed"})"
            : R"({"ok":false,"error":"native_response_unavailable"})"); return;
    }
    const auto size = response.payloadSize();
    c->payload = std::move(response).takePayload();
    beginWrite(c, size, generation);
}
void NativeBridgeServer::beginWrite(Connection c, std::size_t size, std::uint64_t generation)
{
    if (c->closing || c->writing || !size || size > NativeMessageMaxPayloadBytes || !isResponseSessionCurrent(generation)
        || (c->publicPayload.empty() && (!c->payload.sealed() || size > c->payload.size()))) {
        abortConnection(c); return;
    }
    c->writing = true;
    c->responseGeneration = generation;
    c->payloadSize = size;
    encodeLe(c->outgoingHeader.data(), size, c->outgoingHeader.size());
    c->phaseDeadline = frameDeadline(c->exchangeDeadline);
    const int left = remainingMs(c->phaseDeadline);
    if (!left) { abortConnection(c); return; }
    c->timer.start(left);
    c->readNotifier.setEnabled(true);
    c->writeNotifier.setEnabled(true);
    pumpWrite(c);
}
void NativeBridgeServer::pumpWrite(Connection c) noexcept
{
    if (c->closing || !c->writing || c->pumping) return;
    const QPointer<NativeBridgeServer> self(this);
    c->pumping = true;
    c->writeNotifier.setEnabled(false);
    const auto resetPump = qScopeGuard([c] {
        c->pumping = false;
        if (!c->closing) c->writeNotifier.setEnabled(true);
    });
    try {
        while (!c->closing) {
            if (!remainingMs(c->phaseDeadline) || !isResponseSessionCurrent(c->responseGeneration) || !peerWaiting(c->fd)) {
                abortConnection(c); return;
            }
            ssize_t n;
            int error;
            if (c->headerWritten < c->outgoingHeader.size()) {
                n = ::send(c->fd, c->outgoingHeader.data() + c->headerWritten,
                    c->outgoingHeader.size() - c->headerWritten, MSG_NOSIGNAL | MSG_DONTWAIT);
                error = errno;
                if (n > 0) { c->headerWritten += static_cast<std::size_t>(n); continue; }
            } else if (c->payloadWritten < c->payloadSize) {
                const auto count = std::min(c->payloadSize - c->payloadWritten, WriteChunkBytes);
                if (!c->publicPayload.empty()) {
                    n = ::send(c->fd, c->publicPayload.data() + c->payloadWritten, count, MSG_NOSIGNAL | MSG_DONTWAIT);
                    error = errno;
                } else {
                    auto access = c->payload.writeAccess();
                    if (!access) { abortConnection(c); qWarning("PassWall Native Messaging: memory protection failed"); return; }
                    auto* bytes = access.bytes().data() + c->payloadWritten;
                    n = ::send(c->fd, bytes, count, MSG_NOSIGNAL | MSG_DONTWAIT);
                    error = errno;
                    if (n > 0) sodium_memzero(bytes, static_cast<std::size_t>(n));
                    if (!access.finish()) { abortConnection(c); qWarning("PassWall Native Messaging: memory protection failed"); return; }
                }
                if (n > 0) {
                    c->payloadWritten += static_cast<std::size_t>(n);
                    if (payloadSegmentAcceptedHandlerForTesting_ && c->publicPayload.empty()) {
                        const auto observe = payloadSegmentAcceptedHandlerForTesting_;
                        const QPointer<NativeBridgeServer> self(this);
                        observe(c->responseGeneration, static_cast<std::size_t>(n));
                        if (!self) return;
                    }
                    continue;
                }
            } else {
                // The final loan has finished, and this iteration checked
                // deadline/session/peer again. Only now confirm the private
                // response. The Host withholds Firefox output until this byte.
                c->payload = core::SecureBuffer(0);
                const unsigned char complete = NativeResponseComplete;
                n = ::send(c->fd, &complete, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
                error = errno;
                if (n == 1) { abortConnection(c); return; }
            }
            if (n < 0 && error == EINTR) continue;
            if (n < 0 && (error == EAGAIN || error == EWOULDBLOCK)) return;
            abortConnection(c); return;
        }
    } catch (...) { if (self) abortConnection(c); }
}
bool NativeBridgeServer::isResponseSessionCurrent(std::uint64_t generation) const noexcept
{
    return !generation || (activeSessionGeneration_ && generation == activeSessionGeneration_);
}
void NativeBridgeServer::abortConnection(Connection c) noexcept
{
    if (!c || c->closing) return;
    c->closing = true;
    c->close();
    c->input = core::SecureBuffer(0);
    c->payload = core::SecureBuffer(0);
    c->publicPayload = {};
    if (c->request) c->request->revoke();
    if (!c->processing && active_ == c) active_.reset();
}
} // namespace passwall::native
