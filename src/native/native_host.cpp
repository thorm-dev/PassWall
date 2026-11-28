#include "native_message_limits.hpp"
#include "native_deadline.hpp"
#include "core/crypto_engine.hpp"
#include "platform/linux_process_memory.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <array>

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <sodium.h>

extern char** environ;

namespace {
using namespace passwall::native;
using passwall::core::SecureBuffer;
using passwall::core::MemoryProtectionError;
volatile sig_atomic_t terminationRequested = 0;
void requestTermination(int) noexcept { terminationRequested = 1; }

class ScopedFd final {
public:
    explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
    ~ScopedFd() { if (fd_ >= 0) ::close(fd_); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    ScopedFd& operator=(ScopedFd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    int get() const noexcept { return fd_; }
    explicit operator bool() const noexcept { return fd_ >= 0; }
private:
    int fd_;
};

bool setNonblocking(int fd) noexcept
{
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool waitReady(int fd, short events, Deadline deadline) noexcept
{
    while (!terminationRequested) {
        const int left = remainingMs(deadline);
        if (!left) return false;
        pollfd p{fd, events, 0};
        const int result = ::poll(&p, 1, left);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0 || terminationRequested || !remainingMs(deadline) || (p.revents & POLLNVAL)) return false;
        if (events == POLLIN && (p.revents & POLLHUP)) return true; // drain or observe EOF
        return (p.revents & events) && !(p.revents & (POLLERR | POLLHUP));
    }
    return false;
}

bool pauseStartup(Deadline deadline) noexcept
{
    const int left = remainingMs(deadline);
    if (!left || terminationRequested) return false;
    ::poll(nullptr, 0, std::min(left, 100));
    return !terminationRequested && remainingMs(deadline) > 0;
}

// Header bytes and static diagnostics are public. The payload functions below
// borrow sealed storage only around the actual nonblocking syscall.
bool readExact(int fd, void* data, std::size_t size, Deadline deadline) noexcept
{
    auto* bytes = static_cast<unsigned char*>(data);
    std::size_t offset = 0;
    while (offset < size && waitReady(fd, POLLIN, deadline)) {
        const ssize_t n = ::read(fd, bytes + offset, size - offset);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        offset += static_cast<std::size_t>(n);
    }
    return offset == size && remainingMs(deadline) > 0;
}

ssize_t writeBytes(int fd, const void* data, std::size_t size, bool socket) noexcept
{
    return socket ? ::send(fd, data, size, MSG_NOSIGNAL | MSG_DONTWAIT) : ::write(fd, data, size);
}
bool writeExact(int fd, const void* data, std::size_t size, Deadline deadline, bool socket = false) noexcept
{
    const auto* bytes = static_cast<const unsigned char*>(data);
    std::size_t offset = 0;
    while (offset < size && waitReady(fd, POLLOUT, deadline)) {
        const ssize_t n = writeBytes(fd, bytes + offset, size - offset, socket);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        offset += static_cast<std::size_t>(n);
    }
    return offset == size && remainingMs(deadline) > 0;
}
bool readPayload(int fd, SecureBuffer& buffer, Deadline deadline) noexcept
{
    if (!buffer.sealed()) return false;
    std::size_t offset = 0;
    while (offset < buffer.size() && waitReady(fd, POLLIN, deadline)) {
        ssize_t n;
        int error;
        {
            auto access = buffer.writeAccess();
            if (!access) return false;
            n = ::read(fd, access.bytes().data() + offset, access.bytes().size() - offset);
            error = errno;
            if (!access.finish()) return false;
        }
        if (n < 0 && (error == EINTR || error == EAGAIN || error == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        offset += static_cast<std::size_t>(n);
    }
    return offset == buffer.size() && !buffer.empty() && remainingMs(deadline) > 0;
}
bool writePayload(int fd, SecureBuffer& buffer, Deadline deadline, bool socket = false) noexcept
{
    if (!buffer.sealed()) return false;
    std::size_t offset = 0;
    while (offset < buffer.size() && waitReady(fd, POLLOUT, deadline)) {
        ssize_t n;
        int error;
        {
            auto access = buffer.writeAccess();
            if (!access) return false;
            auto* bytes = access.bytes().data() + offset;
            n = writeBytes(fd, bytes, access.bytes().size() - offset, socket);
            error = errno;
            if (n > 0) sodium_memzero(bytes, static_cast<std::size_t>(n));
            if (!access.finish()) return false;
        }
        if (n < 0 && (error == EINTR || error == EAGAIN || error == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        offset += static_cast<std::size_t>(n);
    }
    return offset == buffer.size() && !buffer.empty() && remainingMs(deadline) > 0;
}

bool writePublicError(std::string_view payload, Deadline exchange) noexcept
{
    // These are static diagnostics, not decrypted or client-supplied data.
    const auto deadline = frameDeadline(exchange);
    unsigned char header[4];
    encodeLe(header, payload.size(), sizeof(header));
    return writeExact(STDOUT_FILENO, header, sizeof(header), deadline)
        && writeExact(STDOUT_FILENO, payload.data(), payload.size(), deadline);
}

bool getApplicationPath(std::string& appPath, std::string& error)
{
    std::array<char, PATH_MAX + 1> path{};
    const ssize_t length = ::readlink("/proc/self/exe", path.data(), PATH_MAX);
    if (length <= 0 || length == PATH_MAX) {
        error = "Impossible de déterminer le chemin de l'hôte natif."; return false;
    }
    const std::string hostPath(path.data(), static_cast<std::size_t>(length));
    const auto slash = hostPath.find_last_of('/');
    if (slash == std::string::npos) { error = "Chemin de l'hôte natif invalide."; return false; }
    appPath = hostPath.substr(0, slash + 1) + "passwall_app";
    if (::access(appPath.c_str(), X_OK) != 0) { error = "Exécutable PassWall introuvable ou non exécutable."; return false; }
    return true;
}

// glibc on the supported Linux platform implements posix_spawn using a
// CLONE_VM|CLONE_VFORK child, not a forked private copy of our request.
// File actions run before exec; no application callback runs in the child.
bool launchPassWall(std::string& error)
{
    std::string appPath;
    if (!getApplicationPath(appPath, error)) return false;
    std::vector<char*> env;
    for (char** item = environ; item && *item; ++item) {
        if (!std::string_view(*item).starts_with("QT_QPA_PLATFORM=")) env.push_back(*item);
    }
    char platform[] = "QT_QPA_PLATFORM=xcb";
    env.push_back(platform);
    env.push_back(nullptr);
    char* argv[] = {appPath.data(), nullptr};

    posix_spawn_file_actions_t actions;
    if (::posix_spawn_file_actions_init(&actions) != 0) { error = "Préparation du démarrage impossible."; return false; }
    posix_spawnattr_t attributes;
    if (::posix_spawnattr_init(&attributes) != 0) {
        ::posix_spawn_file_actions_destroy(&actions);
        error = "Préparation du démarrage impossible."; return false;
    }
    // Keep diagnostics on stderr as before. The two Firefox protocol streams
    // must not be inherited; addopen also works when either fd was closed.
    int result = ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDWR, 0);
    if (!result) result = ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_RDWR, 0);
    if (!result) result = ::posix_spawn_file_actions_addclosefrom_np(&actions, 3);
    if (!result) result = ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
    pid_t pid = -1;
    if (!result) result = ::posix_spawn(&pid, appPath.c_str(), &actions, &attributes, argv, env.data());
    ::posix_spawnattr_destroy(&attributes);
    ::posix_spawn_file_actions_destroy(&actions);
    if (result != 0) { error = "Impossible de démarrer PassWall."; return false; }
    return true;
}

enum class ConnectResult { Connected, Absent, Failed };
ConnectResult tryConnect(const sockaddr_un& address, Deadline exchange, ScopedFd& output) noexcept
{
    if (terminationRequested || !remainingMs(exchange)) return ConnectResult::Failed;
    ScopedFd candidate(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!candidate) return ConnectResult::Failed;
    if (::connect(candidate.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        int error = errno;
        if (error == EINPROGRESS) {
            if (!waitReady(candidate.get(), POLLOUT, exchange)) return ConnectResult::Failed;
            socklen_t size = sizeof(error);
            if (::getsockopt(candidate.get(), SOL_SOCKET, SO_ERROR, &error, &size) != 0) return ConnectResult::Failed;
        }
        if (error == ENOENT || error == ECONNREFUSED) return ConnectResult::Absent;
        if (error != 0) return ConnectResult::Failed;
    }
    if (terminationRequested || !remainingMs(exchange)) return ConnectResult::Failed;
    output = std::move(candidate);
    return ConnectResult::Connected;
}

ScopedFd connectWithAutostart(Deadline exchange)
{
    const char* runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || !*runtime) return ScopedFd{};
    const std::string directory(runtime);
    const std::string path = directory + "/passwall-native-bridge.sock";
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) return ScopedFd{};
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    ScopedFd socket;
    auto result = tryConnect(address, exchange, socket);
    if (result != ConnectResult::Absent) return socket;

    const std::string lockPath = directory + "/passwall-native-launch.lock";
    ScopedFd lock(::open(lockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600));
    if (!lock) return ScopedFd{};
    while (!terminationRequested && remainingMs(exchange)) {
        if (::flock(lock.get(), LOCK_EX | LOCK_NB) == 0) break;
        if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) return ScopedFd{};
        if (!pauseStartup(exchange)) return ScopedFd{};
    }
    if (terminationRequested || !remainingMs(exchange)) return ScopedFd{};
    result = tryConnect(address, exchange, socket);
    if (result != ConnectResult::Absent) return socket;
    std::string error;
    if (!launchPassWall(error)) return ScopedFd{};
    // The global deadline includes all startup attempts. No retry after any
    // request bytes are sent, and no separate startup allowance.
    while (pauseStartup(exchange)) {
        result = tryConnect(address, exchange, socket);
        if (result != ConnectResult::Absent) return socket;
    }
    return ScopedFd{};
}

bool forwardToBridge(SecureBuffer& request, SecureBuffer& response, Deadline exchange)
{
    auto socket = connectWithAutostart(exchange);
    if (!socket) return false;
    unsigned char header[NativeRequestHeaderBytes];
    encodeLe(header, request.size(), 4);
    encodeLe(header + 4, exchange, 8);
    const auto sendDeadline = frameDeadline(exchange);
    if (!writeExact(socket.get(), header, sizeof(header), sendDeadline, true)) return false;
    if (!writePayload(socket.get(), request, sendDeadline, true)) {
        if (request.empty()) throw MemoryProtectionError();
        return false;
    }
    request = SecureBuffer(0);

    // Processing can take longer than a frame transfer. Wait for the first
    // response byte within the common budget, then bound the entire frame.
    if (!waitReady(socket.get(), POLLIN, exchange)) return false;
    const auto receiveDeadline = frameDeadline(exchange);
    unsigned char reply[NativeMessageFrameHeaderBytes];
    if (!readExact(socket.get(), reply, sizeof(reply), receiveDeadline)) return false;
    const auto length = decodeLe(reply, sizeof(reply));
    if (!length || length > NativeMessageMaxPayloadBytes) return false;
    SecureBuffer candidate(static_cast<std::size_t>(length));
    if (!candidate.seal()) throw MemoryProtectionError();
    if (!readPayload(socket.get(), candidate, receiveDeadline)) {
        if (candidate.empty()) throw MemoryProtectionError();
        return false;
    }
    unsigned char complete = 0;
    if (!readExact(socket.get(), &complete, 1, receiveDeadline) || complete != NativeResponseComplete) return false;
    response = std::move(candidate);
    return true;
}

bool configureSignals()
{
    struct sigaction action{};
    action.sa_handler = SIG_IGN;
    sigemptyset(&action.sa_mask);
    if (::sigaction(SIGPIPE, &action, nullptr) != 0) return false;
    action.sa_handler = requestTermination;
    return ::sigaction(SIGTERM, &action, nullptr) == 0 && ::sigaction(SIGINT, &action, nullptr) == 0;
}
} // namespace

int main()
{
    if (!passwall::platform::protectProcessMemory()) {
        std::fputs("PassWall : protection mémoire de l’hôte natif indisponible.\n", stderr);
        return 1;
    }
    if (!passwall::core::CryptoEngine::initialize() || !configureSignals()
        || !setNonblocking(STDIN_FILENO) || !setNonblocking(STDOUT_FILENO)) return 1;

    // One exchange per Host process (sendNativeMessage). An idle Host is also
    // bounded; a clean EOF before any request still returns success.
    if (!waitReady(STDIN_FILENO, POLLIN, deadlineAfter(FrameTimeoutMs))) return 1;
    const auto exchange = deadlineAfter(ExchangeTimeoutMs);
    const auto receiveDeadline = frameDeadline(exchange);
    unsigned char header[NativeMessageFrameHeaderBytes];
    ssize_t first;
    do { first = ::read(STDIN_FILENO, header, 1); } while (first < 0 && errno == EINTR && !terminationRequested && remainingMs(receiveDeadline));
    if (first == 0) return 0;
    if (first != 1 || !readExact(STDIN_FILENO, header + 1, sizeof(header) - 1, receiveDeadline)) return 1;
    const auto length = decodeLe(header, sizeof(header));
    if (!length || length > NativeMessageMaxPayloadBytes) return 1;
    SecureBuffer response(0);
    try {
        SecureBuffer request(static_cast<std::size_t>(length));
        if (!request.seal()) throw MemoryProtectionError();
        if (!readPayload(STDIN_FILENO, request, receiveDeadline)) {
            if (request.empty()) throw MemoryProtectionError();
            return 1;
        }
        if (!forwardToBridge(request, response, exchange)) {
            request = SecureBuffer(0);
            return writePublicError(R"({"ok":false,"error":"Impossible de joindre PassWall ou échange interrompu."})", exchange) ? 0 : 1;
        }
    } catch (const MemoryProtectionError&) {
        response = SecureBuffer(0);
        return writePublicError(R"({"ok":false,"error":"memory_protection_failed"})", exchange) ? 0 : 1;
    } catch (...) {
        response = SecureBuffer(0);
        return writePublicError(R"({"ok":false,"error":"native_response_unavailable"})", exchange) ? 0 : 1;
    }
    // After any output starts, do not try a second/error frame on failure.
    const auto sendDeadline = frameDeadline(exchange);
    encodeLe(header, response.size(), sizeof(header));
    return writeExact(STDOUT_FILENO, header, sizeof(header), sendDeadline)
        && writePayload(STDOUT_FILENO, response, sendDeadline) ? 0 : 1;
}
