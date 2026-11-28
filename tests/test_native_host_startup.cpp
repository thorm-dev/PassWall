// Exercise the actual startup implementation and libc file actions without
// starting the graphical application. Only this test target wraps spawn.
#define main passwallNativeHostMainForTesting
#include "../src/native/native_host.cpp"
#undef main

#include <gtest/gtest.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>

namespace {
enum class LaunchFailure { None, Open, StdinAction, StdoutAction, Spawn };
struct LaunchProbe {
    LaunchFailure failure = LaunchFailure::None;
    int actions = 0;
    int spawns = 0;
    pid_t pid = -1;
    int extraFd = -1;
};
LaunchProbe* activeProbe = nullptr;

// Executed in a real, freshly spawned test image, with the original file
// actions and attributes. No Qt or vault is involved.
int childProbe(int extraFd)
{
    struct stat input{}, output{}, nullDevice{};
    const bool redirected = ::stat("/dev/null", &nullDevice) == 0
        && ::fstat(STDIN_FILENO, &input) == 0 && ::fstat(STDOUT_FILENO, &output) == 0
        && S_ISCHR(input.st_mode) && S_ISCHR(output.st_mode)
        && input.st_rdev == nullDevice.st_rdev && output.st_rdev == nullDevice.st_rdev;
    const bool extraClosed = ::fcntl(extraFd, F_GETFD) < 0 && errno == EBADF;
    const bool detached = ::getsid(0) == ::getpid();
    const char* platform = ::getenv("QT_QPA_PLATFORM");
    constexpr char marker[] = "unexpected-application-stdout";
    const bool wrote = ::write(STDOUT_FILENO, marker, sizeof(marker)) == ssize_t(sizeof(marker));
    return redirected && extraClosed && detached && platform && std::string_view(platform) == "xcb" && wrote ? 0 : 93;
}

void checkLaunch(LaunchFailure failure, int expectedActions, int expectedSpawns, int initiallyClosed = -1)
{
    struct stat beforeIn{}, beforeOut{}, afterIn{}, afterOut{};
    ASSERT_EQ(::fstat(STDIN_FILENO, &beforeIn), 0);
    ASSERT_EQ(::fstat(STDOUT_FILENO, &beforeOut), 0);
    const int inFlags = ::fcntl(STDIN_FILENO, F_GETFD);
    const int outFlags = ::fcntl(STDOUT_FILENO, F_GETFD);
    // Deliberately keep an extra non-CLOEXEC descriptor: child must close it.
    ScopedFd extra(::open("/dev/null", O_RDONLY));
    ASSERT_GE(extra.get(), 3);
    ScopedFd saved(initiallyClosed >= 0 ? ::dup(initiallyClosed) : -1);
    if (initiallyClosed >= 0) {
        ASSERT_TRUE(bool(saved));
        ASSERT_EQ(::close(initiallyClosed), 0);
    }
    LaunchProbe probe{failure, 0, 0, -1, extra.get()};
    activeProbe = &probe;
    std::string error;
    const bool launched = launchPassWall(error);
    activeProbe = nullptr;
    if (initiallyClosed >= 0) {
        const bool stillClosed = ::fcntl(initiallyClosed, F_GETFD) < 0 && errno == EBADF;
        ASSERT_EQ(::dup2(saved.get(), initiallyClosed), initiallyClosed);
        ASSERT_EQ(::fcntl(initiallyClosed, F_SETFD, initiallyClosed == STDIN_FILENO ? inFlags : outFlags), 0);
        EXPECT_TRUE(stillClosed);
    }
    EXPECT_EQ(launched, failure == LaunchFailure::None);
    EXPECT_EQ(probe.actions, expectedActions);
    EXPECT_EQ(probe.spawns, expectedSpawns);
    if (launched) {
        ASSERT_GT(probe.pid, 0);
        int status = 0;
        pid_t waited;
        do { waited = ::waitpid(probe.pid, &status, 0); } while (waited < 0 && errno == EINTR);
        ASSERT_EQ(waited, probe.pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
    } else EXPECT_FALSE(error.empty());
    // Parent protocol streams and attributes remain unchanged.
    ASSERT_EQ(::fstat(STDIN_FILENO, &afterIn), 0);
    ASSERT_EQ(::fstat(STDOUT_FILENO, &afterOut), 0);
    EXPECT_EQ(afterIn.st_dev, beforeIn.st_dev); EXPECT_EQ(afterIn.st_ino, beforeIn.st_ino);
    EXPECT_EQ(afterOut.st_dev, beforeOut.st_dev); EXPECT_EQ(afterOut.st_ino, beforeOut.st_ino);
    EXPECT_EQ(::fcntl(STDIN_FILENO, F_GETFD), inFlags);
    EXPECT_EQ(::fcntl(STDOUT_FILENO, F_GETFD), outFlags);
}
} // namespace

extern "C" {
int __real_access(const char*, int);
int __wrap_access(const char* path, int mode)
{
    if (activeProbe && mode == X_OK) return 0;
    return __real_access(path, mode);
}
int __real_posix_spawn_file_actions_addopen(posix_spawn_file_actions_t*, int, const char*, int, mode_t);
int __wrap_posix_spawn_file_actions_addopen(posix_spawn_file_actions_t* actions, int fd, const char* path, int flags, mode_t mode)
{
    if (activeProbe) {
        ++activeProbe->actions;
        EXPECT_STREQ(path, "/dev/null");
        if ((fd == STDIN_FILENO && activeProbe->failure == LaunchFailure::StdinAction)
            || (fd == STDOUT_FILENO && activeProbe->failure == LaunchFailure::StdoutAction)) return EBADF;
        // Actual open failure inside libc, not just a failure to prepare the action.
        if (fd == STDIN_FILENO && activeProbe->failure == LaunchFailure::Open)
            path = "/dev/null/passwall-nonexistent";
    }
    return __real_posix_spawn_file_actions_addopen(actions, fd, path, flags, mode);
}
int __real_posix_spawn(pid_t*, const char*, const posix_spawn_file_actions_t*, const posix_spawnattr_t*, char* const[], char* const[]);
int __wrap_posix_spawn(pid_t* pid, const char* path, const posix_spawn_file_actions_t* actions,
    const posix_spawnattr_t* attr, char* const argv[], char* const env[])
{
    if (!activeProbe) return __real_posix_spawn(pid, path, actions, attr, argv, env);
    ++activeProbe->spawns;
    EXPECT_TRUE(std::string_view(path).ends_with("/passwall_app"));
    EXPECT_STREQ(argv[0], path);
    if (activeProbe->failure == LaunchFailure::Spawn) return EAGAIN;
    char executable[] = "/proc/self/exe";
    char mode[] = "--native-spawn-probe";
    auto descriptor = std::to_string(activeProbe->extraFd);
    char* args[] = {executable, mode, descriptor.data(), nullptr};
    const int result = __real_posix_spawn(pid, executable, actions, attr, args, env);
    if (!result) activeProbe->pid = *pid;
    return result;
}
} // extern "C"

TEST(NativeHostStartupTest, OpenFailureStopsBeforeExec) { checkLaunch(LaunchFailure::Open, 2, 1); }
TEST(NativeHostStartupTest, StdinActionFailureStopsBeforeExec) { checkLaunch(LaunchFailure::StdinAction, 1, 0); }
TEST(NativeHostStartupTest, StdoutActionFailureStopsBeforeExec) { checkLaunch(LaunchFailure::StdoutAction, 2, 0); }
TEST(NativeHostStartupTest, RedirectsBothStreamsAndClosesExtraFdBeforeExec) { checkLaunch(LaunchFailure::None, 2, 1); }
TEST(NativeHostStartupTest, KeepsDevNullOpenWhenItReusesStdin) { checkLaunch(LaunchFailure::None, 2, 1, STDIN_FILENO); }
TEST(NativeHostStartupTest, KeepsDevNullOpenWhenItReusesStdout) { checkLaunch(LaunchFailure::None, 2, 1, STDOUT_FILENO); }
TEST(NativeHostStartupTest, SpawnFailureIsReportedWithoutRetry) { checkLaunch(LaunchFailure::Spawn, 2, 1); }

TEST(NativeHostTransportTest, RefusesIncompletePayloadAndPreservesAbsoluteDeadline)
{
    int fds[2]; ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds), 0);
    ScopedFd readEnd(fds[0]), writeEnd(fds[1]);
    ASSERT_EQ(::write(writeEnd.get(), "abc", 3), 3);
    ASSERT_EQ(::shutdown(writeEnd.get(), SHUT_WR), 0);
    SecureBuffer buffer(8);
    ASSERT_TRUE(buffer.seal());
    EXPECT_FALSE(readPayload(readEnd.get(), buffer, deadlineAfter(500)));
    EXPECT_TRUE(buffer.sealed());
    EXPECT_FALSE(readPayload(readEnd.get(), buffer, 1));
}

TEST(NativeHostTransportTest, BlockedWriteCannotExtendDeadline)
{
    int fds[2]; ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds), 0);
    ScopedFd sender(fds[0]), receiver(fds[1]);
    int size = 4096;
    ASSERT_EQ(::setsockopt(sender.get(), SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)), 0);
    SecureBuffer buffer(NativeMessageMaxPayloadBytes);
    std::memset(buffer.data(), 'x', buffer.size());
    ASSERT_TRUE(buffer.seal());
    const auto deadline = deadlineAfter(150);
    EXPECT_FALSE(writePayload(sender.get(), buffer, deadline, true));
    EXPECT_EQ(remainingMs(deadline), 0);
    EXPECT_TRUE(buffer.sealed());
}

namespace {
// Real local socket with a fictitious bridge; validates the Host's actual
// forwarding code, without launching or installing PassWall.
class FakeBridge final {
public:
    FakeBridge() {
        char pattern[] = "/tmp/pw-native-test-XXXXXX";
        if (const char* path = ::mkdtemp(pattern)) directory = path;
        if (directory.empty()) return;
        const char* old = ::getenv("XDG_RUNTIME_DIR");
        if (old) { hadOld = true; oldRuntime = old; }
        if (::setenv("XDG_RUNTIME_DIR", directory.c_str(), 1) != 0) return;
        changedEnvironment = true;
        socketPath = directory + "/passwall-native-bridge.sock";
        sockaddr_un address{}; address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
        listener = ScopedFd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        valid = listener && ::bind(listener.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0
            && ::listen(listener.get(), 1) == 0;
    }
    ~FakeBridge() {
        listener = ScopedFd{};
        if (!socketPath.empty()) ::unlink(socketPath.c_str());
        if (!directory.empty()) ::rmdir(directory.c_str());
        if (changedEnvironment) {
            if (hadOld) ::setenv("XDG_RUNTIME_DIR", oldRuntime.c_str(), 1);
            else ::unsetenv("XDG_RUNTIME_DIR");
        }
    }
    ScopedFd listener;
    std::string directory, socketPath, oldRuntime;
    bool hadOld = false, changedEnvironment = false, valid = false;
};
void checkForward(bool confirm)
{
    FakeBridge bridge;
    ASSERT_TRUE(bridge.valid);
    constexpr std::string_view request = R"({"type":"ping"})";
    constexpr std::string_view answer = R"({"ok":true})";
    const auto exchange = deadlineAfter(3000);
    bool exactRequest = false, sent = false;
    SecureBuffer input(request.size()), response(0);
    std::memcpy(input.data(), request.data(), request.size());
    const bool sealed = input.seal();
    ASSERT_TRUE(sealed);
    std::jthread peer([&] {
        if (!waitReady(bridge.listener.get(), POLLIN, exchange)) return;
        ScopedFd client(::accept4(bridge.listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!client) return;
        unsigned char header[NativeRequestHeaderBytes];
        std::array<char, request.size()> body{};
        if (!readExact(client.get(), header, sizeof(header), exchange) || decodeLe(header, 4) != request.size()
            || decodeLe(header + 4, 8) != exchange || !readExact(client.get(), body.data(), body.size(), exchange)) return;
        exactRequest = std::string_view(body.data(), body.size()) == request;
        unsigned char reply[4]; encodeLe(reply, answer.size(), 4);
        sent = writeExact(client.get(), reply, sizeof(reply), exchange, true)
            && writeExact(client.get(), answer.data(), answer.size(), exchange, true);
        if (confirm) sent = sent && writeExact(client.get(), &NativeResponseComplete, 1, exchange, true);
    });
    LaunchProbe noLaunch{LaunchFailure::Spawn};
    activeProbe = &noLaunch;
    bool success = false;
    try { success = forwardToBridge(input, response, exchange); }
    catch (...) { activeProbe = nullptr; throw; }
    activeProbe = nullptr;
    peer.join();
    EXPECT_EQ(noLaunch.spawns, 0);
    EXPECT_TRUE(exactRequest);
    EXPECT_TRUE(sent);
    EXPECT_TRUE(input.empty());
    EXPECT_EQ(success, confirm);
    if (confirm) {
        ASSERT_TRUE(response.sealed());
        auto access = response.readAccess(); ASSERT_TRUE(bool(access));
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(access.bytes().data()), access.bytes().size()), answer);
        EXPECT_TRUE(access.finish());
    } else EXPECT_TRUE(response.empty());
}
} // namespace

TEST(NativeHostTransportTest, ForwardsExactRequestAndCommonDeadline) { checkForward(true); }
TEST(NativeHostTransportTest, CompleteJsonWithoutPrivateConfirmationIsNotPublished) { checkForward(false); }

int main(int argc, char** argv)
{
    if (argc == 3 && std::string_view(argv[1]) == "--native-spawn-probe") return childProbe(std::atoi(argv[2]));
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
