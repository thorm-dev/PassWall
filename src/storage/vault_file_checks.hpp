#pragma once

#include <cerrno>
#include <filesystem>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace passwall::storage {

// Admission policy, not a reservation policy: the latter must still recognize
// aliases of an already protected inode. Published generations have the
// stricter Writable policy even when subsequently consulted read-only.
enum class VaultFileMode { Writable, Readable };
enum class VaultCompanions { None, AllowRollbackJournal };

inline bool privateVaultFile(const struct stat& info, VaultFileMode mode) noexcept
{
    const auto permissions = info.st_mode & 07777;
    return S_ISREG(info.st_mode) && info.st_uid == ::geteuid() && info.st_nlink == 1
        && (permissions == 0600 || (mode == VaultFileMode::Readable && permissions == 0400));
}
inline bool samePhysicalFile(const struct stat& a, const struct stat& b) noexcept
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
inline bool fileCheckFailure(std::string& error, const char* message)
{
    error = message;
    return false;
}

// O_PATH pins an inode without opening a second ordinary data descriptor.
// Closing an ordinary descriptor could release this process's POSIX SQLite
// byte-range locks on the same inode. No new directory permission policy.
struct VaultPathDescriptor {
    int value = -1;
    VaultPathDescriptor() = default;
    explicit VaultPathDescriptor(int fd) noexcept : value(fd) {}
    VaultPathDescriptor(const VaultPathDescriptor&) = delete;
    VaultPathDescriptor& operator=(const VaultPathDescriptor&) = delete;
    ~VaultPathDescriptor() noexcept { if (value >= 0) ::close(value); }
    void replace(int fd) noexcept { if (value >= 0) ::close(value); value = fd; }
};

inline bool vaultAbsolutePath(const std::string& path, std::filesystem::path& absolute,
    std::string& error)
{
    if (path.empty() || path.find('\0') != std::string::npos)
        return fileCheckFailure(error, "Chemin du coffre invalide.");
    for (const auto& part : std::filesystem::path(path))
        if (part == "..") return fileCheckFailure(error, "Composante de chemin ambiguë refusée.");
    std::error_code ec;
    absolute = std::filesystem::absolute(path, ec).lexically_normal();
    if (ec || absolute.filename().empty())
        return fileCheckFailure(error, "Chemin du coffre impossible à vérifier.");
    return true;
}
inline bool openVaultParent(const std::filesystem::path& absolute, VaultPathDescriptor& parent,
    std::string& error)
{
    parent.replace(::open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
    for (const auto& part : absolute.parent_path().relative_path()) {
        if (parent.value < 0) break;
        parent.replace(::openat(parent.value, part.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    }
    return parent.value >= 0 || fileCheckFailure(error, "Dossier du coffre inaccessible ou lien symbolique refusé.");
}

inline bool checkVaultCompanionsAt(int parent, const std::string& name,
    VaultCompanions policy, std::string& error)
{
    for (const char* suffix : {"-wal", "-shm", "-journal"}) {
        struct stat info {};
        const auto companion = name + suffix;
        if (::fstatat(parent, companion.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;
            return fileCheckFailure(error, "Compagnon SQLite non vérifiable ; opération refusée.");
        }
        if (policy == VaultCompanions::AllowRollbackJournal && suffix[1] == 'j'
            && privateVaultFile(info, VaultFileMode::Writable)) continue;
        return fileCheckFailure(error, suffix[1] == 'j'
            ? "Compagnon SQLite -journal présent ou non sûr ; opération refusée."
            : "Compagnon SQLite WAL/SHM présent ; journal_mode incompatible.");
    }
    return true;
}
inline bool checkVaultCompanions(const std::string& path, VaultCompanions policy,
    std::string& error)
{
    std::filesystem::path absolute;
    VaultPathDescriptor parent;
    return vaultAbsolutePath(path, absolute, error) && openVaultParent(absolute, parent, error)
        && checkVaultCompanionsAt(parent.value, absolute.filename().string(), policy, error);
}

class VaultFilePin final {
public:
    bool open(const std::string& path, VaultFileMode mode, std::string& error)
    {
        mode_ = mode;
        if (!vaultAbsolutePath(path, path_, error) || !openVaultParent(path_, parent_, error)) return false;
        file_.replace(::openat(parent_.value, path_.filename().c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
        if (file_.value < 0 || ::fstat(file_.value, &original_) != 0
            || !privateVaultFile(original_, mode_))
            return fileCheckFailure(error, "Identité physique du coffre non sûre : fichier ordinaire, propriétaire, lien unique et permissions privées requis.");
        return unchanged(error);
    }
    bool unchanged(std::string& error) const
    {
        VaultPathDescriptor currentParent;
        struct stat beforeParent {}, afterParent {}, opened {}, named {};
        if (file_.value < 0 || !openVaultParent(path_, currentParent, error)
            || ::fstat(parent_.value, &beforeParent) != 0 || ::fstat(currentParent.value, &afterParent) != 0
            || !samePhysicalFile(beforeParent, afterParent)
            || ::fstat(file_.value, &opened) != 0
            || ::fstatat(currentParent.value, path_.filename().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0
            || !samePhysicalFile(original_, opened) || !samePhysicalFile(original_, named)
            || original_.st_mode != opened.st_mode || original_.st_mode != named.st_mode
            || !privateVaultFile(opened, mode_) || !privateVaultFile(named, mode_))
            return fileCheckFailure(error, "Identité physique ou permissions du coffre modifiées pendant l'opération.");
        return true;
    }
    bool companions(VaultCompanions policy, std::string& error) const
    {
        return unchanged(error) && checkVaultCompanionsAt(parent_.value, path_.filename().string(), policy, error);
    }
    const struct stat& identity() const noexcept { return original_; }
    int descriptor() const noexcept { return file_.value; }
private:
    std::filesystem::path path_;
    VaultPathDescriptor parent_, file_;
    struct stat original_ {};
    VaultFileMode mode_ = VaultFileMode::Writable;
};

// Cleanup must not allocate or remove a name that now belongs to another
// inode. Linux does not offer a conditional unlink-by-inode; a last-moment
// external rename still cannot be excluded absolutely.
inline bool unlinkOwnedVault(const char* path, const struct stat& expected,
    bool publishedLink = false) noexcept
{
    struct stat named {};
    if (::lstat(path, &named) != 0) return errno == ENOENT;
    if (!samePhysicalFile(expected, named) || !S_ISREG(named.st_mode)
        || named.st_uid != ::geteuid() || named.st_nlink != (publishedLink ? 2 : 1)) return false;
    return ::unlink(path) == 0;
}

} // namespace passwall::storage
