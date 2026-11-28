#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <utility>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace passwall::services::file_identity_detail {

inline bool fail(QString& error, const char* message)
{
    error = QString::fromUtf8(message);
    return false;
}

inline bool absolutePath(const QString& path)
{
    return !path.isEmpty() && !path.contains(QChar::Null)
        && QFileInfo(path).isAbsolute() && QDir::cleanPath(path) == path;
}

#ifdef Q_OS_UNIX
struct Fd {
    int value = -1;
    ~Fd() { if (value >= 0) ::close(value); }
};

// Walk every component without following symlinks, not just the leaf.
inline int openDirectory(const QString& path)
{
    Fd current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (current.value < 0)
        return -1;
    for (const auto& part : path.split('/', Qt::SkipEmptyParts)) {
        const auto name = QFile::encodeName(part);
        const int next = ::openat(current.value, name.constData(),
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0)
            return -1;
        ::close(current.value);
        current.value = next;
    }
    return std::exchange(current.value, -1);
}

inline QString birthTime(int fd)
{
#ifdef Q_OS_LINUX
    struct statx information {};
    if (::statx(fd, "", AT_EMPTY_PATH, STATX_BTIME, &information) == 0
        && (information.stx_mask & STATX_BTIME))
        return QString::number(information.stx_btime.tv_sec) + ':'
            + QString::number(information.stx_btime.tv_nsec);
#else
    Q_UNUSED(fd);
#endif
    return {};
}
#endif

} // namespace passwall::services::file_identity_detail
