#pragma once

#include <linux/magic.h>

namespace passwall::services {

// Destination policy only. The actual filesystem must still pass the existing
// permissions, identity, sync and no-overwrite publication checks.
enum class BackupPublicationMethod { Unsupported, HardLink, RenameNoReplace };

[[nodiscard]] inline BackupPublicationMethod backupPublicationMethod(long type) noexcept
{
    switch (type) {
    case EXT4_SUPER_MAGIC: case TMPFS_MAGIC: case XFS_SUPER_MAGIC:
    case BTRFS_SUPER_MAGIC: case F2FS_SUPER_MAGIC: case OVERLAYFS_SUPER_MAGIC:
        return BackupPublicationMethod::HardLink;
    case MSDOS_SUPER_MAGIC: case EXFAT_SUPER_MAGIC:
        return BackupPublicationMethod::RenameNoReplace;
    default:
        return BackupPublicationMethod::Unsupported;
    }
}

} // namespace passwall::services
