#pragma once
#include "services/backup_protocol_v2.hpp"

namespace passwall::services {
// Verify the PRIVATE copy, without a secret, with a pinned read-only SQLite
// connection. No publication/authorization here. The caller must keep the
// candidate private, pin it through publication, and obtain parent approval.
[[nodiscard]] bool inspectV2BackupCandidate(const QString& path,
    const backup_protocol_v2::Request&, backup_protocol_v2::Candidate&,
    QString& error, SnapshotCancellation cancellation = {});
} // namespace passwall::services
