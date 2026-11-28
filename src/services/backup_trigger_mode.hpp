#pragma once

namespace passwall::services {

// Immutable process-component policy selected by the owner at construction or
// call admission. Only the generational policy is supported.
enum class BackupTriggerMode {
    Generational = 1
};

} // namespace passwall::services
