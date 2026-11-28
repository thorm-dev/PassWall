#pragma once

#include <sys/prctl.h>
#include <sys/resource.h>

namespace passwall::platform {
// No privilege escalation, no restoration of the previous limits. This is
// deliberately separate from the per-allocation protections of SecureBuffer.
inline bool disableCoreDumps() noexcept
{
    const rlimit disabled{0, 0};
    rlimit actual{};
    return ::setrlimit(RLIMIT_CORE, &disabled) == 0
        && ::getrlimit(RLIMIT_CORE, &actual) == 0
        && actual.rlim_cur == 0 && actual.rlim_max == 0;
}

// Must run after the last required cross-process executable identity check,
// but before admitting secrets. RLIMIT_CORE alone is not sufficient (piped
// core handlers). Linux resets dumpability on exec: each executable protects
// itself, rather than relying on inheritance.
inline bool protectProcessMemory() noexcept
{
    return disableCoreDumps()
        && ::prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0
        && ::prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0;
}
} // namespace passwall::platform
