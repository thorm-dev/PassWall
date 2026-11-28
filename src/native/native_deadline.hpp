#pragma once

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <limits>

namespace passwall::native {

// Private local protocol: absolute CLOCK_MONOTONIC milliseconds, common to
// the Host and the bridge on this Linux boot. Zero denotes clock failure.
using Deadline = std::uint64_t;
inline constexpr Deadline ExchangeTimeoutMs = 60000;
inline constexpr Deadline FrameTimeoutMs = 5000;

inline Deadline monotonicMs() noexcept
{
    timespec now{};
    if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0)
        return 0;
    return static_cast<Deadline>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}
inline Deadline deadlineAfter(Deadline duration) noexcept
{
    const auto now = monotonicMs();
    if (!now || duration > std::numeric_limits<Deadline>::max() - now) return 0;
    return now + duration;
}
inline int remainingMs(Deadline deadline) noexcept
{
    const auto now = monotonicMs();
    if (!now || deadline <= now) return 0;
    return static_cast<int>(std::min<Deadline>(deadline - now, std::numeric_limits<int>::max()));
}
inline Deadline frameDeadline(Deadline exchange) noexcept
{
    return std::min(exchange, deadlineAfter(FrameTimeoutMs));
}
inline bool validPeerDeadline(Deadline deadline) noexcept
{
    const auto now = monotonicMs();
    return now && deadline > now && deadline - now <= ExchangeTimeoutMs;
}

} // namespace passwall::native
