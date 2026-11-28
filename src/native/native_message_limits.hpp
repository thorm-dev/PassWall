#pragma once

#include <cstddef>
#include <cstdint>

namespace passwall::native {

// Limite commune du payload JSON Native Messaging. Le préfixe little-endian
// de quatre octets qui transporte la longueur n'est pas compris dans cette
// valeur.
inline constexpr std::uint32_t NativeMessageMaxPayloadBytes = 1024U * 1024U;
inline constexpr std::size_t NativeMessageFrameHeaderBytes =
    sizeof(std::uint32_t);

} // namespace passwall::native

namespace passwall::native {
// Firefox framing and bridge responses retain the four-byte length. Only the
// private Host -> bridge request includes the absolute monotone deadline.
inline constexpr std::size_t NativeRequestHeaderBytes = 12;
// Sent only after the final payload loan finished and the session was
// revalidated. The Host never forwards an unconfirmed private response.
inline constexpr unsigned char NativeResponseComplete = 0xa5;
inline void encodeLe(unsigned char* bytes, std::uint64_t value, std::size_t count) noexcept
{
    for (std::size_t i = 0; i < count; ++i)
        bytes[i] = static_cast<unsigned char>(value >> (8 * i));
}
inline std::uint64_t decodeLe(const unsigned char* bytes, std::size_t count) noexcept
{
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < count; ++i)
        result |= std::uint64_t(bytes[i]) << (8 * i);
    return result;
}
} // namespace passwall::native
