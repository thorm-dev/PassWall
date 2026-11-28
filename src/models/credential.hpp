
#pragma once

#include "core/crypto_engine.hpp"
#include <array>
#include <iterator>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>
#include <algorithm>
#include <sodium.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <cstddef>

namespace passwall::models {

inline constexpr std::size_t EntryIdSize = 16;

using EntryId = std::array<unsigned char, EntryIdSize>;

namespace credential_limits {
// Unicode scalar values, not UTF-8 bytes or UTF-16 code units.
inline constexpr std::size_t Title = 50, Username = 256, Password = 256,
    Url = 2048, Notes = 1024;
// In PWC1 serialization order, NOT GUI display order.
inline constexpr std::array<std::size_t, 5> FieldCharacters{Title, Url, Username, Password, Notes};
inline constexpr std::size_t MaxPlaintext = 24 + 4 * (Title + Url + Username + Password + Notes);
inline constexpr std::size_t MinCiphertext = 24 + 3 + 16; // header, three mandatory nonempty fields, AEAD tag
inline constexpr std::size_t MaxCiphertext = MaxPlaintext + 16;

// Validate without allocation or normalization. Reject overlong UTF-8,
// surrogates, truncated sequences and values beyond U+10FFFF.
inline bool validUtf8(std::string_view value, std::size_t maxCharacters = std::string_view::npos) noexcept
{
    std::size_t count = 0;
    while (!value.empty()) {
        if (count == maxCharacters) return false;
        ++count;
        const auto first = static_cast<unsigned char>(value[0]);
        std::size_t width = 1;
        if (first >= 0xc2 && first <= 0xdf) width = 2;
        else if (first >= 0xe0 && first <= 0xef) width = 3;
        else if (first >= 0xf0 && first <= 0xf4) width = 4;
        else if (first >= 0x80) return false;
        if (value.size() < width) return false;
        for (std::size_t i = 1; i < width; ++i) {
            const auto next = static_cast<unsigned char>(value[i]);
            if (next < 0x80 || next > 0xbf) return false;
            if (i == 1 && ((first == 0xe0 && next < 0xa0)
                || (first == 0xed && next > 0x9f)
                || (first == 0xf0 && next < 0x90)
                || (first == 0xf4 && next > 0x8f))) return false;
        }
        value.remove_prefix(width);
    }
    return true;
}
inline bool containsNonWhitespace(std::string_view value) noexcept
{
    // Propriété Unicode White_Space, encodée en UTF-8. Comparaison par vues :
    // pas de copie des champs, d'allocation, de locale ou de normalisation.
    constexpr std::string_view whitespace[] = {
        " ", "\t", "\n", "\v", "\f", "\r", "\xC2\x85", "\xC2\xA0",
        "\xE1\x9A\x80", "\xE2\x80\x80", "\xE2\x80\x81", "\xE2\x80\x82",
        "\xE2\x80\x83", "\xE2\x80\x84", "\xE2\x80\x85", "\xE2\x80\x86",
        "\xE2\x80\x87", "\xE2\x80\x88", "\xE2\x80\x89", "\xE2\x80\x8A",
        "\xE2\x80\xA8", "\xE2\x80\xA9", "\xE2\x80\xAF", "\xE2\x81\x9F",
        "\xE3\x80\x80"
    };
    while (!value.empty()) {
        const auto match = std::find_if(std::begin(whitespace), std::end(whitespace),
            [value](std::string_view space) { return value.starts_with(space); });
        if (match == std::end(whitespace))
            return true;
        value.remove_prefix(match->size());
    }
    return false;
}

} // namespace credential_limits

// A single owning allocation for a complete record. Field handles are bound
// to the owning object, not to the underlying allocation. Views returned by a
// field must not survive mutation or destruction of the owner.
template<std::size_t N>
class PackedFields {
public:
    using Views = std::array<std::string_view, N>;
    class Field {
    public:
        Field(PackedFields& owner, std::size_t index) noexcept : owner_(owner), index_(index) {}
        Field(const Field&) = delete;
        Field(Field&&) = delete;
        Field& operator=(const Field& other) { return operator=(other.view()); }
        Field& operator=(std::string_view value) { owner_.replace(index_, value); return *this; }
        [[nodiscard]] std::string_view view() const noexcept { return owner_.view(index_); }
        operator std::string_view() const noexcept { return view(); }
        [[nodiscard]] std::size_t size() const noexcept { return view().size(); }
        [[nodiscard]] bool empty() const noexcept { return view().empty(); }
        [[nodiscard]] const char* data() const noexcept { return view().data(); }
        [[nodiscard]] char* data() noexcept { return owner_.writable(index_); }
        void clear() noexcept { owner_.erase(index_); }
        void assign(const char* bytes, std::size_t size) { *this = std::string_view(bytes, size); }
        void assign(std::size_t size, char c) {
            core::SecureBuffer temporary(size);
            if (size) std::memset(temporary.data(), static_cast<unsigned char>(c), size);
            *this = size ? std::string_view(reinterpret_cast<const char*>(temporary.data()), size)
                         : std::string_view{};
        }
        void resize(std::size_t size, char c) {
            core::SecureBuffer temporary(size);
            const auto used = std::min(size, this->size());
            if (used) std::memcpy(temporary.data(), data(), used);
            if (size > used) std::memset(temporary.data() + used, static_cast<unsigned char>(c), size-used);
            *this = size ? std::string_view(reinterpret_cast<const char*>(temporary.data()), size)
                         : std::string_view{};
        }
        Field& operator+=(std::string_view suffix) {
            if (suffix.empty()) return *this;
            if (size() > std::numeric_limits<std::size_t>::max() - suffix.size())
                throw std::length_error("Credential field size overflow");
            core::SecureBuffer temporary(size() + suffix.size());
            if (size()) std::memcpy(temporary.data(), data(), size());
            std::memcpy(temporary.data() + size(), suffix.data(), suffix.size());
            return operator=(std::string_view(reinterpret_cast<const char*>(temporary.data()), temporary.size()));
        }
        friend bool operator==(const Field& a, const Field& b) noexcept { return a.view() == b.view(); }
        friend bool operator==(const Field& a, std::string_view b) noexcept { return a.view() == b; }
    private:
        PackedFields& owner_;
        const std::size_t index_;
    };
    PackedFields() = default;
    PackedFields(const PackedFields&) = delete;
    PackedFields& operator=(const PackedFields&) = delete;
    PackedFields(PackedFields&& other) noexcept : buffer_(std::move(other.buffer_)), ranges_(std::exchange(other.ranges_, std::array<Range,N>{})) {}
    PackedFields& operator=(PackedFields&& other) noexcept {
        if (this != &other) {
            buffer_ = std::move(other.buffer_);
            ranges_ = std::exchange(other.ranges_, std::array<Range,N>{});
        }
        return *this;
    }
    [[nodiscard]] Views views() const noexcept {
        Views result{};
        for (std::size_t i=0; i<N; ++i) result[i] = view(i);
        return result;
    }
    void assign(const Views& values) {
        std::size_t total = 0;
        for (const auto value : values) {
            if (value.size() > std::numeric_limits<std::size_t>::max() - total)
                throw std::length_error("Credential size overflow");
            total += value.size();
        }
        core::SecureBuffer candidate(total);
        std::array<Range,N> ranges{};
        std::size_t offset=0;
        for (std::size_t i=0; i<N; ++i) {
            ranges[i] = {offset, values[i].size()};
            if (!values[i].empty()) std::memcpy(candidate.data()+offset, values[i].data(), values[i].size());
            offset += values[i].size();
        }
        buffer_ = std::move(candidate);
        ranges_ = ranges;
    }
    void adopt(core::SecureBuffer&& buffer, std::size_t offset,
               const std::array<std::uint32_t,N>& lengths) {
        const auto logicalSize = buffer.size();
        adoptPadded(std::move(buffer), offset, lengths, logicalSize);
    }
    // V2 callers must authenticate and validate the minimal padding bucket first.
    // Keep V1's exact-size contract above, and check the trailing bytes here too.
    void adoptPadded(core::SecureBuffer&& buffer, std::size_t offset,
                     const std::array<std::uint32_t,N>& lengths, std::size_t logicalSize) {
        if (buffer.sealed() || (buffer.size() && !buffer.data()) ||
            logicalSize > buffer.size() || offset > logicalSize)
            throw std::invalid_argument("Invalid packed fields");
        std::array<Range,N> ranges{};
        for (std::size_t i=0; i<N; ++i) {
            if (lengths[i] > logicalSize-offset) throw std::invalid_argument("Invalid packed field length");
            ranges[i] = {offset, lengths[i]};
            offset += lengths[i];
        }
        if (offset != logicalSize) throw std::invalid_argument("Invalid packed record size");
        if (logicalSize < buffer.size() &&
            !std::all_of(buffer.data()+logicalSize, buffer.data()+buffer.size(),
                         [](unsigned char byte) { return byte == 0; }))
            throw std::invalid_argument("Invalid packed record padding");
        buffer_ = std::move(buffer);
        ranges_ = ranges;
    }
    void clear() noexcept { buffer_ = core::SecureBuffer(0); ranges_ = {}; }
private:
    struct Range { std::size_t start=0, size=0; };
    [[nodiscard]] std::string_view view(std::size_t index) const noexcept {
        const auto range = ranges_[index];
        if (!range.size) return {};
        return {reinterpret_cast<const char*>(buffer_.data()+range.start), range.size};
    }
    [[nodiscard]] char* writable(std::size_t index) noexcept {
        const auto range = ranges_[index];
        return range.size ? reinterpret_cast<char*>(buffer_.data()+range.start) : nullptr;
    }
    void erase(std::size_t index) noexcept {
        if (ranges_[index].size) sodium_memzero(writable(index), ranges_[index].size);
        ranges_[index].size = 0;
    }
    void replace(std::size_t index, std::string_view value) {
        auto current = views(); current[index] = value; assign(current);
    }
    core::SecureBuffer buffer_{0};
    std::array<Range,N> ranges_{};
};

struct Credential {
private:
    PackedFields<5> fields_;
public:
    using Field = PackedFields<5>::Field;
    EntryId id{};
    std::uint32_t version = 1;
    Field title{fields_,0};
    Field url{fields_,1};
    Field username{fields_,2};
    Field password{fields_,3};
    Field notes{fields_,4};
    Credential() = default;
    Credential(const Credential&) = delete;
    Credential& operator=(const Credential&) = delete;
    Credential(Credential&& other) noexcept { *this = std::move(other); }
    Credential& operator=(Credential&& other) noexcept {
        if (this != &other) {
            fields_ = std::move(other.fields_);
            id = std::exchange(other.id, EntryId{});
            version = std::exchange(other.version, 0);
        }
        return *this;
    }
    [[nodiscard]] auto views() const noexcept { return fields_.views(); }
    void assignFields(const PackedFields<5>::Views& values) { fields_.assign(values); }
    void adoptPlaintext(core::SecureBuffer&& buffer, std::size_t offset,
                       const std::array<std::uint32_t,5>& lengths) {
        fields_.adopt(std::move(buffer), offset, lengths);
    }
    void adoptPaddedPlaintext(core::SecureBuffer&& buffer, std::size_t offset,
                             const std::array<std::uint32_t,5>& lengths, std::size_t logicalSize) {
        fields_.adoptPadded(std::move(buffer), offset, lengths, logicalSize);
    }
    void clear() noexcept { fields_.clear(); id = {}; version = 0; }
};

struct CredentialSummary {
private:
    PackedFields<3> fields_;
public:
    using Field = PackedFields<3>::Field;
    EntryId id{};
    std::uint32_t version = 1;
    Field title{fields_,0};
    Field url{fields_,1};
    Field username{fields_,2};
    CredentialSummary() = default;
    CredentialSummary(const CredentialSummary&) = delete;
    CredentialSummary& operator=(const CredentialSummary&) = delete;
    CredentialSummary(CredentialSummary&& other) noexcept { *this = std::move(other); }
    CredentialSummary& operator=(CredentialSummary&& other) noexcept {
        if (this != &other) {
            fields_ = std::move(other.fields_);
            id = std::exchange(other.id, EntryId{});
            version = std::exchange(other.version, 0);
        }
        return *this;
    }
    [[nodiscard]] auto views() const noexcept { return fields_.views(); }
    void assignFields(const PackedFields<3>::Views& values) { fields_.assign(values); }
    void clear() noexcept { fields_.clear(); id = {}; version = 0; }
};

// A borrowed summary is valid only for the duration of a scan callback.
struct CredentialSummaryView {
    EntryId id{};
    std::uint32_t version = 1;
    std::string_view title, url, username;
};

} // namespace passwall::models
