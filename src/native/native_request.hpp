#pragma once

#include "core/crypto_engine.hpp"
#include "models/credential.hpp"
#include "native/native_deadline.hpp"
#include "native/native_message_limits.hpp"

#include <functional>
#include <string_view>
#include <utility>

namespace passwall::native {

enum class RequestType { Invalid, Ping, Activate, Search, Get };

// Only the four protocol objects are admitted. Decode strings in place, never
// allocate a generic JSON tree. Ranges refer to a single sealed owner.
class NativeRequest final {
public:
    NativeRequest() = default;
    NativeRequest(const NativeRequest&) = delete;
    NativeRequest& operator=(const NativeRequest&) = delete;
    NativeRequest(NativeRequest&&) noexcept = default;
    NativeRequest& operator=(NativeRequest&&) noexcept = default;

    static NativeRequest parse(core::SecureBuffer&& input, Deadline deadline,
                               std::function<bool()> connected = {}) noexcept
    {
        NativeRequest result;
        result.deadline_ = deadline;
        result.connected_ = std::move(connected);
        if (input.empty() || input.size() > NativeMessageMaxPayloadBytes || !result.current())
            return result;
        result.storage_ = std::move(input);
        if (!result.storage_.seal()) { result.error_ = "memory_protection_failed"; return result; }
        {
            auto access = result.storage_.writeAccess();
            if (!access) { result.error_ = "memory_protection_failed"; return result; }
            Parser parser{access.bytes()};
            result.error_ = parser.object(result);
            if (!access.finish()) { result.error_ = "memory_protection_failed"; result.type_ = RequestType::Invalid; }
        }
        if (result.error_) {
            result.type_ = RequestType::Invalid;
            result.storage_ = core::SecureBuffer(0);
        }
        return result;
    }

    [[nodiscard]] RequestType type() const noexcept { return type_; }
    [[nodiscard]] const char* error() const noexcept { return error_; }
    [[nodiscard]] bool current() const noexcept
    {
        if (revoked_ || remainingMs(deadline_) <= 0) return false;
        try { return !connected_ || connected_(); } catch (...) { return false; }
    }
    void revoke() noexcept {
        revoked_ = true;
        storage_ = core::SecureBuffer(0);
        responseScratch_ = core::SecureBuffer(0);
    }
    // One operation-local construction buffer, revocable by the bridge even
    // if a service invalidates the session synchronously during a callback.
    // No external call is made while the processor holds a scratch loan.
    core::SecureBuffer& responseScratch() const noexcept { return responseScratch_; }
    [[nodiscard]] core::SecureBuffer::ReadAccess readAccess() const & noexcept { return storage_.readAccess(); }
    core::SecureBuffer::ReadAccess readAccess() const && = delete;
    [[nodiscard]] std::string_view url(std::span<const unsigned char> bytes) const noexcept { return view(bytes, url_); }
    [[nodiscard]] std::string_view id(std::span<const unsigned char> bytes) const noexcept { return view(bytes, id_); }

private:
    struct Range { std::size_t offset = 0, length = 0; };
    static std::string_view view(std::span<const unsigned char> bytes, Range range) noexcept
    {
        if (range.offset > bytes.size() || range.length > bytes.size() - range.offset || !range.length) return {};
        return {reinterpret_cast<const char*>(bytes.data() + range.offset), range.length};
    }
    struct Parser {
        std::span<unsigned char> bytes;
        std::size_t pos = 0;
        void whitespace() noexcept {
            while (pos < bytes.size() && (bytes[pos] == ' ' || bytes[pos] == '\t' || bytes[pos] == '\r' || bytes[pos] == '\n')) ++pos;
        }
        bool take(unsigned char c) noexcept {
            whitespace();
            if (pos == bytes.size() || bytes[pos] != c) return false;
            ++pos; return true;
        }
        bool hex4(std::uint32_t& value) noexcept {
            if (bytes.size() - pos < 4) return false;
            value = 0;
            for (int i = 0; i < 4; ++i) {
                const unsigned char c = bytes[pos++];
                unsigned n;
                if (c >= '0' && c <= '9') n = c - '0';
                else if (c >= 'a' && c <= 'f') n = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') n = c - 'A' + 10;
                else return false;
                value = value * 16 + n;
            }
            return true;
        }
        bool string(Range& range) noexcept {
            if (!take('"')) return false;
            const auto start = pos;
            std::size_t out = start;
            while (pos < bytes.size()) {
                const unsigned char c = bytes[pos++];
                if (c == '"') {
                    range = {start, out - start};
                    return models::credential_limits::validUtf8(view(bytes, range));
                }
                if (c < 0x20) return false;
                if (c != '\\') { bytes[out++] = c; continue; }
                if (pos == bytes.size()) return false;
                switch (bytes[pos++]) {
                case '"': bytes[out++] = '"'; break;
                case '\\': bytes[out++] = '\\'; break;
                case '/': bytes[out++] = '/'; break;
                case 'b': bytes[out++] = '\b'; break;
                case 'f': bytes[out++] = '\f'; break;
                case 'n': bytes[out++] = '\n'; break;
                case 'r': bytes[out++] = '\r'; break;
                case 't': bytes[out++] = '\t'; break;
                case 'u': {
                    std::uint32_t code = 0;
                    if (!hex4(code)) return false;
                    if (code >= 0xd800 && code <= 0xdbff) {
                        if (bytes.size() - pos < 2 || bytes[pos++] != '\\' || bytes[pos++] != 'u') return false;
                        std::uint32_t low = 0;
                        if (!hex4(low) || low < 0xdc00 || low > 0xdfff) return false;
                        code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
                    } else if (code >= 0xdc00 && code <= 0xdfff) return false;
                    if (code < 0x80) bytes[out++] = static_cast<unsigned char>(code);
                    else if (code < 0x800) {
                        bytes[out++] = 0xc0 | (code >> 6); bytes[out++] = 0x80 | (code & 63);
                    } else if (code < 0x10000) {
                        bytes[out++] = 0xe0 | (code >> 12); bytes[out++] = 0x80 | ((code >> 6) & 63); bytes[out++] = 0x80 | (code & 63);
                    } else {
                        bytes[out++] = 0xf0 | (code >> 18); bytes[out++] = 0x80 | ((code >> 12) & 63);
                        bytes[out++] = 0x80 | ((code >> 6) & 63); bytes[out++] = 0x80 | (code & 63);
                    }
                    break;
                }
                default: return false;
                }
            }
            return false;
        }
        const char* object(NativeRequest& request) noexcept {
            if (!take('{')) return "Message JSON invalide";
            unsigned seen = 0;
            Range type;
            // No empty object, nesting, unknown fields, duplicates, trailing data.
            for (;;) {
                Range key;
                if (!string(key) || !take(':')) return "Message JSON invalide";
                const auto name = view(bytes, key);
                unsigned bit;
                Range* target;
                if (name == "type") { bit = 1; target = &type; }
                else if (name == "url") { bit = 2; target = &request.url_; }
                else if (name == "id") { bit = 4; target = &request.id_; }
                else return "invalid_request";
                if (seen & bit) return "invalid_request";
                seen |= bit;
                if (!string(*target)) return bit == 4 ? "invalid_credential_id" : bit == 2 ? "invalid_url" : "Message JSON invalide";
                if (take('}')) break;
                if (!take(',')) return "Message JSON invalide";
            }
            whitespace();
            if (pos != bytes.size() || !(seen & 1)) return "Message JSON invalide";
            const auto kind = view(bytes, type);
            if (kind == "ping" && seen == 1) request.type_ = RequestType::Ping;
            else if (kind == "activate" && seen == 1) request.type_ = RequestType::Activate;
            else if (kind == "search_credentials" && seen == 3) request.type_ = RequestType::Search;
            else if (kind == "get_credential" && seen == 7) request.type_ = RequestType::Get;
            else if (kind == "ping" || kind == "activate" || kind == "search_credentials" || kind == "get_credential") return "invalid_request";
            else return "unsupported_request";
            return nullptr;
        }
    };
    core::SecureBuffer storage_{0};
    mutable core::SecureBuffer responseScratch_{0};
    Range url_, id_;
    RequestType type_ = RequestType::Invalid;
    const char* error_ = "Message JSON invalide";
    Deadline deadline_ = 0;
    bool revoked_ = false;
    std::function<bool()> connected_;
};
} // namespace passwall::native
