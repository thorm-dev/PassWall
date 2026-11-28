#include "native/native_request_processor.hpp"

#include "core/site_matcher.hpp"
#include "native/entry_id_parser.hpp"
#include "native/native_message_limits.hpp"
#include "models/credential.hpp"

#include <QScopeGuard>

#include <sodium.h>

#include <cstddef>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace passwall::native {

namespace detail {

class NativeRequestResponseBuilder final {
public:
    static NativeRequestResponse fromPayload(
        core::SecureBuffer&& payload,
        bool requestVaultActivation,
        std::uint64_t sessionGeneration = 0,
        std::size_t payloadSize = 0) noexcept;
};

} // namespace detail

namespace {

static_assert(
    NativeMessageFrameHeaderBytes == sizeof(std::uint32_t));

void wipeCredential(models::Credential& credential) noexcept
{
    credential.clear();
}

class CredentialWiper final {
public:
    explicit CredentialWiper(models::Credential& credential) noexcept
        : credential_(credential)
    {
    }

    ~CredentialWiper()
    {
        wipeCredential(credential_);
    }

    CredentialWiper(const CredentialWiper&) = delete;
    CredentialWiper& operator=(const CredentialWiper&) = delete;

private:
    models::Credential& credential_;
};

bool addSize(std::size_t& total, std::size_t additional) noexcept
{
    if (total > std::numeric_limits<std::size_t>::max() - additional) {
        return false;
    }
    total += additional;
    return true;
}

bool escapedJsonStringSize(
    std::string_view value,
    std::size_t& size) noexcept
{
    size = 2;

    for (const unsigned char byte : value) {
        std::size_t additional = 1;

        switch (byte) {
        case '"':
        case '\\':
        case '\b':
        case '\f':
        case '\n':
        case '\r':
        case '\t':
            additional = 2;
            break;
        default:
            if (byte < 0x20) {
                additional = 6;
            }
            break;
        }

        if (!addSize(size, additional)) {
            return false;
        }
    }

    return true;
}

void appendBytes(
    unsigned char*& output,
    std::string_view value) noexcept
{
    std::memcpy(output, value.data(), value.size());
    output += value.size();
}

NativeRequestResponse responseFromBytes(
    std::span<const unsigned char> bytes,
    bool requestVaultActivation = false,
    std::uint64_t sessionGeneration = 0) noexcept
{
    if (bytes.empty() || bytes.size() > NativeMessageMaxPayloadBytes)
        return NativeRequestResponse(requestVaultActivation);
    try {
        core::SecureBuffer payload(bytes.size());
        std::memcpy(payload.data(), bytes.data(), bytes.size());
        return detail::NativeRequestResponseBuilder::fromPayload(
            std::move(payload), requestVaultActivation, sessionGeneration);
    } catch (const core::MemoryProtectionError&) {
        return NativeRequestResponse(requestVaultActivation, true);
    } catch (...) {
        return NativeRequestResponse(requestVaultActivation);
    }
}

NativeRequestResponse errorResponse(
    const char* error,
    bool requestVaultActivation = false,
    std::uint64_t sessionGeneration = 0) noexcept
{
    static constexpr std::string_view Prefix = "{\"ok\":false,\"error\":\"";
    static constexpr std::string_view Suffix = "\"}";

    try {
        const std::string_view errorText(error);
        std::size_t size = Prefix.size();
        if (!addSize(size, errorText.size()) ||
            !addSize(size, Suffix.size()) ||
            size > NativeMessageMaxPayloadBytes) {
            return NativeRequestResponse(requestVaultActivation);
        }

        core::SecureBuffer payload(size);
        unsigned char* output = payload.data();
        appendBytes(output, Prefix);
        appendBytes(output, errorText);
        appendBytes(output, Suffix);

        return detail::NativeRequestResponseBuilder::fromPayload(
            std::move(payload), requestVaultActivation, sessionGeneration);
    } catch (const core::MemoryProtectionError&) {
        return NativeRequestResponse(requestVaultActivation, true);
    } catch (...) {
        return NativeRequestResponse(requestVaultActivation);
    }
}

NativeRequestResponse lockedResponse(
    bool requestVaultActivation,
    std::uint64_t sessionGeneration = 0) noexcept
{
    static constexpr std::string_view Payload =
        "{\"ok\":false,\"error\":\"vault_locked\",\"message\":"
        "\"Déverrouille le coffre dans PassWall.\"}";

    return responseFromBytes(
        std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(Payload.data()),
            Payload.size()),
        requestVaultActivation, sessionGeneration);
}

// Les caractères JSON de contrôle sont échappés et les séquences UTF-8 déjà
// validées sont conservées. La taille exacte a été réservée avant cet appel.
void appendJsonString(
    unsigned char*& output,
    std::string_view value) noexcept
{
    static constexpr char hex[] = "0123456789abcdef";

    *output++ = '"';

    for (const unsigned char byte : value) {
        switch (byte) {
        case '"':
            appendBytes(output, "\\\"");
            break;
        case '\\':
            appendBytes(output, "\\\\");
            break;
        case '\b':
            appendBytes(output, "\\b");
            break;
        case '\f':
            appendBytes(output, "\\f");
            break;
        case '\n':
            appendBytes(output, "\\n");
            break;
        case '\r':
            appendBytes(output, "\\r");
            break;
        case '\t':
            appendBytes(output, "\\t");
            break;
        default:
            if (byte < 0x20) {
                const char escaped[] = {
                    '\\', 'u', '0', '0',
                    hex[(byte >> 4) & 0x0f],
                    hex[byte & 0x0f]
                };
                appendBytes(output, std::string_view(escaped, sizeof(escaped)));
            } else {
                *output++ = byte;
            }
            break;
        }
    }

    *output++ = '"';
}

NativeRequestResponse accessFailureResponse(
    VaultAccessResult result,
    const NativeVaultAccess& vaultAccess,
    std::uint64_t sessionGeneration)
{
    if (result == VaultAccessResult::Locked ||
        result == VaultAccessResult::SessionChanged) {
        return lockedResponse(
            !vaultAccess.acquireLease().unlocked, sessionGeneration);
    }

    return errorResponse(result == VaultAccessResult::MemoryProtectionFailed
        ? "memory_protection_failed" : "vault_access_failed", false, sessionGeneration);
}

enum class SecretResponseBuildResult {
    Success,
    TooLarge,
    ProtectionFailed,
    Failed
};

SecretResponseBuildResult buildSecretResponse(
    core::SecureBuffer& payload,
    const models::Credential& credential) noexcept
{
    static constexpr std::string_view Prefix =
        "{\"ok\":true,\"type\":\"credential_selected\",\"username\":";
    static constexpr std::string_view PasswordSeparator = ",\"password\":";
    // Worst case for a Unicode scalar in JSON is a 6-byte escape, larger
    // than a 4-byte raw UTF-8 scalar. The transport guard remains independent.
    static_assert(Prefix.size() + PasswordSeparator.size() + 5
        + 6 * (models::credential_limits::Username + models::credential_limits::Password)
        < NativeMessageMaxPayloadBytes);

    std::size_t usernameSize = 0;
    std::size_t passwordSize = 0;

    if (!escapedJsonStringSize(credential.username, usernameSize) ||
        !escapedJsonStringSize(credential.password, passwordSize)) {
        return SecretResponseBuildResult::Failed;
    }

    std::size_t totalSize = Prefix.size();
    if (!addSize(totalSize, usernameSize) ||
        !addSize(totalSize, PasswordSeparator.size()) ||
        !addSize(totalSize, passwordSize) ||
        !addSize(totalSize, 1)) {
        return SecretResponseBuildResult::Failed;
    }

    if (totalSize > NativeMessageMaxPayloadBytes) {
        return SecretResponseBuildResult::TooLarge;
    }

    try {
        core::SecureBuffer candidate(totalSize);
        unsigned char* output = candidate.data();
        appendBytes(output, Prefix);
        appendJsonString(output, credential.username);
        appendBytes(output, PasswordSeparator);
        appendJsonString(output, credential.password);
        *output++ = '}';

        if (output != candidate.data() + candidate.size()) {
            return SecretResponseBuildResult::Failed;
        }

        payload = std::move(candidate);
    } catch (const core::MemoryProtectionError&) {
        return SecretResponseBuildResult::ProtectionFailed;
    } catch (...) {
        return SecretResponseBuildResult::Failed;
    }

    return SecretResponseBuildResult::Success;
}

NativeRequestResponse handleRequest(
    NativeVaultAccess& vaultAccess,
    const NativeRequest& request)
{
    if (!request.current()) return NativeRequestResponse{};
    if (request.error()) return errorResponse(request.error());
    const auto type = request.type();
    if (type != RequestType::Search && type != RequestType::Get)
        return errorResponse("unsupported_request");

    const VaultLease lease = vaultAccess.acquireLease();
    if (!lease.unlocked) return lockedResponse(true);

    try {
    auto& scratch = request.responseScratch();
    const auto wipeScratch = qScopeGuard([&]() noexcept { scratch = core::SecureBuffer(0); });
    QString requestedUrl;
    const auto wipeUrl = qScopeGuard([&]() noexcept {
        if (requestedUrl.isDetached() && !requestedUrl.isEmpty())
            sodium_memzero(requestedUrl.data(), std::size_t(requestedUrl.size()) * sizeof(QChar));
        requestedUrl.clear();
    });
    models::EntryId entryId{};
    bool idValid = false;
    {
        auto access = request.readAccess();
        if (!access) return errorResponse("memory_protection_failed", false, lease.generation);
        const auto url = request.url(access.bytes());
        requestedUrl = QString::fromUtf8(url.data(), static_cast<qsizetype>(url.size()));
        if (type == RequestType::Get)
            idValid = parseCanonicalEntryId(request.id(access.bytes()), entryId);
        if (!access.finish()) return errorResponse("memory_protection_failed", false, lease.generation);
    }
    core::SiteMatcher::Origin origin(requestedUrl);
    if (requestedUrl.isDetached() && !requestedUrl.isEmpty())
        sodium_memzero(requestedUrl.data(), std::size_t(requestedUrl.size()) * sizeof(QChar));
    requestedUrl.clear();
    if (!origin.valid()) return errorResponse("invalid_url", false, lease.generation);
    if (!request.current()) return NativeRequestResponse{};

    if (!vaultAccess.isLeaseCurrent(lease)) {
        return lockedResponse(
            !vaultAccess.acquireLease().unlocked, lease.generation);
    }

    if (type == RequestType::Search) {
        static constexpr std::string_view Prefix = "{\"ok\":true,\"type\":\"credential_matches\",\"credentials\":[";
        static constexpr std::string_view IdPrefix = "{\"id\":\"";
        static constexpr std::string_view TitlePrefix = "\",\"title\":";
        static constexpr std::string_view UsernamePrefix = ",\"username\":";
        static constexpr char Hex[] = "0123456789abcdef";
        // Bounded scratch, one pass over the vault, no ordinary JSON copies.
        scratch = core::SecureBuffer(NativeMessageMaxPayloadBytes);
        auto* initial = scratch.data();
        appendBytes(initial, Prefix);
        std::size_t used = Prefix.size();
        if (!scratch.seal()) return errorResponse("memory_protection_failed", false, lease.generation);
        bool firstMatch = true;
        const char* scanError = nullptr;
        const auto result = vaultAccess.visitSummaries(lease,
            [&](const models::CredentialSummaryView& summary) {
            if (!request.current() || scratch.empty()) return false;
            if (!models::credential_limits::validUtf8(summary.url)) {
                scanError = "vault_access_failed"; return false;
            }
            if (!origin.matches(summary.url)) return true;
            if (!models::credential_limits::validUtf8(summary.title) ||
                !models::credential_limits::validUtf8(summary.username)) {
                scanError = "vault_access_failed"; return false;
            }
            const std::string_view title = summary.title.empty() ? std::string_view("(Sans titre)") : summary.title;
            std::size_t titleSize = 0, usernameSize = 0;
            std::size_t needed = IdPrefix.size() + summary.id.size() * 2 + TitlePrefix.size()
                + UsernamePrefix.size() + 1 + !firstMatch + 2; // closing array/object
            if (!escapedJsonStringSize(title, titleSize) || !escapedJsonStringSize(summary.username, usernameSize)
                || !addSize(needed, titleSize) || !addSize(needed, usernameSize)
                || needed > scratch.size() - used) {
                scanError = "response_too_large"; return false;
            }
            auto access = scratch.writeAccess();
            if (!access) { scanError = "memory_protection_failed"; return false; }
            auto* output = access.bytes().data() + used;
            if (!firstMatch) *output++ = ',';
            appendBytes(output, IdPrefix);
            for (const auto byte : summary.id) { *output++ = Hex[byte >> 4]; *output++ = Hex[byte & 15]; }
            appendBytes(output, TitlePrefix);
            appendJsonString(output, title);
            appendBytes(output, UsernamePrefix);
            appendJsonString(output, summary.username);
            *output++ = '}';
            used = static_cast<std::size_t>(output - access.bytes().data());
            if (!access.finish()) { scanError = "memory_protection_failed"; return false; }
            firstMatch = false;
            return true;
        });
        if (!request.current()) return NativeRequestResponse{};
        if (result != VaultAccessResult::Success) {
            scratch = core::SecureBuffer(0);
            if (scanError && result == VaultAccessResult::Failed && vaultAccess.isLeaseCurrent(lease))
                return errorResponse(scanError, false, lease.generation);
            return accessFailureResponse(result, vaultAccess, lease.generation);
        }
        if (!vaultAccess.isLeaseCurrent(lease)) {
            scratch = core::SecureBuffer(0);
            return lockedResponse(!vaultAccess.acquireLease().unlocked, lease.generation);
        }
        if (!request.current() || scratch.empty()) return NativeRequestResponse{};
        {
            auto access = scratch.writeAccess();
            if (!access) return errorResponse("memory_protection_failed", false, lease.generation);
            auto* output = access.bytes().data() + used;
            appendBytes(output, "]}");
            used += 2;
            if (!access.finish()) return errorResponse("memory_protection_failed", false, lease.generation);
        }
        return detail::NativeRequestResponseBuilder::fromPayload(std::move(scratch), false, lease.generation, used);
    }

    if (!idValid) return errorResponse("invalid_credential_id", false, lease.generation);

    models::Credential credential;
    CredentialWiper credentialWiper(credential);

    const VaultAccessResult credentialResult = vaultAccess.loadCredentialIf(lease, entryId,
        [&](const models::CredentialSummaryView& summary) {
            return request.current() && vaultAccess.isLeaseCurrent(lease)
                && summary.id == entryId && models::credential_limits::validUtf8(summary.url)
                && origin.matches(summary.url);
        }, credential);
    if (!request.current()) return NativeRequestResponse{};
    if (credentialResult != VaultAccessResult::Success) {
        if (credentialResult == VaultAccessResult::Locked ||
            credentialResult == VaultAccessResult::SessionChanged) {
            return lockedResponse(
                !vaultAccess.acquireLease().unlocked, lease.generation);
        }

        return errorResponse(credentialResult == VaultAccessResult::MemoryProtectionFailed
            ? "memory_protection_failed" : "credential_not_found", false, lease.generation);
    }
    if (!vaultAccess.isLeaseCurrent(lease)) {
        return lockedResponse(
            !vaultAccess.acquireLease().unlocked, lease.generation);
    }
    if (!models::credential_limits::validUtf8(credential.url) ||
        !models::credential_limits::validUtf8(credential.username) ||
        !models::credential_limits::validUtf8(credential.password)) {
        return errorResponse("vault_access_failed", false, lease.generation);
    }
    if (credential.id != entryId ||
        !origin.matches(credential.url)) {
        return errorResponse(
            "credential_not_found", false, lease.generation);
    }
    if (!vaultAccess.isLeaseCurrent(lease)) {
        return lockedResponse(
            !vaultAccess.acquireLease().unlocked, lease.generation);
    }

    const SecretResponseBuildResult buildResult =
        buildSecretResponse(scratch, credential);
    credential.clear();
    if (buildResult == SecretResponseBuildResult::TooLarge) {
        return errorResponse("response_too_large", false, lease.generation);
    }
    if (buildResult != SecretResponseBuildResult::Success) {
        return errorResponse(buildResult == SecretResponseBuildResult::ProtectionFailed
            ? "memory_protection_failed" : "vault_access_failed", false, lease.generation);
    }

    if (!scratch.seal()) return errorResponse("memory_protection_failed", false, lease.generation);
    // Revalidate before handing the sealed response to the transport.
    if (!request.current()) return NativeRequestResponse{};
    if (!vaultAccess.isLeaseCurrent(lease)) {
        scratch = core::SecureBuffer(0);
        return lockedResponse(
            !vaultAccess.acquireLease().unlocked, lease.generation);
    }

    if (!request.current() || scratch.empty()) return NativeRequestResponse{};
    return detail::NativeRequestResponseBuilder::fromPayload(
        std::move(scratch), false, lease.generation);
    } catch (const core::MemoryProtectionError&) {
        return errorResponse("memory_protection_failed", false, lease.generation);
    } catch (...) {
        return errorResponse("vault_access_failed", false, lease.generation);
    }
}

} // namespace

NativeRequestResponse::NativeRequestResponse(
    bool requestVaultActivationValue, bool memoryProtectionFailed) noexcept
    : requestVaultActivation(requestVaultActivationValue)
    , memoryProtectionFailed_(memoryProtectionFailed)
{
}

NativeRequestResponse::NativeRequestResponse(
    core::SecureBuffer&& payload,
    bool requestVaultActivationValue,
    std::uint64_t sessionGenerationValue,
    std::size_t payloadSize) noexcept
    : requestVaultActivation(requestVaultActivationValue)
    , payload_(std::move(payload))
    , payloadSize_(payloadSize)
    , sessionGeneration_(sessionGenerationValue)
{
}

NativeRequestResponse::~NativeRequestResponse()
{
    wipePayload();
}

NativeRequestResponse::NativeRequestResponse(
    NativeRequestResponse&& other) noexcept
    : requestVaultActivation(other.requestVaultActivation)
    , payload_(std::move(other.payload_))
    , payloadSize_(std::exchange(other.payloadSize_, 0))
    , sessionGeneration_(other.sessionGeneration_)
    , memoryProtectionFailed_(std::exchange(other.memoryProtectionFailed_, false))
{
    other.requestVaultActivation = false;
    other.sessionGeneration_ = 0;
}

NativeRequestResponse& NativeRequestResponse::operator=(
    NativeRequestResponse&& other) noexcept
{
    if (this != &other) {
        wipePayload();
        payload_ = std::move(other.payload_);
        requestVaultActivation = other.requestVaultActivation;
        payloadSize_ = std::exchange(other.payloadSize_, 0);
        sessionGeneration_ = other.sessionGeneration_;
        memoryProtectionFailed_ = std::exchange(other.memoryProtectionFailed_, false);
        other.requestVaultActivation = false;
        other.sessionGeneration_ = 0;
    }
    return *this;
}

bool NativeRequestResponse::hasPayload() const noexcept
{
    return !payload_.empty();
}

std::size_t NativeRequestResponse::payloadSize() const noexcept
{
    return payload_.empty() ? 0 : payloadSize_;
}

bool NativeRequestResponse::hasSessionGeneration() const noexcept
{
    return sessionGeneration_ != 0;
}

std::uint64_t NativeRequestResponse::sessionGeneration() const noexcept
{
    return sessionGeneration_;
}

core::SecureBuffer NativeRequestResponse::takePayload() && noexcept
{
    core::SecureBuffer payload = std::move(payload_);
    payloadSize_ = 0;
    requestVaultActivation = false;
    sessionGeneration_ = 0;
    memoryProtectionFailed_ = false;
    return payload;
}

void NativeRequestResponse::wipePayload() noexcept
{
    payload_ = core::SecureBuffer(0);
    payloadSize_ = 0;
    sessionGeneration_ = 0;
    memoryProtectionFailed_ = false;
}

NativeRequestResponse detail::NativeRequestResponseBuilder::fromPayload(
    core::SecureBuffer&& payload,
    bool requestVaultActivation,
    std::uint64_t sessionGeneration,
    std::size_t payloadSize) noexcept
{
    if (!payloadSize) payloadSize = payload.size();
    if (!payloadSize || payloadSize > payload.size() || payloadSize > NativeMessageMaxPayloadBytes)
        return NativeRequestResponse(requestVaultActivation);
    if (!payload.seal()) return NativeRequestResponse(requestVaultActivation, true);
    return NativeRequestResponse(
        std::move(payload), requestVaultActivation, sessionGeneration, payloadSize);
}

NativeRequestProcessor::NativeRequestProcessor(
    NativeVaultAccess& vaultAccess) noexcept
    : vaultAccess_(vaultAccess)
{
}

NativeRequestResponse NativeRequestProcessor::handle(
    const NativeRequest& request) const
{
    // SecureBuffer repose sur l'allocateur de libsodium. L'initialisation est
    // idempotente et doit aussi avoir eu lieu pour répondre à un coffre encore
    // verrouillé, avant tout déchiffrement.
    if (!core::CryptoEngine::initialize()) {
        return NativeRequestResponse{};
    }

    try {
        auto response = handleRequest(vaultAccess_, request);
        if (!request.current()) return NativeRequestResponse{};
        return response;
    } catch (...) {
        return errorResponse("vault_access_failed");
    }
}

} // namespace passwall::native
