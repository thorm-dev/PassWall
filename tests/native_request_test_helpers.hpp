#pragma once

#include "native/native_request.hpp"
#include "native/native_request_processor.hpp"
#include <QJsonDocument>
#include <QJsonObject>
#include <gtest/gtest.h>
#include <cstring>
#include <sodium.h>

namespace passwall::test {
// Only fictitious test fixtures are converted through Qt JSON. Production
// always parses the actual bytes directly in protected storage.
inline native::NativeRequest nativeRequest(std::string_view json,
    native::Deadline deadline = native::deadlineAfter(native::ExchangeTimeoutMs))
{
    core::SecureBuffer bytes(json.size());
    if (!json.empty()) std::memcpy(bytes.data(), json.data(), json.size());
    return native::NativeRequest::parse(std::move(bytes), deadline);
}
inline native::NativeRequest nativeRequest(const QJsonObject& object)
{
    const auto json = QJsonDocument(object).toJson(QJsonDocument::Compact);
    return nativeRequest(std::string_view(json.constData(), std::size_t(json.size())));
}
inline QJsonObject nativeResponse(const native::NativeRequestResponse& response)
{
    EXPECT_TRUE(response.hasPayload());
    auto access = response.readAccess();
    EXPECT_TRUE(bool(access));
    if (!access || !response.payloadSize() || response.payloadSize() > access.bytes().size()) return {};
    const auto bytes = access.bytes().first(response.payloadSize());
    QByteArray json(reinterpret_cast<const char*>(bytes.data()), qsizetype(bytes.size()));
    EXPECT_TRUE(access.finish());
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(json, &error);
    sodium_memzero(json.data(), static_cast<std::size_t>(json.size()));
    EXPECT_EQ(error.error, QJsonParseError::NoError);
    EXPECT_TRUE(document.isObject());
    return document.object();
}
} // namespace passwall::test
