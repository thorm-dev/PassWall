#pragma once

#include "core/crypto_engine.hpp"
#include <QLineEdit>
#include <QScopeGuard>
#include <QSignalBlocker>
#include <QStringEncoder>
#include <QStringView>
#include <sodium.h>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace passwall::gui::detail {

inline void wipeOwnedText(QString& text) noexcept
{
    // Never detach during stack unwinding. Qt's internal shared allocations
    // are not under our control.
    if (text.isDetached() && !text.isEmpty())
        sodium_memzero(text.data(), std::size_t(text.size()) * sizeof(QChar));
    text.clear();
}

inline core::SecureBuffer encodeSensitiveText(QStringView text)
{
    if (text.isEmpty()) return core::SecureBuffer(0);
    if (!text.isValidUtf16()) throw std::invalid_argument("Invalid UTF-16 secret");
    QStringEncoder encoder(QStringEncoder::Utf8, QStringConverter::Flag::Stateless);
    // QStringEncoder requires the worst-case capacity, even if the actual
    // result is shorter. Both the temporary and exact buffers are locked.
    core::SecureBuffer scratch(std::size_t(encoder.requiredSpace(text.size())));
    auto* begin = reinterpret_cast<char*>(scratch.data());
    const auto* end = encoder.appendToBuffer(begin, text);
    if (encoder.hasError()) throw std::invalid_argument("Invalid secret encoding");
    const auto size = std::size_t(end - begin);
    if (size == scratch.size()) return scratch;
    core::SecureBuffer exact(size);
    if (size) std::memcpy(exact.data(), scratch.data(), size);
    return exact;
}

inline core::SecureBuffer takeSensitiveText(QLineEdit& field)
{
    QString text;
    const auto cleanup = qScopeGuard([&]() noexcept { wipeOwnedText(text); });
    text = field.text();
    {
        const QSignalBlocker blocked(&field);
        field.setText(QString{});
    }
    return encodeSensitiveText(text);
}

inline std::string_view view(const core::SecureBuffer& buffer) noexcept
{
    if (buffer.empty()) return {};
    return {reinterpret_cast<const char*>(buffer.data()), buffer.size()};
}

inline void hardenSensitiveEdit(QLineEdit& field)
{
    field.setInputMethodHints(field.inputMethodHints() | Qt::ImhSensitiveData |
        Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase);
    field.setDragEnabled(false);
    field.setAcceptDrops(false);
    field.setCompleter(nullptr);
}

} // namespace passwall::gui::detail
