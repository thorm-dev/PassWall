#include "core/site_matcher.hpp"

#include <QUrl>
#include <QScopeGuard>
#include <QStringView>
#include <sodium.h>

namespace passwall::core {
namespace {

void wipeOwned(QString& value) noexcept
{
    if (value.isDetached() && !value.isEmpty())
        sodium_memzero(value.data(), std::size_t(value.size()) * sizeof(QChar));
    value.clear();
}

bool parseHttpUrl(const QString& input, QUrl& output)
{
    output = QUrl(input, QUrl::StrictMode);

    if (!output.isValid()) {
        return false;
    }

    QString scheme = output.scheme();
    const auto wipeScheme = qScopeGuard([&]() noexcept { wipeOwned(scheme); });

    if (scheme.compare(QStringLiteral("https"), Qt::CaseInsensitive) != 0 &&
        scheme.compare(QStringLiteral("http"), Qt::CaseInsensitive) != 0) {
        return false;
    }

    QString host = output.host();
    const auto wipeHost = qScopeGuard([&]() noexcept { wipeOwned(host); });
    QString userInfo = output.userInfo();
    const auto wipeUserInfo = qScopeGuard([&]() noexcept { wipeOwned(userInfo); });
    if (host.isEmpty() || !userInfo.isEmpty()) {
        return false;
    }

    // Refuser les ports explicitement invalides.
    QString authority = output.authority();
    const auto wipeAuthority = qScopeGuard([&]() noexcept { wipeOwned(authority); });
    if (output.port(-1) == -1 && authority.contains(QLatin1Char(':'))
        && !authority.startsWith(QLatin1Char('['))) {
        const qsizetype colon = authority.lastIndexOf(QLatin1Char(':'));

        if (colon >= 0 &&
            colon + 1 < authority.size()) {
            bool ok = false;
            const int port = QStringView(authority).mid(colon + 1).toInt(&ok);

            if (!ok || port < 1 || port > 65535) {
                return false;
            }
        }
    }

    return true;
}

int effectivePort(const QUrl& url)
{
    const int defaultPort =
        url.scheme().compare(QStringLiteral("https"),
                             Qt::CaseInsensitive) == 0
            ? 443
            : 80;

    return url.port(defaultPort);
}

} // namespace

bool SiteMatcher::isValidHttpUrl(const QString& url)
{
    QUrl parsed;
    return parseHttpUrl(url, parsed);
}

SiteMatcher::Origin::Origin(const QString& requestedUrl)
    : valid_(parseHttpUrl(requestedUrl, requested_))
{
    if (valid_) {
        // Only the origin is needed after validation.
        requested_.setPath(QString{});
        requested_.setQuery(QString{});
        requested_.setFragment(QString{});
    } else requested_.clear();
}

bool SiteMatcher::Origin::matches(std::string_view storedUrl) const
{
    if (!valid_) return false;
    QString raw = QString::fromUtf8(storedUrl.data(), static_cast<qsizetype>(storedUrl.size()));
    const auto wipeRaw = qScopeGuard([&]() noexcept { wipeOwned(raw); });
    const auto trimmed = QStringView(raw).trimmed();
    if (trimmed.isEmpty()) return false;
    QString stored;
    const auto wipeStored = qScopeGuard([&]() noexcept { wipeOwned(stored); });
    // Reserve before assembling; no growth of a sensitive string.
    stored.reserve(trimmed.size() + 8);
    if (!trimmed.contains(QStringLiteral("://"))) stored.append(QStringLiteral("https://"));
    stored.append(trimmed);
    QUrl saved;
    if (!parseHttpUrl(stored, saved)) return false;
    QString requestedHost = requested_.host();
    const auto wipeRequested = qScopeGuard([&]() noexcept { wipeOwned(requestedHost); });
    QString savedHost = saved.host();
    const auto wipeSaved = qScopeGuard([&]() noexcept { wipeOwned(savedHost); });
    return requested_.scheme().compare(saved.scheme(), Qt::CaseInsensitive) == 0
        && requestedHost.compare(savedHost, Qt::CaseInsensitive) == 0
        && effectivePort(requested_) == effectivePort(saved);
}

bool SiteMatcher::matchesOrigin(const QString& requestedUrl, std::string_view storedUrl)
{
    return Origin(requestedUrl).matches(storedUrl);
}

} // namespace passwall::core
