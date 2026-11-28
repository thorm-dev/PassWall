#pragma once

#include <QString>
#include <QUrl>
#include <string_view>

namespace passwall::core {

class SiteMatcher final {
public:
    // Parse the requested URL once per native operation. QUrl internals remain
    // ordinary Qt allocations; their complete erasure is not guaranteed.
    class Origin final {
    public:
        explicit Origin(const QString& requestedUrl);
        [[nodiscard]] bool valid() const noexcept { return valid_; }
        [[nodiscard]] bool matches(std::string_view storedUrl) const;
    private:
        QUrl requested_;
        bool valid_ = false;
    };
    static bool isValidHttpUrl(const QString& url);
    static bool matchesOrigin(const QString& requestedUrl, std::string_view storedUrl);
};

} // namespace passwall::core
