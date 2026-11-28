#pragma once
#include "models/credential.hpp"
#include <vector>
#include <utility>
namespace passwall::test {
template<class Record> Record clone(const Record& source) {
    Record result;
    result.id = source.id; result.version = source.version;
    result.assignFields(source.views()); return result;
}
template<class... Records> auto summaries(Records&&... records) {
    std::vector<models::CredentialSummary> result;
    result.reserve(sizeof...(records));
    (result.push_back(std::forward<Records>(records)), ...);
    return result;
}
}
