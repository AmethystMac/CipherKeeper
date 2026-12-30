#include "cipherkeeper/model/title_match.hpp"

#include <algorithm>

namespace ck {

namespace {

// char is signed on x86 and unsigned on ARM, so order by unsigned char to get the same result everywhere.
unsigned char sort_key(char c) noexcept {
    return static_cast<unsigned char>(ascii_lower(c));
}

} // namespace

char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool equals_ignoring_case(std::string_view a, std::string_view b) noexcept {
    return std::ranges::equal(a, b, {}, ascii_lower, ascii_lower);
}

bool contains_ignoring_case(std::string_view text, std::string_view part) noexcept {
    return part.empty() || !std::ranges::search(text, part, {}, ascii_lower, ascii_lower).empty();
}

bool less_ignoring_case(std::string_view a, std::string_view b) noexcept {
    return std::ranges::lexicographical_compare(a, b, {}, sort_key, sort_key);
}

} // namespace ck
