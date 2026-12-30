#pragma once

#include <string_view>

// How item titles are compared, shared by every front end so `ck list` and the desktop app sort and search alike.
// Only A-Z and a-z are treated as the same letter; every other byte must match exactly. Everything works on views, so
// titles are never copied out of secure memory. These are for titles, not secrets: they don't run in constant time.
namespace ck {

[[nodiscard]] char ascii_lower(char c) noexcept;

[[nodiscard]] bool equals_ignoring_case(std::string_view a, std::string_view b) noexcept;

// True if `part` appears anywhere in `text`. An empty `part` is in every text.
[[nodiscard]] bool contains_ignoring_case(std::string_view text, std::string_view part) noexcept;

// True if `a` sorts before `b`. Bytes compare as unsigned, so non-English letters come after "z" on every platform.
[[nodiscard]] bool less_ignoring_case(std::string_view a, std::string_view b) noexcept;

} // namespace ck
