#include <cipherkeeper/model/title_match.hpp>

#include <catch2/catch_test_macros.hpp>

using ck::ascii_lower;
using ck::contains_ignoring_case;
using ck::equals_ignoring_case;
using ck::less_ignoring_case;

// "\xC3\xA9" and "\xC3\x89" are the UTF-8 bytes of e-acute, small and capital.

TEST_CASE("title match: ascii_lower changes only A to Z") {
    CHECK(ascii_lower('A') == 'a');
    CHECK(ascii_lower('Z') == 'z');
    CHECK(ascii_lower('a') == 'a');
    CHECK(ascii_lower('@') == '@'); // just before 'A'
    CHECK(ascii_lower('[') == '['); // just after 'Z'
    CHECK(ascii_lower('7') == '7');
    CHECK(ascii_lower('\xC3') == '\xC3');
}

TEST_CASE("title match: equality ignores ASCII case only") {
    CHECK(equals_ignoring_case("", ""));
    CHECK(equals_ignoring_case("Example Mail", "eXAMPLE mAIL"));
    CHECK_FALSE(equals_ignoring_case("Mail", "Mai"));
    CHECK_FALSE(equals_ignoring_case("Mail", "Mall"));
    CHECK_FALSE(equals_ignoring_case("\xC3\xA9", "\xC3\x89"));
}

TEST_CASE("title match: contains finds a part anywhere, ignoring case") {
    CHECK(contains_ignoring_case("Bank of Example", "bank"));
    CHECK(contains_ignoring_case("Bank of Example", "OF"));
    CHECK(contains_ignoring_case("Bank of Example", "ample"));
    CHECK(contains_ignoring_case("Caf\xC3\xA9", "\xC3\xA9"));
    CHECK(contains_ignoring_case("Mail", ""));
    CHECK(contains_ignoring_case("", ""));
    CHECK_FALSE(contains_ignoring_case("Mail", "mails"));
    CHECK_FALSE(contains_ignoring_case("", "a"));
    CHECK_FALSE(contains_ignoring_case("Bank of Example", "bankof"));
    CHECK_FALSE(contains_ignoring_case("Caf\xC3\xA9", "\xC3\x89"));
}

TEST_CASE("title match: order ignores case and puts non-English letters last") {
    CHECK(less_ignoring_case("alpha", "Beta"));
    CHECK(less_ignoring_case("Alpha", "beta"));
    CHECK_FALSE(less_ignoring_case("Beta", "alpha"));
    CHECK_FALSE(less_ignoring_case("MAIL", "mail"));
    CHECK_FALSE(less_ignoring_case("mail", "MAIL"));
    CHECK(less_ignoring_case("Mail", "Mail 2"));
    CHECK(less_ignoring_case("", "a"));
    // Would be the other way round where char is signed (x86) if bytes were compared as plain char.
    CHECK(less_ignoring_case("z", "\xC3\xA9"));
    CHECK_FALSE(less_ignoring_case("\xC3\xA9", "z"));
}
