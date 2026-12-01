#include "test_util.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <catch2/catch_test_macros.hpp>

#include <initializer_list>
#include <string_view>

using ck::SecureString;

namespace {

// UTF-16 input is spelled as code-unit numbers so the source file stays plain ASCII.
SecureString from_units(std::initializer_list<char16_t> units) {
    return SecureString::from_utf16(std::u16string_view(units.begin(), units.size()));
}

bool utf8_is(const SecureString& text, std::string_view hex) {
    return ck::test::same_bytes(text.bytes(), ck::test::from_hex(hex));
}

} // namespace

TEST_CASE("from_utf16 of empty text is an empty SecureString") {
    const SecureString text = SecureString::from_utf16(std::u16string_view{});
    CHECK(text.empty());
}

TEST_CASE("from_utf16 keeps ASCII as is") {
    const SecureString text = SecureString::from_utf16(u"correct horse 123!");
    CHECK(text.view() == "correct horse 123!");
}

TEST_CASE("from_utf16 encodes 2- and 3-byte characters") {
    CHECK(utf8_is(from_units({0x00E9}), "c3a9"));   // e with acute accent
    CHECK(utf8_is(from_units({0x07FF}), "dfbf"));   // last 2-byte code point
    CHECK(utf8_is(from_units({0x0800}), "e0a080")); // first 3-byte code point
    CHECK(utf8_is(from_units({0x20AC}), "e282ac")); // euro sign
    CHECK(utf8_is(from_units({0xFFFF}), "efbfbf")); // last BMP code point
}

TEST_CASE("from_utf16 joins a surrogate pair into one 4-byte character") {
    CHECK(utf8_is(from_units({0xD83D, 0xDE00}), "f09f9880")); // U+1F600, grinning face
    CHECK(utf8_is(from_units({0xD800, 0xDC00}), "f0908080")); // U+10000, first supplementary code point
    CHECK(utf8_is(from_units({0xDBFF, 0xDFFF}), "f48fbfbf")); // U+10FFFF, last code point
}

TEST_CASE("from_utf16 replaces a lone surrogate with U+FFFD") {
    CHECK(utf8_is(from_units({u'a', 0xD83D, u'b'}), "61efbfbd62")); // high without a low
    CHECK(utf8_is(from_units({u'a', 0xDE00, u'b'}), "61efbfbd62")); // low without a high
    CHECK(utf8_is(from_units({u'a', 0xD83D}), "61efbfbd"));         // high at the very end
    // The first high is lone; the second pairs with the low.
    CHECK(utf8_is(from_units({0xD83D, 0xD83D, 0xDE00}), "efbfbdf09f9880"));
}

TEST_CASE("from_utf16 encodes mixed text the same as a UTF-8 literal") {
    // "Pa(sharp s) w(o umlaut)rt (euro)5 (key emoji)!"
    const SecureString text = from_units(
        {u'P', u'a', 0x00DF, u' ', u'w', 0x00F6, u'r', u't', u' ', 0x20AC, u'5', u' ', 0xD83D, 0xDD11, u'!'});
    CHECK(text.view() == "Pa\xc3\x9f w\xc3\xb6rt \xe2\x82\xac"
                         "5 \xf0\x9f\x94\x91!");
}
