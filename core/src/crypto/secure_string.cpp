#include "cipherkeeper/crypto/secure_string.hpp"

#include "cipherkeeper/crypto/crypto.hpp"

#include <cstddef>
#include <span>
#include <string_view>
#include <utility>

namespace ck {

namespace {

constexpr char32_t replacement_character = 0xFFFD;

bool is_high_surrogate(char16_t unit) noexcept {
    return unit >= 0xD800 && unit <= 0xDBFF;
}

bool is_low_surrogate(char16_t unit) noexcept {
    return unit >= 0xDC00 && unit <= 0xDFFF;
}

// Decodes the code point starting at text[i] and moves i past it. Lone surrogates decode to U+FFFD.
char32_t next_code_point(std::u16string_view text, std::size_t& i) noexcept {
    const char16_t unit = text[i++];
    if (is_high_surrogate(unit)) {
        if (i < text.size() && is_low_surrogate(text[i])) {
            const char16_t low = text[i++];
            return 0x10000 + ((static_cast<char32_t>(unit) - 0xD800) << 10U) + (static_cast<char32_t>(low) - 0xDC00);
        }
        return replacement_character;
    }
    if (is_low_surrogate(unit)) {
        return replacement_character;
    }
    return unit;
}

std::size_t utf8_length(char32_t code_point) noexcept {
    if (code_point < 0x80) {
        return 1;
    }
    if (code_point < 0x800) {
        return 2;
    }
    if (code_point < 0x10000) {
        return 3;
    }
    return 4;
}

// Writes the code point's UTF-8 bytes at the start of `out` (which has room for them) and returns how many.
std::size_t write_utf8(char32_t code_point, std::span<std::byte> out) noexcept {
    const auto byte = [](char32_t value) { return static_cast<std::byte>(value); };
    const std::size_t length = utf8_length(code_point);
    switch (length) {
    case 1:
        out[0] = byte(code_point);
        break;
    case 2:
        out[0] = byte(0xC0U | (code_point >> 6U));
        out[1] = byte(0x80U | (code_point & 0x3FU));
        break;
    case 3:
        out[0] = byte(0xE0U | (code_point >> 12U));
        out[1] = byte(0x80U | ((code_point >> 6U) & 0x3FU));
        out[2] = byte(0x80U | (code_point & 0x3FU));
        break;
    default:
        out[0] = byte(0xF0U | (code_point >> 18U));
        out[1] = byte(0x80U | ((code_point >> 12U) & 0x3FU));
        out[2] = byte(0x80U | ((code_point >> 6U) & 0x3FU));
        out[3] = byte(0x80U | (code_point & 0x3FU));
        break;
    }
    return length;
}

} // namespace

SecureString SecureString::from_utf16(std::u16string_view text) {
    // Two passes, so the UTF-8 is written once, straight into secure memory, with nothing left behind elsewhere.
    std::size_t size = 0;
    for (std::size_t i = 0; i < text.size();) {
        size += utf8_length(next_code_point(text, i));
    }
    SecureBuffer utf8(size);
    std::size_t written = 0;
    for (std::size_t i = 0; i < text.size();) {
        written += write_utf8(next_code_point(text, i), utf8.bytes().subspan(written));
    }
    return SecureString(std::move(utf8));
}

bool operator==(const SecureString& a, const SecureString& b) noexcept {
    return crypto::constant_time_equal(a.bytes(), b.bytes());
}

} // namespace ck
