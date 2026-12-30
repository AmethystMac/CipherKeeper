#include "cipherkeeper/model/item_fields.hpp"

#include "cipherkeeper/crypto/secure_buffer.hpp"

#include <algorithm>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <variant>

namespace ck {

namespace {

Field text(std::string_view label, std::string_view name, SecureString& value, bool secret = false) {
    return {.label = label, .name = name, .secret = secret, .kind = FieldKind::text, .text = &value};
}

Field list(std::string_view label, std::string_view name, FieldKind kind, std::vector<SecureString>& values) {
    return {.label = label, .name = name, .kind = kind, .list = &values};
}

void add_type_fields(std::vector<Field>& fields, LoginData& d) {
    fields.push_back(text("Username", "username", d.username));
    fields.push_back(text("Password", "password", d.password, true));
    fields.push_back(list("URLs", "urls", FieldKind::words, d.urls));
    fields.push_back(text("TOTP secret", "totp_secret", d.totp_secret, true));
}

void add_type_fields(std::vector<Field>& /*fields*/, NoteData& /*d*/) {}

void add_type_fields(std::vector<Field>& fields, CardData& d) {
    fields.push_back(text("Cardholder name", "cardholder_name", d.cardholder_name));
    fields.push_back(text("Brand", "brand", d.brand));
    fields.push_back(text("Number", "number", d.number, true));
    fields.push_back(text("Expiry", "expiry", d.expiry));
    fields.push_back(text("Security code", "security_code", d.security_code, true));
}

void add_type_fields(std::vector<Field>& fields, IdentityData& d) {
    fields.push_back(text("First name", "first_name", d.first_name));
    fields.push_back(text("Middle name", "middle_name", d.middle_name));
    fields.push_back(text("Last name", "last_name", d.last_name));
    fields.push_back(text("Company", "company", d.company));
    fields.push_back(text("Email", "email", d.email));
    fields.push_back(text("Phone", "phone", d.phone));
    fields.push_back(text("Address line 1", "address_line1", d.address_line1));
    fields.push_back(text("Address line 2", "address_line2", d.address_line2));
    fields.push_back(text("City", "city", d.city));
    fields.push_back(text("Region", "region", d.region));
    fields.push_back(text("Postal code", "postal_code", d.postal_code));
    fields.push_back(text("Country", "country", d.country));
}

bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

void require_list(FieldKind kind) {
    if (kind != FieldKind::words && kind != FieldKind::comma_list) {
        throw std::invalid_argument("not a list field");
    }
}

} // namespace

std::vector<Field> fields_of(Item& item) {
    std::vector<Field> fields;
    fields.push_back(text("Title", "title", item.title));
    std::visit([&](auto& data) { add_type_fields(fields, data); }, item.data);
    fields.push_back(text("Category", "category", item.category));
    fields.push_back(list("Tags", "tags", FieldKind::comma_list, item.tags));
    fields.push_back({.label = "Notes", .name = "notes", .kind = FieldKind::long_text, .text = &item.notes});
    return fields;
}

ItemData empty_data(ItemType type) {
    switch (type) {
    case ItemType::login:
        return LoginData{};
    case ItemType::note:
        return NoteData{};
    case ItemType::card:
        return CardData{};
    case ItemType::identity:
        return IdentityData{};
    }
    return NoteData{};
}

std::string_view trim(std::string_view text) noexcept {
    while (!text.empty() && is_space(text.front())) {
        text.remove_prefix(1);
    }
    while (!text.empty() && is_space(text.back())) {
        text.remove_suffix(1);
    }
    return text;
}

std::vector<SecureString> split_list(std::string_view text, FieldKind kind) {
    require_list(kind);
    std::vector<SecureString> entries;
    const auto is_separator = [kind](char c) { return kind == FieldKind::comma_list ? c == ',' : is_space(c); };
    while (!text.empty()) {
        const std::string_view::iterator end = std::ranges::find_if(text, is_separator);
        const auto length = static_cast<std::size_t>(end - text.begin());
        const std::string_view entry = trim(text.substr(0, length));
        if (!entry.empty()) {
            entries.emplace_back(entry);
        }
        text.remove_prefix(std::min(length + 1, text.size()));
    }
    return entries;
}

SecureString join_list(const std::vector<SecureString>& entries, FieldKind kind) {
    require_list(kind);
    if (entries.empty()) {
        return {};
    }
    const std::string_view separator = kind == FieldKind::comma_list ? ", " : " ";
    std::size_t size = separator.size() * (entries.size() - 1);
    for (const SecureString& entry : entries) {
        size += entry.size();
    }

    SecureBuffer joined(size);
    std::span<std::byte> rest = joined.bytes();
    const auto append = [&rest](std::span<const std::byte> bytes) {
        std::ranges::copy(bytes, rest.begin());
        rest = rest.subspan(bytes.size());
    };
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) {
            append(std::as_bytes(std::span(separator)));
        }
        append(entries[i].bytes());
    }
    return SecureString({reinterpret_cast<const char*>(joined.data()), joined.size()});
}

} // namespace ck
