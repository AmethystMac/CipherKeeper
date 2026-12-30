#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_codec.hpp>
#include <cipherkeeper/model/item_fields.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <algorithm>
#include <array>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

using ck::CardData;
using ck::Field;
using ck::FieldKind;
using ck::IdentityData;
using ck::Item;
using ck::ItemType;
using ck::LoginData;
using ck::SecureString;

namespace {

constexpr std::array all_types{ItemType::login, ItemType::note, ItemType::card, ItemType::identity};

using Names = std::vector<std::string>;

Item blank(ItemType type) {
    Item item;
    item.data = ck::empty_data(type);
    return item;
}

Names names(ItemType type) {
    Item item = blank(type);
    Names out;
    for (const Field& field : ck::fields_of(item)) {
        out.emplace_back(field.name);
    }
    return out;
}

Names secret_names(ItemType type) {
    Item item = blank(type);
    Names out;
    for (const Field& field : ck::fields_of(item)) {
        if (field.secret) {
            out.emplace_back(field.name);
        }
    }
    return out;
}

// Fills every field through the table with its own name, so a field wired to the wrong member shows up.
Item filled(ItemType type) {
    Item item = blank(type);
    for (const Field& field : ck::fields_of(item)) {
        if (field.text != nullptr) {
            *field.text = SecureString(field.name);
        } else {
            field.list->emplace_back(field.name);
        }
    }
    return item;
}

Names split(std::string_view text, FieldKind kind) {
    Names out;
    for (const SecureString& entry : ck::split_list(text, kind)) {
        out.emplace_back(entry.view());
    }
    return out;
}

std::string join(const Names& entries, FieldKind kind) {
    std::vector<SecureString> list;
    list.reserve(entries.size());
    for (const std::string& entry : entries) {
        list.emplace_back(entry);
    }
    return std::string(ck::join_list(list, kind).view());
}

} // namespace

// -------------------------------------------------------------------------------------------------------------------
// The field table

TEST_CASE("item fields: every type lists its fields in display order") {
    CHECK(names(ItemType::login) ==
          Names{"title", "username", "password", "urls", "totp_secret", "category", "tags", "notes"});
    CHECK(names(ItemType::note) == Names{"title", "category", "tags", "notes"});
    CHECK(names(ItemType::card) ==
          Names{"title", "cardholder_name", "brand", "number", "expiry", "security_code", "category", "tags", "notes"});
    CHECK(names(ItemType::identity) == Names{"title", "first_name", "middle_name", "last_name", "company", "email",
                                             "phone", "address_line1", "address_line2", "city", "region", "postal_code",
                                             "country", "category", "tags", "notes"});
}

TEST_CASE("item fields: only passwords, TOTP secrets, card numbers and security codes are secret") {
    CHECK(secret_names(ItemType::login) == Names{"password", "totp_secret"});
    CHECK(secret_names(ItemType::note).empty());
    CHECK(secret_names(ItemType::card) == Names{"number", "security_code"});
    CHECK(secret_names(ItemType::identity).empty());
}

TEST_CASE("item fields: each field has a label, a unique name and storage that fits its kind") {
    const ItemType type = GENERATE(from_range(all_types));
    CAPTURE(ck::to_string(type));
    Item item = blank(type);
    std::set<std::string_view> seen_names;
    std::set<std::string_view> seen_labels;
    for (const Field& field : ck::fields_of(item)) {
        CAPTURE(field.name);
        CHECK_FALSE(field.label.empty());
        CHECK(seen_names.insert(field.name).second);
        CHECK(seen_labels.insert(field.label).second);
        CHECK(field.empty());
        const bool is_list = field.kind == FieldKind::words || field.kind == FieldKind::comma_list;
        CHECK((field.list != nullptr) == is_list);
        CHECK((field.text != nullptr) == !is_list);
    }
}

TEST_CASE("item fields: notes are long text, URLs are words and tags are comma separated") {
    Item item = blank(ItemType::login);
    for (const Field& field : ck::fields_of(item)) {
        CAPTURE(field.name);
        if (field.name == "notes") {
            CHECK(field.kind == FieldKind::long_text);
        } else if (field.name == "urls") {
            CHECK(field.kind == FieldKind::words);
        } else if (field.name == "tags") {
            CHECK(field.kind == FieldKind::comma_list);
        } else {
            CHECK(field.kind == FieldKind::text);
        }
    }
}

TEST_CASE("item fields: writing through the table reaches the matching member") {
    const Item login = filled(ItemType::login);
    CHECK(login.title.view() == "title");
    CHECK(login.category.view() == "category");
    CHECK(login.notes.view() == "notes");
    REQUIRE(login.tags.size() == 1);
    CHECK(login.tags.front().view() == "tags");
    const auto& login_data = std::get<LoginData>(login.data);
    CHECK(login_data.username.view() == "username");
    CHECK(login_data.password.view() == "password");
    CHECK(login_data.totp_secret.view() == "totp_secret");
    REQUIRE(login_data.urls.size() == 1);
    CHECK(login_data.urls.front().view() == "urls");

    const Item card = filled(ItemType::card);
    const auto& card_data = std::get<CardData>(card.data);
    CHECK(card_data.cardholder_name.view() == "cardholder_name");
    CHECK(card_data.brand.view() == "brand");
    CHECK(card_data.number.view() == "number");
    CHECK(card_data.expiry.view() == "expiry");
    CHECK(card_data.security_code.view() == "security_code");

    const Item identity = filled(ItemType::identity);
    const auto& identity_data = std::get<IdentityData>(identity.data);
    CHECK(identity_data.first_name.view() == "first_name");
    CHECK(identity_data.middle_name.view() == "middle_name");
    CHECK(identity_data.last_name.view() == "last_name");
    CHECK(identity_data.company.view() == "company");
    CHECK(identity_data.email.view() == "email");
    CHECK(identity_data.phone.view() == "phone");
    CHECK(identity_data.address_line1.view() == "address_line1");
    CHECK(identity_data.address_line2.view() == "address_line2");
    CHECK(identity_data.city.view() == "city");
    CHECK(identity_data.region.view() == "region");
    CHECK(identity_data.postal_code.view() == "postal_code");
    CHECK(identity_data.country.view() == "country");
}

TEST_CASE("item fields: an item filled through the table survives encoding") {
    const ItemType type = GENERATE(from_range(all_types));
    CAPTURE(ck::to_string(type));
    const Item item = filled(type);
    Item decoded = ck::decode_item(ck::encode_item(item).bytes());
    CHECK(decoded.type() == type);
    CHECK((decoded == item));
    CHECK(std::ranges::none_of(ck::fields_of(decoded), &Field::empty));
}

TEST_CASE("item fields: empty_data makes a blank item of the asked type") {
    const ItemType type = GENERATE(from_range(all_types));
    CAPTURE(ck::to_string(type));
    Item item = blank(type);
    CHECK(item.type() == type);
    CHECK(std::ranges::all_of(ck::fields_of(item), &Field::empty));
}

// -------------------------------------------------------------------------------------------------------------------
// Lists as text

TEST_CASE("item fields: trim removes whitespace at both ends only") {
    CHECK(ck::trim("").empty());
    CHECK(ck::trim(" \t\r\n\v\f ").empty());
    CHECK(ck::trim("  My  Bank\n") == "My  Bank");
    CHECK(ck::trim("bank") == "bank");
}

TEST_CASE("item fields: comma lists split at commas and keep spaces inside entries") {
    CHECK(split("", FieldKind::comma_list).empty());
    CHECK(split(" , ,, ", FieldKind::comma_list).empty());
    CHECK(split("work", FieldKind::comma_list) == Names{"work"});
    CHECK(split("work,home", FieldKind::comma_list) == Names{"work", "home"});
    CHECK(split("  my work ,, home ,", FieldKind::comma_list) == Names{"my work", "home"});
}

TEST_CASE("item fields: word lists split at any whitespace") {
    CHECK(split("", FieldKind::words).empty());
    CHECK(split(" \n ", FieldKind::words).empty());
    CHECK(split("https://a.example  https://b.example\nhttps://c.example\t", FieldKind::words) ==
          Names{"https://a.example", "https://b.example", "https://c.example"});
    CHECK(split("https://a.example/?q=1,2", FieldKind::words) == Names{"https://a.example/?q=1,2"});
}

TEST_CASE("item fields: lists of non-English text split and join unchanged") {
    // "Büro" and a two-character Japanese word, as UTF-8 bytes.
    const Names entries{"B\xC3\xBCro", "\xE4\xBB\x95\xE4\xBA\x8B"};
    CHECK(split(join(entries, FieldKind::comma_list), FieldKind::comma_list) == entries);
    CHECK(split(join(entries, FieldKind::words), FieldKind::words) == entries);
}

TEST_CASE("item fields: lists join with their separator") {
    CHECK(join({}, FieldKind::comma_list).empty());
    CHECK(join({}, FieldKind::words).empty());
    CHECK(join({"work"}, FieldKind::comma_list) == "work");
    CHECK(join({"work", "home", "2fa"}, FieldKind::comma_list) == "work, home, 2fa");
    CHECK(join({"https://a.example", "https://b.example"}, FieldKind::words) == "https://a.example https://b.example");
}

TEST_CASE("item fields: only list kinds can be split or joined") {
    const FieldKind kind = GENERATE(FieldKind::text, FieldKind::long_text);
    CHECK_THROWS_AS(ck::split_list("a b", kind), std::invalid_argument);
    CHECK_THROWS_AS(ck::join_list({}, kind), std::invalid_argument);
}
