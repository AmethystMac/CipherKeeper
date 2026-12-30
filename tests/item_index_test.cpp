#include "storage/sqlite.hpp"
#include "test_util.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_codec.hpp>
#include <cipherkeeper/model/item_id.hpp>
#include <cipherkeeper/storage/item_index.hpp>
#include <cipherkeeper/storage/vault.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_predicate.hpp>

#include <array>
#include <cstddef>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using ck::CardData;
using ck::IdentityData;
using ck::Item;
using ck::ItemId;
using ck::ItemIndex;
using ck::ItemType;
using ck::LoginData;
using ck::SecureNoteData;
using ck::SecureString;
using ck::Vault;
using ck::VaultError;
using ck::test::TempDir;

namespace {

// A vault in a temporary directory, with the cheapest KDF settings it accepts. Throwaway contents only.
class TestVault {
  public:
    ItemId add(const Item& item) { return vault_.add_item(ck::encode_item(item).bytes()); }
    ItemId add_note(std::string_view title) {
        Item item;
        item.title = SecureString(title);
        item.data = SecureNoteData{};
        return add(item);
    }

    [[nodiscard]] Vault& vault() noexcept { return vault_; }
    [[nodiscard]] ItemIndex index() const { return ItemIndex::read(vault_); }

    // Changes the file behind the open vault's back, to simulate damage.
    void damage(const char* sql) const { ck::sqlite::Database::open(path_, SQLITE_OPEN_READWRITE).exec(sql); }
    void damage_item(const ItemId& id) const {
        ck::sqlite::Database db = ck::sqlite::Database::open(path_, SQLITE_OPEN_READWRITE);
        ck::sqlite::Statement update = db.prepare("UPDATE items SET body = zeroblob(length(body)) WHERE id = ?1");
        update.bind(1, id.bytes());
        update.run();
    }

  private:
    TempDir dir_; // before vault_, so the vault closes its file before the directory is removed
    std::filesystem::path path_ = dir_.path() / "test.ckvault";
    Vault vault_ = Vault::create(path_, ck::test::secret("throwaway-test-password"), ck::min_vault_kdf);
};

std::vector<std::string> titles(const ItemIndex& index) {
    std::vector<std::string> out;
    out.reserve(index.size());
    for (std::size_t i = 0; i < index.size(); ++i) {
        out.emplace_back(index.entry(i).title);
    }
    return out;
}

std::vector<std::string> found(const ItemIndex& index, std::string_view query) {
    std::vector<std::string> out;
    for (const std::size_t position : index.search(query)) {
        out.emplace_back(index.entry(position).title);
    }
    return out;
}

using Titles = std::vector<std::string>;

} // namespace

TEST_CASE("item index: an empty vault has no entries") {
    const TestVault vault;
    const ItemIndex index = vault.index();
    CHECK(index.size() == 0);
    CHECK(index.unreadable() == 0);
    CHECK(index.search("").empty());
    CHECK(index.search("a").empty());
    CHECK_THROWS_AS(index.entry(0), std::out_of_range);
}

TEST_CASE("item index: a default index is empty") {
    const ItemIndex index;
    CHECK(index.size() == 0);
    CHECK(index.unreadable() == 0);
    CHECK(index.search("").empty());
}

TEST_CASE("item index: every item type has its ID, type and title") {
    TestVault vault;
    Item item;
    item.title = SecureString("A login");
    item.data = LoginData{};
    const ItemId login = vault.add(item);
    item.title = SecureString("B note");
    item.data = SecureNoteData{};
    const ItemId note = vault.add(item);
    item.title = SecureString("C card");
    item.data = CardData{};
    const ItemId card = vault.add(item);
    item.title = SecureString("D identity");
    item.data = IdentityData{};
    const ItemId identity = vault.add(item);

    const ItemIndex index = vault.index();
    REQUIRE(index.size() == 4);
    CHECK(titles(index) == Titles{"A login", "B note", "C card", "D identity"});
    CHECK(index.entry(0).id == login);
    CHECK(index.entry(0).type == ItemType::login);
    CHECK(index.entry(1).id == note);
    CHECK(index.entry(1).type == ItemType::secure_note);
    CHECK(index.entry(2).id == card);
    CHECK(index.entry(2).type == ItemType::card);
    CHECK(index.entry(3).id == identity);
    CHECK(index.entry(3).type == ItemType::identity);
    CHECK_THROWS_AS(index.entry(4), std::out_of_range);
}

TEST_CASE("item index: entries are sorted by title ignoring case") {
    TestVault vault;
    for (const std::string_view title : {"gamma", "Alpha", "delta", "Beta", ""}) {
        (void)vault.add_note(title);
    }
    CHECK(titles(vault.index()) == Titles{"", "Alpha", "Beta", "delta", "gamma"});
}

TEST_CASE("item index: equal titles keep the vault's order") {
    TestVault vault;
    for (int i = 0; i < 8; ++i) {
        (void)vault.add_note(i % 2 == 0 ? "Mail" : "mail");
    }
    const std::vector<ck::ItemRecord> records = vault.vault().list_items();
    const ItemIndex index = vault.index();
    REQUIRE(index.size() == records.size());
    for (std::size_t i = 0; i < records.size(); ++i) {
        CHECK(index.entry(i).id == records[i].id);
    }
}

TEST_CASE("item index: search matches part of a title, ignoring case, in title order") {
    TestVault vault;
    for (const std::string_view title : {"Mail", "Bank PINs", "Bank of Example", "Piggy bank"}) {
        (void)vault.add_note(title);
    }
    const ItemIndex index = vault.index();
    CHECK(found(index, "BANK") == Titles{"Bank of Example", "Bank PINs", "Piggy bank"});
    CHECK(found(index, "of ex") == Titles{"Bank of Example"});
    CHECK(found(index, "ail") == Titles{"Mail"});
    CHECK(found(index, "") == titles(index));
    CHECK(found(index, "nothing like this").empty());
    // Titles are stored next to each other, so a match must never run from one into the next.
    CHECK(found(index, "MailBank").empty());
}

TEST_CASE("item index: search looks only at titles") {
    TestVault vault;
    Item item;
    item.title = SecureString("Mail");
    item.notes = SecureString("needle in notes");
    item.category = SecureString("needle category");
    item.tags.emplace_back("needle-tag");
    item.custom_fields.push_back({.name = SecureString("needle"), .value = SecureString("needle"), .hidden = true});
    LoginData login;
    login.username = SecureString("needle-user");
    login.password = SecureString("needle-password");
    login.urls.emplace_back("https://needle.example.com");
    item.data = std::move(login);
    (void)vault.add(item);

    const ItemIndex index = vault.index();
    CHECK(index.search("needle").empty());
    CHECK(index.search("mail").size() == 1);
}

TEST_CASE("item index: titles come back exactly as saved") {
    TestVault vault;
    // UTF-8 bytes for "Café", a CJK word and an emoji, then a title with an embedded NUL and a long one.
    const std::array<std::string, 5> saved = {"Caf\xC3\xA9", "\xE9\x8A\x80\xE8\xA1\x8C", "\xF0\x9F\x94\x91 keys",
                                              std::string("a\0b", 3), std::string(100'000, 'x')};
    for (const std::string& title : saved) {
        (void)vault.add_note(title);
    }
    const ItemIndex index = vault.index();
    CHECK(titles(index) == Titles{saved[3], saved[0], saved[4], saved[1], saved[2]});
    CHECK(found(index, "\xE8\xA1\x8C") == Titles{saved[1]});
}

TEST_CASE("item index: many items keep the right titles") {
    TestVault vault;
    Titles expected;
    for (int i = 100; i < 400; ++i) {
        expected.push_back("Item " + std::to_string(i));
        (void)vault.add_note(expected.back());
    }
    const ItemIndex index = vault.index();
    CHECK(titles(index) == expected);
    CHECK(found(index, "item 25").size() == 10);
}

TEST_CASE("item index: unreadable items are skipped and counted") {
    TestVault vault;
    (void)vault.add_note("Alpha");
    const ItemId beta = vault.add_note("Beta");
    (void)vault.add_note("Gamma");

    SECTION("a damaged item") {
        vault.damage_item(beta);
        const ItemIndex index = vault.index();
        CHECK(titles(index) == Titles{"Alpha", "Gamma"});
        CHECK(index.unreadable() == 1);
        CHECK(index.search("beta").empty());
    }
    SECTION("an item in a newer format, and a body that isn't an item") {
        using namespace std::string_view_literals;
        // Magic, format version 2, type login, no fields.
        (void)vault.vault().add_item(ck::test::bytes_of("CKIT\x02\x01\0\0\0\0"sv));
        (void)vault.vault().add_item(ck::test::bytes_of("not an item"));
        const ItemIndex index = vault.index();
        CHECK(titles(index) == Titles{"Alpha", "Beta", "Gamma"});
        CHECK(index.unreadable() == 2);
    }
}

TEST_CASE("item index: other vault failures are thrown, not hidden") {
    TestVault vault;
    (void)vault.add_note("Alpha");
    // Listing still works after this, but reading any item's body fails.
    vault.damage("ALTER TABLE items RENAME COLUMN body TO gone;");
    CHECK_THROWS_MATCHES(
        vault.index(), VaultError,
        Catch::Matchers::Predicate<VaultError>(
            [](const VaultError& e) { return e.kind() == VaultError::Kind::storage; }, "VaultError of kind storage"));
}

TEST_CASE("item index: moving keeps the entries") {
    TestVault vault;
    (void)vault.add_note("Alpha");
    ItemIndex first = vault.index();
    ItemIndex second = std::move(first);
    CHECK(titles(second) == Titles{"Alpha"});
    second = ItemIndex();
    CHECK(second.size() == 0);
}
