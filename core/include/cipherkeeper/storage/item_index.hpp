#pragma once

#include "cipherkeeper/crypto/secure_buffer.hpp"
#include "cipherkeeper/model/item.hpp"
#include "cipherkeeper/model/item_id.hpp"
#include "cipherkeeper/storage/vault.hpp"

#include <cstddef>
#include <string_view>
#include <vector>

namespace ck {

// What an item list needs to show and search a vault: every item's ID, type and title, sorted by title.
//
// Titles are inside the encrypted bodies, so read() has to decrypt each item once. It does so one item at a time and
// keeps only the title, so passwords, notes and other fields are wiped before the next item is opened. All titles
// share one block of secure memory, wiped when the index is destroyed. Searching decrypts nothing.
//
// The index is a snapshot: read it again after changing the vault.
class ItemIndex {
  public:
    struct Entry {
        ItemId id;
        ItemType type;
        std::string_view title; // points into the index, so it must not outlive it
    };

    // An index of nothing.
    ItemIndex() noexcept = default;

    // Items that are corrupt or in a newer format are left out and counted in unreadable(). Any other failure to read
    // the vault throws VaultError.
    [[nodiscard]] static ItemIndex read(const Vault& vault);

    [[nodiscard]] std::size_t size() const noexcept { return rows_.size(); }
    [[nodiscard]] std::size_t unreadable() const noexcept { return unreadable_; }

    // Entries are in title order, ignoring case (less_ignoring_case); equal titles keep the vault's order, oldest
    // first. Throws std::out_of_range if `position` >= size().
    [[nodiscard]] Entry entry(std::size_t position) const;

    // The positions of the entries whose title contains `query`, ignoring case (contains_ignoring_case), in order.
    // An empty query matches everything. Only titles are searched.
    [[nodiscard]] std::vector<std::size_t> search(std::string_view query) const;

  private:
    struct Row {
        ItemId id;
        ItemType type = ItemType::login;
        std::size_t title_offset = 0;
        std::size_t title_size = 0;
    };

    [[nodiscard]] std::string_view title_of(const Row& row) const noexcept;

    SecureBuffer titles_; // every title back to back, not in order; may have unused space at the end
    std::vector<Row> rows_;
    std::size_t unreadable_ = 0;
};

} // namespace ck
