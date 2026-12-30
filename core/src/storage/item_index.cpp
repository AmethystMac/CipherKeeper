#include "cipherkeeper/storage/item_index.hpp"

#include "cipherkeeper/model/item_codec.hpp"
#include "cipherkeeper/model/title_match.hpp"

#include <algorithm>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>

namespace ck {

namespace {

constexpr std::size_t initial_title_space = 4096;

// Makes room for `extra` more bytes after the first `used` ones. Doubling keeps the copying cheap for large vaults.
// The old block is wiped when it's freed.
void reserve(SecureBuffer& buffer, std::size_t used, std::size_t extra) {
    if (extra <= buffer.size() - used) {
        return;
    }
    SecureBuffer larger(std::max({initial_title_space, buffer.size() * 2, used + extra}));
    std::ranges::copy(buffer.bytes().first(used), larger.bytes().begin());
    buffer = std::move(larger);
}

} // namespace

ItemIndex ItemIndex::read(const Vault& vault) {
    ItemIndex index;
    std::size_t used = 0;
    for (const ItemRecord& record : vault.list_items()) {
        try {
            const std::optional<SecureBuffer> body = vault.read_item(record.id);
            if (!body) {
                continue; // deleted by another program since list_items()
            }
            // The whole item is wiped at the end of this iteration; only the title is copied out.
            const Item item = decode_item(body->bytes());
            const std::span<const std::byte> title = item.title.bytes();
            reserve(index.titles_, used, title.size());
            std::ranges::copy(title, index.titles_.bytes().subspan(used).begin());
            index.rows_.push_back(
                {.id = record.id, .type = item.type(), .title_offset = used, .title_size = title.size()});
            used += title.size();
        } catch (const VaultError& e) {
            if (e.kind() != VaultError::Kind::corrupt) {
                throw;
            }
            ++index.unreadable_;
        } catch (const ItemFormatError&) {
            ++index.unreadable_;
        }
    }
    std::ranges::stable_sort(index.rows_, [&index](const Row& a, const Row& b) {
        return less_ignoring_case(index.title_of(a), index.title_of(b));
    });
    return index;
}

ItemIndex::Entry ItemIndex::entry(std::size_t position) const {
    const Row& row = rows_.at(position);
    return {.id = row.id, .type = row.type, .title = title_of(row)};
}

std::vector<std::size_t> ItemIndex::search(std::string_view query) const {
    std::vector<std::size_t> matches;
    for (std::size_t position = 0; position < rows_.size(); ++position) {
        if (contains_ignoring_case(title_of(rows_.at(position)), query)) {
            matches.push_back(position);
        }
    }
    return matches;
}

std::string_view ItemIndex::title_of(const Row& row) const noexcept {
    const std::span<const std::byte> title = titles_.bytes().subspan(row.title_offset, row.title_size);
    return {reinterpret_cast<const char*>(title.data()), title.size()};
}

} // namespace ck
