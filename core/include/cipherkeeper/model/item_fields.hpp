#pragma once

#include "cipherkeeper/crypto/secure_string.hpp"
#include "cipherkeeper/model/item.hpp"

#include <cstdint>
#include <string_view>
#include <vector>

// One table of every item type's fields, shared by every front end. It drives `ck add`, `ck edit` and `ck get` and the
// desktop app's item editor, so they can't disagree about a field's label or about which fields are secret.
namespace ck {

enum class FieldKind : std::uint8_t {
    text,       // one value on one line
    long_text,  // one value that may have several lines (notes)
    words,      // a list written with spaces between entries (URLs)
    comma_list, // a list written with commas between entries (tags)
};

// A view of one field of an Item. Exactly one of `text` and `list` is set, pointing into the Item.
struct Field {
    std::string_view label; // shown to the user
    std::string_view name;  // stable name, used by `ck get --field`
    bool secret = false;    // must be masked until the user asks to see it
    FieldKind kind = FieldKind::text;
    SecureString* text = nullptr;
    std::vector<SecureString>* list = nullptr;

    [[nodiscard]] bool empty() const noexcept { return text != nullptr ? text->empty() : list->empty(); }
};

// The item's fields in display order: Title, the type's own fields, Category, Tags, Notes. Custom fields aren't
// included. The views stay valid while `item` isn't moved or reassigned.
[[nodiscard]] std::vector<Field> fields_of(Item& item);

// The data of a new, blank item of this type.
[[nodiscard]] ItemData empty_data(ItemType type);

// `text` without the ASCII whitespace at either end.
[[nodiscard]] std::string_view trim(std::string_view text) noexcept;

// Splits typed text into list entries: at commas for comma_list, at whitespace for words. Entries are trimmed and empty
// ones dropped. The text never leaves secure memory. `kind` must be one of the two list kinds; anything else throws
// std::invalid_argument.
[[nodiscard]] std::vector<SecureString> split_list(std::string_view text, FieldKind kind);

// Writes a list the way split_list reads it: ", " or " " between entries. An entry that itself contains the separator
// is split when read back, so don't write a list back unless the user changed it. Same `kind` check as split_list.
[[nodiscard]] SecureString join_list(const std::vector<SecureString>& entries, FieldKind kind);

} // namespace ck
