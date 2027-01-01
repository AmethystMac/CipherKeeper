#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_id.hpp>

#include <QWidget>

#include <chrono>
#include <functional>
#include <optional>

class QLabel;
class QPushButton;
class QScrollArea;

namespace ck::gui {

class ItemForm;
class MessageLabel;

// The page that adds, edits and deletes one item. It never sees the vault: the finished item goes to the save handler.
// If a handler throws, the page stays open with everything the user typed and shows an error.
class ItemEditorPage final : public QWidget {
  public:
    struct Handlers {
        // `id` is empty for a new item. Must leave the page only once the item is stored.
        std::function<void(std::optional<ItemId> id, const Item& item)> save;
        std::function<void(ItemId id)> remove;
        // The user cancelled, and agreed to lose any changes.
        std::function<void()> close;
        // Puts a secret on the clipboard. Returns how long it stays there.
        std::function<std::chrono::seconds(const SecureString& secret)> copy;
    };

    explicit ItemEditorPage(Handlers handlers, QWidget* parent = nullptr);

    // Starts a blank item of this type.
    void add(ItemType type);
    // Opens an item from the vault.
    void edit(ItemId id, Item item);
    // Drops the item and everything typed. Called on leaving the page and when the vault is locked.
    void clear();

    [[nodiscard]] bool has_unsaved_changes() const;
    // Asks before unsaved changes are lost. True if there are none or the user agreed.
    [[nodiscard]] bool confirm_discard();

  private:
    void show_form(Item item, const QString& heading);
    void scroll_to_focus();
    void save();
    void remove();
    // Copies what `read` returns and says so, or shows an error and returns false. Never throws.
    bool copy(const std::function<SecureString()>& read);

    Handlers handlers_;
    std::optional<ItemId> id_; // empty while adding

    QLabel* heading_ = nullptr;
    QScrollArea* scroll_ = nullptr;
    ItemForm* form_ = nullptr; // owned by scroll_; null while no item is open
    MessageLabel* status_ = nullptr;
    QPushButton* delete_button_ = nullptr;
};

} // namespace ck::gui
