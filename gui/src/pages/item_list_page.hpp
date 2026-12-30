#pragma once

#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_id.hpp>
#include <cipherkeeper/storage/item_index.hpp>

#include <QWidget>

#include <functional>
#include <optional>

class QLabel;
class QLineEdit;
class QModelIndex;
class QStackedWidget;
class QTreeView;

namespace ck::gui {

class ItemListModel;
class MessageLabel;

// The page shown while a vault is unlocked: a search box, the items by title and type, and Add and Lock buttons. The
// list narrows as the user types. Double-clicking a row or pressing Enter on it opens the item.
class ItemListPage final : public QWidget {
  public:
    // Called for what the user does here. If `add` or `open` throws, the page shows an error.
    struct Handlers {
        std::function<void()> lock;
        std::function<void(ItemType type)> add;
        std::function<void(ItemId id)> open;
    };

    explicit ItemListPage(Handlers handlers, QWidget* parent = nullptr);

    // Shows `items` with an empty search box.
    void set_items(ItemIndex items);
    // Shows `items` with the current search kept, and selects `selected` if it's in the list.
    void refresh(ItemIndex items, const std::optional<ItemId>& selected);
    // Shows an error under the list until the next search or refresh.
    void show_error(const QString& message);
    // Forgets every title and the search text. Called when the vault is locked.
    void clear();

  private:
    void apply_search();
    void add_item(ItemType type);
    void open_item(const QModelIndex& index);
    void update_status();

    Handlers handlers_;

    QLineEdit* search_ = nullptr;
    QStackedWidget* list_area_ = nullptr; // the list, or a message when there is nothing to list
    QTreeView* list_ = nullptr;
    QLabel* empty_message_ = nullptr;
    QLabel* count_ = nullptr;
    MessageLabel* warning_ = nullptr;
    ItemListModel* model_ = nullptr;
};

} // namespace ck::gui
