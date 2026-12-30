#pragma once

#include <cipherkeeper/storage/item_index.hpp>

#include <QWidget>

#include <functional>

class QLabel;
class QLineEdit;
class QStackedWidget;
class QTreeView;

namespace ck::gui {

class ItemListModel;
class MessageLabel;

// The page shown while a vault is unlocked: a search box, the items by title and type, and a Lock button. The list
// narrows as the user types.
class ItemListPage final : public QWidget {
  public:
    using LockHandler = std::function<void()>;

    // `on_lock` is called when the user presses Lock.
    explicit ItemListPage(LockHandler on_lock, QWidget* parent = nullptr);

    // Shows `items` with an empty search box.
    void set_items(ItemIndex items);
    // Forgets every title and the search text. Called when the vault is locked.
    void clear();

  private:
    void apply_search();
    void update_status();

    LockHandler on_lock_;

    QLineEdit* search_ = nullptr;
    QStackedWidget* list_area_ = nullptr; // the list, or a message when there is nothing to list
    QTreeView* list_ = nullptr;
    QLabel* empty_message_ = nullptr;
    QLabel* count_ = nullptr;
    MessageLabel* warning_ = nullptr;
    ItemListModel* model_ = nullptr;
};

} // namespace ck::gui
