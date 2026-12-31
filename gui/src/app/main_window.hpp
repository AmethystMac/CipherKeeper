#pragma once

#include "services/secret_clipboard.hpp"

#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_id.hpp>
#include <cipherkeeper/storage/vault.hpp>

#include <QMainWindow>

#include <filesystem>
#include <optional>

class QCloseEvent;
class QStackedWidget;

namespace ck::gui {

class ItemEditorPage;
class ItemListPage;
class UnlockPage;

// The app window. It shows the unlock page until a vault is open, then the item list and, for one item at a time, the
// editor. The open Vault (and so its keys) lives only in vault_, so every read and write of an item happens here. Lock
// destroys it, forgets the listed titles and any open item, clears a copied secret from the clipboard, and goes back to
// the unlock page. Closing the window clears a copied secret too.
class MainWindow final : public QMainWindow {
  public:
    explicit MainWindow(std::filesystem::path vault_path, QWidget* parent = nullptr);

  protected:
    // Asks first if an open item has unsaved changes.
    void closeEvent(QCloseEvent* event) override;

  private:
    void show_unlocked(Vault vault);
    void lock();

    void add_item(ItemType type);
    void open_item(const ItemId& id);
    void save_item(const std::optional<ItemId>& id, const Item& item);
    void delete_item(const ItemId& id);
    // Leaves the editor for the item list, which keeps its search.
    void close_editor();
    // Reads the list again after a change. Never throws: the change itself is already stored.
    void refresh_list(const std::optional<ItemId>& selected);

    // The open vault. Throws std::logic_error while locked, when no page that needs it can be reached.
    [[nodiscard]] Vault& vault();

    std::optional<Vault> vault_;
    SecretClipboard clipboard_;

    QStackedWidget* pages_ = nullptr;
    UnlockPage* unlock_page_ = nullptr;
    ItemListPage* item_list_page_ = nullptr;
    ItemEditorPage* item_editor_page_ = nullptr;
};

} // namespace ck::gui
