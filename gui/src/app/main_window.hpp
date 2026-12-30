#pragma once

#include <cipherkeeper/storage/vault.hpp>

#include <QMainWindow>

#include <filesystem>
#include <optional>

class QStackedWidget;

namespace ck::gui {

class ItemListPage;
class UnlockPage;

// The app window. It shows the unlock page until a vault is open, then the item list. The open Vault (and so its
// keys) lives only in vault_; Lock destroys it, forgets the listed titles and goes back to the unlock page.
class MainWindow final : public QMainWindow {
  public:
    explicit MainWindow(std::filesystem::path vault_path, QWidget* parent = nullptr);

  private:
    void show_unlocked(Vault vault);
    void lock();

    std::optional<Vault> vault_;

    QStackedWidget* pages_ = nullptr;
    UnlockPage* unlock_page_ = nullptr;
    ItemListPage* item_list_page_ = nullptr;
};

} // namespace ck::gui
