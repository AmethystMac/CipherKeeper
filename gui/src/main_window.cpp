#include "main_window.hpp"

#include "item_list_screen.hpp"
#include "qt_util.hpp"
#include "unlock_screen.hpp"

#include <cipherkeeper/storage/item_index.hpp>

#include <QStackedWidget>

#include <utility>

namespace ck::gui {

MainWindow::MainWindow(std::filesystem::path vault_path, QWidget* parent)
    : QMainWindow(parent), pages_(make_child<QStackedWidget>(this)),
      unlock_screen_(make_child<UnlockScreen>(pages_, std::move(vault_path),
                                              [this](Vault vault) { show_unlocked(std::move(vault)); })),
      item_list_(make_child<ItemListScreen>(pages_, [this] { lock(); })) {
    setWindowTitle(QStringLiteral("CipherKeeper"));
    resize(560, 480);
    setCentralWidget(pages_);
    pages_->addWidget(unlock_screen_);
    pages_->addWidget(item_list_);
    pages_->setCurrentWidget(unlock_screen_);
}

// Called from inside UnlockScreen's error handling, so a throw here (ItemIndex::read) shows as an error message there.
// The items are read before the vault is stored, so a failure leaves the window locked.
void MainWindow::show_unlocked(Vault vault) {
    item_list_->set_items(ItemIndex::read(vault));
    vault_ = std::move(vault);
    pages_->setCurrentWidget(item_list_);
}

void MainWindow::lock() {
    vault_.reset(); // destroys the Vault, which wipes the Local Vault Key
    item_list_->clear();
    unlock_screen_->reset();
    pages_->setCurrentWidget(unlock_screen_);
}

} // namespace ck::gui
