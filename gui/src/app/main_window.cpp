#include "app/main_window.hpp"

#include "pages/item_list_page.hpp"
#include "pages/unlock_page.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/storage/item_index.hpp>

#include <QStackedWidget>

#include <utility>

namespace ck::gui {

MainWindow::MainWindow(std::filesystem::path vault_path, QWidget* parent)
    : QMainWindow(parent), pages_(make_child<QStackedWidget>(this)),
      unlock_page_(make_child<UnlockPage>(pages_, std::move(vault_path),
                                          [this](Vault vault) { show_unlocked(std::move(vault)); })),
      item_list_page_(make_child<ItemListPage>(pages_, [this] { lock(); })) {
    setWindowTitle(QStringLiteral("CipherKeeper"));
    resize(560, 480);
    setCentralWidget(pages_);
    pages_->addWidget(unlock_page_);
    pages_->addWidget(item_list_page_);
    pages_->setCurrentWidget(unlock_page_);
}

// Called from inside UnlockPage's error handling, so a throw here (ItemIndex::read) shows as an error message there.
// The items are read before the vault is stored, so a failure leaves the window locked.
void MainWindow::show_unlocked(Vault vault) {
    item_list_page_->set_items(ItemIndex::read(vault));
    vault_ = std::move(vault);
    pages_->setCurrentWidget(item_list_page_);
}

void MainWindow::lock() {
    vault_.reset(); // destroys the Vault, which wipes the Local Vault Key
    item_list_page_->clear();
    unlock_page_->reset();
    pages_->setCurrentWidget(unlock_page_);
}

} // namespace ck::gui
