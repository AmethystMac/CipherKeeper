#include "app/main_window.hpp"

#include "pages/item_editor_page.hpp"
#include "pages/item_list_page.hpp"
#include "pages/unlock_page.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/crypto/secure_buffer.hpp>
#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/model/item_codec.hpp>
#include <cipherkeeper/storage/item_index.hpp>

#include <QApplication>
#include <QCloseEvent>
#include <QStackedWidget>
#include <QWidget>

#include <chrono>
#include <exception>
#include <stdexcept>
#include <utility>

namespace ck::gui {

namespace {

// Closes open menus and questions, innermost first. A question then answers Cancel, as if the user had closed it.
void close_popups() {
    for (QWidget* popup = QApplication::activePopupWidget(); popup != nullptr && popup->close();) {
        popup = QApplication::activePopupWidget();
    }
    for (QWidget* dialog = QApplication::activeModalWidget(); dialog != nullptr && dialog->close();) {
        dialog = QApplication::activeModalWidget();
    }
}

} // namespace

MainWindow::MainWindow(std::filesystem::path vault_path, QWidget* parent)
    : QMainWindow(parent), auto_lock_([this](AutoLock::Reason reason) { lock_automatically(reason); }),
      pages_(make_child<QStackedWidget>(this)),
      unlock_page_(make_child<UnlockPage>(pages_, std::move(vault_path),
                                          [this](Vault vault) { show_unlocked(std::move(vault)); })),
      item_list_page_(
          make_child<ItemListPage>(pages_, ItemListPage::Handlers{.lock = [this] { lock(); },
                                                                  .add = [this](ItemType type) { add_item(type); },
                                                                  .open = [this](ItemId id) { open_item(id); }})),
      item_editor_page_(make_child<ItemEditorPage>(
          pages_,
          ItemEditorPage::Handlers{.save = [this](std::optional<ItemId> id, const Item& item) { save_item(id, item); },
                                   .remove = [this](ItemId id) { delete_item(id); },
                                   .close = [this] { close_editor(); },
                                   .copy =
                                       [this](const SecureString& secret) {
                                           clipboard_.copy(secret);
                                           return SecretClipboard::timeout;
                                       }})) {
    setWindowTitle(QStringLiteral("CipherKeeper"));
    resize(640, 480);
    setCentralWidget(pages_);
    pages_->addWidget(unlock_page_);
    pages_->addWidget(item_list_page_);
    pages_->addWidget(item_editor_page_);
    pages_->setCurrentWidget(unlock_page_);
}

// Called from inside UnlockPage's error handling, so a throw here (ItemIndex::read) shows as an error message there.
// The items are read before the vault is stored, so a failure leaves the window locked.
void MainWindow::show_unlocked(Vault vault) {
    item_list_page_->set_items(ItemIndex::read(vault));
    vault_ = std::move(vault);
    pages_->setCurrentWidget(item_list_page_);
    auto_lock_.start();
}

void MainWindow::lock(const QString& message) {
    vault_.reset(); // destroys the Vault, which wipes the Local Vault Key
    auto_lock_.stop();
    close_popups();
    clipboard_.clear_now();
    item_editor_page_->clear();
    item_list_page_->clear();
    unlock_page_->reset(message);
    pages_->setCurrentWidget(unlock_page_);
}

void MainWindow::lock_automatically(AutoLock::Reason reason) {
    QString message;
    switch (reason) {
    case AutoLock::Reason::idle: {
        const auto minutes = std::chrono::duration_cast<std::chrono::minutes>(auto_lock_.idle_limit()).count();
        message = minutes == 1 ? tr("Locked after 1 minute without activity.")
                               : tr("Locked after %1 minutes without activity.").arg(minutes);
        break;
    }
    case AutoLock::Reason::computer_locked:
        message = tr("Locked because the computer was locked.");
        break;
    case AutoLock::Reason::sleep:
        message = tr("Locked because the computer went to sleep.");
        break;
    }
    if (item_editor_page_->has_unsaved_changes()) {
        message += QChar(u' ') + tr("Unsaved changes were lost.");
    }
    lock(message);
}

void MainWindow::add_item(ItemType type) {
    if (!vault_) {
        return;
    }
    item_editor_page_->add(type);
    pages_->setCurrentWidget(item_editor_page_);
}

void MainWindow::open_item(const ItemId& id) {
    const std::optional<SecureBuffer> body = vault().read_item(id);
    if (!body) {
        refresh_list({});
        throw VaultError(VaultError::Kind::item_not_found, "no such item");
    }
    item_editor_page_->edit(id, decode_item(body->bytes()));
    pages_->setCurrentWidget(item_editor_page_);
}

// Failures up to and including the write are thrown, so the editor stays open and shows them.
void MainWindow::save_item(const std::optional<ItemId>& id, const Item& item) {
    const SecureBuffer body = encode_item(item);
    ItemId saved;
    if (id) {
        saved = *id;
        vault().update_item(saved, body.bytes());
    } else {
        saved = vault().add_item(body.bytes());
    }
    close_editor();
    refresh_list(saved);
}

void MainWindow::delete_item(const ItemId& id) {
    (void)vault().remove_item(id); // false means another program already deleted it, which is just as good
    close_editor();
    refresh_list({});
}

void MainWindow::close_editor() {
    if (!vault_) {
        return;
    }
    item_editor_page_->clear();
    pages_->setCurrentWidget(item_list_page_);
}

void MainWindow::refresh_list(const std::optional<ItemId>& selected) {
    try {
        item_list_page_->refresh(ItemIndex::read(vault()), selected);
    } catch (const std::exception&) {
        item_list_page_->show_error(tr("The list couldn't be updated. Lock and unlock the vault to reload it."));
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (item_editor_page_->confirm_discard()) {
        event->accept();
    } else {
        event->ignore();
    }
}

Vault& MainWindow::vault() {
    if (!vault_) {
        throw std::logic_error("the vault is locked");
    }
    return *vault_;
}

} // namespace ck::gui
