#include "pages/unlock_page.hpp"

#include "components/controls/message_label.hpp"
#include "components/controls/password_field.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/crypto/secure_buffer.hpp>
#include <cipherkeeper/crypto/secure_string.hpp>

#include <QApplication>
#include <QCoreApplication>
#include <QEventLoop>
#include <QFileDialog>
#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <exception>
#include <filesystem>
#include <new>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace ck::gui {

namespace {

SecureBuffer to_buffer(const SecureString& text) {
    return SecureBuffer::copy_of(text.bytes());
}

bool file_exists(const std::filesystem::path& path) {
    std::error_code ignored;
    return std::filesystem::exists(path, ignored);
}

// Messages never include the password or vault contents.
QString describe(const VaultError& error) {
    switch (error.kind()) {
    case VaultError::Kind::not_a_vault:
        return UnlockPage::tr("This file isn't a CipherKeeper vault.");
    case VaultError::Kind::unsupported_version:
        return UnlockPage::tr("This vault was made by a newer version of CipherKeeper. Update the app to open it.");
    case VaultError::Kind::corrupt:
        return UnlockPage::tr("This vault file is damaged and can't be opened.");
    case VaultError::Kind::already_exists:
        return UnlockPage::tr("A file already exists at this location.");
    case VaultError::Kind::item_not_found:
    case VaultError::Kind::storage:
        break;
    }
    return UnlockPage::tr("Couldn't read or write the vault file.");
}

} // namespace

UnlockPage::UnlockPage(std::filesystem::path vault_path, UnlockedHandler on_unlocked, QWidget* parent)
    : QWidget(parent), vault_path_(std::move(vault_path)), on_unlocked_(std::move(on_unlocked)),
      heading_(make_child<QLabel>(this)), password_(make_child<PasswordField>(this)),
      confirm_label_(make_child<QLabel>(this, tr("Confirm master password"))),
      confirm_(make_child<PasswordField>(this)), status_(make_child<MessageLabel>(this)),
      submit_button_(make_child<QPushButton>(this)) {
    auto* layout = make_child<QVBoxLayout>(this);
    layout->setContentsMargins(32, 32, 32, 32);
    layout->setSpacing(10);

    QFont heading_font = heading_->font();
    heading_font.setPointSizeF(heading_font.pointSizeF() * 1.4);
    heading_font.setBold(true);
    heading_->setFont(heading_font);
    layout->addWidget(heading_);

    auto* file_row = make_child<QWidget>(this);
    auto* file_layout = make_child<QHBoxLayout>(file_row);
    file_layout->setContentsMargins(0, 0, 0, 0);
    path_label_ = make_child<QLabel>(file_row);
    path_label_->setWordWrap(true);
    path_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    choose_button_ = make_child<QPushButton>(file_row, tr("Choose file…"));
    file_layout->addWidget(path_label_, 1);
    file_layout->addWidget(choose_button_);
    layout->addWidget(file_row);

    layout->addSpacing(8);
    layout->addWidget(make_child<QLabel>(this, tr("Master password")));
    layout->addWidget(password_);

    layout->addWidget(confirm_label_);
    layout->addWidget(confirm_);

    layout->addWidget(status_);

    submit_button_->setDefault(true);
    layout->addWidget(submit_button_);
    layout->addStretch(1);

    connect(choose_button_, &QPushButton::clicked, this, [this] { choose_file(); });
    connect(submit_button_, &QPushButton::clicked, this, [this] { submit(); });
    connect(password_, &QLineEdit::returnPressed, this, [this] {
        if (create_mode_) {
            confirm_->setFocus();
        } else {
            submit();
        }
    });
    connect(confirm_, &QLineEdit::returnPressed, this, [this] { submit(); });

    update_mode();
}

void UnlockPage::reset(const QString& message) {
    password_->clear();
    confirm_->clear();
    update_mode();
    status_->set_info(message);
}

void UnlockPage::update_mode() {
    create_mode_ = !file_exists(vault_path_);
    heading_->setText(create_mode_ ? tr("Create a new vault") : tr("Unlock your vault"));
    path_label_->setText(to_qstring(vault_path_));
    confirm_label_->setVisible(create_mode_);
    confirm_->setVisible(create_mode_);
    submit_button_->setText(create_mode_ ? tr("Create vault") : tr("Unlock"));
    status_->set_info({});
    password_->setFocus();
}

void UnlockPage::choose_file() {
    try {
        const QString chosen = QFileDialog::getSaveFileName(this, tr("Choose a vault file"), to_qstring(vault_path_),
                                                            tr("CipherKeeper vaults (*.ckvault);;All files (*)"),
                                                            nullptr, QFileDialog::DontConfirmOverwrite);
        if (chosen.isEmpty()) {
            return;
        }
        vault_path_ = to_path(chosen);
        reset();
    } catch (const std::exception&) {
        show_error(tr("Couldn't use that file."));
    }
}

void UnlockPage::submit() {
    // Nothing may throw into Qt's event loop, so every failure ends here as a message.
    try {
        if (create_mode_) {
            create();
        } else {
            unlock();
        }
    } catch (const VaultError& e) {
        set_busy(false, {});
        show_error(describe(e));
    } catch (const std::filesystem::filesystem_error&) {
        set_busy(false, {});
        show_error(tr("Couldn't create the folder for the vault file."));
    } catch (const std::bad_alloc&) {
        set_busy(false, {});
        show_error(tr("Not enough memory to open the vault."));
    } catch (const std::exception&) {
        set_busy(false, {});
        show_error(tr("Something went wrong. The vault was not opened."));
    }
}

void UnlockPage::unlock() {
    const SecureString password = password_->take();
    if (password.empty()) {
        show_error(tr("Enter your master password."));
        return;
    }
    if (!file_exists(vault_path_)) {
        update_mode();
        show_error(tr("The vault file is gone. You can create a new vault here."));
        return;
    }

    set_busy(true, tr("Unlocking…"));
    std::optional<Vault> vault = Vault::open(vault_path_, to_buffer(password));
    set_busy(false, {});
    if (!vault) {
        show_error(tr("Wrong master password. Try again."));
        return;
    }
    on_unlocked_(std::move(*vault));
}

void UnlockPage::create() {
    const SecureString password = password_->take();
    const SecureString confirmation = confirm_->take();
    if (password.empty()) {
        show_error(tr("Choose a master password."));
        return;
    }
    if (password != confirmation) { // constant-time (SecureString's operator==)
        show_error(tr("The passwords don't match."));
        return;
    }
    if (file_exists(vault_path_)) {
        update_mode();
        show_error(tr("A vault already exists here. Unlock it instead."));
        return;
    }

    set_busy(true, tr("Creating the vault…"));
    if (vault_path_.has_parent_path()) {
        std::filesystem::create_directories(vault_path_.parent_path());
    }
    Vault vault = Vault::create(vault_path_, to_buffer(password));
    set_busy(false, {});
    on_unlocked_(std::move(vault));
}

void UnlockPage::show_error(const QString& message) {
    status_->set_error(message);
    password_->setFocus();
}

// Unlocking runs Argon2id (about 0.7 s) on this thread, so the window can't repaint meanwhile. Show the message and
// a busy cursor first, and keep the user from typing into or clicking a form that's being processed.
void UnlockPage::set_busy(bool busy, const QString& message) {
    for (QWidget* widget : {static_cast<QWidget*>(choose_button_), static_cast<QWidget*>(password_),
                            static_cast<QWidget*>(confirm_), static_cast<QWidget*>(submit_button_)}) {
        widget->setEnabled(!busy);
    }
    if (busy) {
        status_->set_info(message);
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
    } else if (QApplication::overrideCursor() != nullptr) {
        QApplication::restoreOverrideCursor();
    }
}

} // namespace ck::gui
