#include "pages/item_list_page.hpp"

#include "components/controls/message_label.hpp"
#include "models/item_list_model.hpp"
#include "util/item_type_label.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/storage/vault.hpp>

#include <QAction>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QModelIndex>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QTreeView>
#include <QVBoxLayout>

#include <exception>
#include <utility>

namespace ck::gui {

ItemListPage::ItemListPage(Handlers handlers, QWidget* parent)
    : QWidget(parent), handlers_(std::move(handlers)), search_(make_child<QLineEdit>(this)),
      list_area_(make_child<QStackedWidget>(this)), list_(make_child<QTreeView>(list_area_)),
      empty_message_(make_child<QLabel>(list_area_)), count_(make_child<QLabel>(this)),
      warning_(make_child<MessageLabel>(this)), model_(make_child<ItemListModel>(this)) {
    auto* layout = make_child<QVBoxLayout>(this);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);

    search_->setPlaceholderText(tr("Search titles"));
    search_->setClearButtonEnabled(true);
    layout->addWidget(search_);

    // A tree view without the tree: unlike QTableView, it selects whole rows and has no grid or row numbers.
    list_->setRootIsDecorated(false);
    list_->setUniformRowHeights(true); // so Qt measures one row, not all of them
    list_->setAlternatingRowColors(true);
    list_->setModel(model_);
    list_->header()->setStretchLastSection(false);
    list_->header()->setSectionsMovable(false);
    list_->header()->setSectionResizeMode(ItemListModel::title_column, QHeaderView::Stretch);
    list_->header()->setSectionResizeMode(ItemListModel::type_column, QHeaderView::ResizeToContents);
    list_area_->addWidget(list_);

    empty_message_->setAlignment(Qt::AlignCenter);
    empty_message_->setWordWrap(true);
    list_area_->addWidget(empty_message_);
    layout->addWidget(list_area_, 1);

    layout->addWidget(warning_);

    auto* bottom_row = make_child<QWidget>(this);
    auto* bottom_layout = make_child<QHBoxLayout>(bottom_row);
    bottom_layout->setContentsMargins(0, 0, 0, 0);
    auto* add_button = make_child<QPushButton>(bottom_row, tr("Add"));
    auto* add_menu = make_child<QMenu>(add_button);
    for (const ItemType type : {ItemType::login, ItemType::note, ItemType::card, ItemType::identity}) {
        connect(add_menu->addAction(item_type_label(type)), &QAction::triggered, this,
                [this, type] { add_item(type); });
    }
    add_button->setMenu(add_menu);
    auto* lock_button = make_child<QPushButton>(bottom_row, tr("Lock"));
    bottom_layout->addWidget(count_, 1);
    bottom_layout->addWidget(add_button);
    bottom_layout->addWidget(lock_button);
    layout->addWidget(bottom_row);

    connect(search_, &QLineEdit::textChanged, this, [this] { apply_search(); });
    connect(lock_button, &QPushButton::clicked, this, [this] { handlers_.lock(); });
    // Double-click or Enter, or whatever the platform uses to open things.
    connect(list_, &QTreeView::activated, this, [this](const QModelIndex& index) { open_item(index); });

    update_status();
}

void ItemListPage::set_items(ItemIndex items) {
    model_->set_items(std::move(items));
    {
        const QSignalBlocker blocker(search_); // the model already shows everything
        search_->setText({});                  // unlike clear(), this also drops the undo history
    }
    update_status();
    search_->setFocus();
}

void ItemListPage::refresh(ItemIndex items, const std::optional<ItemId>& selected) {
    const SecureString query = to_secure_string(search_->text());
    model_->set_items(std::move(items), query.view());
    update_status();
    if (const std::optional<int> row = selected ? model_->row_of(*selected) : std::nullopt) {
        list_->setCurrentIndex(model_->index(*row, ItemListModel::title_column)); // also scrolls to it
    }
    list_->setFocus();
}

void ItemListPage::show_error(const QString& message) {
    warning_->set_error(message);
    warning_->show();
}

void ItemListPage::clear() {
    set_items({});
}

void ItemListPage::add_item(ItemType type) {
    try {
        handlers_.add(type);
    } catch (const std::exception&) {
        show_error(tr("Something went wrong. Try again."));
    }
}

void ItemListPage::open_item(const QModelIndex& index) {
    try {
        handlers_.open(model_->id_at(index.row()));
    } catch (const VaultError& e) {
        show_error(e.kind() == VaultError::Kind::item_not_found
                       ? tr("That item is no longer in the vault. Another program may have deleted it.")
                       : tr("That item couldn't be read from the vault file."));
    } catch (const std::exception&) {
        show_error(tr("That item couldn't be opened."));
    }
}

void ItemListPage::apply_search() {
    // Nothing may throw into Qt's event loop.
    try {
        const SecureString query = to_secure_string(search_->text());
        model_->filter(query.view());
        update_status();
    } catch (const std::exception&) {
        show_error(tr("The search failed. Try again."));
    }
}

void ItemListPage::update_status() {
    const auto total = static_cast<int>(model_->items().size());
    const int shown = model_->rowCount();
    const auto unreadable = static_cast<int>(model_->items().unreadable());

    if (!search_->text().isEmpty()) {
        count_->setText(total == 1 ? tr("%1 of 1 item").arg(shown) : tr("%1 of %2 items").arg(shown).arg(total));
    } else {
        count_->setText(total == 1 ? tr("1 item") : tr("%1 items").arg(total));
    }

    warning_->set_error(unreadable == 1 ? tr("1 item couldn't be read.")
                                        : tr("%1 items couldn't be read.").arg(unreadable));
    warning_->setVisible(unreadable > 0);

    if (total > 0) {
        empty_message_->setText(tr("No title matches your search."));
    } else if (unreadable > 0) {
        empty_message_->setText(tr("There is nothing to show."));
    } else {
        empty_message_->setText(tr("This vault is empty. Press Add to create your first item."));
    }
    list_area_->setCurrentWidget(shown > 0 ? static_cast<QWidget*>(list_) : empty_message_);
}

} // namespace ck::gui
