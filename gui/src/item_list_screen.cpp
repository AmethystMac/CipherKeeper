#include "item_list_screen.hpp"

#include "item_list_model.hpp"
#include "qt_util.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStringView>
#include <QTreeView>
#include <QVBoxLayout>

#include <cstddef>
#include <exception>
#include <string_view>
#include <utility>

namespace ck::gui {

ItemListScreen::ItemListScreen(LockHandler on_lock, QWidget* parent)
    : QWidget(parent), on_lock_(std::move(on_lock)), search_(make_child<QLineEdit>(this)),
      list_area_(make_child<QStackedWidget>(this)), list_(make_child<QTreeView>(list_area_)),
      empty_message_(make_child<QLabel>(list_area_)), count_(make_child<QLabel>(this)),
      warning_(make_child<QLabel>(this)), model_(make_child<ItemListModel>(this)) {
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

    warning_->setWordWrap(true);
    warning_->setStyleSheet(QStringLiteral("color: #c62828;"));
    layout->addWidget(warning_);

    auto* bottom_row = make_child<QWidget>(this);
    auto* bottom_layout = make_child<QHBoxLayout>(bottom_row);
    bottom_layout->setContentsMargins(0, 0, 0, 0);
    auto* lock_button = make_child<QPushButton>(bottom_row, tr("Lock"));
    bottom_layout->addWidget(count_, 1);
    bottom_layout->addWidget(lock_button);
    layout->addWidget(bottom_row);

    connect(search_, &QLineEdit::textChanged, this, [this] { apply_search(); });
    connect(lock_button, &QPushButton::clicked, this, [this] { on_lock_(); });

    update_status();
}

void ItemListScreen::set_items(ItemIndex items) {
    model_->set_items(std::move(items));
    {
        const QSignalBlocker blocker(search_); // the model already shows everything
        search_->setText({});                  // unlike clear(), this also drops the undo history
    }
    update_status();
    search_->setFocus();
}

void ItemListScreen::clear() {
    set_items({});
}

void ItemListScreen::apply_search() {
    // Nothing may throw into Qt's event loop.
    try {
        const QString text = search_->text();
        const QStringView view(text);
        const SecureString query =
            SecureString::from_utf16(std::u16string_view(view.utf16(), static_cast<std::size_t>(view.size())));
        model_->filter(query.view());
        update_status();
    } catch (const std::exception&) {
        warning_->setText(tr("The search failed. Try again."));
        warning_->show();
    }
}

void ItemListScreen::update_status() {
    const auto total = static_cast<int>(model_->items().size());
    const int shown = model_->rowCount();
    const auto unreadable = static_cast<int>(model_->items().unreadable());

    if (!search_->text().isEmpty()) {
        count_->setText(total == 1 ? tr("%1 of 1 item").arg(shown) : tr("%1 of %2 items").arg(shown).arg(total));
    } else {
        count_->setText(total == 1 ? tr("1 item") : tr("%1 items").arg(total));
    }

    warning_->setText(unreadable == 1 ? tr("1 item couldn't be read.")
                                      : tr("%1 items couldn't be read.").arg(unreadable));
    warning_->setVisible(unreadable > 0);

    if (total > 0) {
        empty_message_->setText(tr("No title matches your search."));
    } else if (unreadable > 0) {
        empty_message_->setText(tr("There is nothing to show."));
    } else {
        empty_message_->setText(tr("This vault is empty. For now, add items with \"ck add\"."));
    }
    list_area_->setCurrentWidget(shown > 0 ? static_cast<QWidget*>(list_) : empty_message_);
}

} // namespace ck::gui
