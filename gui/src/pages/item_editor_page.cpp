#include "pages/item_editor_page.hpp"

#include "components/controls/message_label.hpp"
#include "components/panels/item_form.hpp"
#include "util/item_type_label.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/model/item_fields.hpp>
#include <cipherkeeper/storage/vault.hpp>

#include <QApplication>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QString>
#include <QTimer>
#include <QVBoxLayout>

#include <chrono>
#include <exception>
#include <functional>
#include <memory>
#include <utility>

namespace ck::gui {

namespace {

// Messages never include item contents.
QString describe(const VaultError& error) {
    if (error.kind() == VaultError::Kind::item_not_found) {
        return ItemEditorPage::tr("This item is no longer in the vault. Another program may have deleted it.");
    }
    return ItemEditorPage::tr("Couldn't write to the vault file. Nothing was changed.");
}

} // namespace

ItemEditorPage::ItemEditorPage(Handlers handlers, QWidget* parent)
    : QWidget(parent), handlers_(std::move(handlers)), heading_(make_child<QLabel>(this)),
      scroll_(make_child<QScrollArea>(this)), status_(make_child<MessageLabel>(this)) {
    auto* layout = make_child<QVBoxLayout>(this);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);

    QFont heading_font = heading_->font();
    heading_font.setPointSizeF(heading_font.pointSizeF() * 1.4);
    heading_font.setBold(true);
    heading_->setFont(heading_font);
    layout->addWidget(heading_);

    scroll_->setWidgetResizable(true);
    scroll_->setFrameShape(QFrame::NoFrame);
    scroll_->setFocusPolicy(Qt::NoFocus); // Tab goes from box to box
    layout->addWidget(scroll_, 1);
    layout->addWidget(status_);

    auto* buttons = make_child<QWidget>(this);
    auto* buttons_layout = make_child<QHBoxLayout>(buttons);
    buttons_layout->setContentsMargins(0, 0, 0, 0);
    delete_button_ = make_child<QPushButton>(buttons, tr("Delete"));
    auto* cancel_button = make_child<QPushButton>(buttons, tr("Cancel"));
    auto* save_button = make_child<QPushButton>(buttons, tr("Save"));
    buttons_layout->addWidget(delete_button_);
    buttons_layout->addStretch(1);
    buttons_layout->addWidget(cancel_button);
    buttons_layout->addWidget(save_button);
    layout->addWidget(buttons);

    // Keeps the box being used in view, e.g. a custom field that was just added below the visible part. The timer lets
    // the layout place a new box first.
    connect(qApp, &QApplication::focusChanged, this,
            [this] { QTimer::singleShot(0, this, [this] { scroll_to_focus(); }); });
    connect(delete_button_, &QPushButton::clicked, this, [this] { remove(); });
    connect(cancel_button, &QPushButton::clicked, this, [this] {
        if (confirm_discard()) {
            handlers_.close();
        }
    });
    connect(save_button, &QPushButton::clicked, this, [this] { save(); });
}

void ItemEditorPage::add(ItemType type) {
    show_form(Item{.data = empty_data(type)}, tr("New %1").arg(item_type_label(type).toLower()));
    id_.reset();
    delete_button_->hide();
}

void ItemEditorPage::edit(ItemId id, Item item) {
    const QString heading = tr("Edit %1").arg(item_type_label(item.type()).toLower());
    show_form(std::move(item), heading);
    id_ = id;
    delete_button_->show();
}

void ItemEditorPage::clear() {
    form_ = nullptr;
    id_.reset();
    status_->set_info({});
    const std::unique_ptr<QWidget> old(scroll_->takeWidget()); // deleted here, which wipes its copy of the item
}

void ItemEditorPage::show_form(Item item, const QString& heading) {
    clear();
    form_ = make_child<ItemForm>(scroll_, std::move(item),
                                 [this](const std::function<SecureString()>& read) { return copy(read); });
    scroll_->setWidget(form_);
    heading_->setText(heading);
    form_->setFocus();
}

void ItemEditorPage::scroll_to_focus() {
    QWidget* focused = QApplication::focusWidget();
    if (form_ != nullptr && focused != nullptr && form_->isAncestorOf(focused)) {
        scroll_->ensureWidgetVisible(focused);
    }
}

bool ItemEditorPage::has_unsaved_changes() const {
    return form_ != nullptr && form_->changed();
}

bool ItemEditorPage::confirm_discard() {
    if (!has_unsaved_changes()) {
        return true;
    }
    return QMessageBox::question(this, tr("Unsaved changes"), tr("Discard your changes to this item?"),
                                 QMessageBox::Discard | QMessageBox::Cancel,
                                 QMessageBox::Cancel) == QMessageBox::Discard;
}

void ItemEditorPage::save() {
    // Nothing may throw into Qt's event loop, so every failure ends here as a message.
    try {
        status_->set_info({});
        if (const QString problem = form_->find_problem(); !problem.isEmpty()) {
            status_->set_error(problem);
            return;
        }
        handlers_.save(id_, form_->item());
    } catch (const VaultError& e) {
        status_->set_error(describe(e));
    } catch (const std::exception&) {
        status_->set_error(tr("Something went wrong. The item was not saved."));
    }
}

void ItemEditorPage::remove() {
    try {
        if (!id_ ||
            QMessageBox::warning(this, tr("Delete item"), tr("Delete this item? This can't be undone."),
                                 QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
            return;
        }
        handlers_.remove(*id_);
    } catch (const VaultError& e) {
        status_->set_error(describe(e));
    } catch (const std::exception&) {
        status_->set_error(tr("Something went wrong. The item was not deleted."));
    }
}

bool ItemEditorPage::copy(const std::function<SecureString()>& read) {
    try {
        const std::chrono::seconds stays = handlers_.copy(read());
        status_->set_info(tr("Copied. The clipboard will be cleared in %1 seconds.").arg(stays.count()));
        return true;
    } catch (const std::exception&) {
        status_->set_error(tr("Couldn't copy to the clipboard. Try again."));
        return false;
    }
}

} // namespace ck::gui
