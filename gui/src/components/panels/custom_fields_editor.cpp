#include "components/panels/custom_fields_editor.hpp"

#include "components/controls/secret_field.hpp"
#include "util/qt_util.hpp"

#include <cipherkeeper/model/item_fields.hpp>

#include <QCheckBox>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <algorithm>
#include <utility>

namespace ck::gui {

CustomFieldsEditor::CustomFieldsEditor(const std::vector<CustomField>& saved, CopySecret copy_secret, QWidget* parent)
    : QWidget(parent), copy_secret_(std::move(copy_secret)), rows_layout_(make_child<QVBoxLayout>(this)) {
    rows_layout_->setContentsMargins(0, 0, 0, 0);
    auto* add_button = make_child<QPushButton>(this, tr("Add custom field"));
    rows_layout_->addWidget(add_button, 0, Qt::AlignLeft);
    for (const CustomField& field : saved) {
        add_row(field.clone());
    }

    connect(add_button, &QPushButton::clicked, this, [this] {
        const Row& row = add_row({});
        row.widget->show(); // the layout would only show it later, and a hidden box can't take the focus
        row.name->setFocus();
    });
}

CustomFieldsEditor::Row& CustomFieldsEditor::add_row(CustomField saved) {
    auto* widget = make_child<QWidget>(this);
    auto* layout = make_child<QHBoxLayout>(widget);
    layout->setContentsMargins(0, 0, 0, 0);

    Row row{.widget = widget,
            .name = make_child<QLineEdit>(widget),
            .value = make_child<SecretField>(widget, saved.value.clone(), copy_secret_),
            .hidden = make_child<QCheckBox>(widget, tr("Hidden")),
            .saved = std::move(saved)};
    row.name->setPlaceholderText(tr("Name"));
    row.name->setText(from_utf8(row.saved.name.view()));
    row.value->set_masked(row.saved.hidden);
    row.hidden->setChecked(row.saved.hidden);
    row.hidden->setToolTip(tr("Mask this value like a password"));
    auto* remove_button = make_child<QPushButton>(widget, tr("Remove"));

    layout->addWidget(row.name, 1);
    layout->addWidget(row.value, 3); // its share includes the Show and Copy buttons
    layout->addWidget(row.hidden);
    layout->addWidget(remove_button);

    connect(row.hidden, &QCheckBox::toggled, row.value, &SecretField::set_masked);
    connect(remove_button, &QPushButton::clicked, this, [this, widget] { remove_row(widget); });

    rows_layout_->addWidget(widget);
    return rows_.emplace_back(std::move(row));
}

void CustomFieldsEditor::remove_row(const QWidget* widget) {
    const auto row = std::ranges::find(rows_, widget, &Row::widget);
    if (row == rows_.end()) {
        return;
    }
    removed_saved_ = removed_saved_ || row->saved != CustomField{};
    row->widget->hide();
    row->widget->deleteLater(); // not now: this runs inside a click on the row's own button
    rows_.erase(row);
}

bool CustomFieldsEditor::changed() const {
    return removed_saved_ || std::ranges::any_of(rows_, &Row::changed);
}

std::vector<CustomField> CustomFieldsEditor::fields() const {
    std::vector<CustomField> out;
    out.reserve(rows_.size());
    for (const Row& row : rows_) {
        CustomField field = row.field();
        if (!row.changed() && row.saved != CustomField{}) {
            out.push_back(row.saved.clone());
        } else if (!trim(field.name.view()).empty() || !field.value.empty()) {
            out.push_back(std::move(field));
        }
    }
    return out;
}

bool CustomFieldsEditor::focus_unnamed() {
    const auto row = std::ranges::find_if(rows_, &Row::unnamed);
    if (row == rows_.end()) {
        return false;
    }
    row->name->setFocus();
    return true;
}

bool CustomFieldsEditor::Row::changed() const {
    return name->isModified() || value->changed() || hidden->isChecked() != saved.hidden;
}

bool CustomFieldsEditor::Row::unnamed() const {
    return changed() && trim(to_secure_string(name->text()).view()).empty() && !value->value().empty();
}

CustomField CustomFieldsEditor::Row::field() const {
    return {.name = name->isModified() ? to_secure_string(name->text()) : saved.name.clone(),
            .value = value->value(),
            .hidden = hidden->isChecked()};
}

} // namespace ck::gui
