#include "components/panels/item_form.hpp"

#include "components/controls/secret_field.hpp"
#include "components/panels/custom_fields_editor.hpp"
#include "util/qt_util.hpp"

#include <QFormLayout>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTextDocument>

#include <algorithm>
#include <cstddef>
#include <utility>

namespace ck::gui {

ItemForm::ItemForm(Item item, CopySecret copy_secret, QWidget* parent)
    : QWidget(parent), item_(std::move(item)), copy_secret_(std::move(copy_secret)), inputs_(make_inputs()),
      custom_fields_(make_child<CustomFieldsEditor>(this, item_.custom_fields, copy_secret_)) {
    auto* layout = make_child<QFormLayout>(this);
    layout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    const std::vector<Field> fields = fields_of(item_);
    for (std::size_t i = 0; i < fields.size(); ++i) {
        layout->addRow(from_utf8(fields.at(i).label), inputs_.at(i).widget);
    }
    layout->addRow(custom_fields_); // a row has several boxes, so it gets the full width
    setFocusProxy(inputs_.front().widget);
}

std::vector<ItemForm::Input> ItemForm::make_inputs() {
    std::vector<Input> inputs;
    for (const Field& field : fields_of(item_)) {
        inputs.push_back(make_input(field));
    }
    return inputs;
}

ItemForm::Input ItemForm::make_input(const Field& field) {
    if (field.secret) {
        auto* box = make_child<SecretField>(this, field.text->clone(), copy_secret_);
        return {.widget = box, .changed = [box] { return box->changed(); }, .text = [box] { return box->value(); }};
    }
    if (field.kind == FieldKind::long_text) {
        auto* box = make_child<QPlainTextEdit>(this);
        box->setPlainText(from_utf8(field.text->view()));
        box->setTabChangesFocus(true);
        return {.widget = box,
                .changed = [box] { return box->document()->isModified(); },
                .text = [box] { return to_secure_string(box->toPlainText()); }};
    }

    auto* box = make_child<QLineEdit>(this);
    if (field.text != nullptr) {
        box->setText(from_utf8(field.text->view()));
    } else {
        box->setText(from_utf8(join_list(*field.list, field.kind).view()));
        box->setPlaceholderText(field.kind == FieldKind::comma_list ? tr("Separate with commas")
                                                                    : tr("Separate with spaces"));
    }
    return {.widget = box,
            .changed = [box] { return box->isModified(); },
            .text = [box] { return to_secure_string(box->text()); }};
}

bool ItemForm::changed() const {
    return custom_fields_->changed() ||
           std::ranges::any_of(inputs_, [](const Input& input) { return input.changed(); });
}

Item ItemForm::item() const {
    Item edited = item_.clone();
    const std::vector<Field> fields = fields_of(edited);
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const Input& input = inputs_.at(i);
        if (!input.changed()) {
            continue;
        }
        const Field& field = fields.at(i);
        if (field.text != nullptr) {
            *field.text = input.text();
        } else {
            *field.list = split_list(input.text().view(), field.kind);
        }
    }
    edited.custom_fields = custom_fields_->fields();
    return edited;
}

QString ItemForm::find_problem() {
    if (trim(item().title.view()).empty()) {
        inputs_.front().widget->setFocus(); // the title is always the first field
        return tr("Enter a title.");
    }
    if (custom_fields_->focus_unnamed()) {
        return tr("Give every custom field a name.");
    }
    return {};
}

} // namespace ck::gui
