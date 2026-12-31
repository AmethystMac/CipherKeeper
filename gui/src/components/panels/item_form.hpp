#pragma once

#include "components/controls/copy_secret.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>
#include <cipherkeeper/model/item.hpp>
#include <cipherkeeper/model/item_fields.hpp>

#include <QString>
#include <QWidget>

#include <functional>
#include <vector>

class QFormLayout;

namespace ck::gui {

class CustomFieldsEditor;

// The boxes for one item, built from the shared field table (fields_of) plus its custom fields.
//
// A box is written back only if the user changed it. Everything else comes from the original item, because Qt may alter
// unusual text (line breaks, no-break spaces, tags that contain a comma) just by showing it.
class ItemForm final : public QWidget {
  public:
    // Secret fields are copied with `copy_secret`.
    explicit ItemForm(Item item, CopySecret copy_secret, QWidget* parent = nullptr);

    [[nodiscard]] ItemType type() const noexcept { return item_.type(); }
    // True if the user changed anything since the form was made.
    [[nodiscard]] bool changed() const;
    // The item with the user's changes.
    [[nodiscard]] Item item() const;
    // What must be fixed before the item can be saved, with the focus moved there. Empty if nothing.
    [[nodiscard]] QString find_problem();

  private:
    // One box of the form.
    struct Input {
        QWidget* widget = nullptr;
        std::function<bool()> changed;
        std::function<SecureString()> text;
    };

    [[nodiscard]] std::vector<Input> make_inputs();
    // Makes the right box for a field, showing its current value.
    [[nodiscard]] Input make_input(const Field& field);

    // In this order, so the boxes are created, and Tab visits them, from top to bottom.
    Item item_; // as it was opened
    CopySecret copy_secret_;
    std::vector<Input> inputs_; // in the order of fields_of()
    CustomFieldsEditor* custom_fields_ = nullptr;
};

} // namespace ck::gui
