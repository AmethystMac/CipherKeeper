#pragma once

#include "components/controls/copy_secret.hpp"

#include <cipherkeeper/model/item.hpp>

#include <QWidget>

#include <vector>

class QCheckBox;
class QLineEdit;
class QVBoxLayout;

namespace ck::gui {

class SecretField;

// Edits an item's custom fields: a button that adds a row, then one row per field with a name, a value, a Hidden box
// and a Remove button. Hidden values are masked like passwords, and copied with `copy_secret`.
class CustomFieldsEditor final : public QWidget {
  public:
    explicit CustomFieldsEditor(const std::vector<CustomField>& saved, CopySecret copy_secret,
                                QWidget* parent = nullptr);

    [[nodiscard]] bool changed() const;
    // The fields to save. Rows the user didn't touch come back exactly as they were; new rows left blank are skipped.
    [[nodiscard]] std::vector<CustomField> fields() const;
    // Moves the focus to the first changed row that has a value but no name. Returns false if there is none.
    bool focus_unnamed();

  private:
    struct Row {
        QWidget* widget = nullptr;
        QLineEdit* name = nullptr;
        SecretField* value = nullptr;
        QCheckBox* hidden = nullptr;
        CustomField saved;

        [[nodiscard]] bool changed() const;
        [[nodiscard]] bool unnamed() const;
        [[nodiscard]] CustomField field() const;
    };

    Row& add_row(CustomField saved);
    void remove_row(const QWidget* widget);

    CopySecret copy_secret_;
    std::vector<Row> rows_;
    bool removed_saved_ = false; // a row that was in the saved item is gone

    QVBoxLayout* rows_layout_ = nullptr;
};

} // namespace ck::gui
