#pragma once

#include "components/controls/copy_secret.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QWidget>

class QPushButton;

namespace ck::gui {

class PasswordField;

// A masked box with Show/Hide and Copy buttons, for editing a secret that may already have a saved value.
//
// Qt keeps copies of a box's text that we can't wipe, so the saved value stays in secure memory and is put in the box
// only while it's shown. Until then the box is empty with a "saved" hint. Typing in it replaces the saved value, and
// emptying it again brings the saved value back; to delete a saved value, press Show and clear the box.
class SecretField final : public QWidget {
  public:
    // Everything copied from the field while it's masked or shown goes to `copy_secret`.
    explicit SecretField(SecureString saved, CopySecret copy_secret, QWidget* parent = nullptr);

    // An unmasked field is a plain text box: it always shows its value and has no buttons, and copying from it is
    // normal copying. Fields start masked.
    void set_masked(bool masked);

    // True if the user replaced, edited or deleted the saved value.
    [[nodiscard]] bool changed() const;
    // The edited text, or the saved value exactly as it was if the user didn't change it.
    [[nodiscard]] SecureString value() const;

  private:
    void set_shown(bool shown);
    void text_changed();
    // Updates the "saved" hint and whether there is anything to copy.
    void update_state();

    SecureString saved_;
    CopySecret copy_secret_;
    bool shown_ = false;

    PasswordField* box_ = nullptr;
    QPushButton* show_button_ = nullptr;
    QPushButton* copy_button_ = nullptr;
};

} // namespace ck::gui
