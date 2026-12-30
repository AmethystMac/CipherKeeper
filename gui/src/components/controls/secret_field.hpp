#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QWidget>

class QPushButton;

namespace ck::gui {

class PasswordField;

// A masked box with a Show/Hide button, for editing a secret that may already have a saved value.
//
// Qt keeps copies of a box's text that we can't wipe, so the saved value stays in secure memory and is put in the box
// only while it's shown. Until then the box is empty with a "saved" hint. Typing in it replaces the saved value, and
// emptying it again brings the saved value back; to delete a saved value, press Show and clear the box.
class SecretField final : public QWidget {
  public:
    explicit SecretField(SecureString saved, QWidget* parent = nullptr);

    // An unmasked field is a plain text box that always shows its value. Fields start masked.
    void set_masked(bool masked);

    // True if the user replaced, edited or deleted the saved value.
    [[nodiscard]] bool changed() const;
    // The edited text, or the saved value exactly as it was if the user didn't change it.
    [[nodiscard]] SecureString value() const;

  private:
    void set_shown(bool shown);
    void text_changed();
    void update_hint();

    SecureString saved_;
    bool shown_ = false;

    PasswordField* box_ = nullptr;
    QPushButton* show_button_ = nullptr;
};

} // namespace ck::gui
