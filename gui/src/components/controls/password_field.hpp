#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QLineEdit>

namespace ck::gui {

// A masked text box for secrets. Read it only with take() or copy(), never text().
class PasswordField final : public QLineEdit {
  public:
    explicit PasswordField(QWidget* parent = nullptr);

    // Copies what was typed into secure memory and empties the box. Qt keeps copies we can't reach while the user
    // types (in QLineEdit's internals and its undo history), but the copy taken here is wiped before it's freed.
    [[nodiscard]] SecureString take();

    // Copies what was typed into secure memory and leaves the box as it is, for forms that stay open if saving fails.
    [[nodiscard]] SecureString copy() const;
};

} // namespace ck::gui
