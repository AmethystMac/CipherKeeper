#pragma once

#include "components/controls/copy_secret.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QLineEdit>

class QContextMenuEvent;
class QKeyEvent;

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

    // Sends text the user copies or cuts, with the keyboard or the right-click menu, to `copy_secret` instead of
    // straight to the clipboard. An empty function restores the normal behavior. Qt copies nothing while it's masked.
    void set_copy_secret(CopySecret copy_secret);

  protected:
    void keyPressEvent(QKeyEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;

  private:
    // True if there is selected text that has to go through copy_secret_.
    [[nodiscard]] bool guards_selection() const;
    bool copy_selection();
    void cut_selection();

    CopySecret copy_secret_;
};

} // namespace ck::gui
