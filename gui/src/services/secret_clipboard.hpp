#pragma once

#include "services/clipboard_guard.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QTimer>

#include <chrono>

namespace ck::gui {

// Copies secrets to the system clipboard and clears them again after `timeout`, unless something else was copied in the
// meantime. Destroying it clears a copied secret right away, so none is left behind when the app closes.
//
// Known limits: nothing is cleared if the app crashes, a clipboard history tool may ignore the marks that ask it not to
// keep secrets, and Qt and the system hold copies of clipboard text that we can't wipe.
class SecretClipboard {
  public:
    static constexpr std::chrono::seconds timeout{30};

    SecretClipboard();
    ~SecretClipboard();
    SecretClipboard(const SecretClipboard&) = delete;
    SecretClipboard& operator=(const SecretClipboard&) = delete;
    SecretClipboard(SecretClipboard&&) = delete;
    SecretClipboard& operator=(SecretClipboard&&) = delete;

    // Copying another secret starts the time again.
    void copy(const SecureString& secret);
    // Clears a copied secret now instead of when the time is up.
    void clear_now() noexcept;

  private:
    ClipboardGuard guard_;
    QTimer timer_;
};

} // namespace ck::gui
