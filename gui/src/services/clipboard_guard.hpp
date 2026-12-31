#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>

#include <functional>

namespace ck::gui {

// Decides whether the clipboard still holds a secret we put there, and so whether it may be cleared. It uses no Qt and
// has no timer, so it can be tested with a fake clipboard. SecretClipboard connects it to the real one.
class ClipboardGuard {
  public:
    // The clipboard. All three must be set, and may throw.
    struct Clipboard {
        std::function<void(const SecureString& text)> write;
        std::function<SecureString()> read; // empty if the clipboard holds no text
        std::function<void()> clear;
    };

    explicit ClipboardGuard(Clipboard clipboard);

    // Puts `secret` on the clipboard and remembers it. An empty secret is ignored. If writing throws, the guard still
    // remembers the secret before this one, which may still be on the clipboard.
    void copy(SecureString secret);

    // Clears the clipboard if it still holds the last copied secret, and leaves it alone if not. Either way the secret
    // is forgotten, so calling this again does nothing. If reading or clearing throws, the secret is kept for a retry.
    void clear_if_unchanged();

  private:
    Clipboard clipboard_;
    SecureString copied_; // empty when there is nothing to clear
};

} // namespace ck::gui
