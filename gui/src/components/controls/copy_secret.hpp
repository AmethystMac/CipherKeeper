#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>

#include <functional>

namespace ck::gui {

// Copies the secret that `read` returns to the clipboard, which is cleared again after a while. Returns false if that
// failed. It never throws, even if `read` does, so it can be called straight from an event handler.
using CopySecret = std::function<bool(const std::function<SecureString()>& read)>;

} // namespace ck::gui
