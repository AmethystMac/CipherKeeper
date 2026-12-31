#include "services/clipboard_guard.hpp"

#include <utility>

namespace ck::gui {

ClipboardGuard::ClipboardGuard(Clipboard clipboard) : clipboard_(std::move(clipboard)) {}

void ClipboardGuard::copy(SecureString secret) {
    if (secret.empty()) {
        return;
    }
    clipboard_.write(secret);
    copied_ = std::move(secret);
}

void ClipboardGuard::clear_if_unchanged() {
    if (copied_.empty()) {
        return;
    }
    if (clipboard_.read() == copied_) {
        clipboard_.clear();
    }
    copied_ = {};
}

} // namespace ck::gui
