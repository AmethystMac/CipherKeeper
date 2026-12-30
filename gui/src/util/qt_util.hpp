#pragma once

#include <cipherkeeper/crypto/secure_string.hpp>

#include <QString>
#include <QStringView>

#include <cstddef>
#include <filesystem>
#include <string_view>
#include <utility>

namespace ck::gui {

// Creates a Qt object owned by `parent`: Qt deletes children with their parent, so nothing here owns it. Every
// widget and layout in the app is made this way, so this is the only `new`. The parent is the last constructor
// argument for every Qt class we use.
template <typename T, typename Parent, typename... Args> T* make_child(Parent* parent, Args&&... args) {
    return new T(std::forward<Args>(args)..., parent); // NOLINT(cppcoreguidelines-owning-memory): Qt parent owns it
}

[[nodiscard]] inline std::filesystem::path to_path(const QString& text) {
    return {text.toStdU16String()};
}

[[nodiscard]] inline QString to_qstring(const std::filesystem::path& path) {
    return QString::fromStdU16String(path.u16string());
}

// For showing vault text in a widget. Qt keeps its own copies of it, which we can't wipe, so convert only what is about
// to be shown.
[[nodiscard]] inline QString from_utf8(std::string_view text) {
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}

// Copies text into secure memory as UTF-8, with no plain copy in between. `text` itself isn't wiped.
[[nodiscard]] inline SecureString to_secure_string(QStringView text) {
    return SecureString::from_utf16(std::u16string_view(text.utf16(), static_cast<std::size_t>(text.size())));
}

} // namespace ck::gui
