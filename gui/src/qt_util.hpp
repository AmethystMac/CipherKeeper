#pragma once

#include <QString>

#include <filesystem>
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

} // namespace ck::gui
