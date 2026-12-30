#include "components/controls/message_label.hpp"

#include "styles/colors.hpp"

namespace ck::gui {

MessageLabel::MessageLabel(QWidget* parent) : QLabel(parent) {
    setWordWrap(true);
}

void MessageLabel::set_info(const QString& text) {
    setStyleSheet({});
    setText(text);
}

void MessageLabel::set_error(const QString& text) {
    setStyleSheet(QStringLiteral("color: %1;").arg(colors::error_text));
    setText(text);
}

} // namespace ck::gui
