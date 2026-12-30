#include "components/controls/password_field.hpp"

#include "util/qt_util.hpp"

#include <QChar>
#include <QString>

namespace ck::gui {

PasswordField::PasswordField(QWidget* parent) : QLineEdit(parent) {
    setEchoMode(QLineEdit::Password);
}

SecureString PasswordField::take() {
    QString typed = text();
    clear(); // after this, `typed` is the only reference, so fill() below overwrites it in place
    SecureString secret = to_secure_string(typed);
    typed.fill(QChar(u'\0'));
    return secret;
}

} // namespace ck::gui
