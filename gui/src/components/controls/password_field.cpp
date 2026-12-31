#include "components/controls/password_field.hpp"

#include "util/qt_util.hpp"

#include <QAction>
#include <QChar>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QKeySequence>
#include <QMenu>
#include <QString>

#include <utility>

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

SecureString PasswordField::copy() const {
    return to_secure_string(text()); // text() shares the box's own memory, so there is no extra copy to wipe
}

void PasswordField::set_copy_secret(CopySecret copy_secret) {
    copy_secret_ = std::move(copy_secret);
}

void PasswordField::keyPressEvent(QKeyEvent* event) {
    if (guards_selection() && event->matches(QKeySequence::Copy)) {
        copy_selection();
        event->accept();
    } else if (guards_selection() && event->matches(QKeySequence::Cut)) {
        cut_selection();
        event->accept();
    } else {
        QLineEdit::keyPressEvent(event);
    }
}

void PasswordField::contextMenuEvent(QContextMenuEvent* event) {
    if (!guards_selection()) {
        QLineEdit::contextMenuEvent(event); // its Copy and Cut are off without a selection, and while masked
        return;
    }
    // Qt's own menu copies straight to the clipboard, and it has no public way to change that.
    auto* menu = make_child<QMenu>(this);
    menu->setAttribute(Qt::WA_DeleteOnClose);
    connect(menu->addAction(tr("Cut")), &QAction::triggered, this, [this] { cut_selection(); });
    connect(menu->addAction(tr("Copy")), &QAction::triggered, this, [this] { copy_selection(); });
    connect(menu->addAction(tr("Paste")), &QAction::triggered, this, &QLineEdit::paste);
    menu->addSeparator();
    connect(menu->addAction(tr("Select All")), &QAction::triggered, this, &QLineEdit::selectAll);
    menu->popup(event->globalPos());
}

bool PasswordField::guards_selection() const {
    return copy_secret_ && echoMode() == QLineEdit::Normal && hasSelectedText();
}

bool PasswordField::copy_selection() {
    return copy_secret_([this] { return to_secure_string(selectedText()); });
}

void PasswordField::cut_selection() {
    if (copy_selection()) { // if copying failed, the text must not be lost
        del();
    }
}

} // namespace ck::gui
