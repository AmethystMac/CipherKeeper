#include "components/controls/secret_field.hpp"

#include "components/controls/password_field.hpp"
#include "util/qt_util.hpp"

#include <QHBoxLayout>
#include <QLineEdit>
#include <QPushButton>

#include <utility>

namespace ck::gui {

SecretField::SecretField(SecureString saved, CopySecret copy_secret, QWidget* parent)
    : QWidget(parent), saved_(std::move(saved)), copy_secret_(std::move(copy_secret)),
      box_(make_child<PasswordField>(this)), show_button_(make_child<QPushButton>(this)),
      copy_button_(make_child<QPushButton>(this, tr("Copy"))) {
    auto* layout = make_child<QHBoxLayout>(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(box_, 1);
    layout->addWidget(show_button_);
    layout->addWidget(copy_button_);
    setFocusProxy(box_);

    connect(show_button_, &QPushButton::clicked, this, [this] { set_shown(!shown_); });
    connect(copy_button_, &QPushButton::clicked, this, [this] { copy_secret_([this] { return value(); }); });
    connect(box_, &QLineEdit::textChanged, this, [this] { text_changed(); });

    set_masked(true);
}

void SecretField::set_masked(bool masked) {
    show_button_->setVisible(masked);
    copy_button_->setVisible(masked);
    box_->set_copy_secret(masked ? copy_secret_ : CopySecret());
    set_shown(!masked);
}

bool SecretField::changed() const {
    return box_->isModified();
}

SecureString SecretField::value() const {
    return changed() ? box_->copy() : saved_.clone();
}

void SecretField::set_shown(bool shown) {
    shown_ = shown;
    if (!box_->isModified()) {
        box_->setText(shown ? from_utf8(saved_.view()) : QString()); // unlike typing, this doesn't count as a change
    }
    box_->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
    // Showing the text turns these off, but on-screen keyboards still shouldn't learn it.
    box_->setInputMethodHints(box_->inputMethodHints() | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText |
                              Qt::ImhNoAutoUppercase);
    show_button_->setText(shown ? tr("Hide") : tr("Show"));
    update_state();
}

void SecretField::text_changed() {
    // Without this, typing one letter by mistake and removing it would delete a saved value the user never saw.
    if (!shown_ && !saved_.empty() && box_->text().isEmpty()) {
        box_->setModified(false);
    }
    update_state();
}

void SecretField::update_state() {
    const bool keeps_saved = !shown_ && !saved_.empty() && !box_->isModified();
    box_->setPlaceholderText(keeps_saved ? tr("•••••••• (saved)") : QString());
    copy_button_->setEnabled(changed() ? !box_->text().isEmpty() : !saved_.empty());
}

} // namespace ck::gui
