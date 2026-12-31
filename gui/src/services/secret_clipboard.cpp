#include "services/secret_clipboard.hpp"

#include "util/qt_util.hpp"

#include <QByteArray>
#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>
#include <QString>

#include <exception>
#include <memory>
#include <stdexcept>

namespace ck::gui {

namespace {

void write_clipboard(const SecureString& secret) {
    auto data = std::make_unique<QMimeData>();
    data->setText(from_utf8(secret.view()));

    // Clipboard history keeps old entries even after the clipboard is cleared, so ask for this one not to be kept.
    // Each system looks only for its own marks. Windows: Win+V history, cloud clipboard, and other history programs.
    const QByteArray no(4, '\0'); // a 32-bit zero
    data->setData(QStringLiteral("CanIncludeInClipboardHistory"), no);
    data->setData(QStringLiteral("CanUploadToCloudClipboard"), no);
    data->setData(QStringLiteral("ExcludeClipboardContentFromMonitorProcessing"), QByteArrayLiteral("1"));
    // KDE, and other Linux history tools that follow it.
    data->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));

    QGuiApplication::clipboard()->setMimeData(data.release()); // the clipboard owns it now
}

SecureString read_clipboard() {
    return to_secure_string(QGuiApplication::clipboard()->text());
}

void clear_clipboard() {
    QClipboard* clipboard = QGuiApplication::clipboard();
    clipboard->clear();
    // Qt doesn't report a failure, e.g. when another program has the Windows clipboard open.
    if (!clipboard->text().isEmpty()) {
        throw std::runtime_error("the clipboard wasn't cleared");
    }
}

} // namespace

SecretClipboard::SecretClipboard()
    : guard_({.write = write_clipboard, .read = read_clipboard, .clear = clear_clipboard}) {
    timer_.setSingleShot(true);
    timer_.setInterval(timeout);
    QObject::connect(&timer_, &QTimer::timeout, &timer_, [this] { clear_now(); });
}

SecretClipboard::~SecretClipboard() {
    clear_now();
}

void SecretClipboard::copy(const SecureString& secret) {
    // Qt may alter unusual bytes (invalid UTF-8, a byte order mark). Remember the text as Qt will give it back, or the
    // comparison would fail and the secret would stay on the clipboard.
    guard_.copy(to_secure_string(from_utf8(secret.view())));
    timer_.start();
}

void SecretClipboard::clear_now() noexcept {
    try {
        timer_.stop();
        guard_.clear_if_unchanged();
    } catch (const std::exception&) {
        timer_.start(); // the guard still has the secret, so try again later
    }
}

} // namespace ck::gui
