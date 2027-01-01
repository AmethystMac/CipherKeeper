#include "services/auto_lock.hpp"

#include <QCoreApplication>
#include <QEvent>

#include <algorithm>
#include <utility>

namespace ck::gui {

namespace {

// QTimer can't count to very long times, so look again at least this often.
constexpr std::chrono::milliseconds longest_check = std::chrono::hours(1);

bool is_use(QEvent::Type type) {
    switch (type) {
    case QEvent::ShortcutOverride: // comes before KeyPress, and before any keyboard shortcut runs
    case QEvent::KeyPress:
    case QEvent::InputMethod: // text from an input method, e.g. for Japanese, may come without key presses
    case QEvent::MouseButtonPress:
    case QEvent::MouseButtonDblClick:
    case QEvent::MouseMove:
    case QEvent::Wheel:
    case QEvent::TouchBegin:
    case QEvent::TouchUpdate:
    case QEvent::TabletPress:
    case QEvent::TabletMove:
        return true;
    default:
        return false;
    }
}

} // namespace

AutoLock::AutoLock(Handler lock)
    : lock_(std::move(lock)), os_([this](OsLockWatcher::Event event) {
          lock_soon(event == OsLockWatcher::Event::sleep ? Reason::sleep : Reason::computer_locked);
      }) {
    idle_check_.setSingleShot(true);
    lock_soon_.setSingleShot(true);
    connect(&idle_check_, &QTimer::timeout, this, [this] { check_idle(); });
    connect(&lock_soon_, &QTimer::timeout, this, [this] { lock_(reason_); });
}

void AutoLock::start() {
    lock_soon_.stop();
    running_ = true;
    idle_.start(IdleTimer::Clock::now());
    QCoreApplication::instance()->installEventFilter(this);
    check_idle();
}

void AutoLock::stop() {
    running_ = false;
    idle_.stop();
    idle_check_.stop();
    lock_soon_.stop();
    QCoreApplication::instance()->removeEventFilter(this);
}

void AutoLock::set_idle_limit(std::chrono::milliseconds limit) {
    idle_.set_limit(limit);
    check_idle();
}

std::chrono::milliseconds AutoLock::idle_limit() const {
    return std::chrono::duration_cast<std::chrono::milliseconds>(idle_.limit());
}

bool AutoLock::eventFilter(QObject* watched, QEvent* event) {
    if (!running_ || !is_use(event->type())) {
        return QObject::eventFilter(watched, event);
    }
    const auto now = IdleTimer::Clock::now();
    if (idle_.expired(now)) { // the timer is late, e.g. because the app was busy
        lock_soon(Reason::idle);
    }
    if (lock_soon_.isActive()) {
        event->accept(); // so that nothing else tries to use it, such as a keyboard shortcut
        return true;     // thrown away
    }
    idle_.activity(now);
    return QObject::eventFilter(watched, event);
}

// Activity only moves the end time. The timer isn't restarted for every key press: it finds time left when it runs, and
// goes on for that long.
void AutoLock::check_idle() {
    const auto left = idle_.time_left(IdleTimer::Clock::now());
    if (!left) {
        return;
    }
    if (*left == IdleTimer::Clock::duration::zero()) {
        lock_soon(Reason::idle);
        return;
    }
    idle_check_.start(std::min(std::chrono::ceil<std::chrono::milliseconds>(*left), longest_check));
}

// This can be called in the middle of handling a click or a key, when deleting a widget isn't safe. So the lock itself
// waits until the event loop is reached again.
void AutoLock::lock_soon(Reason reason) {
    if (running_ && !lock_soon_.isActive()) {
        reason_ = reason;
        lock_soon_.start(0);
    }
}

} // namespace ck::gui
