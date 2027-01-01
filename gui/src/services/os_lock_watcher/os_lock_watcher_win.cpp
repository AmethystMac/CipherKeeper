#include "services/os_lock_watcher.hpp"

#include <QAbstractNativeEventFilter>
#include <QByteArray>
#include <QCoreApplication>
#include <QWindow>

#include <utility>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <wtsapi32.h>

namespace ck::gui {

// The messages go to a window, so this has one of its own that is never shown. That way it doesn't matter whether or
// when the app's window exists. If registering fails, those messages just don't arrive.
struct OsLockWatcher::Impl final : QAbstractNativeEventFilter {
    explicit Impl(Handler handler) : on_event(std::move(handler)) {
        window.create();
        hwnd = reinterpret_cast<HWND>(window.winId());
        QCoreApplication::instance()->installNativeEventFilter(this);
        session_registered = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != FALSE;
        // Windows also sends the sleep message to every top-level window, but asking for it doesn't depend on that.
        power = RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE);
    }

    ~Impl() override {
        if (power != nullptr) {
            UnregisterSuspendResumeNotification(power);
        }
        if (session_registered) {
            WTSUnRegisterSessionNotification(hwnd);
        }
        QCoreApplication::instance()->removeNativeEventFilter(this);
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;

    // Only listens: returning false lets Qt and Windows handle every message as usual.
    bool nativeEventFilter(const QByteArray& /*type*/, void* message, qintptr* /*result*/) override {
        const MSG& msg = *static_cast<const MSG*>(message);
        if (msg.hwnd == hwnd) {
            if (msg.message == WM_WTSSESSION_CHANGE && msg.wParam == WTS_SESSION_LOCK) {
                on_event(Event::locked);
            } else if (msg.message == WM_POWERBROADCAST && msg.wParam == PBT_APMSUSPEND) {
                on_event(Event::sleep);
            }
        }
        return false;
    }

    Handler on_event;
    QWindow window;
    HWND hwnd = nullptr;
    HPOWERNOTIFY power = nullptr;
    bool session_registered = false;
};

OsLockWatcher::OsLockWatcher(Handler on_event) : impl_(std::make_unique<Impl>(std::move(on_event))) {}
OsLockWatcher::~OsLockWatcher() = default;

} // namespace ck::gui
