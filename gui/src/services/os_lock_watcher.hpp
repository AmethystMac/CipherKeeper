#pragma once

#include <cstdint>
#include <functional>
#include <memory>

namespace ck::gui {

// Says when the computer is locked or goes to sleep. Create it after QApplication, on the same thread.
//
// Windows: the system's session and power messages. Linux: D-Bus messages from the lock screen (freedesktop and GNOME)
// and from systemd-logind. Each source is optional: if one is missing, it just never calls back. Other systems have no
// source yet.
//
// Known limits: some small Linux desktops don't announce their lock screen, and the computer may fall asleep before the
// app has handled the message. It's then handled on waking.
class OsLockWatcher {
  public:
    enum class Event : std::uint8_t { locked, sleep };
    // May be called more than once for one lock, and from inside a nested event loop. Must not throw.
    using Handler = std::function<void(Event event)>;

    explicit OsLockWatcher(Handler on_event);
    ~OsLockWatcher();
    OsLockWatcher(const OsLockWatcher&) = delete;
    OsLockWatcher& operator=(const OsLockWatcher&) = delete;
    OsLockWatcher(OsLockWatcher&&) = delete;
    OsLockWatcher& operator=(OsLockWatcher&&) = delete;

  private:
    struct Impl; // one per system, in os_lock_watcher/os_lock_watcher_<system>.cpp
    std::unique_ptr<Impl> impl_;
};

} // namespace ck::gui
