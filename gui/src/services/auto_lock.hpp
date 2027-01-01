#pragma once

#include "services/idle_timer.hpp"
#include "services/os_lock_watcher.hpp"

#include <QObject>
#include <QTimer>

#include <chrono>
#include <cstdint>
#include <functional>

class QEvent;

namespace ck::gui {

// Asks for the vault to be locked when the app hasn't been used for a while, the computer is locked, or it goes to
// sleep. Used means a key, click, scroll, touch or mouse move in one of the app's windows; other programs don't count.
class AutoLock final : public QObject {
  public:
    enum class Reason : std::uint8_t { idle, computer_locked, sleep };
    // Must call stop(), and must not throw.
    using Handler = std::function<void(Reason reason)>;

    static constexpr std::chrono::minutes default_idle_limit{5};

    // Starts out stopped. `lock` is called from the event loop, never from inside another widget's event, so it may
    // delete widgets. A dialog may be open at that point.
    explicit AutoLock(Handler lock);

    // Call when the vault is unlocked and when it's locked.
    void start();
    void stop();

    // Takes effect at once. Throws std::invalid_argument unless it's more than zero.
    void set_idle_limit(std::chrono::milliseconds limit);
    [[nodiscard]] std::chrono::milliseconds idle_limit() const;

  protected:
    // Sees every event in the app before it's delivered.
    bool eventFilter(QObject* watched, QEvent* event) override;

  private:
    void check_idle();
    void lock_soon(Reason reason);

    Handler lock_;
    IdleTimer idle_{default_idle_limit};
    QTimer idle_check_;
    QTimer lock_soon_; // runs while a lock is on its way
    Reason reason_ = Reason::idle;
    bool running_ = false;
    OsLockWatcher os_; // last, so it's gone before anything it calls
};

} // namespace ck::gui
