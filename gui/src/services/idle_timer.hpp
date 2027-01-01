#pragma once

#include <chrono>
#include <optional>

namespace ck::gui {

// Decides when the user has been idle for too long. It uses no Qt and never reads a clock: every call is given the
// time, so tests don't have to wait. AutoLock connects it to the real clock, keyboard and mouse.
class IdleTimer {
  public:
    using Clock = std::chrono::steady_clock;

    // Throws std::invalid_argument unless `limit` is more than zero. The timer starts out stopped.
    explicit IdleTimer(Clock::duration limit);

    // Starts with the full time, also if it was already running.
    void start(Clock::time_point now);
    void stop() noexcept;

    // The user did something, so the full time starts again. Ignored while stopped, and once the time is up: a late
    // key press must not keep the vault open.
    void activity(Clock::time_point now);

    // Takes effect at once, counting from the last activity. Throws std::invalid_argument like the constructor, and
    // then keeps the old limit.
    void set_limit(Clock::duration limit);
    [[nodiscard]] Clock::duration limit() const noexcept;

    // True from exactly `limit` after the last activity. Always false while stopped.
    [[nodiscard]] bool expired(Clock::time_point now) const;
    // Zero once the time is up. Empty while stopped.
    [[nodiscard]] std::optional<Clock::duration> time_left(Clock::time_point now) const;

  private:
    Clock::duration limit_;
    std::optional<Clock::time_point> last_activity_; // empty while stopped
};

} // namespace ck::gui
