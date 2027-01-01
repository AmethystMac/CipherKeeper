#include "services/idle_timer.hpp"

#include <algorithm>
#include <stdexcept>

namespace ck::gui {

namespace {

IdleTimer::Clock::duration checked(IdleTimer::Clock::duration limit) {
    if (limit <= IdleTimer::Clock::duration::zero()) {
        throw std::invalid_argument("the idle limit must be more than zero");
    }
    return limit;
}

} // namespace

IdleTimer::IdleTimer(Clock::duration limit) : limit_(checked(limit)) {}

void IdleTimer::start(Clock::time_point now) {
    last_activity_ = now;
}

void IdleTimer::stop() noexcept {
    last_activity_.reset();
}

void IdleTimer::activity(Clock::time_point now) {
    if (last_activity_ && !expired(now)) {
        last_activity_ = now;
    }
}

void IdleTimer::set_limit(Clock::duration limit) {
    limit_ = checked(limit);
}

IdleTimer::Clock::duration IdleTimer::limit() const noexcept {
    return limit_;
}

bool IdleTimer::expired(Clock::time_point now) const {
    return time_left(now) == Clock::duration::zero();
}

std::optional<IdleTimer::Clock::duration> IdleTimer::time_left(Clock::time_point now) const {
    if (!last_activity_) {
        return std::nullopt;
    }
    // Subtracting, not adding, so that a very large limit can't overflow.
    return std::max(limit_ - (now - *last_activity_), Clock::duration::zero());
}

} // namespace ck::gui
