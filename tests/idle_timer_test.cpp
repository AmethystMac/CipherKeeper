#include "services/idle_timer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <stdexcept>

using ck::gui::IdleTimer;
using namespace std::chrono_literals;

namespace {

// Any moment will do. Tests add to it instead of waiting.
constexpr IdleTimer::Clock::time_point t0{1000h};
constexpr IdleTimer::Clock::duration tick{1}; // the smallest step the clock has

} // namespace

TEST_CASE("The time is up exactly at the limit", "[idle]") {
    IdleTimer timer(5min);
    timer.start(t0);

    CHECK_FALSE(timer.expired(t0));
    CHECK_FALSE(timer.expired(t0 + 5min - tick));
    CHECK(timer.expired(t0 + 5min));
    CHECK(timer.expired(t0 + 5min + tick));
    CHECK(timer.expired(t0 + 24h));
}

TEST_CASE("Activity starts the time again", "[idle]") {
    IdleTimer timer(5min);
    timer.start(t0);

    timer.activity(t0 + 4min);
    CHECK_FALSE(timer.expired(t0 + 5min));
    CHECK_FALSE(timer.expired(t0 + 9min - tick));
    CHECK(timer.expired(t0 + 9min));

    timer.activity(t0 + 9min - tick); // the last moment that still counts
    CHECK_FALSE(timer.expired(t0 + 9min));
    CHECK(timer.expired(t0 + 14min - tick));
}

TEST_CASE("Activity is ignored once the time is up", "[idle]") {
    IdleTimer timer(5min);
    timer.start(t0);

    SECTION("exactly at the limit") {
        timer.activity(t0 + 5min);
        CHECK(timer.expired(t0 + 5min));
    }
    SECTION("long after, e.g. when the computer was asleep") {
        timer.activity(t0 + 8h);
        timer.activity(t0 + 8h + 1s);
        CHECK(timer.expired(t0 + 8h + 1s));
    }
}

TEST_CASE("The time left counts down to zero and no further", "[idle]") {
    IdleTimer timer(5min);
    timer.start(t0);

    CHECK(timer.time_left(t0) == 5min);
    CHECK(timer.time_left(t0 + 2min) == 3min);
    CHECK(timer.time_left(t0 + 5min - tick) == tick);
    CHECK(timer.time_left(t0 + 5min) == 0min);
    CHECK(timer.time_left(t0 + 24h) == 0min);

    timer.start(t0);
    timer.activity(t0 + 2min);
    CHECK(timer.time_left(t0 + 2min) == 5min);
}

TEST_CASE("Nothing expires while the timer is stopped", "[idle]") {
    IdleTimer timer(5min);

    SECTION("never started") {}
    SECTION("stopped before the time was up") {
        timer.start(t0);
        timer.stop();
    }
    SECTION("stopped after the time was up") {
        timer.start(t0);
        REQUIRE(timer.expired(t0 + 6min));
        timer.stop();
    }
    SECTION("stopped twice") {
        timer.start(t0);
        timer.stop();
        timer.stop();
    }

    CHECK_FALSE(timer.expired(t0 + 24h));
    CHECK_FALSE(timer.time_left(t0 + 24h).has_value());

    timer.activity(t0 + 24h); // must not start it
    CHECK_FALSE(timer.expired(t0 + 48h));
    CHECK_FALSE(timer.time_left(t0 + 48h).has_value());
}

TEST_CASE("Starting gives the full time", "[idle]") {
    IdleTimer timer(5min);
    timer.start(t0);

    SECTION("after a stop") {
        timer.stop();
        timer.start(t0 + 1h);
    }
    SECTION("after the time was up") {
        REQUIRE(timer.expired(t0 + 1h));
        timer.start(t0 + 1h);
    }
    SECTION("while still running") {
        timer.start(t0 + 1min);
        timer.start(t0 + 1h);
    }

    CHECK(timer.time_left(t0 + 1h) == 5min);
    CHECK_FALSE(timer.expired(t0 + 1h + 5min - tick));
    CHECK(timer.expired(t0 + 1h + 5min));
}

TEST_CASE("The limit can be changed", "[idle]") {
    IdleTimer timer(5min);
    REQUIRE(timer.limit() == 5min);

    SECTION("before starting") {
        timer.set_limit(1min);
        timer.start(t0);
        CHECK(timer.limit() == 1min);
        CHECK_FALSE(timer.expired(t0 + 1min - tick));
        CHECK(timer.expired(t0 + 1min));
    }
    SECTION("to a shorter one while running, counting from the last activity") {
        timer.start(t0);
        timer.activity(t0 + 1min);
        timer.set_limit(2min);
        CHECK(timer.time_left(t0 + 2min) == 1min);
        CHECK(timer.expired(t0 + 3min));
    }
    SECTION("to one that has already passed") {
        timer.start(t0);
        REQUIRE_FALSE(timer.expired(t0 + 3min));
        timer.set_limit(2min);
        CHECK(timer.expired(t0 + 3min));
        CHECK(timer.time_left(t0 + 3min) == 0min);
    }
    SECTION("to a longer one while running") {
        timer.start(t0);
        timer.set_limit(10min);
        CHECK_FALSE(timer.expired(t0 + 10min - tick));
        CHECK(timer.expired(t0 + 10min));
    }
    SECTION("without starting a stopped timer") {
        timer.set_limit(1min);
        CHECK_FALSE(timer.expired(t0 + 24h));
    }
}

TEST_CASE("The largest possible limit never expires", "[idle]") {
    IdleTimer timer(IdleTimer::Clock::duration::max());
    timer.start(t0);
    CHECK_FALSE(timer.expired(t0 + 24h));
    CHECK(timer.time_left(t0) == IdleTimer::Clock::duration::max());
}

TEST_CASE("A limit of zero or less is refused", "[idle]") {
    CHECK_THROWS_AS(IdleTimer(0s), std::invalid_argument);
    CHECK_THROWS_AS(IdleTimer(-1s), std::invalid_argument);

    IdleTimer timer(5min);
    timer.start(t0);
    CHECK_THROWS_AS(timer.set_limit(0s), std::invalid_argument);
    CHECK_THROWS_AS(timer.set_limit(-tick), std::invalid_argument);
    CHECK(timer.limit() == 5min); // unchanged
    CHECK_FALSE(timer.expired(t0 + 4min));
    CHECK(timer.expired(t0 + 5min));
}
