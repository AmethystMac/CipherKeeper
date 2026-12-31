#include "services/clipboard_guard.hpp"

#include <cipherkeeper/crypto/secure_string.hpp>

#include <catch2/catch_test_macros.hpp>

#include <stdexcept>
#include <string>
#include <string_view>

using ck::SecureString;
using ck::gui::ClipboardGuard;

namespace {

// Stands in for the system clipboard. Tests change `text` to act as another program.
struct FakeClipboard {
    std::string text;
    int writes = 0;
    int clears = 0;
    bool fails = false;

    [[nodiscard]] ClipboardGuard::Clipboard functions() {
        return {.write =
                    [this](const SecureString& secret) {
                        check();
                        text = secret.view();
                        ++writes;
                    },
                .read =
                    [this] {
                        check();
                        return SecureString(text);
                    },
                .clear =
                    [this] {
                        check();
                        text.clear();
                        ++clears;
                    }};
    }

    void check() const {
        if (fails) {
            throw std::runtime_error("clipboard is busy");
        }
    }
};

} // namespace

TEST_CASE("Copying puts exactly the secret on the clipboard", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());

    // Spaces at the ends, a line break, and "é" and "€" as UTF-8 bytes.
    constexpr std::string_view secret = "  p\nw \xC3\xA9\xE2\x82\xAC ";
    guard.copy(SecureString(secret));

    CHECK(clipboard.text == secret);
    CHECK(clipboard.writes == 1);
    CHECK(clipboard.clears == 0);
}

TEST_CASE("A secret that is still on the clipboard is cleared", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());

    guard.copy(SecureString("hunter2"));
    guard.clear_if_unchanged();

    CHECK(clipboard.text.empty());
    CHECK(clipboard.clears == 1);
}

TEST_CASE("Anything else on the clipboard is left alone", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());
    guard.copy(SecureString("hunter2"));

    SECTION("other text") {
        clipboard.text = "shopping list";
    }
    SECTION("the same length") {
        clipboard.text = "hunter3";
    }
    SECTION("text that starts with the secret") {
        clipboard.text = "hunter2 and more";
    }
    SECTION("the start of the secret") {
        clipboard.text = "hunter";
    }
    SECTION("the secret in another case") {
        clipboard.text = "Hunter2";
    }
    SECTION("no text") {
        clipboard.text.clear();
    }

    const std::string before = clipboard.text;
    guard.clear_if_unchanged();

    CHECK(clipboard.text == before);
    CHECK(clipboard.clears == 0);
}

TEST_CASE("Only the last copied secret is cleared", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());
    guard.copy(SecureString("first"));
    guard.copy(SecureString("second"));
    REQUIRE(clipboard.text == "second");

    SECTION("the second one is on the clipboard") {
        guard.clear_if_unchanged();
        CHECK(clipboard.text.empty());
        CHECK(clipboard.clears == 1);
    }
    SECTION("the user put the first one back") {
        clipboard.text = "first";
        guard.clear_if_unchanged();
        CHECK(clipboard.text == "first");
        CHECK(clipboard.clears == 0);
    }
}

TEST_CASE("Clearing does nothing when no secret was copied", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());

    SECTION("the clipboard has text") {
        clipboard.text = "shopping list";
    }
    SECTION("the clipboard is empty") {
        clipboard.text.clear();
    }

    const std::string before = clipboard.text;
    guard.clear_if_unchanged();

    CHECK(clipboard.text == before);
    CHECK(clipboard.clears == 0);
}

TEST_CASE("The secret is forgotten after one check", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());
    guard.copy(SecureString("hunter2"));

    SECTION("it was cleared") {
        guard.clear_if_unchanged();
        REQUIRE(clipboard.clears == 1);
    }
    SECTION("it was left alone") {
        clipboard.text = "shopping list";
        guard.clear_if_unchanged();
        REQUIRE(clipboard.clears == 0);
    }

    // The user copies the same text themselves, so it's no longer ours to clear.
    const int clears = clipboard.clears;
    clipboard.text = "hunter2";
    guard.clear_if_unchanged();

    CHECK(clipboard.text == "hunter2");
    CHECK(clipboard.clears == clears);
}

TEST_CASE("An empty secret is not copied", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());

    SECTION("other text stays") {
        clipboard.text = "shopping list";
        guard.copy(SecureString());
        CHECK(clipboard.text == "shopping list");
        CHECK(clipboard.writes == 0);
    }
    SECTION("a secret copied before is still cleared") {
        guard.copy(SecureString("hunter2"));
        guard.copy(SecureString());
        CHECK(clipboard.text == "hunter2");
        guard.clear_if_unchanged();
        CHECK(clipboard.text.empty());
    }
}

TEST_CASE("A secret that couldn't be copied is not remembered", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());

    SECTION("nothing was copied before") {
        clipboard.fails = true;
        CHECK_THROWS_AS(guard.copy(SecureString("hunter2")), std::runtime_error);
        clipboard.fails = false;

        clipboard.text = "hunter2";
        guard.clear_if_unchanged();
        CHECK(clipboard.text == "hunter2");
        CHECK(clipboard.clears == 0);
    }
    SECTION("the secret copied before it is still cleared") {
        guard.copy(SecureString("first"));
        clipboard.fails = true;
        CHECK_THROWS_AS(guard.copy(SecureString("second")), std::runtime_error);
        clipboard.fails = false;

        REQUIRE(clipboard.text == "first");
        guard.clear_if_unchanged();
        CHECK(clipboard.text.empty());
    }
}

TEST_CASE("Clearing can be tried again if the clipboard was busy", "[clipboard]") {
    FakeClipboard clipboard;
    ClipboardGuard guard(clipboard.functions());
    guard.copy(SecureString("hunter2"));

    clipboard.fails = true;
    CHECK_THROWS_AS(guard.clear_if_unchanged(), std::runtime_error);
    REQUIRE(clipboard.text == "hunter2");

    clipboard.fails = false;
    guard.clear_if_unchanged();
    CHECK(clipboard.text.empty());
    CHECK(clipboard.clears == 1);
}
