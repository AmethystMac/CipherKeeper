find_package(Catch2 3 CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)

add_executable(cipherkeeper_tests
    cli_test.cpp
    clipboard_guard_test.cpp
    core_test.cpp
    crypto_test.cpp
    idle_timer_test.cpp
    item_fields_test.cpp
    item_id_test.cpp
    item_index_test.cpp
    item_test.cpp
    password_generator_test.cpp
    secure_buffer_test.cpp
    secure_string_test.cpp
    sodium_listener.cpp
    title_match_test.cpp
    vault_test.cpp
    # App code that uses no Qt, so it's tested in every preset, also those that don't build the app.
    ${PROJECT_SOURCE_DIR}/gui/src/services/clipboard_guard.cpp
    ${PROJECT_SOURCE_DIR}/gui/src/services/idle_timer.cpp
)
# core/src holds private headers the tests need: crypto/crypto_internal.hpp for known-answer tests, and
# storage/sqlite.hpp so vault tests can tamper with files directly. gui/src is for the Qt-free app code above.
target_include_directories(cipherkeeper_tests PRIVATE ${PROJECT_SOURCE_DIR}/core/src ${PROJECT_SOURCE_DIR}/gui/src)
# The original EFF wordlist, so the passphrase tests can check the embedded copy against it.
target_compile_definitions(cipherkeeper_tests
    PRIVATE CK_EFF_WORDLIST_PATH="${PROJECT_SOURCE_DIR}/core/data/eff_large_wordlist.txt"
)
target_link_libraries(cipherkeeper_tests
    PRIVATE
        cipherkeeper::core
        cipherkeeper_cli_lib
        unofficial::sqlite3::sqlite3
        Catch2::Catch2WithMain
        ck_options
)

include(Catch)
# PRE_TEST discovery runs after vcpkg has copied dependency DLLs next to the test binary on Windows.
catch_discover_tests(cipherkeeper_tests DISCOVERY_MODE PRE_TEST)
