find_package(Qt6 REQUIRED COMPONENTS Widgets)
qt_standard_project_setup()

qt_add_executable(cipherkeeper_gui WIN32
    src/app/main_window.cpp
    src/app/main_window.hpp
    src/components/controls/copy_secret.hpp
    src/components/controls/message_label.cpp
    src/components/controls/message_label.hpp
    src/components/controls/password_field.cpp
    src/components/controls/password_field.hpp
    src/components/controls/secret_field.cpp
    src/components/controls/secret_field.hpp
    src/components/panels/custom_fields_editor.cpp
    src/components/panels/custom_fields_editor.hpp
    src/components/panels/item_form.cpp
    src/components/panels/item_form.hpp
    src/main.cpp
    src/models/item_list_model.cpp
    src/models/item_list_model.hpp
    src/pages/item_editor_page.cpp
    src/pages/item_editor_page.hpp
    src/pages/item_list_page.cpp
    src/pages/item_list_page.hpp
    src/pages/unlock_page.cpp
    src/pages/unlock_page.hpp
    src/services/auto_lock.cpp
    src/services/auto_lock.hpp
    src/services/clipboard_guard.cpp
    src/services/clipboard_guard.hpp
    src/services/idle_timer.cpp
    src/services/idle_timer.hpp
    src/services/os_lock_watcher.hpp
    src/services/secret_clipboard.cpp
    src/services/secret_clipboard.hpp
    src/styles/colors.hpp
    src/util/item_type_label.hpp
    src/util/qt_util.hpp
)
set_target_properties(cipherkeeper_gui PROPERTIES OUTPUT_NAME CipherKeeper)
target_include_directories(cipherkeeper_gui PRIVATE src)
target_link_libraries(cipherkeeper_gui PRIVATE cipherkeeper::core Qt6::Widgets ck_options)

# Each system has its own way to tell apps that the computer was locked or is going to sleep.
if(WIN32)
    target_sources(cipherkeeper_gui PRIVATE src/services/os_lock_watcher/os_lock_watcher_win.cpp)
    target_link_libraries(cipherkeeper_gui PRIVATE wtsapi32)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(Qt6 REQUIRED COMPONENTS DBus)
    target_sources(cipherkeeper_gui PRIVATE
        src/services/os_lock_watcher/os_lock_watcher_linux.cpp
        src/services/os_lock_watcher/os_lock_watcher_linux.hpp
    )
    target_link_libraries(cipherkeeper_gui PRIVATE Qt6::DBus)
else()
    target_sources(cipherkeeper_gui PRIVATE src/services/os_lock_watcher/os_lock_watcher_none.cpp)
endif()

# vcpkg copies the DLLs the app links to, but not the plugins Qt loads at run time. Without the platform plugin next to
# the .exe the app can't start, and without the style plugin it loses the native Windows look.
if(WIN32)
    add_custom_command(TARGET cipherkeeper_gui POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E make_directory
            "$<TARGET_FILE_DIR:cipherkeeper_gui>/platforms" "$<TARGET_FILE_DIR:cipherkeeper_gui>/styles"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "$<TARGET_FILE:Qt6::QWindowsIntegrationPlugin>" "$<TARGET_FILE_DIR:cipherkeeper_gui>/platforms"
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "$<TARGET_FILE:Qt6::QModernWindowsStylePlugin>" "$<TARGET_FILE_DIR:cipherkeeper_gui>/styles"
        VERBATIM
    )
endif()

# Qt's AUTOMOC writes mocs_compilation.cpp into the build tree. It's generated code, so keep clang-tidy off it.
set_source_files_properties("${CMAKE_CURRENT_BINARY_DIR}/cipherkeeper_gui_autogen/mocs_compilation.cpp"
    PROPERTIES SKIP_LINTING ON
)
