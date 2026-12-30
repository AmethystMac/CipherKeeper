find_package(Qt6 REQUIRED COMPONENTS Widgets)
qt_standard_project_setup()

qt_add_executable(cipherkeeper_gui WIN32
    src/item_list_model.cpp
    src/item_list_model.hpp
    src/item_list_screen.cpp
    src/item_list_screen.hpp
    src/main.cpp
    src/main_window.cpp
    src/main_window.hpp
    src/qt_util.hpp
    src/unlock_screen.cpp
    src/unlock_screen.hpp
)
set_target_properties(cipherkeeper_gui PROPERTIES OUTPUT_NAME CipherKeeper)
target_link_libraries(cipherkeeper_gui PRIVATE cipherkeeper::core Qt6::Widgets ck_options)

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
