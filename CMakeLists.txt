
cmake_minimum_required(VERSION 3.25)

project(PassWall VERSION 1.29.0 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOUIC_SEARCH_PATHS "${CMAKE_CURRENT_SOURCE_DIR}/src/gui/forms")

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(Qt6 REQUIRED COMPONENTS DBus)
    add_library(passwall_linux_session STATIC
        src/platform/linux_session_monitor.hpp
        src/platform/linux_session_monitor.cpp
        src/platform/logind_dbus_backend.cpp
        src/platform/linux_instance_lock.hpp
        src/platform/linux_instance_lock.cpp
        src/platform/session_lock_service.hpp
        src/platform/session_lock_service.cpp
    )
    target_include_directories(passwall_linux_session PUBLIC src)
    target_link_libraries(passwall_linux_session PUBLIC Qt6::DBus)
endif()
find_package(SQLite3 REQUIRED)
if(NOT TARGET SQLite3::SQLite3)
    add_library(SQLite3::SQLite3 ALIAS SQLite::SQLite3)
endif()
find_package(GTest REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

# Cooperative exclusion shared by ALL vault connections and keyless workers.
add_library(passwall_vault_operations STATIC src/storage/vault_operation_guard.cpp)
target_include_directories(passwall_vault_operations PUBLIC src)
target_link_libraries(passwall_vault_operations PUBLIC Qt6::Core)

# Verification de l'environnement
add_executable(passwall_env_check
    src/core/environment_check.cpp
)
target_link_libraries(passwall_env_check PRIVATE
    PkgConfig::SODIUM
    SQLite3::SQLite3
)

# Tests automatises
enable_testing()

add_executable(passwall_tests
    tests/isolated_vault_settings.cpp
    tests/test_environment.cpp
    tests/test_credential_service.cpp
    tests/test_vault_operation_guard.cpp
    tests/test_password_generator.cpp
    tests/test_site_matcher.cpp
    src/core/site_matcher.cpp
    src/core/crypto_engine.cpp
    src/storage/vault_storage.cpp
    src/storage/sqlite_connection_config.cpp
    src/services/vault_key_service.cpp
    src/services/vault_lifecycle_service.cpp
    src/services/credential_service.cpp
    src/native/entry_id_parser.cpp
    tests/test_entry_id_parser.cpp
    tests/test_native_request_processor.cpp
    src/native/native_request_processor.cpp
    tests/test_native_bridge_server.cpp
    src/native/native_bridge_server.cpp
)

target_include_directories(passwall_tests PRIVATE src)

target_link_libraries(passwall_tests PRIVATE
    passwall_vault_operations
    GTest::gtest_main
    Qt6::Core
    Qt6::Network
    PkgConfig::SODIUM
    SQLite3::SQLite3
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Injection locale aux tests : panne d'allocation pendant une copie,
    # observation des effacements et interruption avant COMMIT SQLite.
    target_sources(passwall_tests PRIVATE tests/test_credential_service_memory.cpp)
    target_link_options(passwall_tests PRIVATE
        -Wl,--wrap=_Znwm
        -Wl,--wrap=sodium_malloc
        -Wl,--wrap=sodium_mlock
        -Wl,--wrap=sodium_mprotect_noaccess
        -Wl,--wrap=sodium_memzero
        -Wl,--wrap=sqlite3_exec
        -Wl,--wrap=sqlite3_extended_errcode
        -Wl,--wrap=sqlite3_txn_state
        -Wl,--wrap=sqlite3_set_authorizer
        -Wl,--wrap=sqlite3_step
        -Wl,--wrap=sqlite3_close_v2)
endif()

include(GoogleTest)
gtest_discover_tests(passwall_tests)

# R5b: V2 cryptographic component.
add_library(passwall_v2_core STATIC EXCLUDE_FROM_ALL src/core/vault_v2.cpp)
target_include_directories(passwall_v2_core PUBLIC src)
target_link_libraries(passwall_v2_core PUBLIC PkgConfig::SODIUM)
add_executable(passwall_v2_tests tests/test_vault_v2.cpp src/core/crypto_engine.cpp
    src/storage/sqlite_connection_config.cpp src/storage/vault_v2_content.cpp
    src/services/vault_v2_session.cpp tests/test_vault_v2_session.cpp
    src/services/v2_backup_authority.cpp tests/test_v2_backup_authority.cpp)
target_link_libraries(passwall_v2_tests PRIVATE passwall_v2_core Qt6::Core GTest::gtest_main SQLite3::SQLite3 passwall_vault_operations)
target_compile_definitions(passwall_v2_tests PRIVATE
    PASSWALL_V2_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/reference_vectors/passwall_R5a_reference_vectors.json")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(passwall_v2_tests PRIVATE PASSWALL_V2_FAULT_INJECTION)
    target_link_options(passwall_v2_tests PRIVATE
        -Wl,--wrap=sodium_malloc -Wl,--wrap=sodium_free
        -Wl,--wrap=sodium_mlock -Wl,--wrap=sodium_mprotect_noaccess
        -Wl,--wrap=sqlite3_exec -Wl,--wrap=fsync)
endif()
gtest_discover_tests(passwall_v2_tests)

# Local metadata/preferences only: no keys or credentials in QSettings.
add_library(passwall_vault_preferences STATIC src/services/vault_preferences_store.cpp
    src/services/vault_file_identity.cpp
    src/services/ui_preferences_store.cpp)
target_include_directories(passwall_vault_preferences PUBLIC src)
target_link_libraries(passwall_vault_preferences PUBLIC Qt6::Core SQLite3::SQLite3 passwall_vault_operations)
# One restoration authorization implementation; only the direct test binary
# compiles it separately to expose its private issuer to the test fixture.
add_library(passwall_restore_authorization OBJECT src/services/vault_replacement_authorization.cpp)
target_include_directories(passwall_restore_authorization PRIVATE src)
target_link_libraries(passwall_restore_authorization PRIVATE Qt6::Core SQLite3::SQLite3)
target_link_libraries(passwall_tests PRIVATE passwall_vault_preferences)
add_executable(passwall_preferences_tests
    tests/isolated_vault_settings.cpp
    tests/test_vault_preferences_store.cpp
    src/storage/vault_storage.cpp
    src/storage/sqlite_connection_config.cpp)
target_link_libraries(passwall_preferences_tests PRIVATE
    passwall_vault_preferences GTest::gtest_main)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(passwall_preferences_tests PRIVATE
        -Wl,--wrap=_ZNK9QSettings6statusEv)
endif()
gtest_discover_tests(passwall_preferences_tests)

# Ordinary installation-wide backup preferences. They remain distinct from
# the historical vault registry and are consumed by the production
# generational coordinator.
add_library(passwall_global_backup_preferences STATIC EXCLUDE_FROM_ALL
    src/services/global_backup_preferences_store.cpp)
target_include_directories(passwall_global_backup_preferences PUBLIC src)
target_link_libraries(passwall_global_backup_preferences PUBLIC Qt6::Core)
find_package(Qt6 REQUIRED COMPONENTS Test)
add_executable(passwall_global_backup_preferences_tests
    tests/test_global_backup_preferences_store.cpp)
target_link_libraries(passwall_global_backup_preferences_tests PRIVATE
    passwall_global_backup_preferences Qt6::Test GTest::gtest_main)
gtest_discover_tests(passwall_global_backup_preferences_tests)

# Global-preferences UI used by the production generational MainWindow.
add_library(passwall_global_backup_preferences_gui STATIC EXCLUDE_FROM_ALL
    src/gui/global_backup_preferences_dialog.hpp
    src/gui/global_backup_preferences_dialog.cpp
    src/gui/global_backup_preferences_controller.hpp
    src/gui/global_backup_preferences_controller.cpp)
target_include_directories(passwall_global_backup_preferences_gui PUBLIC src)
target_link_libraries(passwall_global_backup_preferences_gui PUBLIC
    passwall_global_backup_preferences Qt6::Widgets)
add_executable(passwall_global_backup_preferences_gui_tests
    tests/test_global_backup_preferences_gui.cpp)
target_link_libraries(passwall_global_backup_preferences_gui_tests PRIVATE
    passwall_global_backup_preferences_gui GTest::gtest)
gtest_discover_tests(passwall_global_backup_preferences_gui_tests
    DISCOVERY_MODE PRE_TEST
    PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Isolated SQLite resource faults: reuse linker injection without changing
    # production APIs or the existing credential-memory test wrappers.
    add_executable(passwall_storage_tests
        tests/test_vault_storage_resources.cpp
        src/storage/vault_storage.cpp
        src/storage/sqlite_connection_config.cpp
        src/services/credential_service.cpp
        src/services/vault_lifecycle_service.cpp
        src/services/vault_key_service.cpp
        src/core/crypto_engine.cpp)
    target_include_directories(passwall_storage_tests PRIVATE src)
    target_link_libraries(passwall_storage_tests PRIVATE
        GTest::gtest_main Qt6::Core SQLite3::SQLite3 PkgConfig::SODIUM passwall_vault_preferences)
    target_link_options(passwall_storage_tests PRIVATE
        -Wl,--wrap=_Znwm
        -Wl,--wrap=sqlite3_open_v2
        -Wl,--wrap=sqlite3_db_config
        -Wl,--wrap=sqlite3_enable_load_extension
        -Wl,--wrap=sqlite3_limit
        -Wl,--wrap=sqlite3_set_authorizer
        -Wl,--wrap=sqlite3_busy_timeout
        -Wl,--wrap=sqlite3_close_v2
        -Wl,--wrap=sqlite3_prepare_v2
        -Wl,--wrap=sqlite3_step
        -Wl,--wrap=sqlite3_finalize
        -Wl,--wrap=sqlite3_exec
        -Wl,--wrap=sqlite3_errmsg
        -Wl,--wrap=sqlite3_free
        -Wl,--wrap=fsync
        -Wl,--wrap=unlink)
    gtest_discover_tests(passwall_storage_tests)

    # Keyless snapshot engine: no Widgets, vault keys or application integration.
    add_library(passwall_vault_snapshot STATIC
        src/services/vault_snapshot_service.cpp
        src/services/backup_filesystem_policy.hpp
        src/storage/sqlite_connection_config.cpp
        src/storage/vault_storage.cpp)
    target_include_directories(passwall_vault_snapshot PUBLIC src)
    target_link_libraries(passwall_vault_snapshot PUBLIC SQLite3::SQLite3 passwall_vault_operations)
    target_link_libraries(passwall_vault_preferences PUBLIC passwall_vault_snapshot)
    # Physical identity inspection uses the shared SQLite policy. The
    # keyless snapshot engine no longer depends on the preferences store.

    # Binds each production generational request to its physical source,
    # family, installation series and destination, then exposes only a guarded
    # one-shot admission into the existing backup driver.
    add_library(passwall_backup_destination STATIC EXCLUDE_FROM_ALL
        src/services/backup_series_identity.cpp
        src/services/backup_series_inspector.cpp
        src/services/backup_destination_preparer.cpp)
    target_include_directories(passwall_backup_destination PUBLIC src)
    target_link_libraries(passwall_backup_destination PUBLIC
        passwall_global_backup_preferences passwall_vault_snapshot
        passwall_vault_preferences Qt6::Core)
    # A generational series has no safe substitute for the stable, scoped
    # systemd identity.  Do not leave a build that can compose the real path
    # with a run-time-only missing dependency: configuration must fail first.
    # Tests may still inject an identity into the derivation API, but the
    # production composition always resolves this system identity.
    pkg_check_modules(SYSTEMD_ID128 REQUIRED IMPORTED_TARGET "libsystemd>=233")
    target_compile_definitions(passwall_backup_destination PRIVATE
        PASSWALL_HAS_SYSTEMD_ID128)
    target_link_libraries(passwall_backup_destination PRIVATE
        PkgConfig::SYSTEMD_ID128)
    add_executable(passwall_backup_destination_tests
        tests/test_backup_series_identity.cpp
        tests/test_backup_series_inspector.cpp
        tests/test_backup_destination_preparer.cpp)
    target_link_libraries(passwall_backup_destination_tests PRIVATE
        passwall_backup_destination GTest::gtest)
    gtest_discover_tests(passwall_backup_destination_tests)

    add_executable(passwall_snapshot_tests
        tests/test_vault_snapshot_service.cpp
        src/core/crypto_engine.cpp
        src/services/vault_key_service.cpp
        src/services/vault_lifecycle_service.cpp
        src/services/credential_service.cpp)
    target_link_libraries(passwall_snapshot_tests PRIVATE
        passwall_vault_snapshot passwall_vault_preferences GTest::gtest_main Qt6::Core PkgConfig::SODIUM)
    target_link_options(passwall_snapshot_tests PRIVATE
        -Wl,--wrap=_Znwm
        -Wl,--wrap=_ZNSt6chrono3_V212steady_clock3nowEv
        -Wl,--wrap=sqlite3_open_v2
        -Wl,--wrap=sqlite3_close
        -Wl,--wrap=sqlite3_close_v2
        -Wl,--wrap=sqlite3_prepare_v2
        -Wl,--wrap=sqlite3_finalize
        -Wl,--wrap=sqlite3_exec
        -Wl,--wrap=sqlite3_set_authorizer
        -Wl,--wrap=sqlite3_step
        -Wl,--wrap=sqlite3_backup_init
        -Wl,--wrap=sqlite3_backup_step
        -Wl,--wrap=sqlite3_backup_finish
        -Wl,--wrap=fstatfs
        -Wl,--wrap=fsync
        -Wl,--wrap=linkat
        -Wl,--wrap=renameat2
        -Wl,--wrap=unlinkat)
    gtest_discover_tests(passwall_snapshot_tests)

    # Single capability-scoped engine shared by direct and delegated execution.
    # Deliberately separate from the keyless snapshot/backup binaries.
    add_library(passwall_vault_replacement STATIC
        src/storage/vault_v2_content.cpp
        src/services/vault_replacement_service.cpp
        src/services/credential_service.cpp
        src/services/vault_key_service.cpp
        src/core/crypto_engine.cpp)
    target_include_directories(passwall_vault_replacement PUBLIC src)
    target_link_libraries(passwall_vault_replacement PUBLIC passwall_vault_snapshot
        passwall_vault_preferences passwall_v2_core PkgConfig::SODIUM)

    # Restore-only secret transport and supervisor; keyless backup stays separate.
    add_library(passwall_restore_driver STATIC
        src/services/restore_job.hpp src/services/restore_job.cpp
        src/services/restore_executable_trust.hpp src/services/restore_executable_trust.cpp)
    target_include_directories(passwall_restore_driver PUBLIC src)
    target_link_libraries(passwall_restore_driver PUBLIC passwall_vault_replacement Qt6::Core)
    add_executable(passwall_restore_worker src/services/restore_worker_main.cpp)
    target_sources(passwall_restore_worker PRIVATE $<TARGET_OBJECTS:passwall_restore_authorization>)
    target_link_libraries(passwall_restore_worker PRIVATE passwall_restore_driver)

    # One instrumented worker, never installed, using production authorization.
    foreach(worker_target passwall_restore_worker_test)
        add_executable(${worker_target} src/services/restore_worker_main.cpp tests/restore_worker_memory_probe.cpp)
        target_link_libraries(${worker_target} PRIVATE passwall_restore_driver)
        target_link_options(${worker_target} PRIVATE
            -Wl,--wrap=sodium_malloc -Wl,--wrap=sodium_free -Wl,--wrap=send)
        target_compile_definitions(${worker_target} PRIVATE PASSWALL_RESTORE_WORKER_TESTING
            RESTORE_TEST_PARENT="$<TARGET_FILE:passwall_restore_job_tests>"
            RESTORE_GUI_PARENT="$<TARGET_FILE:passwall_gui_tests>"
            RESTORE_V2_GUI_PARENT="$<TARGET_FILE:passwall_v2_gui_tests>"
            RESTORE_ENGINE_PARENT="$<TARGET_FILE:passwall_replacement_tests>")
    endforeach()
    target_sources(passwall_restore_worker_test PRIVATE $<TARGET_OBJECTS:passwall_restore_authorization>)
    add_executable(passwall_restore_job_tests tests/test_restore_job.cpp tests/isolated_vault_settings.cpp)
    # Compile-only boundary assertions, deliberately not linked (stand-in names).
    add_library(passwall_restore_issuer_probe OBJECT tests/restore_issuer_boundary_probe.cpp)
    target_include_directories(passwall_restore_issuer_probe PRIVATE src)
    target_link_libraries(passwall_restore_issuer_probe PRIVATE Qt6::Core)
    target_sources(passwall_restore_job_tests PRIVATE $<TARGET_OBJECTS:passwall_restore_authorization>)
    target_link_libraries(passwall_restore_job_tests PRIVATE passwall_restore_driver GTest::gtest Qt6::Core)
    target_link_options(passwall_restore_job_tests PRIVATE -Wl,--wrap=sodium_malloc -Wl,--wrap=sodium_free)
    target_compile_definitions(passwall_restore_job_tests PRIVATE
        RESTORE_REAL_WORKER="$<TARGET_FILE:passwall_restore_worker>"
        RESTORE_GUI_TEST_PROGRAM="$<TARGET_FILE:passwall_gui_tests>"
        RESTORE_TEST_WORKER="$<TARGET_FILE:passwall_restore_worker_test>")
    add_dependencies(passwall_restore_job_tests passwall_restore_worker passwall_restore_worker_test passwall_restore_issuer_probe)
    gtest_discover_tests(passwall_restore_job_tests)

    # Isolated contract issuer, compiled only into this executable. Production
    # authorization has no public factory or boolean cleanup assertion.
    add_executable(passwall_replacement_tests tests/test_vault_replacement.cpp
        tests/test_vault_replacement_engine.cpp
        src/storage/vault_v2_content.cpp
        src/services/vault_v2_session.cpp
        tests/isolated_vault_settings.cpp
        src/services/vault_file_identity.cpp
        src/services/vault_replacement_authorization.cpp
        src/services/vault_replacement_service.cpp
        src/services/restore_job.hpp src/services/restore_job.cpp
        src/services/restore_executable_trust.hpp src/services/restore_executable_trust.cpp
        src/services/vault_lifecycle_service.cpp
        src/services/credential_service.cpp
        src/services/vault_key_service.cpp src/core/crypto_engine.cpp)
    target_compile_definitions(passwall_replacement_tests PRIVATE PASSWALL_REPLACEMENT_TESTING
        RESTORE_ENGINE_TEST_WORKER="$<TARGET_FILE:passwall_restore_worker_test>")
    add_dependencies(passwall_replacement_tests passwall_restore_worker_test)
    target_link_libraries(passwall_replacement_tests PRIVATE passwall_vault_preferences
        passwall_vault_snapshot passwall_global_backup_preferences passwall_v2_core GTest::gtest Qt6::Core PkgConfig::SODIUM)
    target_link_options(passwall_replacement_tests PRIVATE -Wl,--wrap=fsync -Wl,--wrap=renameat2
        -Wl,--wrap=sodium_malloc -Wl,--wrap=sodium_free
        -Wl,--wrap=sqlite3_step
        -Wl,--wrap=crypto_aead_xchacha20poly1305_ietf_decrypt -Wl,--wrap=fstatfs
        -Wl,--wrap=sqlite3_backup_step -Wl,--wrap=linkat)
    gtest_discover_tests(passwall_replacement_tests)

    # Real production store, snapshot engine, CRUD and transient authorization.
    # The issuer friend is restricted to this separate test executable and
    # does not enable the historical restoration or registry compositions.
    add_executable(passwall_production_admission_tests
        tests/test_production_admission.cpp tests/isolated_vault_settings.cpp
        src/services/vault_lifecycle_service.cpp
        src/services/vault_replacement_authorization.cpp)
    target_compile_definitions(passwall_production_admission_tests PRIVATE PASSWALL_REPLACEMENT_TESTING)
    target_link_libraries(passwall_production_admission_tests PRIVATE
        passwall_vault_replacement GTest::gtest Qt6::Core PkgConfig::SODIUM)
    gtest_discover_tests(passwall_production_admission_tests)

    # Short-lived keyless backup process and standalone asynchronous Qt driver.
    # Two keyless copy modes (exclusive export / shared snapshot).
    add_library(passwall_backup_publication_verifier STATIC
        src/services/backup_publication_verifier.cpp)
    target_include_directories(passwall_backup_publication_verifier PUBLIC src)
    target_link_libraries(passwall_backup_publication_verifier PUBLIC Qt6::Core)
    # Explicit destructive generational rotation service. It is invoked only
    # after a confirmed generational publication by its GUI controller.
    add_library(passwall_backup_series_rotation STATIC EXCLUDE_FROM_ALL
        src/services/backup_series_rotation_service.cpp)
    target_include_directories(passwall_backup_series_rotation PUBLIC src)
    target_link_libraries(passwall_backup_series_rotation PUBLIC
        passwall_backup_destination passwall_backup_publication_verifier Qt6::Core)
    # CTest discovers each GTest as a separate process; keep any ordinary
    # settings isolated from the real application.
    add_executable(passwall_backup_series_rotation_tests
        tests/test_backup_series_rotation_service.cpp
        tests/isolated_vault_settings.cpp)
    target_link_libraries(passwall_backup_series_rotation_tests PRIVATE
        passwall_backup_series_rotation GTest::gtest_main)
    target_link_options(passwall_backup_series_rotation_tests PRIVATE
        -Wl,--wrap=unlinkat -Wl,--wrap=fsync -Wl,--wrap=fstatfs)
    gtest_discover_tests(passwall_backup_series_rotation_tests)
    # V2 worker uses the public-only proof API; no key is sent to the worker.
    set(backup_worker_v2_sources src/services/v2_backup_candidate.cpp
        src/storage/vault_v2_content.cpp src/core/crypto_engine.cpp)
    target_sources(passwall_backup_series_rotation PRIVATE ${backup_worker_v2_sources})
    target_link_libraries(passwall_backup_series_rotation PUBLIC passwall_v2_core)
    add_executable(passwall_backup_worker src/services/backup_worker_main.cpp ${backup_worker_v2_sources})
    target_link_libraries(passwall_backup_worker PRIVATE
        passwall_vault_snapshot passwall_backup_publication_verifier passwall_v2_core)
    add_library(passwall_backup_driver STATIC
        src/services/backup_job.hpp src/services/backup_job.cpp)
    target_include_directories(passwall_backup_driver PUBLIC src)
    target_link_libraries(passwall_backup_driver PUBLIC Qt6::Core passwall_vault_operations
        passwall_backup_publication_verifier passwall_v2_core)
    # 2I-4B: the prepared destination owns the single snapshot capability until
    # its final owner-thread admission transfers it into BackupJob.
    target_link_libraries(passwall_backup_destination PUBLIC passwall_backup_driver)
    add_library(passwall_automatic_backup STATIC
        src/services/automatic_backup_coordinator.hpp src/services/automatic_backup_coordinator.cpp
        src/services/v2_backup_authority.cpp src/services/vault_v2_session.cpp
        src/storage/vault_v2_content.cpp src/core/crypto_engine.cpp)
    target_include_directories(passwall_automatic_backup PUBLIC src)
    # The production coordinator owns the single immutable generational queue.
    target_link_libraries(passwall_automatic_backup PUBLIC
        passwall_backup_destination passwall_backup_driver passwall_vault_preferences passwall_v2_core)
    add_executable(passwall_automatic_backup_tests tests/test_automatic_backup.cpp
        src/services/credential_service.cpp src/services/vault_key_service.cpp src/core/crypto_engine.cpp)
    target_link_libraries(passwall_automatic_backup_tests PRIVATE
        passwall_automatic_backup GTest::gtest PkgConfig::SODIUM)
    target_link_options(passwall_automatic_backup_tests PRIVATE
        -Wl,--wrap=fstatfs
        -Wl,--wrap=_ZN8QProcess4killEv -Wl,--wrap=_ZN8QProcess9terminateEv)
    target_compile_definitions(passwall_automatic_backup_tests PRIVATE
        AUTO_REAL_WORKER="$<TARGET_FILE:passwall_backup_worker>"
        AUTO_FAKE_WORKER="$<TARGET_FILE:passwall_fake_backup_worker>"
        AUTO_PROBE_WORKER="$<TARGET_FILE:passwall_backup_worker_probe>")
    add_dependencies(passwall_automatic_backup_tests passwall_backup_worker
        passwall_fake_backup_worker passwall_backup_worker_probe)
    gtest_discover_tests(passwall_automatic_backup_tests)

    add_executable(passwall_fake_backup_worker tests/fake_backup_worker.cpp)
    target_include_directories(passwall_fake_backup_worker PRIVATE src)
    target_link_libraries(passwall_fake_backup_worker PRIVATE passwall_backup_publication_verifier)
    target_compile_definitions(passwall_backup_destination_tests PRIVATE
        INITIAL_FAKE_BACKUP_WORKER="$<TARGET_FILE:passwall_fake_backup_worker>")
    add_dependencies(passwall_backup_destination_tests passwall_fake_backup_worker)
    add_executable(passwall_backup_worker_probe
        src/services/backup_worker_main.cpp tests/backup_worker_faults.cpp ${backup_worker_v2_sources})
    target_link_libraries(passwall_backup_worker_probe PRIVATE
        passwall_vault_snapshot passwall_backup_publication_verifier passwall_v2_core)
    target_link_options(passwall_backup_worker_probe PRIVATE
        -Wl,--wrap=sqlite3_open_v2 -Wl,--wrap=sqlite3_backup_step
        -Wl,--wrap=linkat -Wl,--wrap=fsync -Wl,--wrap=fstatat -Wl,--wrap=unlinkat
        -Wl,--wrap=read -Wl,--wrap=write)
    add_executable(passwall_v2_backup_worker_tests tests/test_v2_backup_worker.cpp
        src/services/vault_v2_session.cpp src/services/v2_backup_authority.cpp
        src/storage/vault_v2_content.cpp src/core/crypto_engine.cpp)
    target_link_libraries(passwall_v2_backup_worker_tests PRIVATE GTest::gtest Qt6::Core
        passwall_vault_snapshot passwall_v2_core passwall_backup_publication_verifier passwall_backup_driver)
    target_compile_definitions(passwall_v2_backup_worker_tests PRIVATE
        V2_REAL_WORKER="$<TARGET_FILE:passwall_backup_worker>"
        V2_PROBE_WORKER="$<TARGET_FILE:passwall_backup_worker_probe>")
    target_link_options(passwall_v2_backup_worker_tests PRIVATE
        -Wl,--wrap=_ZN8QProcess4killEv -Wl,--wrap=_ZN8QProcess9terminateEv)
    add_dependencies(passwall_v2_backup_worker_tests passwall_backup_worker passwall_backup_worker_probe)
    gtest_discover_tests(passwall_v2_backup_worker_tests)
    add_executable(passwall_v2_backup_coordinator_tests tests/test_v2_backup_coordinator.cpp
        src/services/credential_service.cpp src/services/vault_key_service.cpp src/core/crypto_engine.cpp)
    target_link_libraries(passwall_v2_backup_coordinator_tests PRIVATE
        passwall_automatic_backup passwall_backup_series_rotation GTest::gtest PkgConfig::SODIUM)
    target_compile_definitions(passwall_v2_backup_coordinator_tests PRIVATE
        V2_COORD_REAL_WORKER="$<TARGET_FILE:passwall_backup_worker>"
        V2_COORD_PROBE_WORKER="$<TARGET_FILE:passwall_backup_worker_probe>")
    add_dependencies(passwall_v2_backup_coordinator_tests passwall_backup_worker passwall_backup_worker_probe)
    gtest_discover_tests(passwall_v2_backup_coordinator_tests)
    add_executable(passwall_backup_tests tests/test_backup_job.cpp
        src/core/crypto_engine.cpp src/services/vault_key_service.cpp
        src/services/vault_lifecycle_service.cpp src/services/credential_service.cpp)
    target_link_libraries(passwall_backup_tests PRIVATE passwall_backup_driver
        passwall_vault_snapshot passwall_vault_preferences GTest::gtest PkgConfig::SODIUM)
    target_link_options(passwall_backup_tests PRIVATE
        -Wl,--wrap=_ZN8QProcess4killEv -Wl,--wrap=_ZN8QProcess9terminateEv)
    target_compile_definitions(passwall_backup_tests PRIVATE
        REAL_BACKUP_WORKER="$<TARGET_FILE:passwall_backup_worker>"
        FAKE_BACKUP_WORKER="$<TARGET_FILE:passwall_fake_backup_worker>"
        PROBE_BACKUP_WORKER="$<TARGET_FILE:passwall_backup_worker_probe>")
    add_dependencies(passwall_backup_tests passwall_backup_worker
        passwall_fake_backup_worker passwall_backup_worker_probe)
    gtest_discover_tests(passwall_backup_tests PROPERTIES TIMEOUT 20)

    # Deterministic intent-before-SQL/crash tests; hooks stay in this binary.
    add_executable(passwall_dirty_tracking_tests tests/test_vault_dirty_tracking.cpp
        src/services/credential_service.cpp src/services/vault_key_service.cpp
        src/storage/vault_storage.cpp src/storage/sqlite_connection_config.cpp
        src/core/crypto_engine.cpp)
    target_include_directories(passwall_dirty_tracking_tests PRIVATE src)
    target_link_libraries(passwall_dirty_tracking_tests PRIVATE
        passwall_vault_preferences GTest::gtest PkgConfig::SODIUM)
    target_link_options(passwall_dirty_tracking_tests PRIVATE
        -Wl,--wrap=sqlite3_open_v2 -Wl,--wrap=sqlite3_exec
        -Wl,--wrap=fsync -Wl,--wrap=_ZNK9QSettings6statusEv)
    gtest_discover_tests(passwall_dirty_tracking_tests)
    foreach(regression_target passwall_storage_tests passwall_snapshot_tests passwall_backup_tests)
        target_sources(${regression_target} PRIVATE tests/isolated_vault_settings.cpp)
    endforeach()
endif()

# Mesure des performances Argon2id
add_executable(passwall_argon2_benchmark
    src/core/argon2_benchmark.cpp
)
target_link_libraries(passwall_argon2_benchmark PRIVATE
    PkgConfig::SODIUM
)

# Application graphique PassWall
add_executable(passwall_app
    src/gui/main.cpp
    src/gui/main_window.hpp
    src/gui/main_window.cpp
    src/gui/main_window_replacement.cpp
    src/gui/credential_editor_context.cpp
    src/gui/forms/main_window.ui
    src/core/site_matcher.cpp
    src/core/crypto_engine.cpp
    src/storage/vault_storage.cpp
    src/storage/sqlite_connection_config.cpp
    src/services/vault_key_service.cpp
    src/services/vault_lifecycle_service.cpp
    src/services/credential_service.cpp
    src/native/entry_id_parser.cpp
    src/native/native_request_processor.cpp
    src/native/native_bridge_server.hpp
    src/native/native_bridge_server.cpp
)

target_sources(passwall_app PRIVATE $<TARGET_OBJECTS:passwall_restore_authorization>)
target_include_directories(passwall_app PRIVATE src)
target_compile_definitions(passwall_app PRIVATE PASSWALL_VERSION="${PROJECT_VERSION}")

target_sources(passwall_app PRIVATE src/services/vault_v2_session.cpp src/storage/vault_v2_content.cpp)
target_link_libraries(passwall_app PRIVATE
    passwall_v2_core
    passwall_vault_preferences
    Qt6::Widgets
    Qt6::Network
    PkgConfig::SODIUM
    SQLite3::SQLite3
)

# Tests GUI isoles : memes implementations que l'application, donnees fictives
# et configuration QSettings redirigee vers un repertoire temporaire.
add_executable(passwall_gui_tests
    tests/test_credential_editor_lock.cpp
    tests/test_vault_preferences_gui.cpp
    src/gui/main_window.hpp
    src/gui/main_window.cpp
    src/gui/main_window_replacement.cpp
    src/gui/credential_editor_context.cpp
    src/gui/forms/main_window.ui
    src/core/site_matcher.cpp
    src/core/crypto_engine.cpp
    src/storage/vault_storage.cpp
    src/storage/sqlite_connection_config.cpp
    src/services/vault_key_service.cpp
    src/services/vault_lifecycle_service.cpp
    src/services/credential_service.cpp
    src/native/entry_id_parser.cpp
    src/native/native_request_processor.cpp
    src/native/native_bridge_server.hpp
    src/native/native_bridge_server.cpp
)
target_sources(passwall_gui_tests PRIVATE $<TARGET_OBJECTS:passwall_restore_authorization>)
target_include_directories(passwall_gui_tests PRIVATE src)
# Transitional, historical fixture binary: no production V1 fallback.
# R5c must migrate these backup/restore fixtures to the authenticated V2 path.
target_compile_definitions(passwall_gui_tests PRIVATE PASSWALL_GUI_TESTING PASSWALL_R5_LEGACY_GUI_FIXTURE)
target_link_libraries(passwall_gui_tests PRIVATE
    passwall_vault_preferences
    GTest::gtest
    Qt6::Widgets
    Qt6::Network
    PkgConfig::SODIUM
    SQLite3::SQLite3
)
gtest_discover_tests(passwall_gui_tests
    TEST_FILTER "-MainWindowEditorLockTest.RestoreParentExitProbe")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(passwall_app PRIVATE passwall_linux_session)
    add_dependencies(passwall_app passwall_backup_worker passwall_restore_worker)
    target_link_libraries(passwall_gui_tests PRIVATE passwall_linux_session)
    foreach(gui_target passwall_app passwall_gui_tests)
        target_sources(${gui_target} PRIVATE src/gui/main_window_export.cpp
            src/gui/vault_export_dialog.hpp src/gui/vault_export_dialog.cpp
            src/gui/vault_restore_dialog.hpp src/gui/vault_restore_dialog.cpp
            src/gui/vault_restore_controller.hpp src/gui/vault_restore_controller.cpp)
        target_sources(${gui_target} PRIVATE
            src/gui/generational_backup_status_controller.hpp
            src/gui/generational_backup_status_controller.cpp
            src/services/generational_backup_rotation_controller.hpp
            src/services/generational_backup_rotation_controller.cpp)
        target_link_libraries(${gui_target} PRIVATE
            passwall_backup_driver
            passwall_automatic_backup
            passwall_restore_driver
            passwall_backup_series_rotation
            passwall_global_backup_preferences_gui)
        if(gui_target STREQUAL "passwall_gui_tests")
            add_dependencies(${gui_target} passwall_backup_worker passwall_restore_worker)
        endif()
    endforeach()
    target_sources(passwall_gui_tests PRIVATE
        tests/test_manual_vault_export.cpp
        tests/test_vault_restore_gui.cpp
        tests/test_master_password_cleanup.cpp
        tests/test_linux_session_monitor.cpp
        tests/test_logind_dbus_backend.cpp
        tests/test_linux_instance_lock.cpp
        tests/test_session_lock_service.cpp
    )
    add_dependencies(passwall_gui_tests passwall_fake_backup_worker)
    add_dependencies(passwall_gui_tests passwall_restore_worker_test)
    add_dependencies(passwall_restore_job_tests passwall_gui_tests)
    target_compile_definitions(passwall_gui_tests PRIVATE
        RESTORE_TEST_WORKER="$<TARGET_FILE:passwall_restore_worker_test>")
    target_link_options(passwall_gui_tests PRIVATE
        -Wl,--wrap=_ZN8passwall8services10RestoreJob17siblingWorkerPathEv
        -Wl,--wrap=_ZN8passwall8services10RestoreJob22siblingApplicationPathEv
        -Wl,--wrap=fsync -Wl,--wrap=send -Wl,--wrap=open)
    target_compile_definitions(passwall_gui_tests PRIVATE
        EXPORT_FAKE_WORKER="$<TARGET_FILE:passwall_fake_backup_worker>")
    target_link_options(passwall_gui_tests PRIVATE
        -Wl,--wrap=_ZN8passwall8services9BackupJob17siblingWorkerPathEv
        -Wl,--wrap=_ZN8passwall8services9BackupJob13startReservedERK7QStringS4_NS_7storage19VaultOperationGuardESt8functionIFvRNS0_12BackupResultERKS6_EESt8optionalINS0_25SnapshotDirectoryIdentityEE
        -Wl,--wrap=_ZN8QProcess4killEv -Wl,--wrap=_ZN8QProcess9terminateEv)
    add_executable(passwall_instance_probe tests/linux_instance_probe.cpp)
    target_link_libraries(passwall_instance_probe PRIVATE passwall_linux_session Qt6::Network)
    add_dependencies(passwall_gui_tests passwall_instance_probe)
    # Inject poll() failures only in isolated tests, never in production.
    target_link_options(passwall_gui_tests PRIVATE -Wl,--wrap=poll)
    # Observe real Qt subscriptions and pause ONLY a private test bus.
    target_link_options(passwall_gui_tests PRIVATE
        -Wl,--wrap=_ZN15QDBusConnection7connectERK7QStringS2_S2_S2_P7QObjectPKc
        -Wl,--wrap=_ZNK15QDBusConnection9asyncCallERK12QDBusMessagei)
    # Exceptions et observation des effacements uniquement dans les tests,
    # sans point d'injection dans l'interface du service de production.
    target_link_options(passwall_gui_tests PRIVATE
        -Wl,--wrap=sodium_memzero
        -Wl,--wrap=sodium_mprotect_noaccess
        -Wl,--wrap=sqlite3_exec
        -Wl,--wrap=_ZN8passwall8services21VaultLifecycleService11createVaultERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESt17basic_string_viewIcS5_ERNS_4core12SecureBufferERS7_PNS0_17VaultFileIdentityE
        -Wl,--wrap=_ZN8passwall8services21VaultLifecycleService11unlockVaultERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEESt17basic_string_viewIcS5_ERNS_4core12SecureBufferERS7_PNS0_17VaultFileIdentityE)

    # Security checks reject group/other-writable restoration executables.
    # Build artifacts and installed production binaries therefore receive an
    # explicit mode instead of inheriting the invoking user's umask.
    function(passwall_secure_executable target)
        set(permission_script "${CMAKE_CURRENT_BINARY_DIR}/passwall-permissions-${target}-$<CONFIG>.cmake")
        file(GENERATE OUTPUT "${permission_script}" CONTENT
            "file(CHMOD \"$<TARGET_FILE:${target}>\" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)\n"
            TARGET ${target})
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -P "${permission_script}"
            COMMENT "Setting secure permissions on ${target}"
            VERBATIM)
    endfunction()
    foreach(target passwall_app passwall_restore_worker
            passwall_restore_worker_test passwall_restore_job_tests passwall_gui_tests passwall_replacement_tests)
        passwall_secure_executable(${target})
    endforeach()

    # The aggregate test build must also provide both inspected binaries.
    add_dependencies(passwall_restore_job_tests passwall_app)
    add_test(NAME RestoreProductionCompositionTest.NoHistoricalLiveTransitions
        COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DAPP=$<TARGET_FILE:passwall_app>" "-DWORKER=$<TARGET_FILE:passwall_restore_worker>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_restore_production_composition.cmake")

    add_test(NAME RestoreProductionCompositionTest.InstrumentedGuiAndWorkerUseTransientIssuer
        COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DAPP=$<TARGET_FILE:passwall_gui_tests>" "-DWORKER=$<TARGET_FILE:passwall_restore_worker_test>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_restore_production_composition.cmake")

    add_test(NAME RestoreProductionCompositionTest.DirectEngineUsesTransientIssuer
        COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DAPP=$<TARGET_FILE:passwall_replacement_tests>" "-DWORKER=$<TARGET_FILE:passwall_restore_worker_test>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_restore_production_composition.cmake")

    add_test(NAME ProductionAdmissionCompositionTest.NoHistoricalRegistryAdmission
        COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DAPP=$<TARGET_FILE:passwall_app>" "-DWORKER=$<TARGET_FILE:passwall_restore_worker>"
            "-DBACKUP=$<TARGET_FILE:passwall_backup_worker>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_production_admission_composition.cmake")
    add_test(NAME ProductionAdmissionCompositionTest.UnifiedGuiAdmission
        COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DAPP=$<TARGET_FILE:passwall_gui_tests>" "-DWORKER=$<TARGET_FILE:passwall_restore_worker_test>"
            "-DBACKUP=$<TARGET_FILE:passwall_backup_worker>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_production_admission_composition.cmake")
    add_dependencies(passwall_production_admission_tests passwall_app passwall_restore_worker passwall_backup_worker)

    # R5b is not distributable; historical restoration worker is not installed.
    install(TARGETS passwall_app
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

# Integration tests build the same V2 GUI sources and libraries as the app,
# without PASSWALL_GUI_TESTING or the legacy fixture switch.
get_target_property(v2_gui_sources passwall_app SOURCES)
list(REMOVE_ITEM v2_gui_sources src/gui/main.cpp "${CMAKE_CURRENT_SOURCE_DIR}/src/gui/main.cpp")
get_target_property(v2_gui_libs passwall_app LINK_LIBRARIES)
add_executable(passwall_v2_gui_tests ${v2_gui_sources} tests/test_vault_v2_gui.cpp)
target_include_directories(passwall_v2_gui_tests PRIVATE src tests)
target_link_libraries(passwall_v2_gui_tests PRIVATE ${v2_gui_libs} GTest::gtest)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_dependencies(passwall_v2_gui_tests passwall_backup_worker passwall_restore_worker_test)
    target_compile_definitions(passwall_v2_gui_tests PRIVATE
        V2_GUI_RESTORE_WORKER="$<TARGET_FILE:passwall_restore_worker_test>")
    # Only the test target substitutes its own trusted test executable paths.
    # The GUI control flow (including startup-only admission) remains V2.
    target_link_options(passwall_v2_gui_tests PRIVATE
        -Wl,--wrap=_ZN8passwall8services10RestoreJob17siblingWorkerPathEv
        -Wl,--wrap=_ZN8passwall8services10RestoreJob22siblingApplicationPathEv)
endif()
gtest_discover_tests(passwall_v2_gui_tests)

# Hôte natif de communication avec Firefox
add_executable(passwall_native_host
    src/native/native_host.cpp
    src/core/crypto_engine.cpp
)

target_include_directories(passwall_native_host PRIVATE src)

target_link_libraries(passwall_native_host PRIVATE
    PkgConfig::SODIUM
)

# Tests isoles du demarrage natif avec injection des erreurs POSIX a l'edition
# de liens, sans executer l'application graphique.
add_executable(passwall_native_host_tests
    tests/test_native_host_startup.cpp
    src/core/crypto_engine.cpp
)
target_include_directories(passwall_native_host_tests PRIVATE src)
target_link_libraries(passwall_native_host_tests PRIVATE
    GTest::gtest
    PkgConfig::SODIUM
)
target_link_options(passwall_native_host_tests PRIVATE
    -Wl,--wrap=access
    -Wl,--wrap=posix_spawn_file_actions_addopen
    -Wl,--wrap=posix_spawn
)
gtest_discover_tests(passwall_native_host_tests)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # The instance test starts hosts with stdin held open and sends no request.
    add_dependencies(passwall_gui_tests passwall_native_host)

    # Isolated screen-lock coordinator: no Widgets, vault code or system changes.
    add_executable(passwall_session_lock src/platform/session_lock_main.cpp)
    set_target_properties(passwall_session_lock PROPERTIES OUTPUT_NAME passwall-session-lock)
    target_link_libraries(passwall_session_lock PRIVATE Qt6::Core Qt6::DBus)

    add_executable(passwall_fake_session_locker tests/fake_session_locker.cpp)
    target_link_libraries(passwall_fake_session_locker PRIVATE Qt6::Core)
    add_executable(passwall_session_lock_test_driver src/platform/session_lock_main.cpp)
    target_link_libraries(passwall_session_lock_test_driver PRIVATE Qt6::Core Qt6::DBus)
    target_compile_definitions(passwall_session_lock_test_driver PRIVATE PASSWALL_SESSION_LOCK_TESTING)
    add_dependencies(passwall_session_lock_test_driver passwall_fake_session_locker)

    add_executable(passwall_session_lock_tests tests/test_session_lock_coordinator.cpp)
    target_include_directories(passwall_session_lock_tests PRIVATE tests)
    target_link_libraries(passwall_session_lock_tests PRIVATE GTest::gtest Qt6::Core Qt6::DBus Qt6::Network)
    target_compile_definitions(passwall_session_lock_tests PRIVATE
        PASSWALL_COORDINATOR_TEST_PROGRAM="$<TARGET_FILE:passwall_session_lock_test_driver>"
        PASSWALL_COORDINATOR_PROGRAM="$<TARGET_FILE:passwall_session_lock>"
        PASSWALL_FAKE_LOCKER_PROGRAM="$<TARGET_FILE:passwall_fake_session_locker>")
    add_dependencies(passwall_session_lock_tests passwall_session_lock_test_driver passwall_session_lock)
    gtest_discover_tests(passwall_session_lock_tests PROPERTIES TIMEOUT 15)
endif()

# Keep the regular build focused on production. Test executables and their
# standalone helpers remain available individually and through the aggregate
# target below; CTest registration is unchanged.
set(PASSWALL_CTEST_TARGETS
    passwall_tests
    passwall_v2_tests
    passwall_v2_gui_tests
    passwall_preferences_tests
    passwall_global_backup_preferences_tests
    passwall_global_backup_preferences_gui_tests
    passwall_gui_tests
    passwall_native_host_tests)
set(PASSWALL_TEST_SUPPORT_TARGETS)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND PASSWALL_CTEST_TARGETS
        passwall_storage_tests
        passwall_snapshot_tests
        passwall_backup_destination_tests
        passwall_backup_series_rotation_tests
        passwall_restore_job_tests
        passwall_replacement_tests
        passwall_production_admission_tests
        passwall_automatic_backup_tests
        passwall_backup_tests
        passwall_v2_backup_worker_tests
        passwall_v2_backup_coordinator_tests
        passwall_dirty_tracking_tests
        passwall_session_lock_tests)
    list(APPEND PASSWALL_TEST_SUPPORT_TARGETS
        passwall_restore_worker
        passwall_backup_worker
        passwall_restore_worker_test
        passwall_restore_issuer_probe
        passwall_fake_backup_worker
        passwall_backup_worker_probe
        passwall_instance_probe
        passwall_fake_session_locker
        passwall_session_lock_test_driver)
endif()

foreach(test_target IN LISTS PASSWALL_CTEST_TARGETS PASSWALL_TEST_SUPPORT_TARGETS)
    set_property(TARGET ${test_target} PROPERTY EXCLUDE_FROM_ALL TRUE)
endforeach()

add_custom_target(passwall_all_tests DEPENDS ${PASSWALL_CTEST_TARGETS})

# Independent diagnostics are opt-in development tools, not production
# dependencies. They remain buildable by their target names.
set_property(TARGET passwall_env_check PROPERTY EXCLUDE_FROM_ALL TRUE)
set_property(TARGET passwall_argon2_benchmark PROPERTY EXCLUDE_FROM_ALL TRUE)
