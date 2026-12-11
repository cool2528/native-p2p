cmake_minimum_required(VERSION 3.24)
project(native_p2p VERSION 0.2.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
foreach(cfg DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}/bin")
endforeach()
include(GNUInstallDirs)
find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL Crypto)
if(WIN32 AND OPENSSL_USE_STATIC_LIBS)
    # OpenSSL's native static build delegates these facilities to Windows.
    target_link_libraries(OpenSSL::Crypto INTERFACE ws2_32 crypt32 advapi32 user32 gdi32 bcrypt)
endif()
# Vendored v1.7.0; no dependency download occurs during configure/build.
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Static dependency" FORCE)
set(NO_TESTS ON CACHE BOOL "Do not build upstream network tests" FORCE)
set(NO_SERVER OFF CACHE BOOL "Keep STUN/TURN server" FORCE)
set(ENABLE_LOCALHOST_ADDRESS ON CACHE BOOL "Allow explicit loopback integration tests" FORCE)
add_subdirectory(third_party/libjuice EXCLUDE_FROM_ALL)
target_sources(juice PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/juice_ext.c")
target_include_directories(juice PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/libjuice/src")
# Export-friendly public include dirs for the vendored juice target.
set_target_properties(juice PROPERTIES INTERFACE_INCLUDE_DIRECTORIES
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/libjuice/include>;$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
add_library(p2p_strategy STATIC src/punch.cpp)
target_include_directories(p2p_strategy PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
add_library(p2p_crypto STATIC src/crypto.cpp)
target_include_directories(p2p_crypto PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_crypto PUBLIC OpenSSL::Crypto)
add_library(p2p_signaling STATIC src/signaling.cpp)
target_include_directories(p2p_signaling PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_signaling PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(WIN32)
    target_link_libraries(p2p_strategy PUBLIC ws2_32)
    target_link_libraries(p2p_signaling PUBLIC ws2_32)
endif()
add_library(p2p_netmap STATIC src/netmap.cpp)
target_include_directories(p2p_netmap PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_netmap PUBLIC p2p_crypto)
if(WIN32)
    target_link_libraries(p2p_netmap PUBLIC ws2_32 iphlpapi)
endif()
add_library(p2p_sdk STATIC src/sdk_config.cpp)
target_include_directories(p2p_sdk PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_sdk PUBLIC OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
    target_link_libraries(p2p_sdk PUBLIC ws2_32)
endif()
add_library(p2p_session STATIC src/session.cpp)
target_include_directories(p2p_session PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_session PUBLIC p2p_signaling p2p_crypto p2p_sdk p2p_netmap p2p_strategy LibJuice::LibJuice Threads::Threads)
add_library(p2p_capi STATIC src/nativep2p_capi.cpp)
target_include_directories(p2p_capi PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>" "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_compile_definitions(p2p_capi PRIVATE NATIVEP2P_CAPI_VERSION="${PROJECT_VERSION}")
target_link_libraries(p2p_capi PUBLIC p2p_session)
add_executable(p2p_sdk_demo src/sdk_demo_main.cpp)
target_link_libraries(p2p_sdk_demo PRIVATE p2p_session p2p_sdk)
add_library(p2p_manual STATIC src/manual_code.cpp src/manual_input.cpp src/manual_pair.cpp)
target_include_directories(p2p_manual PUBLIC include)
target_link_libraries(p2p_manual PUBLIC p2p_crypto p2p_strategy LibJuice::LibJuice Threads::Threads)
add_executable(p2p_peer src/peer_main.cpp src/stun_probe.cpp)
target_compile_definitions(p2p_peer PRIVATE NATIVEP2P_APP_VERSION="${PROJECT_VERSION}")
target_link_libraries(p2p_peer PRIVATE p2p_manual p2p_sdk)
target_link_libraries(p2p_peer PRIVATE p2p_strategy p2p_crypto p2p_signaling LibJuice::LibJuice Threads::Threads)
add_executable(p2p_signal src/signal_main.cpp)
target_link_libraries(p2p_signal PRIVATE p2p_signaling)
add_executable(p2p_ice_server src/ice_server_main.cpp)
target_include_directories(p2p_ice_server PRIVATE include)
target_link_libraries(p2p_ice_server PRIVATE LibJuice::LibJuice Threads::Threads)
add_executable(p2p_prediction_fixture tests/prediction_peer_fixture.cpp)
target_link_libraries(p2p_prediction_fixture PRIVATE p2p_strategy p2p_crypto p2p_signaling LibJuice::LibJuice Threads::Threads)
add_executable(p2p_tests tests/test_main.cpp tests/punch_tests.cpp tests/crypto_tests.cpp tests/signaling_tests.cpp tests/ice_tests.cpp tests/manual_code_tests.cpp tests/manual_input_tests.cpp tests/ice_diagnostics_tests.cpp tests/sdk_config_tests.cpp tests/identity_tests.cpp tests/netmap_tests.cpp tests/session_tests.cpp)
target_link_libraries(p2p_tests PRIVATE p2p_manual p2p_sdk p2p_netmap p2p_session p2p_capi)
target_link_libraries(p2p_tests PRIVATE p2p_strategy p2p_crypto p2p_signaling LibJuice::LibJuice Threads::Threads)
foreach(target p2p_strategy p2p_crypto p2p_signaling p2p_sdk p2p_netmap p2p_session p2p_capi p2p_sdk_demo p2p_manual p2p_peer p2p_signal p2p_ice_server p2p_prediction_fixture p2p_tests)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /EHsc /permissive- /utf-8)
        target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()
if(WIN32 AND DEFINED OPENSSL_ROOT_DIR AND NOT OPENSSL_USE_STATIC_LIBS)
    file(GLOB openssl_runtime "${OPENSSL_ROOT_DIR}/bin/libcrypto-3*.dll" "${OPENSSL_ROOT_DIR}/bin/libssl-3*.dll")
    if(openssl_runtime)
        foreach(exe p2p_peer p2p_signal p2p_ice_server p2p_prediction_fixture p2p_tests)
            add_custom_command(TARGET ${exe} POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different ${openssl_runtime} "$<TARGET_FILE_DIR:${exe}>" COMMAND_EXPAND_LISTS)
        endforeach()
    endif()
endif()
enable_testing()
add_test(NAME strategy_crypto_protocol_ice COMMAND p2p_tests)
# The delayed ICE diagnostic case deliberately waits beyond the original 39.5s PAC,
# and the session-engine suites add loopback stream/LAN exchanges on top.
set_tests_properties(strategy_crypto_protocol_ice PROPERTIES TIMEOUT 300)
if(NOT IOS AND NOT ANDROID)
    install(TARGETS p2p_peer p2p_signal p2p_ice_server p2p_sdk_demo
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    # SDK install: static libraries + headers + CMake package config so
    # downstream projects can simply find_package(nativep2p) and link
    # nativep2p::p2p_capi (or the individual p2p::* components).
    install(TARGETS p2p_strategy p2p_crypto p2p_signaling p2p_sdk p2p_netmap p2p_session p2p_capi juice
            EXPORT nativep2pTargets
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(DIRECTORY third_party/libjuice/include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(EXPORT nativep2pTargets
            FILE nativep2pTargets.cmake
            NAMESPACE nativep2p::
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nativep2p)
    include(CMakePackageConfigHelpers)
    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/cmake/NativeP2PConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/nativep2pConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nativep2p)
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/nativep2pConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion)
    install(FILES
            ${CMAKE_CURRENT_BINARY_DIR}/nativep2pConfig.cmake
            ${CMAKE_CURRENT_BINARY_DIR}/nativep2pConfigVersion.cmake
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nativep2p)
endif()
if(ANDROID)
    # libnativep2p.so: C ABI + JNI bridge for the Android package.
    add_library(nativep2p SHARED src/nativep2p_capi.cpp platform/android/src/main/cpp/nativep2p_jni.cpp)
    target_link_libraries(nativep2p PRIVATE p2p_capi)
    target_compile_definitions(nativep2p PRIVATE NATIVEP2P_CAPI_VERSION="${PROJECT_VERSION}")
endif()
