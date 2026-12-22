cmake_minimum_required(VERSION 3.24)
project(nativep2p_consumer LANGUAGES CXX)

find_package(nativep2p 0.4 CONFIG REQUIRED)
add_executable(desktop_sdk main.cpp)
target_compile_features(desktop_sdk PRIVATE cxx_std_17)
target_compile_definitions(desktop_sdk PRIVATE EXPECTED_VERSION="${nativep2p_VERSION}")
target_link_libraries(desktop_sdk PRIVATE nativep2p::p2p_webrtc nativep2p::p2p_capi)

enable_testing()
add_test(NAME run_installed_sdk COMMAND desktop_sdk)
