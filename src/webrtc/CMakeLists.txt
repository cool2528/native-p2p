# The default SDK build remains offline and has no WebRTC dependency.
set(rtc_source "${PROJECT_SOURCE_DIR}/build-deps/libdatachannel")
if(NOT EXISTS "${rtc_source}/deps/usrsctp/CMakeLists.txt" OR
   NOT EXISTS "${rtc_source}/deps/plog/CMakeLists.txt" OR
   (NATIVEP2P_BUILD_WEBRTC_PROBE AND NOT EXISTS "${rtc_source}/deps/json/single_include/nlohmann/json.hpp"))
    message(FATAL_ERROR "Run python scripts/prepare_webrtc.py before enabling WebRTC")
endif()

# libdatachannel's FindLibJuice reuses the existing LibJuice::LibJuice target.
# Our juice_config_t has an extra field. Both callers must use the same headers.
set(USE_SYSTEM_JUICE ON)
set(USE_NICE OFF)
set(NO_MEDIA ON)
set(NO_WEBSOCKET ON)
set(NO_EXAMPLES ON)
set(NO_TESTS ON)
# Keep the unused upstream install target shared so its private ICE dependency
# is not re-exported a third time. Only datachannel-static is built and linked.
set(BUILD_SHARED_LIBS ON)
set(BUILD_SHARED_DEPS_LIBS OFF)
include(ice_hooks.cmake)
add_subdirectory("${overlay}" libdatachannel EXCLUDE_FROM_ALL)

add_library(p2p_webrtc STATIC webrtc.cpp webrtc_capi.cpp)
target_compile_features(p2p_webrtc PUBLIC cxx_std_17)
target_include_directories(p2p_webrtc PUBLIC
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(p2p_webrtc PRIVATE "$<BUILD_INTERFACE:LibDataChannel::LibDataChannelStatic>" "$<BUILD_INTERFACE:juice>")
if(MSVC)
    target_compile_options(datachannel-static PRIVATE /utf-8)
    target_compile_options(p2p_webrtc PRIVATE /W4 /EHsc /permissive- /utf-8)
    target_compile_definitions(p2p_webrtc PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
else()
    target_compile_options(p2p_webrtc PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(NATIVEP2P_ENABLE_WEBRTC AND NOT IOS AND NOT ANDROID)
    install(FILES "${PROJECT_SOURCE_DIR}/include/nativep2p/webrtc.h" DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/nativep2p)
    install(FILES "${PROJECT_SOURCE_DIR}/include/p2p/webrtc.hpp" DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/p2p)
    set(notices "${CMAKE_INSTALL_DATADIR}/licenses/nativep2p")
    install(FILES "${PROJECT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md" DESTINATION "${notices}")
    install(FILES "${rtc_source}/LICENSE" DESTINATION "${notices}/libdatachannel")
    install(FILES "${rtc_source}/deps/usrsctp/LICENSE.md" DESTINATION "${notices}/usrsctp")
    install(FILES "${rtc_source}/deps/plog/LICENSE" DESTINATION "${notices}/plog")
    install(TARGETS p2p_webrtc EXPORT nativep2pTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(TARGETS datachannel-static usrsctp ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    foreach(lib datachannel-static usrsctp)
        target_link_libraries(p2p_webrtc PRIVATE
            "$<INSTALL_INTERFACE:$<INSTALL_PREFIX>/${CMAKE_INSTALL_LIBDIR}/${CMAKE_STATIC_LIBRARY_PREFIX}${lib}${CMAKE_STATIC_LIBRARY_SUFFIX}>")
    endforeach()
    target_link_libraries(p2p_webrtc PRIVATE "$<INSTALL_INTERFACE:juice>" OpenSSL::SSL Threads::Threads)
    if(WIN32)
        target_link_libraries(p2p_webrtc PRIVATE ws2_32)
    endif()

    # A link manifest lets a non-CMake host consume both static SDKs, without
    # guessing build directories or loading an untrusted DLL at runtime.
    set(libs p2p_webrtc p2p_capi p2p_transfer p2p_session p2p_signaling p2p_netmap
        p2p_strategy p2p_sdk p2p_crypto p2p_quic ngtcp2_crypto_ossl_static ngtcp2_static
        datachannel-static usrsctp juice OpenSSL::SSL OpenSSL::Crypto)
    set(manifest "")
    foreach(lib IN LISTS libs)
        string(APPEND manifest "$<TARGET_LINKER_FILE:${lib}>\n")
    endforeach()
    file(GENERATE OUTPUT "${PROJECT_BINARY_DIR}/nativep2p-$<CONFIG>.txt" CONTENT "${manifest}")
    add_custom_target(p2p_desktop_sdk DEPENDS p2p_capi p2p_webrtc)
endif()
