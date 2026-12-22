# libdatachannel v0.25.0, Mozilla Public License 2.0.
# Apply three small changes to a private build copy. Never edit the checkout
# used for version verification or mix incompatible Configuration layouts.
set(overlay "${CMAKE_CURRENT_BINARY_DIR}/rtc-src")
file(COPY "${rtc_source}/CMakeLists.txt" "${rtc_source}/cmake" "${rtc_source}/src" "${rtc_source}/include"
     DESTINATION "${overlay}" PATTERN "configuration.hpp" EXCLUDE
     PATTERN "icetransport.cpp" EXCLUDE PATTERN "icetransport.hpp" EXCLUDE)
file(COPY "${rtc_source}/deps/plog" "${rtc_source}/deps/usrsctp" DESTINATION "${overlay}/deps" PATTERN ".git" EXCLUDE)

function(ice_hook file)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${rtc_source}/${file}")
    file(READ "${rtc_source}/${file}" source)
    string(REPLACE "\r\n" "\n" source "${source}")
    set(index 1)
    while(index LESS ARGC)
        set(before "${ARGV${index}}")
        math(EXPR index "${index} + 1")
        set(after "${ARGV${index}}")
        math(EXPR index "${index} + 1")
        string(FIND "${source}" "${before}" position)
        if(position EQUAL -1)
            message(FATAL_ERROR "Unexpected libdatachannel version in ${file}")
        endif()
        string(REPLACE "${before}" "${after}" source "${source}")
    endwhile()
    file(CONFIGURE OUTPUT "${overlay}/${file}" CONTENT "@source@" @ONLY)
endfunction()

# Attach only after successful gathering, detach before juice_destroy. The
# observer owns no ICE socket and the callback's capture survives destruction.
ice_hook(include/rtc/configuration.hpp
    "#include <vector>" "#include <vector>\n#include <functional>\nstruct juice_agent;"
    "// ICE settings" "std::function<void(::juice_agent *)> onJuiceAgent;\n\t// ICE settings")
ice_hook(src/impl/icetransport.hpp
    "int mTurnServersAdded = 0;" "int mTurnServersAdded = 0;\n\tstd::function<void(juice_agent_t *)> mOnJuiceAgent;")
ice_hook(src/impl/icetransport.cpp
    "#include <algorithm>" "#include <algorithm>\n#include <juice/juice_ext.h>"
    "// ICE-TCP\n\tjuice_set_ice_tcp_mode"
    "mOnJuiceAgent = config.onJuiceAgent;
    if (config.iceTransportPolicy == TransportPolicy::Relay &&
        p2p_juice_set_relay_only(mAgent.get(), true) != JUICE_ERR_SUCCESS)
        throw std::runtime_error(\"Cannot enforce TURN-only ICE\");
    juice_set_ice_tcp_mode"
    "mAgent.reset();" "if (mOnJuiceAgent) mOnJuiceAgent(nullptr);\n\tmAgent.reset();"
    "throw std::runtime_error(\"Failed to gather local ICE candidates\");\n\t}"
    "throw std::runtime_error(\"Failed to gather local ICE candidates\");\n\t}\n\tif (mOnJuiceAgent) mOnJuiceAgent(mAgent.get());")
