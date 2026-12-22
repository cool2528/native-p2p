#include <nativep2p/external.h>
#include <nativep2p/webrtc.h>
#include <p2p/webrtc.hpp>

#include <string_view>

int main() {
    if (std::string_view(np2p_version()) != EXPECTED_VERSION)
        return 1;

    auto *identity = np2p_identity_create();
    if (!identity)
        return 2;
    np2p_identity_destroy(identity);

    p2p::WebRtcConfig config;
    config.bind_address = "127.0.0.1";
    {
        p2p::WebRtcPeer peer(config, [](auto, auto, auto) {});
        peer.start();
        peer.close();
    }
    np2p_rtc_cleanup();
}
