#pragma once
#include "nativep2p/webrtc.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace p2p {

struct WebRtcTurn {
    std::string url, username, credential;
};

struct WebRtcConfig {
    bool offer = false;
    std::string label = "lumen-file";
    std::vector<std::string> stun_urls;
    std::string bind_address;
    std::uint16_t port_begin = 1024;
    std::uint16_t port_end = 65535;
    std::size_t high_water = 2u * 1024 * 1024;
    std::vector<WebRtcTurn> turn_only;
};

enum class WebRtcEvent { Offer = 1, Answer, Candidate, State, Text, Binary, Writable, Error };
enum class WebRtcSend { Error = -1, Blocked = 0, Accepted = 1 };

// One reliable, ordered data channel per peer. The host owns signaling and
// creates a fresh peer (and callback context) for each negotiation generation.
// Event data, including binary bytes, is borrowed for the duration of the call.
// Events can run on different library threads. Do not block or throw. Only
// send() may be called from a callback. Serialize all control calls on the host.
class WebRtcPeer {
  public:
    using Callback = std::function<void(WebRtcEvent, std::string_view data, std::string_view mid)>;

    WebRtcPeer(WebRtcConfig config, Callback callback);
    ~WebRtcPeer();
    WebRtcPeer(const WebRtcPeer &) = delete;
    WebRtcPeer &operator=(const WebRtcPeer &) = delete;

    void start();
    void set_remote_description(bool offer, const std::string &sdp);
    void add_remote_candidate(const std::string &candidate, const std::string &mid);
    int probe_stun(const char *numeric_host, std::uint16_t port);
    np2p_rtc_stats_v1 stats();
    // Retry only Blocked, after Writable. Accepted includes queued messages.
    WebRtcSend send(std::string_view bytes, bool binary);
    void close(); // waits for in-flight callbacks, safe to repeat

    // Optional at process shutdown, only after destroying all peers.
    static void cleanup();

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
