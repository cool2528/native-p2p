#pragma once

#include "p2p/crypto.hpp"
#include "p2p/sdk_config.hpp"
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace p2p {

enum class SessionError {
    None = 0,
    InvalidConfig = 1,
    SignalingConnect = 2,
    SignalingRejected = 3,
    AuthFailed = 4,
    PairingRejected = 5,
    IceFailed = 6,
    ConnectTimeout = 7,
    PeerLeft = 8,
    ProtocolError = 9,
    Internal = 10,
};
std::string to_string(SessionError error);

// Point-in-time snapshot for supportability/telemetry. Updated by the worker
// thread; credential-bearing fields (candidates contain ICE passwords via the
// description, not via these strings) are intentionally limited to the
// selected pair lines the user already knows from events.
struct SessionDiagnostics {
    bool connected = false;
    std::string path; // "", direct, relay
    std::string ice_state;
    std::string selected_local;
    std::string selected_remote;
    std::string nat_profile; // last classification fed to prediction, if any
    std::string data_plane;  // "legacy-v1" or "quic-v1"
    std::uint64_t cwnd_bytes = 0;       // QUIC congestion window (0 on legacy)
    std::uint64_t bytes_in_flight = 0;  // QUIC in-flight bytes (0 on legacy)
    std::uint64_t datagrams_sent = 0;
    std::uint64_t datagrams_received = 0;
    std::uint64_t stream_bytes_sent = 0;     // payload bytes first transmitted
    std::uint64_t stream_bytes_received = 0; // payload bytes delivered in order
    std::uint64_t retransmits = 0;
    std::uint64_t dropped_outbound = 0; // queue-full / test loss drops
    std::uint64_t relay_bytes_transmitted = 0; // via signaling relay, both directions
    double rtt_ema_ms = 0;
    std::uint32_t ice_candidate_pairs = 0;
    std::uint32_t ice_failed_candidate_pairs = 0;
    std::uint64_t binding_requests_authenticated = 0;
    std::uint64_t check_responses_authenticated = 0;
};

struct SessionConfig {
    SdkConfig sdk;

    // NetworkBroker rendezvous.
    std::string signal_host = "127.0.0.1";
    std::uint16_t signal_port = 39001;
    bool signal_plain = true;
    std::string signal_ca_file;
    std::string signal_server_name;
    std::string signal_token;
    std::function<std::string()> signal_token_provider;
    // HTTP CONNECT proxy for corporate egress ("host:port"); empty = direct.
    std::string https_proxy;

    // LanDiscovery rendezvous: directed discovery target (tests) or broadcast.
    std::string lan_discovery_target = "255.255.255.255";

    std::string room;
    bool offer = true;
    std::string bind_address; // empty = all interfaces (dual-stack gathering)
    int udp_buffer_bytes = 4 * 1024 * 1024; // ICE socket buffers; 0 = libjuice default (1 MiB)
    int connect_timeout_seconds = 30;
    int relay_after_seconds = 10; // signaling-relay fallback delay (WssRelay mode)
    int relay_heartbeat_seconds = 10; // relay-mode heartbeat cadence; 0 disables
    // Backpressure bound for stream_write: queued-but-unacked payload bytes.
    // 0 means unlimited (not recommended for public apps).
    std::size_t stream_queue_limit_bytes = 8u * 1024 * 1024;

    // IdentityMode::PskShared key material.
    Key psk{};
    // IdentityMode::X25519Identity material. The peer public key must come from
    // an out-of-band pairing step and be pinned here before connect().
    std::array<std::uint8_t, 32> identity_seed{};
    std::array<std::uint8_t, 32> peer_identity_public{};
    // Called with the 6-digit SAS on the X25519 path; return false to abort.
    std::function<bool(const std::string &sas)> pairing_confirm;

    // Deterministic loss injection for stream retransmission tests (0 = off).
    int test_drop_percent = 0;
    std::uint32_t test_drop_seed = 1;

    // SignalingMode::External: forward each opaque frame, in order, over the
    // host's room connection. Scope submissions to this session generation.
    std::function<void(const Bytes &)> send_signal;
    // External direct sessions may yield to another transport when ICE is silent
    // after both peers finish gathering. Zero keeps the full connect deadline.
    int ice_no_response_seconds = 0;
};

struct SessionCallbacks {
    std::function<void(const std::string &state)> on_state;   // connecting|connected|failed|closed
    std::function<void(const Bytes &data)> on_datagram;
    std::function<void(std::uint32_t stream_id, const Bytes &data)> on_stream_data;
    std::function<void(std::uint32_t stream_id)> on_stream_eof;
    std::function<void(const std::string &path)> on_path; // direct|relay, on change
    std::function<void(const std::string &error)> on_error;
    // Structured twin of on_error; on_error still fires for compatibility.
    std::function<void(SessionError code, const std::string &error)> on_error_code;
};

// One paired session. All heavy work runs on a single internal thread that owns
// the rendezvous channel, cipher, and ICE agent; public send methods only
// enqueue. Callbacks fire on that thread: do not block them and do not call
// stop() from inside a callback.
class Session {
  public:
    explicit Session(SessionConfig config, SessionCallbacks callbacks);
    ~Session();
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    void start(); // spawns the worker; throws on invalid config
    // Set the expected identity after exchanging public keys, before start.
    // In-band keys require out-of-band confirmation of the SAS on both ends.
    void start_with_peer(const Key &peer_public);
    bool submit_signal(const Bytes &frame); // external signaling only
    // Tear down the current transport and re-pair on the same rendezvous
    // (fresh ICE credentials and session nonces). Queued-but-unsent
    // datagrams/app stream writes survive; in-flight stream state does not
    // (the peer sees a new sub-session). Both endpoints must restart, in any
    // order. Throws if called from inside a callback.
    void restart();
    SessionDiagnostics diagnostics() const;
    // Idempotent (not from inside a callback). Outbound datagrams still queued
    // at stop time may be dropped; stream data already handed to the transport
    // makes no delivery guarantee after stop either.
    void stop();

    // Datagram mode: payload <= 1397 bytes (AEAD channel-1 plaintext cap).
    bool send_datagram(const Bytes &data);
    // Reliable ordered stream mode: arbitrary chunking, per-stream ordering.
    bool stream_write(std::uint32_t stream_id, const Bytes &data);
    bool stream_close(std::uint32_t stream_id);

    bool connected() const;
    std::string selected_path() const; // "" until a path is selected
    const SdkConfig &sdk_config() const;
    // Replace the stream-data/eof handlers (used by the transfer layer).
    // May be called before or after start(); the previous handlers stop
    // receiving stream events. Forward raw streams via the transfer layer's
    // host handlers if they must keep flowing. Always returns true.
    bool set_stream_callbacks(SessionCallbacks callbacks);
    // Atomically stop dispatching stream callbacks (transfer teardown).
    void disable_stream_callbacks();
    // Ed25519 identity public key in X25519 mode (empty in PSK mode).
    std::array<std::uint8_t, 32> identity_public_key() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
