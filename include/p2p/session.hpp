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
    int connect_timeout_seconds = 30;
    int relay_after_seconds = 10; // signaling-relay fallback delay (WssRelay mode)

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
};

struct SessionCallbacks {
    std::function<void(const std::string &state)> on_state;   // connecting|connected|failed|closed
    std::function<void(const Bytes &data)> on_datagram;
    std::function<void(std::uint32_t stream_id, const Bytes &data)> on_stream_data;
    std::function<void(std::uint32_t stream_id)> on_stream_eof;
    std::function<void(const std::string &path)> on_path; // direct|relay, on change
    std::function<void(const std::string &error)> on_error;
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
    // Idempotent (not from inside a callback). Outbound datagrams still queued
    // at stop time may be dropped; stream data already handed to the transport
    // makes no delivery guarantee after stop either.
    void stop();

    // Datagram mode: payload <= 997 bytes (AEAD channel-1 plaintext cap).
    bool send_datagram(const Bytes &data);
    // Reliable ordered stream mode: arbitrary chunking, per-stream ordering.
    bool stream_write(std::uint32_t stream_id, const Bytes &data);
    bool stream_close(std::uint32_t stream_id);

    bool connected() const;
    std::string selected_path() const; // "" until a path is selected
    // Ed25519 identity public key in X25519 mode (empty in PSK mode).
    std::array<std::uint8_t, 32> identity_public_key() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
