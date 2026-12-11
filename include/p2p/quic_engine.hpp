#pragma once

#include "p2p/crypto.hpp"
#include "p2p/sdk_config.hpp"
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace p2p {

enum class QuicRole { Client, Server };

struct QuicCallbacks {
    // One complete QUIC UDP payload to transmit over the ICE path.
    std::function<void(const Bytes &packet)> on_packet;
    std::function<void(std::uint32_t app_stream_id, const Bytes &data)> on_stream_data;
    std::function<void(std::uint32_t app_stream_id)> on_stream_eof;
    std::function<void(std::uint32_t app_stream_id, std::size_t acked_payload_bytes)> on_stream_acked;
    std::function<void()> on_connected;
    std::function<void(const std::string &error)> on_error;
};

struct QuicStats {
    bool connected = false;
    std::uint64_t cwnd_bytes = 0;
    std::uint64_t bytes_in_flight = 0;
    std::uint64_t bytes_sent = 0;
    double smoothed_rtt_ms = 0;
    std::uint64_t expiry_ns = 0; // ngtcp2 expiry timestamp (steady-clock nanoseconds)
};

// RFC 9000 QUIC data plane over ngtcp2 + OpenSSL 3.5+ mainline QUIC TLS.
// Pure packet-in/packet-out state machine: the Session engine feeds ICE
// datagrams in and transmits what on_packet emits. Identity is bound to the
// already-authenticated control channel: each side generates an ephemeral
// Ed25519 certificate, exchanges its SHA-256 SPKI fingerprint over the
// encrypted signaling channel, and both TLS endpoints pin that fingerprint
// (mTLS), giving channel binding plus TLS 1.3 forward secrecy for the data
// plane. Not thread-safe: one driving thread (the Session worker) only.
class QuicEngine {
  public:
    QuicEngine(QuicRole role, std::array<std::uint8_t, 32> expected_peer_fingerprint,
               const SdkConfig &tuning, QuicCallbacks callbacks);
    ~QuicEngine();
    QuicEngine(const QuicEngine &) = delete;
    QuicEngine &operator=(const QuicEngine &) = delete;

    std::array<std::uint8_t, 32> local_fingerprint() const;
    // Sets the pinned peer fingerprint (must be called before handshake).
    void set_expected_peer_fingerprint(const std::array<std::uint8_t, 32> &fingerprint);
    void start_handshake(std::uint64_t now_ms); // client only; server waits for packets
    // Returns false after a fatal error (already reported via on_error).
    bool on_packet(const Bytes &packet, std::uint64_t now_ns);
    bool stream_write(std::uint32_t app_stream_id, const Bytes &data);
    bool stream_close(std::uint32_t app_stream_id);
    void pump(std::uint64_t now_ns);
    bool connected() const;
    bool failed() const;
    QuicStats stats() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p2p
