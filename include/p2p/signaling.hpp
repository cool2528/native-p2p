#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace p2p {

inline constexpr std::size_t signal_max_frame_size = 64U * 1024U;

// One I/O thread owns each channel, including close/destruction. Dispatch work
// through that thread's message queue; concurrent SSL reads/writes are unsupported.
class SignalChannel final {
public:
    struct Config {
        std::string host = "127.0.0.1";
        std::uint16_t port = 39001;
        bool plain = false;
        // Optional HTTP CONNECT proxy ("host:port") for corporate egress; TLS only.
        std::string https_proxy;
        std::string ca_file;
        std::string server_name;
        int timeout_ms = 10000;
        // Optional cooperative cancellation flag polled during connect/TLS handshake.
        const std::atomic<bool>* stop_flag = nullptr;
    };

    explicit SignalChannel(const Config&);
    ~SignalChannel();
    SignalChannel(const SignalChannel&) = delete;
    SignalChannel& operator=(const SignalChannel&) = delete;

    // u32 big-endian length followed by at most 65536 payload bytes.
    void send(const std::vector<std::uint8_t>&);
    // nullopt means an inter-frame timeout. Once a frame starts, its entire
    // header and body have a fixed 5-second deadline. EOF/errors throw.
    std::optional<std::vector<std::uint8_t>> receive(int timeout_ms);
    void close() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// HELLO: "P2PS", 01, 01, role(01 offer / 02 answer), room_len:u16BE,
// token_len:u16BE, room bytes, token bytes. Room is 1..128 ASCII
// [A-Za-z0-9._-]; token is 0..1024 bytes. Invalid fields throw invalid_argument.
std::vector<std::uint8_t> make_hello(std::string_view room,
                                   std::string_view role,
                                   std::string_view token);
// READY is exactly {0x50,0x32,0x50,0x53,0x01,0x02}.
bool is_ready(const std::vector<std::uint8_t>& frame) noexcept;
// ERROR: "P2PS",01,03,message_len:u16BE,ASCII message. Invalid encodings
// are not ERROR frames. error_message returns empty for a non-ERROR frame.
bool is_error(const std::vector<std::uint8_t>& frame) noexcept;
std::string error_message(const std::vector<std::uint8_t>& frame);

// Short-lived broker tokens: "<expiry_unix>.<hex HMAC-SHA256(secret, room|role|expiry)>".
// The secret lives only on the operator/issuer side; the SDK receives a token.
std::string make_signed_token(std::string_view secret, std::string_view room, std::string_view role,
                              std::int64_t expires_unix);
bool verify_signed_token(std::string_view secret, std::string_view token, std::string_view room,
                         std::string_view role, std::int64_t now_unix);

struct BrokerConfig {
    std::string bind = "127.0.0.1";
    std::uint16_t port = 39001;
    bool plain = false;
    std::string cert_file;
    std::string key_file;
    std::string token;
    // When set, HELLO tokens must be short-lived HMAC tokens (above) instead
    // of the shared static token. The secret is never logged.
    std::string token_secret;
    // Drop joined clients idle longer than this (0 = disabled). Long-lived
    // relay sessions must send application traffic (e.g. Session heartbeats)
    // more often than this.
    int idle_timeout_ms = 60000;
    // Global outbound queue budget across all clients (0 = use the built-in
    // defaults below). Per-client limits stay fixed; raise these only with
    // enough memory headroom for queued relay traffic at your client scale.
    std::size_t global_queue_frames = 512;
    std::size_t global_queue_bytes = 1024U * 1024U;
    int run_seconds = 60;
    std::size_t max_clients = 1024;
};

// Runs a single-threaded, nonblocking TLS/socket pump until its hard deadline.
// Returns zero on a normal timed stop; configuration/listener errors throw.
// Remote binds require TLS and a nonempty shared token. The token is never logged.
int run_broker(const BrokerConfig&);

} // namespace p2p
