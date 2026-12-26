#include "p2p/session.hpp"

#include "p2p/netmap.hpp"
#include "p2p/punch.hpp"
#include "p2p/quic_engine.hpp"
#include "p2p/signaling.hpp"
#include "p2p/wire.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <juice/juice.h>
#include <juice/juice_ext.h>
#include <map>
#include <memory>
#include <mutex>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <optional>
#include <random>
#include <set>
#include <thread>

namespace p2p {
namespace {
using Clock = std::chrono::steady_clock;

#ifdef _WIN32
using Socket = SOCKET;
using SockLen = int;
constexpr Socket kInvalidSocket = INVALID_SOCKET;
int socket_error() noexcept { return WSAGetLastError(); }
bool would_block_error(int e) noexcept { return e == WSAEWOULDBLOCK || e == WSAEINTR; }
void close_socket(Socket fd) noexcept {
    if (fd != INVALID_SOCKET)
        closesocket(fd);
}
struct SocketRuntime {
    SocketRuntime() {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
            throw std::runtime_error("Winsock initialization failed");
    }
    ~SocketRuntime() { WSACleanup(); }
};
void socket_runtime() {
    static SocketRuntime runtime;
    (void)runtime;
}
#else
using Socket = int;
using SockLen = socklen_t;
constexpr Socket kInvalidSocket = -1;
int socket_error() noexcept { return errno; }
bool would_block_error(int e) noexcept { return e == EAGAIN || e == EINTR; }
void close_socket(Socket fd) noexcept {
    if (fd >= 0)
        ::close(fd);
}
void socket_runtime() {}
#endif

bool poll_wait(Socket fd, bool readable, int timeout_ms) {
    pollfd pfd{fd, static_cast<short>(readable ? POLLIN : POLLOUT), 0};
#ifdef _WIN32
    const int rc = WSAPoll(&pfd, 1, timeout_ms);
#else
    const int rc = ::poll(&pfd, 1, timeout_ms);
#endif
    return rc > 0 && (pfd.revents & (readable ? POLLIN : POLLOUT | POLLERR | POLLHUP)) != 0;
}

struct OwnedSocket {
    Socket fd = kInvalidSocket;
    ~OwnedSocket() { close_socket(fd); }
    OwnedSocket() = default;
    OwnedSocket(const OwnedSocket &) = delete;
    OwnedSocket &operator=(const OwnedSocket &) = delete;
    Socket release() noexcept {
        Socket out = fd;
        fd = kInvalidSocket;
        return out;
    }
};

void set_nonblocking(Socket fd) {
#ifdef _WIN32
    u_long mode = 1;
    ioctlsocket(fd, FIONBIO, &mode);
#else
    const int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif
}

struct SessionFailure : std::runtime_error {
    SessionError code;
    SessionFailure(SessionError c, const std::string &message)
        : std::runtime_error(message), code(c) {}
};

bool send_all(Socket fd, const std::uint8_t *data, std::size_t size, int timeout_ms) {
    std::size_t sent = 0;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (sent < size) {
        const int rc = ::send(fd, reinterpret_cast<const char *>(data + sent),
                              static_cast<int>(size - sent), 0);
        if (rc > 0) {
            sent += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && would_block_error(socket_error())) {
            if (Clock::now() >= deadline || !poll_wait(fd, false, 100))
                if (Clock::now() >= deadline)
                    return false;
            continue;
        }
        return false;
    }
    return true;
}

Bytes room_hash16(const std::string &room) {
    Bytes digest(EVP_MAX_MD_SIZE);
    unsigned int size = 0;
    if (EVP_Digest(room.data(), room.size(), digest.data(), &size, EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("Room hash failed");
    digest.resize(16);
    return digest;
}

// ------------------------- rendezvous channels -------------------------
struct Rendezvous {
    virtual ~Rendezvous() = default;
    virtual void send_frame(const Bytes &payload) = 0;
    virtual std::optional<Bytes> recv_frame(int timeout_ms) = 0;
};

class ExternalRendezvous final : public Rendezvous {
  public:
    explicit ExternalRendezvous(const SessionConfig &config) : cfg(config) {}

    void send_frame(const Bytes &frame) override { cfg.send_signal(frame); }

    bool submit(const Bytes &frame) {
        if (frame.empty() || frame.size() > 8192)
            return false;
        std::lock_guard<std::mutex> lock(mutex);
        if (stopped || frames.size() >= 256)
            return false;
        frames.push_back(frame);
        ready.notify_one();
        return true;
    }

    std::optional<Bytes> recv_frame(int timeout_ms) override {
        std::unique_lock<std::mutex> lock(mutex);
        if (timeout_ms > 0)
            ready.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                           [&] { return stopped || !frames.empty(); });
        if (frames.empty())
            return std::nullopt;
        auto frame = std::move(frames.front());
        frames.pop_front();
        return frame;
    }

    void reset(bool stop) {
        std::lock_guard<std::mutex> lock(mutex);
        stopped = stop;
        frames.clear();
        ready.notify_one();
    }

  private:
    const SessionConfig &cfg;
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<Bytes> frames;
    bool stopped = false;
};

class BrokerRendezvous final : public Rendezvous {
  public:
    BrokerRendezvous(const SessionConfig &cfg, const std::string &token,
                     const std::atomic<bool> *stopping = nullptr) {
        SignalChannel::Config sc;
        sc.host = cfg.signal_host;
        sc.port = cfg.signal_port;
        sc.plain = cfg.signal_plain;
        sc.ca_file = cfg.signal_ca_file;
        sc.server_name = cfg.signal_server_name;
        sc.timeout_ms = 10000;
        sc.https_proxy = cfg.https_proxy;
        sc.stop_flag = stopping;
        channel_ = std::make_unique<SignalChannel>(sc);
        const std::string role = cfg.offer ? "offer" : "answer";
        channel_->send(make_hello(cfg.room, role, token));
        const auto deadline = Clock::now() + std::chrono::seconds(cfg.connect_timeout_seconds);
        for (;;) {
            if (stopping && stopping->load())
                throw std::runtime_error("Session stopped");
            if (Clock::now() >= deadline)
                throw SessionFailure(SessionError::ConnectTimeout, "Signaling READY timed out");
            auto frame = channel_->receive(100);
            if (!frame)
                continue;
            if (is_error(*frame))
                throw SessionFailure(SessionError::SignalingRejected,
                                     "Signaling broker rejected session: " + error_message(*frame));
            if (is_ready(*frame))
                return;
            throw std::runtime_error("Expected signaling READY");
        }
    }
    void send_frame(const Bytes &payload) override { channel_->send(payload); }
    std::optional<Bytes> recv_frame(int timeout_ms) override { return channel_->receive(timeout_ms); }

  private:
    std::unique_ptr<SignalChannel> channel_;
};

// Length-prefixed TCP channel used after LAN discovery.
class TcpRendezvous final : public Rendezvous {
  public:
    explicit TcpRendezvous(Socket fd) : fd_(fd) {}
    ~TcpRendezvous() override { close_socket(fd_); }
    void send_frame(const Bytes &payload) override {
        if (payload.size() > 65536)
            throw std::runtime_error("Rendezvous frame too large");
        Bytes wire;
        const auto size = static_cast<std::uint32_t>(payload.size());
        for (int shift = 24; shift >= 0; shift -= 8)
            wire.push_back(static_cast<std::uint8_t>(size >> shift));
        wire.insert(wire.end(), payload.begin(), payload.end());
        if (!send_all(fd_, wire.data(), wire.size(), 10000))
            throw std::runtime_error("LAN rendezvous send failed");
    }
    std::optional<Bytes> recv_frame(int timeout_ms) override {
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            if (buffer_.size() >= 4) {
                const std::uint32_t size = (std::uint32_t(buffer_[0]) << 24) |
                                           (std::uint32_t(buffer_[1]) << 16) |
                                           (std::uint32_t(buffer_[2]) << 8) | buffer_[3];
                if (size > 65536)
                    throw std::runtime_error("LAN rendezvous frame too large");
                if (buffer_.size() >= 4 + size) {
                    Bytes out(buffer_.begin() + 4, buffer_.begin() + 4 + size);
                    buffer_.erase(buffer_.begin(), buffer_.begin() + 4 + size);
                    return out;
                }
            }
            const auto now = Clock::now();
            if (now >= deadline)
                return std::nullopt;
            const int remaining = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (!poll_wait(fd_, true, remaining))
                return std::nullopt;
            std::array<std::uint8_t, 4096> scratch{};
            const int rc = ::recv(fd_, reinterpret_cast<char *>(scratch.data()),
                                  static_cast<int>(scratch.size()), 0);
            if (rc == 0)
                throw std::runtime_error("LAN rendezvous EOF");
            if (rc < 0) {
                if (would_block_error(socket_error()))
                    continue;
                throw std::runtime_error("LAN rendezvous receive failed");
            }
            buffer_.insert(buffer_.end(), scratch.begin(), scratch.begin() + rc);
        }
    }

  private:
    Socket fd_ = kInvalidSocket;
    Bytes buffer_;
};

constexpr std::uint16_t kLanDiscoveryPort = 47653;

bool resolve_ipv4_host(const std::string &host, std::uint16_t port, sockaddr_storage &out,
                       SockLen &len) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    const std::string service = std::to_string(port);
    addrinfo *addresses = nullptr;
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses) != 0)
        return false;
    const bool ok = addresses != nullptr;
    if (ok) {
        std::memcpy(&out, addresses->ai_addr,
                    std::min<std::size_t>(addresses->ai_addrlen, sizeof(out)));
        len = static_cast<SockLen>(std::min<std::size_t>(addresses->ai_addrlen, sizeof(out)));
    }
    if (addresses)
        freeaddrinfo(addresses);
    return ok;
}

Bytes lan_packet(char kind, const Bytes &hash, std::uint16_t port) {
    Bytes out{'N', 'P', '2', 'P', 'L', static_cast<std::uint8_t>(kind)};
    out.insert(out.end(), hash.begin(), hash.end());
    out.push_back(static_cast<std::uint8_t>(port >> 8));
    out.push_back(static_cast<std::uint8_t>(port));
    return out;
}

Socket udp_bind(const std::string &bind_ip, std::uint16_t port) {
    OwnedSocket sock;
    sock.fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock.fd == kInvalidSocket)
        return kInvalidSocket;
    const int broadcast = 1;
    (void)::setsockopt(sock.fd, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char *>(&broadcast),
                         sizeof(broadcast));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr) != 1)
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (::bind(sock.fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        return kInvalidSocket;
    set_nonblocking(sock.fd);
    return sock.release();
}

std::uint16_t sock_local_port(Socket fd) {
    sockaddr_storage storage{};
    SockLen len = sizeof(storage);
    if (::getsockname(fd, reinterpret_cast<sockaddr *>(&storage), &len) != 0)
        return 0;
    return ntohs(reinterpret_cast<sockaddr_in *>(&storage)->sin_port);
}

// Offer listens; answer discovers via directed/broadcast UDP queries.
std::unique_ptr<Rendezvous> make_lan_rendezvous(const SessionConfig &cfg,
                                                const std::atomic<bool> *stopping = nullptr) {
    auto stopped = [&] { return stopping && stopping->load(); };
    socket_runtime();
    const Bytes hash = room_hash16(cfg.room);
    const bool loopback_target = cfg.lan_discovery_target == "127.0.0.1";
    const std::string bind_ip = loopback_target ? "127.0.0.1" : "0.0.0.0";
    const auto deadline = Clock::now() + std::chrono::seconds(cfg.connect_timeout_seconds);
    OwnedSocket udp;
    udp.fd = udp_bind(bind_ip, cfg.offer ? kLanDiscoveryPort : 0);
    if (udp.fd == kInvalidSocket)
        throw std::runtime_error("LAN discovery socket bind failed");
    if (cfg.offer) {
        OwnedSocket listener;
        listener.fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener.fd == kInvalidSocket)
            throw std::runtime_error("LAN listener socket failed");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(0);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (::bind(listener.fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0 ||
            ::listen(listener.fd, 4) != 0)
            throw std::runtime_error("LAN listener bind failed");
        set_nonblocking(listener.fd);
        const std::uint16_t tcp_port = sock_local_port(listener.fd);
        while (Clock::now() < deadline && !stopped()) {
            // Answer any matching query, meanwhile watch for the TCP connect.
            if (poll_wait(udp.fd, true, 20)) {
                std::array<std::uint8_t, 256> buffer{};
                sockaddr_storage src{};
                SockLen src_len = sizeof(src);
                const int rc = ::recvfrom(udp.fd, reinterpret_cast<char *>(buffer.data()),
                                          static_cast<int>(buffer.size()), 0,
                                          reinterpret_cast<sockaddr *>(&src), &src_len);
                if (rc == 24 && std::equal(buffer.begin(), buffer.begin() + 6,
                                           Bytes{'N', 'P', '2', 'P', 'L', 'Q'}.begin()) &&
                    std::equal(buffer.begin() + 6, buffer.begin() + 22, hash.begin())) {
                    const auto response = lan_packet('R', hash, tcp_port);
                    ::sendto(udp.fd, reinterpret_cast<const char *>(response.data()),
                             static_cast<int>(response.size()), 0,
                             reinterpret_cast<const sockaddr *>(&src), src_len);
                }
            }
            if (poll_wait(listener.fd, true, 20)) {
                Socket accepted = ::accept(listener.fd, nullptr, nullptr);
                if (accepted != kInvalidSocket) {
                    set_nonblocking(accepted);
                    return std::make_unique<TcpRendezvous>(accepted);
                }
            }
        }
        throw std::runtime_error("LAN discovery timed out waiting for the answer peer");
    }
    // Answer: query until a response reveals the offer's TCP endpoint.
    sockaddr_storage target{};
    SockLen target_len = 0;
    if (!resolve_ipv4_host(cfg.lan_discovery_target, kLanDiscoveryPort, target, target_len))
        throw std::runtime_error("LAN discovery target resolution failed");
    const std::uint16_t my_udp_port = sock_local_port(udp.fd);
    const auto query = lan_packet('Q', hash, my_udp_port);
    while (Clock::now() < deadline && !stopped()) {
        ::sendto(udp.fd, reinterpret_cast<const char *>(query.data()),
                 static_cast<int>(query.size()), 0,
                 reinterpret_cast<const sockaddr *>(&target), target_len);
        const auto until = Clock::now() + std::chrono::milliseconds(400);
        while (Clock::now() < until && Clock::now() < deadline) {
            if (!poll_wait(udp.fd, true, 50))
                continue;
            std::array<std::uint8_t, 256> buffer{};
            sockaddr_storage src{};
            SockLen src_len = sizeof(src);
            const int rc = ::recvfrom(udp.fd, reinterpret_cast<char *>(buffer.data()),
                                      static_cast<int>(buffer.size()), 0,
                                      reinterpret_cast<sockaddr *>(&src), &src_len);
            if (rc != 24 || !std::equal(buffer.begin(), buffer.begin() + 6,
                                        Bytes{'N', 'P', '2', 'P', 'L', 'R'}.begin()) ||
                !std::equal(buffer.begin() + 6, buffer.begin() + 22, hash.begin()))
                continue;
            const std::uint16_t tcp_port =
                static_cast<std::uint16_t>((buffer[22] << 8) | buffer[23]);
            auto *sin = reinterpret_cast<sockaddr_in *>(&src);
            sin->sin_port = htons(tcp_port);
            OwnedSocket tcp;
            tcp.fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (tcp.fd == kInvalidSocket)
                continue;
            set_nonblocking(tcp.fd);
            const int crc = ::connect(tcp.fd, reinterpret_cast<const sockaddr *>(&src), src_len);
            if (crc != 0 && !poll_wait(tcp.fd, false, 2000))
                continue;
            int error = 0;
            SockLen elen = sizeof(error);
            if (crc != 0 &&
                (::getsockopt(tcp.fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error),
                              &elen) != 0 || error != 0))
                continue;
            return std::make_unique<TcpRendezvous>(tcp.release());
        }
    }
    throw std::runtime_error("LAN discovery timed out waiting for the offer peer");
}

// ------------------------- ICE inbox -------------------------
struct Event {
    char kind = 0;
    int state = 0;
    std::size_t probe_index = 0;
    std::string text, server;
    std::uint16_t server_port = 0, mapped_port = 0;
    Bytes data;
};
struct Inbox {
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<Event> events;
    std::size_t bytes = 0;
    bool woken = false;
    std::atomic<bool> overflow{false};
    void push(Event e) noexcept {
        try {
            std::lock_guard<std::mutex> lock(mutex);
            const auto n = e.text.size() + e.server.size() + e.data.size();
            if (events.size() >= 8192 || bytes + n > 16 * 1024 * 1024) {
                overflow = true;
                return;
            }
            bytes += n;
            events.push_back(std::move(e));
        } catch (...) {
            overflow = true;
        }
        changed.notify_one();
    }
    void wake() noexcept {
        std::lock_guard<std::mutex> lock(mutex);
        woken = true;
        changed.notify_one();
    }
    bool events_empty() {
        std::lock_guard<std::mutex> lock(mutex);
        return events.empty();
    }
    // Sleep until an ICE callback, outbound write, stop request, or timeout.
    void wait_empty_us(std::int64_t timeout_us) {
        if (timeout_us <= 0)
            return;
        std::unique_lock<std::mutex> lock(mutex);
        changed.wait_for(lock, std::chrono::microseconds(timeout_us),
                         [&] { return !events.empty() || overflow.load() || woken; });
        woken = false;
    }
    std::deque<Event> take() {
        std::lock_guard<std::mutex> lock(mutex);
        std::deque<Event> out;
        out.swap(events);
        bytes = 0;
        woken = false;
        return out;
    }
};

void sub_saturating(std::atomic<std::size_t> &target, std::size_t amount) noexcept {
    std::size_t cur = target.load(std::memory_order_relaxed);
    while (!target.compare_exchange_weak(cur, cur >= amount ? cur - amount : 0,
                                         std::memory_order_acq_rel, std::memory_order_relaxed)) {
    }
}
void state_cb(juice_agent_t *, juice_state_t s, void *u) {
    Event e;
    e.kind = 'S';
    e.state = s;
    static_cast<Inbox *>(u)->push(std::move(e));
}
void candidate_cb(juice_agent_t *, const char *s, void *u) {
    Event e;
    e.kind = 'C';
    e.text = s;
    static_cast<Inbox *>(u)->push(std::move(e));
}
void gathered_cb(juice_agent_t *, void *u) {
    Event e;
    e.kind = 'G';
    static_cast<Inbox *>(u)->push(std::move(e));
}
void recv_cb(juice_agent_t *, const char *p, std::size_t n, void *u) {
    if (n > 2048)
        return;
    Event e;
    e.kind = 'R';
    e.data.assign(reinterpret_cast<const std::uint8_t *>(p),
                  reinterpret_cast<const std::uint8_t *>(p) + n);
    static_cast<Inbox *>(u)->push(std::move(e));
}
struct ProbeContext {
    Inbox *inbox = nullptr;
    std::size_t index = 0;
};
void mapping_cb(const char *server, std::uint16_t port, const char *ip, std::uint16_t mapped, void *u) {
    auto *ctx = static_cast<ProbeContext *>(u);
    Event e;
    e.kind = 'M';
    e.probe_index = ctx->index;
    e.server = server;
    e.server_port = port;
    e.text = ip;
    e.mapped_port = mapped;
    ctx->inbox->push(std::move(e));
}
struct AgentDelete {
    void operator()(juice_agent_t *agent) const {
        if (agent)
            juice_destroy(agent);
    }
};
void ice_ok(int n, const char *what) {
    if (n < 0)
        throw std::runtime_error(what);
}
Bytes app_text(char type, const std::string &text, std::size_t limit) {
    Bytes b{static_cast<std::uint8_t>(type)};
    put_text(b, text, limit);
    return b;
}
std::string format_endpoint(const std::string &host, std::uint16_t port) {
    return (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
}
std::uint16_t pick_free_udp_port() {
    OwnedSocket sock;
    sock.fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock.fd == kInvalidSocket)
        return 0;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = 0;
    if (::bind(sock.fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        return 0;
    return sock_local_port(sock.fd);
}

} // namespace

std::string to_string(SessionError error) {
    switch (error) {
    case SessionError::None: return "none";
    case SessionError::InvalidConfig: return "invalid_config";
    case SessionError::SignalingConnect: return "signaling_connect";
    case SessionError::SignalingRejected: return "signaling_rejected";
    case SessionError::AuthFailed: return "auth_failed";
    case SessionError::PairingRejected: return "pairing_rejected";
    case SessionError::IceFailed: return "ice_failed";
    case SessionError::ConnectTimeout: return "connect_timeout";
    case SessionError::PeerLeft: return "peer_left";
    case SessionError::ProtocolError: return "protocol_error";
    case SessionError::Internal: return "internal";
    }
    return "internal";
}

struct Session::Impl {
    SessionConfig cfg;
    std::shared_ptr<ExternalRendezvous> external;
    SessionCallbacks cb;
    std::mutex cb_mutex; // guards cb.on_stream_data / cb.on_stream_eof swaps
    std::thread worker;
    std::atomic<bool> stream_callbacks_enabled{true};
    std::atomic<bool> started{false};
    std::atomic<bool> stopping{false};
    std::atomic<bool> is_connected{false};
    IdentityKeys identity{};
    bool has_identity = false;

    ~Impl() {
        OPENSSL_cleanse(cfg.psk.data(), cfg.psk.size());
        OPENSSL_cleanse(cfg.identity_seed.data(), cfg.identity_seed.size());
        OPENSSL_cleanse(identity.seed.data(), identity.seed.size());
    }

    mutable std::mutex mutex;
    Inbox *active_inbox = nullptr; // guarded by mutex; lifetime strictly scoped to run()
    std::deque<Bytes> datagrams;
    std::deque<std::pair<std::uint32_t, Bytes>> stream_pending;
    std::set<std::uint32_t> stream_fin_requests;
    std::string path;
    SessionDiagnostics diag_; // guarded by mutex
    std::atomic<std::uint64_t> datagrams_sent_{0};
    std::atomic<std::uint64_t> datagrams_received_{0};
    std::atomic<std::uint64_t> stream_bytes_sent_{0};
    std::atomic<std::uint64_t> stream_bytes_received_{0};
    std::atomic<std::uint64_t> retransmits_{0};
    std::atomic<std::uint64_t> dropped_outbound_{0};
    std::atomic<std::uint64_t> relay_bytes_{0};
    std::atomic<std::size_t> stream_queued_bytes_{0};

    void set_path(const std::string &value) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (path == value)
                return;
            path = value;
            diag_.path = value;
        }
        if (cb.on_path)
            cb.on_path(value);
    }
    // Stream dispatch copies the handler under cb_mutex so that
    // set_stream_callbacks() can safely swap handlers from any thread
    // (e.g. TransferManager attaching to a running session).
    void dispatch_stream_data(std::uint32_t stream_id, const Bytes &data) {
        if (!stream_callbacks_enabled.load())
            return;
        std::function<void(std::uint32_t, const Bytes &)> fn;
        {
            std::lock_guard<std::mutex> lock(cb_mutex);
            fn = cb.on_stream_data;
        }
        if (stream_callbacks_enabled.load() && fn)
            fn(stream_id, data);
    }
    void dispatch_stream_eof(std::uint32_t stream_id) {
        if (!stream_callbacks_enabled.load())
            return;
        std::function<void(std::uint32_t)> fn;
        {
            std::lock_guard<std::mutex> lock(cb_mutex);
            fn = cb.on_stream_eof;
        }
        if (stream_callbacks_enabled.load() && fn)
            fn(stream_id);
    }
    void run();
};

Session::Session(SessionConfig config, SessionCallbacks callbacks) : impl_(std::make_unique<Impl>()) {
    impl_->cfg = std::move(config);
    impl_->cb = std::move(callbacks);
    if (impl_->cfg.sdk.signaling_mode == SignalingMode::External)
        impl_->external = std::make_shared<ExternalRendezvous>(impl_->cfg);
    if (impl_->cfg.sdk.identity_mode == IdentityMode::X25519Identity) {
        impl_->identity = identity_from_seed(impl_->cfg.identity_seed);
        impl_->has_identity = true;
    }
}
Session::~Session() { stop(); }

std::array<std::uint8_t, 32> Session::identity_public_key() const {
    return impl_->has_identity ? impl_->identity.public_key : std::array<std::uint8_t, 32>{};
}

void Session::start_with_peer(const Key &peer_public) {
    if (!impl_->has_identity || impl_->started.load())
        throw std::logic_error("Expected an unstarted identity session");
    impl_->cfg.peer_identity_public = peer_public;
    start();
}

bool Session::submit_signal(const Bytes &frame) {
    return impl_->external && impl_->external->submit(frame);
}

void Session::start() {
    if (impl_->started.exchange(true))
        throw std::runtime_error("Session already started");
    SessionConfig &cfg = impl_->cfg;
    try {
        validate_sdk_config(cfg.sdk);
        ensure_sdk_engine_supported(cfg.sdk);
        if (impl_->external && !cfg.send_signal)
            throw std::invalid_argument("External signaling requires send_signal");
        if (cfg.sdk.signaling_mode == SignalingMode::ManualCode)
            throw std::invalid_argument("Session does not support ManualCode rendezvous; use "
                                        "NetworkBroker/LanDiscovery or p2p_peer --manual");
        if (cfg.room.empty() || cfg.room.size() > 128)
            throw std::invalid_argument("Session room must be 1..128 bytes");
        if (cfg.sdk.identity_mode == IdentityMode::X25519Identity) {
            if (std::all_of(cfg.peer_identity_public.begin(), cfg.peer_identity_public.end(),
                            [](std::uint8_t b) { return b == 0; }))
                throw std::invalid_argument("X25519 mode requires the pinned peer identity public key");
        } else if (std::all_of(cfg.psk.begin(), cfg.psk.end(), [](std::uint8_t b) { return b == 0; })) {
            throw std::invalid_argument("PSK must not be all-zero");
        }
        if (cfg.connect_timeout_seconds < 3 || cfg.connect_timeout_seconds > 300)
            throw std::invalid_argument("connect_timeout_seconds must be 3..300");
        if (cfg.ice_no_response_seconds != 0 &&
            (cfg.ice_no_response_seconds < 3 || cfg.ice_no_response_seconds > cfg.connect_timeout_seconds))
            throw std::invalid_argument("ice_no_response_seconds must be 0 or 3..connect_timeout_seconds");
    } catch (...) {
        impl_->started = false;
        throw;
    }
    impl_->worker = std::thread([this] { impl_->run(); });
}

void Session::stop() {
    impl_->stopping = true;
    if (impl_->external)
        impl_->external->reset(true);
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->active_inbox)
            impl_->active_inbox->wake();
    }
    if (impl_->worker.joinable()) {
        if (impl_->worker.get_id() == std::this_thread::get_id())
            impl_->worker.detach();
        else
            impl_->worker.join();
    }
}

void Session::restart() {
    if (!impl_->started.load())
        throw std::runtime_error("Session not started");
    if (impl_->worker.joinable() && impl_->worker.get_id() == std::this_thread::get_id())
        throw std::runtime_error("restart() must not be called from inside a callback");
    stop();
    if (impl_->external)
        impl_->external->reset(false);
    impl_->stopping = false;
    impl_->is_connected = false;
    impl_->relay_bytes_ = 0;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->path.clear();
        impl_->diag_ = SessionDiagnostics{};
        // In-flight (sent but unacked) stream chunks are lost across restart;
        // recount only bytes still queued in stream_pending so later ACK
        // decrements cannot underflow the backpressure counter.
        std::size_t queued = 0;
        for (const auto &pending : impl_->stream_pending)
            queued += pending.second.size();
        impl_->stream_queued_bytes_ = queued;
    }
    impl_->worker = std::thread([this] { impl_->run(); });
}

SessionDiagnostics Session::diagnostics() const {
    SessionDiagnostics out;
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        out = impl_->diag_;
    }
    out.connected = impl_->is_connected.load();
    out.datagrams_sent = impl_->datagrams_sent_.load();
    out.datagrams_received = impl_->datagrams_received_.load();
    out.stream_bytes_sent = impl_->stream_bytes_sent_.load();
    out.stream_bytes_received = impl_->stream_bytes_received_.load();
    out.retransmits = impl_->retransmits_.load();
    out.dropped_outbound = impl_->dropped_outbound_.load();
    out.relay_bytes_transmitted = impl_->relay_bytes_.load();
    return out;
}

bool Session::send_datagram(const Bytes &data) {
    if (data.size() > 1397)
        return false;
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (impl_->datagrams.size() >= 4096) {
        impl_->dropped_outbound_++;
        return false;
    }
    impl_->datagrams.push_back(data);
    if (impl_->active_inbox)
        impl_->active_inbox->wake();
    return true;
}

bool Session::stream_write(std::uint32_t stream_id, const Bytes &data) {
    if (data.empty())
        return true;
    const std::size_t limit = impl_->cfg.stream_queue_limit_bytes;
    const std::size_t before = impl_->stream_queued_bytes_.fetch_add(data.size());
    // Stream 0 is reserved for lightweight control traffic (transfer OFFER /
    // RESUME / DONE / CANCEL); exempt it from bulk backpressure so control
    // frames are never dropped when data streams fill the send budget.
    if (stream_id != 0 && limit != 0 && before + data.size() > limit) {
        sub_saturating(impl_->stream_queued_bytes_, data.size());
        impl_->dropped_outbound_++;
        return false; // backpressure: retry after acks drain the queue
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stream_pending.emplace_back(stream_id, data);
    if (impl_->active_inbox)
        impl_->active_inbox->wake();
    return true;
}

bool Session::stream_close(std::uint32_t stream_id) {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->stream_fin_requests.insert(stream_id);
    if (impl_->active_inbox)
        impl_->active_inbox->wake();
    return true;
}

void Session::disable_stream_callbacks() { impl_->stream_callbacks_enabled = false; }

bool Session::set_stream_callbacks(SessionCallbacks callbacks) {
    {
        std::lock_guard<std::mutex> lock(impl_->cb_mutex);
        impl_->cb.on_stream_data = std::move(callbacks.on_stream_data);
        impl_->cb.on_stream_eof = std::move(callbacks.on_stream_eof);
    }
    impl_->stream_callbacks_enabled = true;
    return true;
}

bool Session::connected() const { return impl_->is_connected.load(); }

std::string Session::selected_path() const {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return impl_->path;
}

const SdkConfig &Session::sdk_config() const { return impl_->cfg.sdk; }

void Session::Impl::run() {
    auto fail = [this](SessionError code, const std::string &message) {
        if (cb.on_error_code)
            cb.on_error_code(code, message);
        if (cb.on_error)
            cb.on_error(message);
        if (cb.on_state)
            cb.on_state("failed");
    };
    try {
        if (cb.on_state)
            cb.on_state("connecting");
        SessionConfig &cfg = this->cfg;
        socket_runtime();

        // --- rendezvous ---
        std::shared_ptr<Rendezvous> channel;
        try {
            if (external) {
                channel = external;
            } else if (cfg.sdk.signaling_mode == SignalingMode::LanDiscovery) {
                channel = make_lan_rendezvous(cfg, &stopping);
            } else {
                const std::string token = cfg.signal_token_provider ? cfg.signal_token_provider()
                                                                    : cfg.signal_token;
                channel = std::make_shared<BrokerRendezvous>(cfg, token, &stopping);
            }
        } catch (const SessionFailure &) {
            throw;
        } catch (const std::exception &e) {
            throw SessionFailure(SessionError::SignalingConnect, e.what());
        }

        // --- identity handshake ---
        const Key local_nonce = random_key();
        Key session_key{};
        Key peer_nonce{};
        std::optional<EphemeralKeys> local_eph;
        if (cfg.sdk.identity_mode == IdentityMode::X25519Identity) {
            local_eph = generate_x25519();
            channel->send_frame(make_auth_hello_v2(identity, *local_eph, cfg.room, cfg.offer, local_nonce));
            std::optional<Bytes> packet;
            const auto deadline = Clock::now() + std::chrono::seconds(cfg.connect_timeout_seconds);
            while (Clock::now() < deadline && !packet) {
                if (stopping.load())
                    break;
                packet = channel->recv_frame(100);
            }
            if (!packet)
                throw SessionFailure(SessionError::ConnectTimeout, "Peer identity handshake timed out");
            auto verified =
                verify_auth_hello_v2(*local_eph, cfg.room, !cfg.offer, cfg.peer_identity_public, *packet);
            if (!verified)
                throw SessionFailure(SessionError::AuthFailed, "Peer identity authentication failed");
            peer_nonce = verified->nonce;
            session_key = verified->shared_secret;
            if (cfg.pairing_confirm) {
                Key peer_eph{};
                std::copy_n(packet->begin() + 6, 32, peer_eph.begin());
                const Key &offer_eph = cfg.offer ? local_eph->public_key : peer_eph;
                const Key &answer_eph = cfg.offer ? peer_eph : local_eph->public_key;
                const Key &offer_nonce = cfg.offer ? local_nonce : peer_nonce;
                const Key &answer_nonce = cfg.offer ? peer_nonce : local_nonce;
                const std::string sas = pairing_sas(session_key, cfg.room, offer_eph, answer_eph,
                                                    offer_nonce, answer_nonce);
                if (!cfg.pairing_confirm(sas))
                    throw SessionFailure(SessionError::PairingRejected,
                                         "Pairing confirmation rejected by user");
            }
            OPENSSL_cleanse(verified->shared_secret.data(), verified->shared_secret.size());
        } else {
            channel->send_frame(make_auth_hello(cfg.psk, cfg.room, cfg.offer, local_nonce));
            std::optional<Bytes> packet;
            const auto deadline = Clock::now() + std::chrono::seconds(cfg.connect_timeout_seconds);
            while (Clock::now() < deadline && !packet && !stopping.load())
                packet = channel->recv_frame(100);
            if (!packet)
                throw SessionFailure(SessionError::ConnectTimeout, "Peer authentication timed out");
            auto verified = verify_auth_hello(cfg.psk, cfg.room, !cfg.offer, *packet);
            if (!verified)
                throw SessionFailure(SessionError::AuthFailed, "Peer room-key authentication failed");
            peer_nonce = *verified;
            session_key = cfg.psk;
        }
        SessionCipher cipher(session_key, cfg.offer ? local_nonce : peer_nonce,
                             cfg.offer ? peer_nonce : local_nonce, cfg.room, cfg.offer);
        OPENSSL_cleanse(session_key.data(), session_key.size());

        // Declare Inbox and probe_contexts BEFORE agent so exception unwinding
        // always destroys the libjuice agent (joining its thread) before any
        // callback userdata is torn down.
        Inbox inbox;
        struct ActiveInboxGuard {
            Session::Impl *impl;
            ActiveInboxGuard(Session::Impl *self, Inbox *in) : impl(self) {
                std::lock_guard<std::mutex> lock(impl->mutex);
                impl->active_inbox = in;
            }
            ~ActiveInboxGuard() {
                std::lock_guard<std::mutex> lock(impl->mutex);
                impl->active_inbox = nullptr;
            }
        } inbox_guard(this, &inbox);
        std::vector<ProbeContext> probe_contexts;

        // --- QUIC data plane setup (negotiated over channel 0) ---
        auto now_ns = [] {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    Clock::now().time_since_epoch())
                    .count());
        };
        std::mt19937_64 drop_rng(cfg.test_drop_seed);
        std::unique_ptr<juice_agent_t, AgentDelete> agent;
        const bool quic_local_capable = cfg.sdk.data_plane_mode != DataPlaneMode::LegacyV1;
        std::unique_ptr<QuicEngine> quic;
        std::string quic_error;
        bool quic_was_connected = false;
        if (quic_local_capable) {
            QuicCallbacks qcb;
            qcb.on_packet = [&](const Bytes &packet) {
                if (cfg.test_drop_percent > 0 &&
                    static_cast<int>(drop_rng() % 100) < cfg.test_drop_percent) {
                    dropped_outbound_++;
                    return; // simulated loss (QUIC retransmits)
                }
                if (agent)
                    (void)juice_send(agent.get(), reinterpret_cast<const char *>(packet.data()),
                                     packet.size());
            };
            qcb.on_stream_data = [&](std::uint32_t app_id, const Bytes &data) {
                stream_bytes_received_ += data.size();
                this->dispatch_stream_data(app_id, data);
            };
            qcb.on_stream_eof = [&](std::uint32_t app_id) { this->dispatch_stream_eof(app_id); };
            qcb.on_stream_acked = [&](std::uint32_t, std::size_t payload) {
                sub_saturating(stream_queued_bytes_, payload);
            };
            qcb.on_connected = [&] { quic_was_connected = true; };
            qcb.on_error = [&](const std::string &message) { quic_error = message; };
            quic = std::make_unique<QuicEngine>(cfg.offer ? QuicRole::Client : QuicRole::Server,
                                                std::array<std::uint8_t, 32>{}, cfg.sdk,
                                                std::move(qcb));
        }
        bool peer_q_received = false;
        bool peer_quic_capable = false;
        std::array<std::uint8_t, 32> peer_quic_fp{};
        bool quic_decided = false;
        bool quic_started = false;
        std::optional<Clock::time_point> ice_connected_at;
        // NOTE: cfg.psk (the Impl-owned copy) must survive run() so that
        // restart() can re-derive; it is cleansed only in ~Impl below.

        // --- ICE setup ---
        std::deque<Bytes> early_quic_packets;
        const bool relay_required = cfg.sdk.relay_mode == RelayMode::RelayRequired;
        const bool prediction_enabled =
            cfg.sdk.prediction_mode != PredictionMode::Off && !relay_required;
        std::vector<Endpoint> numeric_pool;
        if (prediction_enabled && !cfg.sdk.stun_pool.empty()) {
            try {
                numeric_pool = resolve_stun_pool(cfg.sdk.stun_pool, 8);
            } catch (const std::exception &) {
                numeric_pool.clear(); // fall back to plain srflx gathering below
            }
        }
        probe_contexts.resize(numeric_pool.size());
        for (std::size_t i = 0; i < probe_contexts.size(); ++i)
            probe_contexts[i] = {&inbox, i};

        TurnCredentials turn_creds;
        juice_turn_server_t turn{};
        // WssRelay relays over the signaling channel itself; no TURN needed.
        const bool want_turn = cfg.sdk.relay_mode == RelayMode::ManagedTurn ||
                               cfg.sdk.relay_mode == RelayMode::SelfHostedTurn ||
                               cfg.sdk.relay_mode == RelayMode::RelayRequired;
        if (want_turn) {
            if (!cfg.sdk.turn_credential_provider)
                throw std::runtime_error("Relay mode requires TURN credentials");
            turn_creds = cfg.sdk.turn_credential_provider();
            if (turn_creds.host.empty() || turn_creds.port == 0)
                throw std::runtime_error("TURN credential provider returned no endpoint");
            turn.host = turn_creds.host.c_str();
            turn.port = turn_creds.port;
            turn.username = turn_creds.username.c_str();
            turn.password = turn_creds.password.c_str();
        }
        std::optional<PortMapping> mapping;
        std::uint16_t forced_local_port = 0;
        if (cfg.sdk.upnp_pcp) {
            forced_local_port = pick_free_udp_port();
            if (forced_local_port != 0)
                mapping = try_port_mapping_udp(primary_lan_ipv4(), forced_local_port, 2500);
        }

        juice_config_t ice_cfg{};
        ice_cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
        ice_cfg.bind_address = cfg.bind_address.empty() ? nullptr : cfg.bind_address.c_str();
        if (forced_local_port != 0) {
            ice_cfg.local_port_range_begin = forced_local_port;
            ice_cfg.local_port_range_end = forced_local_port;
        }
        if (!numeric_pool.empty() && prediction_enabled) {
            // Same-socket sampling supplies srflx observations itself.
        } else if (!cfg.sdk.stun_pool.empty()) {
            ice_cfg.stun_server_host = cfg.sdk.stun_pool.front().host.c_str();
            ice_cfg.stun_server_port = cfg.sdk.stun_pool.front().port;
        }
        if (want_turn) {
            ice_cfg.turn_servers = &turn;
            ice_cfg.turn_servers_count = 1;
        }
        ice_cfg.udp_buffer_bytes = cfg.udp_buffer_bytes;
        ice_cfg.cb_state_changed = state_cb;
        ice_cfg.cb_candidate = candidate_cb;
        ice_cfg.cb_gathering_done = gathered_cb;
        ice_cfg.cb_recv = recv_cb;
        ice_cfg.user_ptr = &inbox;
        juice_set_log_level(JUICE_LOG_LEVEL_NONE); // never log ICE credentials
        agent.reset(juice_create(&ice_cfg));
        if (!agent)
            throw std::runtime_error("ICE agent creation failed");
        if (relay_required)
            ice_ok(p2p_juice_set_relay_only(agent.get(), true), "Relay-only ICE policy failed");

        const auto started = Clock::now();
        auto send_app = [&](const Bytes &plain) { channel->send_frame(cipher.seal(0, plain)); };
        char description[JUICE_MAX_SDP_STRING_LEN];
        ice_ok(juice_get_local_description(agent.get(), description, sizeof(description)),
               "Local ICE description failed");
        send_app(app_text('D', description, 4096));
        {
            Bytes q{'Q', static_cast<std::uint8_t>(quic_local_capable ? 1 : 0)};
            const auto fp = quic ? quic->local_fingerprint() : std::array<std::uint8_t, 32>{};
            q.insert(q.end(), fp.begin(), fp.end());
            send_app(q);
        }
        if (mapping) {
            char line[256];
            std::snprintf(line, sizeof(line), "a=candidate:mapped0 1 UDP 2130706431 %s %u typ host",
                          mapping->external_ip.c_str(), mapping->external_port);
            send_app(app_text('C', line, 1024));
        }
        ice_ok(juice_gather_candidates(agent.get()), "ICE gathering failed");

        // --- stream sender/receiver state (worker-owned) ---
        struct Unacked {
            Bytes plain;
            Clock::time_point sent{};
            Clock::time_point first_sent{};
            int attempts = 0;
            std::size_t payload_len = 0;
        };
        struct SendState {
            std::deque<Bytes> chunks;
            std::uint32_t next_seq = 0;
            std::map<std::uint32_t, Unacked> unacked;
            bool fin_requested = false;
            bool fin_created = false;
            std::uint32_t fin_seq = 0;
        };
        struct RecvState {
            std::uint32_t next_expected = 0;
            std::map<std::uint32_t, Bytes> buffered;
            bool eof_delivered = false;
        };
        std::map<std::uint32_t, SendState> senders;
        std::map<std::uint32_t, RecvState> receivers;
        std::deque<std::pair<std::uint32_t, Bytes>> held_stream_app;
        std::set<std::uint32_t> held_fin;
        std::set<std::uint32_t> legacy_streams; // streams pinned to the legacy plane
        std::deque<Bytes> control_plain;
        double rtt_ema_ms = 0;
        bool has_rtt = false;
        auto rto_ms = [&] {
            if (!has_rtt)
                return 250.0;
            return std::min(1000.0, std::max(100.0, 3.0 * rtt_ema_ms));
        };
        bool relay_active = false;
        bool ice_dead = false;
        bool announced_connected = false;
        const bool require_quic = cfg.sdk.data_plane_mode == DataPlaneMode::QuicV1;
        auto mark_connected = [&]() {
            // An ICE pair alone cannot carry a required QUIC stream. Wait for
            // the authenticated data plane before allowing the host to announce a file.
            if (announced_connected || (require_quic && !(quic && quic->connected())))
                return;
            {
                std::lock_guard<std::mutex> lock(mutex);
                diag_.connected = true;
                if (require_quic)
                    diag_.data_plane = "quic-v1";
            }
            announced_connected = true;
            is_connected = true;
            if (cb.on_state)
                cb.on_state("connected");
        };

        std::function<void(const Bytes &)> transmit_plain = [&](const Bytes &plain) {
            Bytes packet = cipher.seal(1, plain);
            if (cfg.test_drop_percent > 0 &&
                static_cast<int>(drop_rng() % 100) < cfg.test_drop_percent) {
                dropped_outbound_++;
                return; // simulated loss (stream layer retransmits)
            }
            if (relay_active) {
                const std::uint64_t limit = cfg.sdk.max_relay_bytes;
                const std::uint64_t before = relay_bytes_.load();
                if (limit != 0 && before + packet.size() > limit)
                    throw SessionFailure(SessionError::ProtocolError,
                                         "relay byte budget exceeded (max_relay_bytes)");
                relay_bytes_ += packet.size();
                Bytes app{'W'};
                put_u16(app, static_cast<std::uint16_t>(packet.size()));
                app.insert(app.end(), packet.begin(), packet.end());
                send_app(app);
            } else if (agent) {
                (void)juice_send(agent.get(), reinterpret_cast<const char *>(packet.data()),
                                 packet.size());
            }
        };

        auto queue_ack = [&](std::uint32_t stream_id) {
            RecvState &recv = receivers[stream_id];
            std::uint64_t bitmap = 0;
            for (std::uint32_t i = 0; i < 64; ++i)
                if (recv.buffered.count(recv.next_expected + i))
                    bitmap |= (std::uint64_t(1) << i);
            Bytes plain{2, 2};
            put_u32(plain, stream_id);
            put_u32(plain, recv.next_expected);
            for (int shift = 56; shift >= 0; shift -= 8)
                plain.push_back(static_cast<std::uint8_t>(bitmap >> shift));
            control_plain.push_back(std::move(plain));
        };

        std::function<void(const Bytes &)> handle_plain = [&](const Bytes &plain) {
            if (plain.empty())
                return;
            if (plain[0] == 1) { // datagram
                if (plain.size() < 3)
                    return;
                const std::uint16_t len =
                    static_cast<std::uint16_t>((plain[1] << 8) | plain[2]);
                if (plain.size() != 3u + len)
                    return;
                Bytes data(plain.begin() + 3, plain.end());
                datagrams_received_++;
                if (cb.on_datagram)
                    cb.on_datagram(data);
                return;
            }
            if (plain[0] != 2 || plain.size() < 2)
                return;
            const std::uint8_t sub = plain[1];
            if (sub == 1) { // stream data
                if (plain.size() < 12)
                    return;
                auto field32 = [&](std::size_t off) {
                    return (std::uint32_t(plain[off]) << 24) | (std::uint32_t(plain[off + 1]) << 16) |
                           (std::uint32_t(plain[off + 2]) << 8) | plain[off + 3];
                };
                const std::uint32_t stream = field32(2);
                const std::uint32_t seq = field32(6);
                const std::uint16_t len =
                    static_cast<std::uint16_t>((plain[10] << 8) | plain[11]);
                if (plain.size() != 12u + len)
                    return;
                RecvState &recv = receivers[stream];
                if (seq == recv.next_expected) {
                    Bytes data(plain.begin() + 12, plain.end());
                    stream_bytes_received_ += data.size();
                    dispatch_stream_data(stream, data);
                    ++recv.next_expected;
                    for (;;) {
                        auto it = recv.buffered.find(recv.next_expected);
                        if (it == recv.buffered.end())
                            break;
                        stream_bytes_received_ += it->second.size();
                        dispatch_stream_data(stream, it->second);
                        recv.buffered.erase(it);
                        ++recv.next_expected;
                    }
                } else if (seq > recv.next_expected && recv.buffered.size() < 4096) {
                    recv.buffered.emplace(seq, Bytes(plain.begin() + 12, plain.end()));
                }
                queue_ack(stream);
                return;
            }
            if (sub == 2) { // ack
                if (plain.size() != 18)
                    return;
                auto field32 = [&](std::size_t off) {
                    return (std::uint32_t(plain[off]) << 24) | (std::uint32_t(plain[off + 1]) << 16) |
                           (std::uint32_t(plain[off + 2]) << 8) | plain[off + 3];
                };
                const std::uint32_t stream = field32(2);
                const std::uint32_t ack_next = field32(6);
                std::uint64_t bitmap = 0;
                for (int i = 0; i < 8; ++i)
                    bitmap = (bitmap << 8) | plain[10 + i];
                SendState &send = senders[stream];
                const auto now = Clock::now();
                for (auto it = send.unacked.begin(); it != send.unacked.end();) {
                    const std::uint32_t seq = it->first;
                    bool acked = seq < ack_next;
                    if (!acked && seq >= ack_next && seq - ack_next < 64)
                        acked = (bitmap >> (seq - ack_next)) & 1u;
                    if (acked) {
                        sub_saturating(stream_queued_bytes_, it->second.payload_len);
                        if (it->second.attempts <= 1) {
                            const double sample = std::chrono::duration_cast<std::chrono::milliseconds>(
                                                      now - it->second.first_sent)
                                                      .count();
                            rtt_ema_ms = has_rtt ? rtt_ema_ms * 0.875 + sample * 0.125 : sample;
                            has_rtt = true;
                        }
                        it = send.unacked.erase(it);
                    } else {
                        ++it;
                    }
                }
                return;
            }
            if (sub == 3) { // fin (reliable like a data packet)
                if (plain.size() != 10)
                    return;
                const std::uint32_t stream =
                    (std::uint32_t(plain[2]) << 24) | (std::uint32_t(plain[3]) << 16) |
                    (std::uint32_t(plain[4]) << 8) | plain[5];
                const std::uint32_t seq = (std::uint32_t(plain[6]) << 24) |
                                          (std::uint32_t(plain[7]) << 16) |
                                          (std::uint32_t(plain[8]) << 8) | plain[9];
                RecvState &recv = receivers[stream];
                if (seq == recv.next_expected) {
                    ++recv.next_expected;
                    if (!recv.eof_delivered) {
                        recv.eof_delivered = true;
                        dispatch_stream_eof(stream);
                    }
                }
                queue_ack(stream);
                return;
            }
        };

        auto handle_sealed1 = [&](const Bytes &packet) {
            auto plain = cipher.open(1, packet);
            if (plain)
                handle_plain(*plain);
        };

        // --- main loop ---
        PunchEpoch epoch;
        const auto epoch_token = epoch.current();
        std::vector<std::string> predictions;
        std::size_t prediction_pos = 0;
        PredictionConfig prediction_config{cfg.sdk.linear_budget, cfg.sdk.random_budget, 128};
        std::mt19937_64 prediction_rng;
        {
            auto seed = random_key();
            std::seed_seq seq(seed.begin(), seed.end());
            prediction_rng.seed(seq);
        }
        bool remote_description = false, remote_end = false, remote_ice_end = false;
        bool remote_samples_complete = false, gather_done = false, end_sent = false;
        bool prediction_planned = !prediction_enabled || relay_required;
        bool sequential_samples = true;
        std::optional<std::size_t> active_probe;
        auto probe_deadline = started;
        std::size_t next_probe = 0;
        std::set<std::size_t> mapping_indices;
        std::vector<MappingSample> local_samples;
        std::map<std::uint32_t, MappingSample> remote_ordered;
        std::size_t remote_expected_samples = 0;
        std::optional<IceCandidate> remote_srflx;
        std::vector<std::string> pending_candidates;
        bool ever_connected = false;
        bool broker_dead = false;
        auto next_heartbeat =
            started + std::chrono::seconds(cfg.relay_heartbeat_seconds > 0 ? cfg.relay_heartbeat_seconds : 10);
        auto next_diag_snapshot = started;
        auto no_response_deadline = Clock::time_point::max();
        const auto connect_deadline = started + std::chrono::seconds(cfg.connect_timeout_seconds);
        const auto relay_at = started + std::chrono::seconds(cfg.relay_after_seconds);
        auto next_prediction = started;

        auto accept_candidate = [&](const std::string &text) {
            auto cand = parse_candidate(text);
            if (!cand)
                throw std::runtime_error("Unsupported/malformed remote ICE candidate");
            if (relay_required && cand->type != "relay")
                throw std::runtime_error("Non-relay candidate in relay-required session");
            const int n = juice_add_remote_candidate(agent.get(), text.c_str());
            if (n != 0 && n != JUICE_ERR_IGNORED)
                throw std::runtime_error("Remote ICE candidate rejected");
            if (cand->type == "srflx")
                remote_srflx = *cand;
        };

        while (!stopping.load()) {
            if (inbox.overflow)
                throw std::runtime_error("ICE callback queue limit exceeded");
            for (auto &e : inbox.take()) {
                if (e.kind == 'S') {
                    if (e.state == JUICE_STATE_FAILED) {
                        if (cfg.sdk.relay_mode == RelayMode::WssRelay || relay_active) {
                            ice_dead = true;
                        } else {
                            throw SessionFailure(SessionError::IceFailed,
                                                     "ICE failed to find a usable path");
                        }
                    }
                } else if (e.kind == 'C') {
                    auto cand = parse_candidate(e.text);
                    if (!cand)
                        throw std::runtime_error("Local ICE candidate parse failed");
                    if (end_sent)
                        continue;
                    if (!relay_required || cand->type == "relay")
                        send_app(app_text('C', e.text, 1024));
                } else if (e.kind == 'G') {
                    gather_done = true;
                } else if (e.kind == 'M') {
                    if (end_sent || e.probe_index >= numeric_pool.size() ||
                        !mapping_indices.insert(e.probe_index).second)
                        continue;
                    if (active_probe && *active_probe == e.probe_index)
                        active_probe.reset();
                    const std::string source = format_endpoint(e.server, e.server_port);
                    local_samples.push_back(MappingSample{source, e.text, e.mapped_port});
                    Bytes app{'M'};
                    put_u32(app, static_cast<std::uint32_t>(e.probe_index));
                    put_text(app, source, 80);
                    put_text(app, e.text, 64);
                    put_u16(app, e.mapped_port);
                    send_app(app);
                } else if (e.kind == 'R') {
                    const bool legacy_packet =
                        e.data.size() >= 4 &&
                        std::equal(e.data.begin(), e.data.begin() + 4, Bytes{'N', 'P', 'P', '1'}.begin());
                    if (quic && quic_started && !legacy_packet) {
                        quic->on_packet(e.data, now_ns());
                    } else if (quic && !quic_decided && !legacy_packet) {
                        // Buffer early QUIC Initial packets arriving before
                        // the channel-0 'Q' capability frame lands.
                        if (early_quic_packets.size() < 16)
                            early_quic_packets.push_back(std::move(e.data));
                    } else {
                        handle_sealed1(e.data);
                    }
                }
            }

            if (!broker_dead) {
                std::optional<Bytes> frame;
                try {
                    // Non-blocking poll once direct ICE is established so high-rate
                    // data transfers never stall on an idle signaling socket.
                    const int recv_wait_ms = (ever_connected && !relay_active) ? 0 : 1;
                    frame = channel->recv_frame(recv_wait_ms);
                } catch (...) {
                    // A dead broker channel is only fatal before direct ICE
                    // connects or while relaying over it; afterwards the
                    // session lives on the ICE path alone.
                    if (ever_connected && !relay_active)
                        broker_dead = true;
                    else
                        throw;
                }
                if (frame) {
                if (is_error(*frame)) {
                    if (ever_connected && !relay_active) {
                        // Direct ICE path no longer needs the broker; ignore its teardown.
                    } else if (error_message(*frame) == "PEER_LEFT" && relay_active) {
                        throw SessionFailure(SessionError::PeerLeft,
                                             "Signaling peer left during relay");
                    } else {
                        throw std::runtime_error("Signaling broker closed room: " +
                                                 error_message(*frame));
                    }
                } else {
                    auto plain = cipher.open(0, *frame);
                    if (!plain)
                        throw SessionFailure(SessionError::ProtocolError,
                                             "Encrypted signaling authentication failed");
                    WireReader reader(*plain);
                    const char kind = static_cast<char>(reader.u8());
                    if (kind == 'D') {
                        auto text = reader.text(4096);
                        reader.done();
                        if (remote_description)
                            throw std::runtime_error("Duplicate remote description");
                        ice_ok(juice_set_remote_description(agent.get(), text.c_str()),
                               "Remote ICE description failed");
                        remote_description = true;
                        for (auto &pending : pending_candidates)
                            accept_candidate(pending);
                        pending_candidates.clear();
                    } else if (kind == 'C') {
                        auto text = reader.text(1024);
                        reader.done();
                        if (remote_end)
                            throw std::runtime_error("Candidate after end-of-candidates");
                        if (remote_description)
                            accept_candidate(text);
                        else {
                            if (pending_candidates.size() >= 128)
                                throw std::runtime_error("Pending candidate limit");
                            pending_candidates.push_back(std::move(text));
                        }
                    } else if (kind == 'G') {
                        const auto complete = reader.u8();
                        remote_expected_samples = reader.u8();
                        reader.done();
                        if (complete > 1 || remote_expected_samples > 8 || remote_end)
                            throw std::runtime_error("Invalid sample completion");
                        remote_samples_complete = complete == 1;
                        remote_end = true;
                    } else if (kind == 'M') {
                        if (remote_end)
                            throw std::runtime_error("Mapping sample after completion");
                        const auto index = reader.u32();
                        auto server = reader.text(80);
                        auto ip = reader.text(64);
                        const auto port = reader.u16();
                        reader.done();
                        if (index >= 8 || port == 0)
                            throw std::runtime_error("Invalid mapping observation");
                        auto old = remote_ordered.find(index);
                        if (old != remote_ordered.end() &&
                            (old->second.server != server || old->second.ip != ip ||
                             old->second.port != port))
                            throw std::runtime_error("Conflicting mapping observation");
                        remote_ordered[index] = MappingSample{server, ip, port};
                    } else if (kind == 'Q') {
                        const auto capable = reader.u8();
                        if (plain->size() != 34)
                            throw SessionFailure(SessionError::ProtocolError,
                                                 "Invalid QUIC capability frame");
                        peer_quic_capable = capable != 0;
                        peer_q_received = true;
                        for (std::size_t i = 0; i < 32; ++i)
                            peer_quic_fp[i] = reader.u8();
                        reader.done();
                        if (quic)
                            quic->set_expected_peer_fingerprint(peer_quic_fp);
                    } else if (kind == 'W') {
                        const auto len = reader.u16();
                        // Remaining bytes are the channel-1 packet.
                        Bytes packet(plain->begin() + 3, plain->end());
                        if (packet.size() != len)
                            throw std::runtime_error("Invalid relay packet length");
                        relay_bytes_ += packet.size();
                        handle_sealed1(packet);
                    } else if (kind == 'H') {
                        reader.done(); // relay heartbeat: broker activity only
                    } else {
                        throw SessionFailure(SessionError::ProtocolError,
                                             "Unknown encrypted signaling message");
                    }
                }
                }
            }

            const auto now = Clock::now();
            const bool ice_connected =
                !ice_dead && agent &&
                (juice_get_state(agent.get()) == JUICE_STATE_CONNECTED ||
                 juice_get_state(agent.get()) == JUICE_STATE_COMPLETED);
            if (ice_connected) {
                ever_connected = true;
                if (!ice_connected_at)
                    ice_connected_at = now;
                mark_connected();
                char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN], remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
                if (juice_get_selected_candidates(agent.get(), local, sizeof(local), remote,
                                                  sizeof(remote)) == 0) {
                    auto l = parse_candidate(local), r = parse_candidate(remote);
                    if (l && r) {
                        {
                            std::lock_guard<std::mutex> lock(mutex);
                            diag_.selected_local = local;
                            diag_.selected_remote = remote;
                        }
                        const std::string path =
                            (l->type == "relay" || r->type == "relay") ? "relay" : "direct";
                        if (relay_active) {
                            relay_active = false;
                            set_path(path);
                        } else {
                            set_path(path);
                        }
                        if (path == "direct" && epoch.valid(epoch_token))
                            epoch.cancel();
                        if (relay_required && l->type != "relay")
                            throw std::runtime_error("Relay-required local-candidate policy violated");
                    }
                }
            }
            if (!ever_connected && !relay_active &&
                cfg.sdk.relay_mode == RelayMode::WssRelay &&
                cfg.sdk.signaling_mode == SignalingMode::NetworkBroker && now >= relay_at) {
                relay_active = true;
                ever_connected = true;
                mark_connected();
                set_path("relay");
            }
            // QUIC negotiation decision once connected and the peer's
            // capability frame is known (or a short grace period elapsed).
            // Never run QUIC over the TCP signaling relay (WssRelay) to avoid
            // TCP-over-TCP collapse and blackholed UDP packets.
            if (!quic_decided && ever_connected) {
                if (relay_active) {
                    quic_decided = true;
                    quic.reset();
                    early_quic_packets.clear();
                    if (cfg.sdk.data_plane_mode == DataPlaneMode::QuicV1)
                        throw SessionFailure(SessionError::ProtocolError,
                                             "quic-v1 cannot run over TCP signaling relay");
                } else {
                    const bool grace_expired =
                        ice_connected_at && now >= *ice_connected_at + std::chrono::seconds(3);
                    if (peer_q_received || grace_expired) {
                        quic_decided = true;
                        const bool use_quic = quic && peer_q_received && peer_quic_capable;
                        if (use_quic) {
                            quic->set_expected_peer_fingerprint(peer_quic_fp);
                            quic_started = true;
                            if (cfg.offer)
                                quic->start_handshake(now_ns());
                            while (!early_quic_packets.empty()) {
                                quic->on_packet(early_quic_packets.front(), now_ns());
                                early_quic_packets.pop_front();
                            }
                        } else {
                            early_quic_packets.clear();
                            if (cfg.sdk.data_plane_mode == DataPlaneMode::QuicV1)
                                throw SessionFailure(SessionError::ProtocolError,
                                                     "peer does not support quic-v1 data plane");
                        }
                    }
                }
            }
            if (quic && quic_started)
                quic->pump(now_ns());
            if (quic && quic->failed()) {
                if (quic_was_connected || cfg.sdk.data_plane_mode == DataPlaneMode::QuicV1)
                    throw SessionFailure(SessionError::ProtocolError,
                                         quic_error.empty() ? "QUIC connection failed" : quic_error);
                quic.reset();
                quic_started = false;
                quic_decided = true; // fall back to legacy for unsent streams
            }
            if (!announced_connected && now >= connect_deadline) {
                // The session deadline can precede libjuice's ICE failure timer.
                // Only classify a completed, authenticated candidate exchange.
                if (cfg.sdk.relay_mode == RelayMode::Off && remote_description && remote_end &&
                    !ever_connected)
                    throw SessionFailure(SessionError::IceFailed, "No usable ICE path before deadline");
                throw SessionFailure(SessionError::ConnectTimeout, "Session connect deadline elapsed");
            }

            // Relay heartbeat keeps the broker's idle timeout at bay.
            if (relay_active && cfg.relay_heartbeat_seconds > 0 && now >= next_heartbeat) {
                send_app(Bytes{'H'});
                next_heartbeat = now + std::chrono::seconds(cfg.relay_heartbeat_seconds);
            }

            // Periodic diagnostics snapshot (1s cadence).
            if (agent && now >= next_diag_snapshot) {
                next_diag_snapshot = now + std::chrono::seconds(1);
                p2p_juice_ice_diagnostics_t snapshot{};
                const bool have_snapshot =
                    p2p_juice_get_ice_diagnostics(agent.get(), &snapshot) == 0;
                // Wait for local gathering, signaling and any predicted candidates.
                // The counters are cumulative: any authenticated traffic keeps the
                // original deadline, including while QUIC is still negotiating.
                if (cfg.ice_no_response_seconds && cfg.sdk.signaling_mode == SignalingMode::External &&
                    cfg.sdk.relay_mode == RelayMode::Off && !ever_connected && end_sent && remote_ice_end &&
                    have_snapshot && !snapshot.binding_requests_authenticated &&
                    !snapshot.check_responses_authenticated) {
                    if (no_response_deadline == Clock::time_point::max())
                        no_response_deadline = now + std::chrono::seconds(cfg.ice_no_response_seconds);
                    if (now >= no_response_deadline)
                        throw SessionFailure(SessionError::IceFailed, "No authenticated ICE requests or responses");
                }
                std::lock_guard<std::mutex> lock(mutex);
                diag_.ice_state = juice_state_to_string(juice_get_state(agent.get()));
                diag_.rtt_ema_ms = has_rtt ? rtt_ema_ms : 0;
                diag_.data_plane = (quic && quic->connected()) ? "quic-v1" : (require_quic ? "" : "legacy-v1");
                if (quic && quic->connected()) {
                    const auto qs = quic->stats();
                    diag_.cwnd_bytes = qs.cwnd_bytes;
                    diag_.bytes_in_flight = qs.bytes_in_flight;
                    diag_.rtt_ema_ms = qs.smoothed_rtt_ms;
                }
                if (have_snapshot) {
                    diag_.ice_candidate_pairs = snapshot.candidate_pairs;
                    diag_.ice_failed_candidate_pairs = snapshot.failed_candidate_pairs;
                    diag_.binding_requests_authenticated = snapshot.binding_requests_authenticated;
                    diag_.check_responses_authenticated = snapshot.check_responses_authenticated;
                }
            }

            // Keep the normal samples sequential. If a server is silent, let
            // another configured server discover a usable mapping within the
            // same four-second window. Overlapping replies are not ordered
            // observations and must never drive port prediction.
            if (active_probe && next_probe < numeric_pool.size() && now >= probe_deadline) {
                active_probe.reset();
                sequential_samples = false;
            }
            if (prediction_enabled && !end_sent && !active_probe &&
                next_probe < numeric_pool.size() &&
                now - started < std::chrono::seconds(4)) {
                const auto idx = next_probe;
                const auto &ep = numeric_pool[idx];
                const int n = p2p_juice_probe_stun(agent.get(), ep.host.c_str(), ep.port, mapping_cb,
                                                   &probe_contexts[idx]);
                if (n == 0) {
                    active_probe = idx;
                    probe_deadline = now + std::chrono::milliseconds(400);
                }
                if (n != JUICE_ERR_NOT_AVAIL)
                    ++next_probe;
            }
            const bool sample_done = !prediction_enabled || numeric_pool.empty() ||
                                     local_samples.size() == numeric_pool.size();
            if (gather_done && !end_sent &&
                (sample_done || now - started > std::chrono::seconds(4))) {
                Bytes end{'G', static_cast<std::uint8_t>(sequential_samples && prediction_enabled &&
                                                          local_samples.size() == numeric_pool.size()
                                                      ? 1
                                                      : 0),
                          static_cast<std::uint8_t>(prediction_enabled ? numeric_pool.size() : 0)};
                send_app(end);
                end_sent = true;
            }
            if (prediction_enabled && !prediction_planned && remote_description && remote_end &&
                now - started > std::chrono::milliseconds(700)) {
                std::vector<MappingSample> remote_samples;
                for (auto &entry : remote_ordered)
                    remote_samples.push_back(entry.second);
                const bool complete =
                    remote_samples_complete && remote_samples.size() == remote_expected_samples;
                const auto profile = complete ? classify_mappings(remote_samples) : NatProfile{};
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    diag_.nat_profile = to_string(profile.kind);
                }
                if (epoch.valid(epoch_token) && remote_srflx &&
                    remote_srflx->address == profile.ip) {
                    auto ports = predict_ports(profile, prediction_config, prediction_rng);
                    for (std::size_t i = 0; i < ports.size(); ++i)
                        predictions.push_back(predicted_candidate(*remote_srflx, ports[i], i));
                }
                prediction_planned = true;
                next_prediction = now;
            }
            if (epoch.valid(epoch_token) && prediction_pos < predictions.size() && now >= next_prediction) {
                const int n = juice_add_remote_candidate(agent.get(), predictions[prediction_pos].c_str());
                ++prediction_pos;
                if (n != 0 && n != JUICE_ERR_IGNORED)
                    throw std::runtime_error("Predicted ICE candidate rejected");
                next_prediction = now + std::chrono::milliseconds(50);
            }
            if (remote_end && remote_description && prediction_planned && !remote_ice_end &&
                (prediction_pos == predictions.size() || !epoch.valid(epoch_token))) {
                ice_ok(juice_set_remote_gathering_done(agent.get()), "Remote gathering flag failed");
                remote_ice_end = true;
            }

            const bool can_send = ice_connected || relay_active;
            if (can_send) {
                while (!control_plain.empty()) {
                    transmit_plain(control_plain.front());
                    control_plain.pop_front();
                }
                {
                    std::deque<Bytes> pending;
                    std::deque<std::pair<std::uint32_t, Bytes>> stream_app;
                    std::set<std::uint32_t> fin_requests;
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        pending.swap(datagrams);
                        stream_app.swap(stream_pending);
                        fin_requests.swap(stream_fin_requests);
                    }
                    stream_app.insert(stream_app.begin(), held_stream_app.begin(), held_stream_app.end());
                    held_stream_app.clear();
                    fin_requests.insert(held_fin.begin(), held_fin.end());
                    held_fin.clear();
                    for (auto &data : pending) {
                        Bytes plain{1};
                        put_u16(plain, static_cast<std::uint16_t>(data.size()));
                        plain.insert(plain.end(), data.begin(), data.end());
                        datagrams_sent_++;
                        transmit_plain(plain);
                    }
                    for (auto &[stream_id, data] : stream_app) {
                        if (quic && (!quic_decided || quic_started) && !legacy_streams.count(stream_id)) {
                            if (quic_started && quic->connected()) {
                                if (!quic->stream_write(stream_id, data))
                                    sub_saturating(stream_queued_bytes_, data.size());
                            } else {
                                held_stream_app.emplace_back(stream_id, std::move(data));
                            }
                            continue;
                        }
                        legacy_streams.insert(stream_id);
                        SendState &send = senders[stream_id];
                        // Keep legacy chunks conservative (<=1000B payload) so
                        // encrypted packets stay under 1280B IPv6/TURN/PPPoE MTU.
                        for (std::size_t off = 0; off < data.size(); off += 1000) {
                            const std::size_t len = std::min<std::size_t>(1000, data.size() - off);
                            send.chunks.emplace_back(data.begin() + off, data.begin() + off + len);
                        }
                    }
                    for (const std::uint32_t stream_id : fin_requests) {
                        if (quic && (!quic_decided || quic_started) && !legacy_streams.count(stream_id)) {
                            if (quic_started && quic->connected())
                                quic->stream_close(stream_id);
                            else
                                held_fin.insert(stream_id);
                        } else {
                            legacy_streams.insert(stream_id);
                            senders[stream_id].fin_requested = true;
                        }
                    }
                    if (quic && quic_started && quic->connected())
                        quic->pump(now_ns());
                }
                const auto sent_at = Clock::now();
                for (auto &[stream_id, send] : senders) {
                    (void)stream_id;
                    while (!send.chunks.empty() && send.unacked.size() < 128) {
                        Bytes chunk = std::move(send.chunks.front());
                        send.chunks.pop_front();
                        const std::uint32_t seq = send.next_seq++;
                        Bytes plain{2, 1};
                        put_u32(plain, stream_id);
                        put_u32(plain, seq);
                        put_u16(plain, static_cast<std::uint16_t>(chunk.size()));
                        plain.insert(plain.end(), chunk.begin(), chunk.end());
                        stream_bytes_sent_ += chunk.size();
                        send.unacked[seq] = Unacked{plain, sent_at, sent_at, 1, chunk.size()};
                        transmit_plain(plain);
                    }
                    if (send.fin_requested && !send.fin_created && send.chunks.empty()) {
                        send.fin_created = true;
                        send.fin_seq = send.next_seq++;
                        Bytes plain{2, 3};
                        put_u32(plain, stream_id);
                        put_u32(plain, send.fin_seq);
                        send.unacked[send.fin_seq] = Unacked{plain, sent_at, sent_at, 1};
                        transmit_plain(plain);
                    }
                    // Retransmission pass.
                    const double timeout = rto_ms();
                    for (auto &[seq, unacked] : send.unacked) {
                        (void)seq;
                        const double elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   sent_at - unacked.sent)
                                                   .count();
                        if (elapsed >= timeout) {
                            unacked.sent = sent_at;
                            ++unacked.attempts;
                            retransmits_++;
                            transmit_plain(unacked.plain);
                        }
                    }
                }
            }
            if (!stopping.load() && inbox.events_empty()) {
                std::int64_t sleep_us = 4000;
                if (quic && quic_started) {
                    const std::uint64_t now_t = now_ns();
                    const std::uint64_t exp = quic->stats().expiry_ns;
                    if (exp <= now_t) {
                        sleep_us = 0;
                    } else {
                        const std::uint64_t delta_us = (exp - now_t + 999) / 1000;
                        if (delta_us < static_cast<std::uint64_t>(sleep_us))
                            sleep_us = static_cast<std::int64_t>(delta_us);
                    }
                }
                if (sleep_us > 0)
                    inbox.wait_empty_us(sleep_us);
            }
        }
        agent.reset();
        channel.reset();
        is_connected = false;
        if (cb.on_state)
            cb.on_state("closed");
    } catch (const SessionFailure &e) {
        is_connected = false;
        if (!stopping.load())
            fail(e.code, e.what());
    } catch (const std::exception &e) {
        is_connected = false;
        if (!stopping.load())
            fail(SessionError::Internal, e.what());
    }
}

} // namespace p2p
