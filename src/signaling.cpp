#include "p2p/signaling.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "p2p/util.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <ctime>
#include <cstring>
#include <deque>
#include <iostream>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>

namespace p2p {
namespace {
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Millis = std::chrono::milliseconds;
constexpr auto kPartialTimeout = Millis(5000);
constexpr auto kHelloTimeout = Millis(5000);
constexpr auto kIdleTimeout = Millis(60000);
constexpr auto kWriteTimeout = Millis(5000);
constexpr auto kCloseTimeout = Millis(250);
constexpr std::size_t kFrameQueueLimit = 128; // strict less-than limits
constexpr std::size_t kByteQueueLimit = 256U * 1024U;
constexpr std::size_t kHelloFailureTableLimit = 100000;
constexpr std::size_t kRoomLimit = 4096;
constexpr std::size_t kClientLimit = 100000; // poll-based pump; bounded by BrokerConfig
constexpr std::size_t kHelloFailureLimit = 20;
constexpr int kBacklog = 256;
constexpr std::array<std::uint8_t, 5> kMagic{{0x50, 0x32, 0x50, 0x53, 0x01}};

#ifdef _WIN32
using Socket = SOCKET;
using SockLen = int;
constexpr Socket kInvalidSocket = INVALID_SOCKET;
int socket_error() noexcept { return WSAGetLastError(); }
bool would_block(int e) noexcept { return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
bool interrupted(int e) noexcept { return e == WSAEINTR; }
void close_socket(Socket fd) noexcept { if (fd != kInvalidSocket) closesocket(fd); }
struct SocketRuntime {
    SocketRuntime() {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
            throw std::runtime_error("Winsock initialization failed");
    }
    ~SocketRuntime() { WSACleanup(); }
};
#else
using Socket = int;
using SockLen = socklen_t;
constexpr Socket kInvalidSocket = -1;
int socket_error() noexcept { return errno; }
bool would_block(int e) noexcept { return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS; }
bool interrupted(int e) noexcept { return e == EINTR; }
void close_socket(Socket fd) noexcept { if (fd != kInvalidSocket) ::close(fd); }
struct SocketRuntime {};
#endif

void socket_runtime() { static SocketRuntime runtime; (void)runtime; }

struct OwnedSocket {
    Socket fd = kInvalidSocket;
    explicit OwnedSocket(Socket value = kInvalidSocket) : fd(value) {}
    ~OwnedSocket() { close_socket(fd); }
    OwnedSocket(const OwnedSocket&) = delete;
    OwnedSocket& operator=(const OwnedSocket&) = delete;
    Socket release() noexcept { const auto result = fd; fd = kInvalidSocket; return result; }
};

void configure_socket(Socket fd) {
#ifdef _WIN32
    u_long value = 1;
    if (ioctlsocket(fd, FIONBIO, &value) != 0)
        throw std::runtime_error("Setting nonblocking socket failed");
#else
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
        throw std::runtime_error("Setting nonblocking socket failed");
#endif
#ifdef __APPLE__
    // Configure every native socket, including accepted sockets; do not rely on
    // listener option inheritance or change the process-wide SIGPIPE handler.
    const int no_sigpipe = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe,
                     static_cast<SockLen>(sizeof(no_sigpipe))) != 0)
        throw std::runtime_error("Setting socket SIGPIPE suppression failed");
#endif
}

int raw_read(Socket fd, char* data, int size) noexcept {
#ifdef _WIN32
    return ::recv(fd, data, size, 0);
#else
    // The int-sized request also bounds the POSIX ssize_t result to int.
    return static_cast<int>(::recv(fd, data, static_cast<std::size_t>(size), 0));
#endif
}
int raw_write(Socket fd, const char* data, int size) noexcept {
#ifdef _WIN32
    return ::send(fd, data, size, 0);
#elif defined(__APPLE__)
    // SO_NOSIGPIPE is installed before connect/listen or any accepted-socket I/O.
    return static_cast<int>(::send(fd, data, static_cast<std::size_t>(size), 0));
#else
    // Linux suppresses SIGPIPE per send, without process-wide signal changes.
    return static_cast<int>(::send(fd, data, static_cast<std::size_t>(size), MSG_NOSIGNAL));
#endif
}

std::string tls_error(const char* operation) {
    const auto error = ERR_get_error();
    if (!error) return std::string(operation) + " failed";
    std::array<char, 256> text{};
    ERR_error_string_n(error, text.data(), text.size());
    return std::string(operation) + ": " + text.data();
}

// A socket BIO keeps the native Winsock SOCKET width and shares raw_write's
// per-socket/per-send SIGPIPE handling. Transport owns the socket, not BIO/SSL.
int bio_read(BIO* bio, char* data, int size) {
    BIO_clear_retry_flags(bio);
    const auto* fd = static_cast<const Socket*>(BIO_get_data(bio));
    if (!fd || !data || size <= 0) return 0;
    const int result = raw_read(*fd, data, size);
    if (result < 0) {
        const int error = socket_error();
        if (would_block(error) || interrupted(error)) BIO_set_retry_read(bio);
    }
    return result;
}
int bio_write(BIO* bio, const char* data, int size) {
    BIO_clear_retry_flags(bio);
    const auto* fd = static_cast<const Socket*>(BIO_get_data(bio));
    if (!fd || !data || size <= 0) return 0;
    const int result = raw_write(*fd, data, size);
    if (result < 0) {
        const int error = socket_error();
        if (would_block(error) || interrupted(error)) BIO_set_retry_write(bio);
    }
    return result;
}
long bio_ctrl(BIO*, int command, long, void*) {
    return command == BIO_CTRL_FLUSH ? 1L : 0L;
}
int bio_create(BIO* bio) { BIO_set_init(bio, 0); BIO_set_data(bio, nullptr); return 1; }
int bio_destroy(BIO* bio) { if (bio) BIO_set_data(bio, nullptr); return 1; }

const BIO_METHOD* socket_bio_method() {
    struct Method {
        BIO_METHOD* value = nullptr;
        Method() {
            value = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "p2p nonblocking socket");
            if (!value || BIO_meth_set_read(value, bio_read) != 1 ||
                BIO_meth_set_write(value, bio_write) != 1 ||
                BIO_meth_set_ctrl(value, bio_ctrl) != 1 ||
                BIO_meth_set_create(value, bio_create) != 1 ||
                BIO_meth_set_destroy(value, bio_destroy) != 1) {
                BIO_meth_free(value);
                value = nullptr;
                throw std::runtime_error("Creating socket BIO method failed");
            }
        }
        ~Method() { BIO_meth_free(value); }
    };
    static Method method;
    return method.value;
}

using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
Context make_context(bool server) {
    ERR_clear_error();
    Context result(SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()), SSL_CTX_free);
    if (!result) throw std::runtime_error(tls_error("SSL_CTX_new"));
    if (SSL_CTX_set_min_proto_version(result.get(), TLS1_2_VERSION) != 1)
        throw std::runtime_error(tls_error("Setting minimum TLS version"));
    SSL_CTX_set_options(result.get(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    // No CLI password prompt (and no stdin wait) when an encrypted PEM is given.
    SSL_CTX_set_default_passwd_cb(result.get(), [](char*, int, int, void*) -> int { return 0; });
    return result;
}

bool loopback_name(std::string_view host) noexcept {
    // 10.0.2.2 is the Android emulator's alias for the host loopback interface.
    return host == "127.0.0.1" || host == "::1" || host == "localhost" || host == "10.0.2.2";
}
bool has_nul(std::string_view text) noexcept { return text.find('\0') != std::string_view::npos; }
bool numeric_address(const std::string& host) noexcept {
    in_addr ipv4{};
    in6_addr ipv6{};
    return inet_pton(AF_INET, host.c_str(), &ipv4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &ipv6) == 1;
}

bool wait_socket(Socket fd, bool write, Time deadline,
                 const std::atomic<bool>* stop_flag = nullptr) {
    // poll/WSAPoll only: no FD_SETSIZE ceiling for high-fd processes.
    for (;;) {
        if (stop_flag && stop_flag->load()) return false;
        const auto now = Clock::now();
        if (now >= deadline) return false;
        const auto left_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        int timeout_ms = left_ms > 1000000 ? 1000000 : static_cast<int>(left_ms);
        if (stop_flag && timeout_ms > 100) timeout_ms = 100;
        pollfd pfd{fd, static_cast<short>(write ? POLLOUT : POLLIN), 0};
#ifdef _WIN32
        const int result = ::WSAPoll(&pfd, 1, timeout_ms);
#else
        const int result = ::poll(&pfd, 1, timeout_ms);
#endif
        if (result > 0) return pfd.revents != 0;
        if (result == 0) {
            if (stop_flag) continue; // re-check stop_flag and deadline
            return false;
        }
        if (!interrupted(socket_error())) throw std::runtime_error("Socket poll failed");
    }
}

enum class Io { done, want_read, want_write, eof };
struct Transport {
    Socket fd = kInvalidSocket;
    SSL* ssl = nullptr;
    bool handshake_done = false;
    bool fatal = false;
    bool shutdown_allowed = true;
    Io handshake_want = Io::want_read;

    Transport() = default;
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;
    ~Transport() { close(); }
    void close() noexcept {
        // All sockets are nonblocking. One best-effort close_notify never waits.
        if (ssl) {
            if (handshake_done && !fatal && shutdown_allowed) {
                ERR_clear_error(); (void)SSL_shutdown(ssl);
            }
            SSL_free(ssl);
            ssl = nullptr;
        }
        close_socket(fd);
        fd = kInvalidSocket;
    }
    void attach_tls(SSL_CTX* context, bool server) {
        ssl = SSL_new(context);
        if (!ssl) throw std::runtime_error(tls_error("SSL_new"));
        BIO* bio = BIO_new(socket_bio_method());
        if (!bio) throw std::runtime_error(tls_error("BIO_new"));
        BIO_set_data(bio, &fd);
        BIO_set_init(bio, 1);
        SSL_set_bio(ssl, bio, bio); // SSL takes the one shared BIO reference.
        if (server) SSL_set_accept_state(ssl); else SSL_set_connect_state(ssl);
    }
    Io result(int rc, const char* operation) {
        const int error = SSL_get_error(ssl, rc); // must immediately follow I/O
        if (error == SSL_ERROR_WANT_READ) return Io::want_read;
        if (error == SSL_ERROR_WANT_WRITE) return Io::want_write;
        if (error == SSL_ERROR_ZERO_RETURN) return Io::eof;
        fatal = true;
        throw std::runtime_error(tls_error(operation));
    }
    Io handshake() {
        if (!ssl) { handshake_done = true; return Io::done; }
        ERR_clear_error();
        const int rc = SSL_do_handshake(ssl);
        if (rc == 1) { handshake_done = true; return Io::done; }
        handshake_want = result(rc, "TLS handshake");
        if (handshake_want == Io::eof) throw std::runtime_error("TLS EOF during handshake");
        return handshake_want;
    }
    Io read(std::uint8_t* data, std::size_t size, std::size_t& count) {
        count = 0;
        if (ssl) {
            ERR_clear_error();
            const int rc = SSL_read_ex(ssl, data, size, &count);
            if (rc == 1) { shutdown_allowed = true; return Io::done; }
            const auto want = result(rc, "TLS read");
            shutdown_allowed = want != Io::want_write;
            return want;
        }
        const int rc = raw_read(fd, reinterpret_cast<char*>(data), static_cast<int>(size));
        if (rc > 0) { count = static_cast<std::size_t>(rc); return Io::done; }
        if (rc == 0) return Io::eof;
        const int error = socket_error();
        if (would_block(error) || interrupted(error)) return Io::want_read;
        fatal = true;
        throw std::runtime_error("Socket read failed");
    }
    Io write(const std::uint8_t* data, std::size_t size, std::size_t& count) {
        count = 0;
        if (ssl) {
            ERR_clear_error();
            const int rc = SSL_write_ex(ssl, data, size, &count);
            if (rc == 1) { shutdown_allowed = true; return Io::done; }
            const auto want = result(rc, "TLS write");
            shutdown_allowed = false; // never interrupt a pending SSL write with shutdown
            return want;
        }
        const int rc = raw_write(fd, reinterpret_cast<const char*>(data), static_cast<int>(size));
        if (rc > 0) { count = static_cast<std::size_t>(rc); return Io::done; }
        if (rc == 0) return Io::eof;
        const int error = socket_error();
        if (would_block(error) || interrupted(error)) return Io::want_write;
        fatal = true;
        throw std::runtime_error("Socket write failed");
    }
};

std::uint16_t read16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>((std::uint16_t(data[0]) << 8U) | data[1]);
}
void append16(Bytes& bytes, std::size_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(value));
}
Bytes wire_frame(const Bytes& payload) {
    if (payload.size() > signal_max_frame_size)
        throw std::runtime_error("Signaling frame exceeds 65536 bytes");
    const auto size = static_cast<std::uint32_t>(payload.size());
    Bytes wire;
    wire.reserve(payload.size() + 4);
    for (int shift = 24; shift >= 0; shift -= 8)
        wire.push_back(static_cast<std::uint8_t>(size >> shift));
    wire.insert(wire.end(), payload.begin(), payload.end());
    return wire;
}
bool control(const Bytes& frame, std::uint8_t type) noexcept {
    return frame.size() >= 6 && std::equal(kMagic.begin(), kMagic.end(), frame.begin()) && frame[5] == type;
}
Bytes ready_frame() { Bytes bytes(kMagic.begin(), kMagic.end()); bytes.push_back(2); return bytes; }
Bytes error_frame(std::string_view message) {
    if (message.empty() || message.size() > 240) throw std::logic_error("Invalid broker error message");
    Bytes bytes(kMagic.begin(), kMagic.end());
    bytes.push_back(3);
    append16(bytes, message.size());
    bytes.insert(bytes.end(), message.begin(), message.end());
    return bytes;
}
bool valid_room(std::string_view room) noexcept {
    if (room.empty() || room.size() > 128) return false;
    for (const unsigned char ch : room) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) return false;
    }
    return true;
}
struct Hello { std::string room; std::uint8_t role = 0; std::string token; };
Hello parse_hello(const Bytes& frame) {
    if (!control(frame, 1) || frame.size() < 11) throw std::runtime_error("BAD_HELLO");
    const auto room_size = read16(frame.data() + 7);
    const auto token_size = read16(frame.data() + 9);
    if ((frame[6] != 1 && frame[6] != 2) || room_size == 0 || room_size > 128 ||
        token_size > 1024 || frame.size() != 11U + room_size + token_size)
        throw std::runtime_error("BAD_HELLO");
    Hello hello;
    hello.role = frame[6];
    hello.room.assign(reinterpret_cast<const char*>(frame.data() + 11), room_size);
    hello.token.assign(reinterpret_cast<const char*>(frame.data() + 11 + room_size), token_size);
    if (!valid_room(hello.room)) throw std::runtime_error("BAD_HELLO");
    return hello;
}

struct Framer {
    Bytes staged;
    std::optional<Time> started;
    std::array<std::uint8_t, 4096> scratch{}; // stable across SSL read retries
    std::size_t read_size = 0;
    std::optional<std::size_t> expected;

    std::size_t needed() const noexcept {
        return expected ? *expected + 4 - staged.size() : 4 - staged.size();
    }
    void append(std::size_t count, Time now) {
        if (count == 0 || count > read_size) throw std::runtime_error("Invalid signaling read progress");
        if (!started) started = now;
        staged.insert(staged.end(), scratch.begin(), scratch.begin() + static_cast<std::ptrdiff_t>(count));
        if (!expected && staged.size() == 4) {
            const auto size = (std::uint32_t(staged[0]) << 24U) |
                              (std::uint32_t(staged[1]) << 16U) |
                              (std::uint32_t(staged[2]) << 8U) | staged[3];
            if (size > signal_max_frame_size) throw std::runtime_error("FRAME_TOO_LARGE");
            expected = size;
            staged.reserve(static_cast<std::size_t>(size) + 4);
        }
        read_size = 0;
    }
    bool complete() const noexcept { return expected && staged.size() == *expected + 4; }
    Bytes take() {
        Bytes payload(staged.begin() + 4, staged.end());
        staged.clear(); expected.reset(); started.reset(); read_size = 0;
        return payload;
    }
    bool expired(Time now) const noexcept { return started && now >= *started + kPartialTimeout; }
    Io read(Transport& transport, Time now) {
        if (!read_size) read_size = (std::min)(needed(), scratch.size());
        std::size_t count = 0;
        const Io result = transport.read(scratch.data(), read_size, count);
        if (result == Io::done) append(count, now);
        return result;
    }
};

Socket connect_tcp(const std::string& host, std::uint16_t port, Time deadline,
                   const std::atomic<bool>* stop_flag = nullptr) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    const std::string name = host == "localhost" ? "127.0.0.1" : host;
    if (numeric_address(name)) hints.ai_flags = AI_NUMERICHOST;
    addrinfo* addresses = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(name.c_str(), service.c_str(), &hints, &addresses) != 0)
        throw std::runtime_error("Signaling host resolution failed");
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(addresses, freeaddrinfo);
    for (auto* address = addresses; address && Clock::now() < deadline; address = address->ai_next) {
        if (stop_flag && stop_flag->load()) throw std::runtime_error("Signaling connect cancelled");
        OwnedSocket socket(::socket(address->ai_family, address->ai_socktype, address->ai_protocol));
        if (socket.fd == kInvalidSocket) continue;
        configure_socket(socket.fd);
        if (::connect(socket.fd, address->ai_addr, static_cast<SockLen>(address->ai_addrlen)) == 0)
            return socket.release();
        const int error = socket_error();
        if (!would_block(error) && !interrupted(error)) continue;
        if (!wait_socket(socket.fd, true, deadline, stop_flag)) break;
        int connect_error = 0;
        SockLen length = static_cast<SockLen>(sizeof(connect_error));
        if (getsockopt(socket.fd, SOL_SOCKET, SO_ERROR,
                       reinterpret_cast<char*>(&connect_error), &length) == 0 && connect_error == 0)
            return socket.release();
    }
    throw std::runtime_error("Signaling connect failed or timed out");
}

Socket connect_socket(const std::string& host, std::uint16_t port, Time deadline,
                      const std::string& https_proxy,
                      const std::atomic<bool>* stop_flag = nullptr) {
    if (https_proxy.empty())
        return connect_tcp(host, port, deadline, stop_flag);
    const Endpoint proxy = endpoint(https_proxy); // throws on malformed proxy
    OwnedSocket tunnel(connect_tcp(proxy.host, proxy.port, deadline, stop_flag));
    const std::string authority =
        (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
    const std::string request = "CONNECT " + authority +
                                " HTTP/1.1\r\nHost: " + authority +
                                "\r\nProxy-Connection: keep-alive\r\n\r\n";
    std::size_t sent = 0;
    while (sent < request.size()) {
        if (stop_flag && stop_flag->load()) throw std::runtime_error("Proxy CONNECT cancelled");
        const int rc = raw_write(tunnel.fd, request.data() + sent,
                                 static_cast<int>(request.size() - sent));
        if (rc > 0) {
            sent += static_cast<std::size_t>(rc);
            continue;
        }
        const int error = socket_error();
        if ((would_block(error) || interrupted(error)) && wait_socket(tunnel.fd, true, deadline, stop_flag))
            continue;
        throw std::runtime_error("Proxy CONNECT write failed");
    }
    std::string response;
    char buffer[1024];
    while (response.find("\r\n\r\n") == std::string::npos) {
        if (stop_flag && stop_flag->load()) throw std::runtime_error("Proxy CONNECT cancelled");
        if (response.size() > 16384 || Clock::now() >= deadline)
            throw std::runtime_error("Proxy CONNECT timed out");
        if (!wait_socket(tunnel.fd, false, deadline, stop_flag))
            throw std::runtime_error("Proxy CONNECT timed out");
        const int rc = raw_read(tunnel.fd, buffer, sizeof(buffer));
        if (rc > 0) {
            response.append(buffer, buffer + rc);
            continue;
        }
        const int error = socket_error();
        if (would_block(error) || interrupted(error))
            continue;
        throw std::runtime_error("Proxy CONNECT read failed");
    }
    if (response.find(" 200") == std::string::npos)
        throw std::runtime_error("Proxy CONNECT refused");
    return tunnel.release();
}

Socket listen_socket(const BrokerConfig& config) {
    const std::string bind = config.bind == "localhost" ? "127.0.0.1" : config.bind;
    sockaddr_storage storage{};
    SockLen size = 0;
    int family = 0;
    auto* ipv4 = reinterpret_cast<sockaddr_in*>(&storage);
    auto* ipv6 = reinterpret_cast<sockaddr_in6*>(&storage);
    if (inet_pton(AF_INET, bind.c_str(), &ipv4->sin_addr) == 1) {
        family = AF_INET; ipv4->sin_family = AF_INET; ipv4->sin_port = htons(config.port);
        size = static_cast<SockLen>(sizeof(sockaddr_in));
    } else if (inet_pton(AF_INET6, bind.c_str(), &ipv6->sin6_addr) == 1) {
        family = AF_INET6; ipv6->sin6_family = AF_INET6; ipv6->sin6_port = htons(config.port);
        size = static_cast<SockLen>(sizeof(sockaddr_in6));
    } else {
        throw std::invalid_argument("Broker bind must be a numeric address or localhost");
    }
    OwnedSocket socket(::socket(family, SOCK_STREAM, IPPROTO_TCP));
    if (socket.fd == kInvalidSocket) throw std::runtime_error("Creating broker socket failed");
    configure_socket(socket.fd);
#ifdef _WIN32
    const int exclusive = 1;
    if (setsockopt(socket.fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0)
        throw std::runtime_error("Setting broker exclusive address use failed");
#else
    const int reuse = 1;
    if (setsockopt(socket.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0)
        throw std::runtime_error("Setting broker address reuse failed");
#endif
    if (family == AF_INET6) {
        const int ipv6_only = 1;
        if (setsockopt(socket.fd, IPPROTO_IPV6, IPV6_V6ONLY,
                       reinterpret_cast<const char*>(&ipv6_only), sizeof(ipv6_only)) != 0)
            throw std::runtime_error("Setting IPv6 listener mode failed");
    }
    if (::bind(socket.fd, reinterpret_cast<const sockaddr*>(&storage), size) != 0 ||
        ::listen(socket.fd, kBacklog) != 0)
        throw std::runtime_error("Broker bind/listen failed");
    return socket.release();
}

struct Outbound { Bytes wire; std::size_t offset = 0; Time queued; };
struct Client {
    std::uint64_t id = 0;
    std::string remote_ip;
    Transport transport;
    Framer framer;
    Time accepted;
    Time activity;
    std::string room;
    std::uint8_t role = 0;
    bool joined = false;
    bool ready = false;
    bool closing = false;
    bool dead = false;
    bool write_retry = false;
    Io write_want = Io::want_write;
    bool read_retry_write = false;
    Time close_deadline{};
    std::deque<Outbound> outgoing;
    std::deque<Bytes> held;
    std::size_t queued_bytes = 0;
};
struct Room { std::uint64_t offer = 0; std::uint64_t answer = 0; };

class Broker final {
public:
    explicit Broker(const BrokerConfig& config)
        : config_(config), context_(nullptr, SSL_CTX_free) {
        if (config.port == 0 || config.idle_timeout_ms < 0 || config.idle_timeout_ms > 3600000 ||
            config.global_queue_frames == 0 || config.global_queue_frames > 10000000 ||
            config.global_queue_bytes == 0 || config.global_queue_bytes > 1024U * 1024U * 1024U ||
            config.run_seconds <= 0 || config.run_seconds > 86400 ||
            config.max_clients == 0 || config.max_clients > kClientLimit || config.token.size() > 1024 ||
            config.token_secret.size() > 1024 || has_nul(config.token_secret) ||
            has_nul(config.bind) || has_nul(config.cert_file) || has_nul(config.key_file))
            throw std::invalid_argument("Invalid broker configuration");
        if (config.plain && !loopback_name(config.bind))
            throw std::invalid_argument("Plain signaling requires 127.0.0.1, ::1 or localhost");
        if (!loopback_name(config.bind) && config.token.empty() && config.token_secret.empty())
            throw std::invalid_argument("Remote broker bind requires a token or token secret");
        if (!config.plain) {
            if (config.cert_file.empty() || config.key_file.empty())
                throw std::invalid_argument("TLS broker requires certificate and key files");
            context_ = make_context(true);
            if (SSL_CTX_use_certificate_chain_file(context_.get(), config.cert_file.c_str()) != 1 ||
                SSL_CTX_use_PrivateKey_file(context_.get(), config.key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
                SSL_CTX_check_private_key(context_.get()) != 1)
                throw std::runtime_error("Loading TLS broker certificate/key failed");
        }
        listener_.fd = listen_socket(config);
    }

    int run() {
        const Time deadline = Clock::now() + std::chrono::seconds(config_.run_seconds);
        std::cout << "Signaling broker listening on " << config_.bind << ':' << config_.port
                  << (config_.plain ? " (loopback plain)" : " (TLS)") << std::endl;
        std::set<std::uint64_t> ready;
        Time last_sweep = Clock::now() - std::chrono::seconds(1);
        while (Clock::now() < deadline) {
            accept_clients(deadline);
            const bool sweep = Clock::now() >= last_sweep + std::chrono::milliseconds(200);
            if (sweep)
                last_sweep = Clock::now();
            // Identify pump targets first: pump() may erase peers via fail paths.
            std::vector<std::uint64_t> targets;
            for (const auto& entry : clients_) {
                if (sweep || ready.count(entry.first) || !entry.second->transport.handshake_done)
                    targets.push_back(entry.first);
            }
            for (const std::uint64_t id : targets) {
                if (Clock::now() >= deadline) break;
                Client* client = find(id);
                if (!client || client->dead) continue;
                try { pump(*client); }
                catch (const std::exception&) { fail(*client, "CONNECTION_ERROR", false); }
            }
            for (auto it = clients_.begin(); it != clients_.end();) {
                if (it->second->dead) {
                    drop_queues(*it->second);
                    it = clients_.erase(it);
                } else ++it;
            }
            if (Clock::now() < deadline) ready = wait_activity(deadline);
        }
        // No worker threads: all sockets are nonblocking, so shutdown has no join
        // or peer-controlled wait. Queues/rooms are destroyed with this generation.
        clients_.clear(); rooms_.clear(); queued_bytes_ = 0; queued_frames_ = 0;
        std::cout << "Signaling broker stopped" << std::endl;
        return 0;
    }

private:
    BrokerConfig config_;
    Context context_;
    OwnedSocket listener_;
    std::map<std::uint64_t, std::unique_ptr<Client>> clients_;
    std::map<std::string, std::deque<Time>> hello_failures_;
    std::map<std::string, Room> rooms_;
    std::uint64_t next_id_ = 1;
    std::size_t queued_bytes_ = 0;
    std::size_t queued_frames_ = 0;

    Client* find(std::uint64_t id) noexcept {
        const auto found = clients_.find(id);
        return found == clients_.end() ? nullptr : found->second.get();
    }
    bool note_hello_failure(Client& client) {
        const std::string key = client.remote_ip.empty() ? "unknown" : client.remote_ip;
        const auto now = Clock::now();
        auto found = hello_failures_.find(key);
        if (found == hello_failures_.end()) {
            if (hello_failures_.size() >= kHelloFailureTableLimit) {
                // Bounded memory under multi-source IP scan pressure: evict
                // fully-expired entries first, then fail closed if still full.
                for (auto it = hello_failures_.begin();
                     it != hello_failures_.end() && hello_failures_.size() >= kHelloFailureTableLimit;) {
                    auto& deque = it->second;
                    while (!deque.empty() && deque.front() < now - std::chrono::seconds(60))
                        deque.pop_front();
                    it = deque.empty() ? hello_failures_.erase(it) : std::next(it);
                }
                if (hello_failures_.size() >= kHelloFailureTableLimit)
                    return true;
            }
            found = hello_failures_.emplace(key, std::deque<Time>{}).first;
        }
        auto& attempts = found->second;
        while (!attempts.empty() && attempts.front() < now - std::chrono::seconds(60))
            attempts.pop_front();
        attempts.push_back(now);
        return attempts.size() >= kHelloFailureLimit;
    }
    bool room_ready(const Client& client) const noexcept { return client.ready; }
    bool can_queue(const Client& client, std::size_t bytes) const noexcept {
        return client.outgoing.size() + client.held.size() + 1 < kFrameQueueLimit &&
               client.queued_bytes + bytes < kByteQueueLimit &&
               queued_frames_ + 1 < config_.global_queue_frames &&
               queued_bytes_ + bytes < config_.global_queue_bytes;
    }
    void account_add(Client& client, std::size_t bytes) noexcept {
        client.queued_bytes += bytes; queued_bytes_ += bytes; ++queued_frames_;
    }
    void account_remove(Client& client, std::size_t bytes) noexcept {
        client.queued_bytes -= bytes; queued_bytes_ -= bytes; --queued_frames_;
    }
    bool enqueue(Client& client, Bytes wire, bool hold = false) {
        if (!can_queue(client, wire.size())) return false;
        const auto size = wire.size();
        if (hold) client.held.push_back(std::move(wire));
        else client.outgoing.push_back(Outbound{std::move(wire), 0, Clock::now()});
        account_add(client, size);
        return true;
    }
    void drop_held(Client& client) noexcept {
        for (const auto& wire : client.held) account_remove(client, wire.size());
        client.held.clear();
    }
    void drop_queues(Client& client) noexcept {
        drop_held(client);
        for (const auto& message : client.outgoing) account_remove(client, message.wire.size());
        client.outgoing.clear();
    }
    void begin_close(Client& client, std::string_view error, bool notify) {
        if (client.dead || client.closing) return;
        client.closing = true;
        client.close_deadline = Clock::now() + kCloseTimeout;
        drop_held(client);
        // Keep already-queued app frames ahead of the error frame: dropping
        // them would let PEER_LEFT overtake an in-flight peer frame (e.g. an
        // auth hello), changing the peer's observed failure stage by race.
        // The closing pump still bounds the flush by close_deadline.
        if (!notify || !client.transport.handshake_done || client.transport.fatal) {
            client.transport.fatal = true;
            client.transport.close(); client.dead = true;
        } else if (!enqueue(client, wire_frame(error_frame(error)))) {
            // Queue full: flush what is queued by the deadline, close without error.
        }
    }
    void fail(Client& client, std::string_view error, bool notify = true) {
        Client* peer = nullptr;
        if (!client.room.empty()) {
            const auto found = rooms_.find(client.room);
            if (found != rooms_.end()) {
                const auto peer_id = client.role == 1 ? found->second.answer : found->second.offer;
                peer = find(peer_id);
                rooms_.erase(found); // end the generation before accepting a replacement
            }
            client.room.clear();
        }
        if (peer && peer != &client) {
            peer->room.clear();
            begin_close(*peer, "PEER_LEFT", true);
        }
        begin_close(client, error, notify);
    }
    void accept_clients(Time deadline) {
        // Limit per-iteration accepts as well as concurrent clients/backlog.
        for (int count = 0; count < 16 && Clock::now() < deadline; ++count) {
            OwnedSocket accepted(::accept(listener_.fd, nullptr, nullptr));
            if (accepted.fd == kInvalidSocket) {
                const int error = socket_error();
                if (would_block(error) || interrupted(error)) return;
                throw std::runtime_error("Broker accept failed");
            }
            if (clients_.size() >= config_.max_clients) continue; // bounded fail-close
            try {
                configure_socket(accepted.fd);
                auto client = std::make_unique<Client>();
                client->id = next_id_++;
                {
                    sockaddr_storage peer{};
                    SockLen peer_len = sizeof(peer);
                    if (::getpeername(accepted.fd, reinterpret_cast<sockaddr*>(&peer), &peer_len) == 0) {
                        char name[128]{};
                        if (::getnameinfo(reinterpret_cast<sockaddr*>(&peer), peer_len, name,
                                          sizeof(name), nullptr, 0, NI_NUMERICHOST) == 0)
                            client->remote_ip = name;
                    }
                }
                client->accepted = client->activity = Clock::now();
                client->transport.fd = accepted.release();
                if (context_) client->transport.attach_tls(context_.get(), true);
                else client->transport.handshake_done = true;
                clients_.emplace(client->id, std::move(client));
            } catch (const std::exception&) {
                // A single failed accepted socket does not terminate the listener.
            }
        }
    }
    void transfer_held(Client& source, Client& target) {
        while (!source.held.empty() && !source.closing && !target.closing) {
            Bytes wire = std::move(source.held.front());
            source.held.pop_front();
            account_remove(source, wire.size());
            if (!enqueue(target, std::move(wire))) { fail(target, "QUEUE_LIMIT"); return; }
        }
    }
    void hello(Client& client, const Bytes& frame) {
        Hello parsed;
        try { parsed = parse_hello(frame); }
        catch (const std::exception&) {
            fail(client, note_hello_failure(client) ? "RATE_LIMITED" : "BAD_HELLO");
            return;
        }
        const bool token_matches = !config_.token_secret.empty()
            ? verify_signed_token(config_.token_secret, parsed.token, parsed.room,
                                  parsed.role == 1 ? "offer" : "answer",
                                  static_cast<std::int64_t>(std::time(nullptr)))
            : (parsed.token.size() == config_.token.size() &&
               (parsed.token.empty() || CRYPTO_memcmp(parsed.token.data(), config_.token.data(), parsed.token.size()) == 0));
        if (!token_matches) {
            fail(client, note_hello_failure(client) ? "RATE_LIMITED" : "AUTH_FAILED");
            return;
        }
        hello_failures_.erase(client.remote_ip);
        auto found = rooms_.find(parsed.room);
        if (found == rooms_.end()) {
            if (rooms_.size() >= kRoomLimit) { fail(client, "ROOM_LIMIT"); return; }
            found = rooms_.emplace(parsed.room, Room{}).first;
        }
        // Reconnect/restart: a fresh HELLO for an occupied role replaces the
        // stale connection (tearing down the old room generation; the other
        // peer is notified with PEER_LEFT and may rejoin). Re-locate the room
        // iterator after fail() erases it -- never hold a reference across it.
        if ((parsed.role == 1 ? found->second.offer : found->second.answer) != 0) {
            Client* stale = find(parsed.role == 1 ? found->second.offer : found->second.answer);
            if (stale) {
                fail(*stale, "REPLACED", false);
                found = rooms_.find(parsed.room);
                if (found == rooms_.end()) {
                    if (rooms_.size() >= kRoomLimit) { fail(client, "ROOM_LIMIT"); return; }
                    found = rooms_.emplace(parsed.room, Room{}).first;
                }
            }
        }
        if (parsed.role == 1)
            found->second.offer = client.id;
        else
            found->second.answer = client.id;
        client.room = parsed.room; client.role = parsed.role; client.joined = true;
        if (found->second.offer != 0 && found->second.answer != 0) {
            Client* offer = find(found->second.offer);
            Client* answer = find(found->second.answer);
            if (!offer || !answer) { fail(client, "ROOM_STATE"); return; }
            // READY precedes even payloads queued by the first participant.
            if (!enqueue(*offer, wire_frame(ready_frame())) ||
                !enqueue(*answer, wire_frame(ready_frame()))) {
                fail(client, "QUEUE_LIMIT"); return;
            }
            offer->ready = answer->ready = true;
            transfer_held(*offer, *answer);
            if (!offer->closing && !answer->closing) transfer_held(*answer, *offer);
        }
    }
    void frame(Client& client, Bytes payload) {
        client.activity = Clock::now();
        if (!client.joined) { hello(client, payload); return; }
        // Control namespace is broker-owned; forwarding a forged control frame
        // could make another client mistake application bytes for broker status.
        if (payload.size() >= kMagic.size() && std::equal(kMagic.begin(), kMagic.end(), payload.begin())) {
            fail(client, "RESERVED_CONTROL"); return;
        }
        Bytes wire = wire_frame(payload);
        if (!room_ready(client)) {
            if (!enqueue(client, std::move(wire), true)) fail(client, "QUEUE_LIMIT");
            return;
        }
        const auto found = rooms_.find(client.room);
        if (found == rooms_.end()) { fail(client, "ROOM_STATE"); return; }
        Client* peer = find(client.role == 1 ? found->second.answer : found->second.offer);
        if (!peer || peer->closing) { fail(client, "PEER_LEFT"); return; }
        if (!enqueue(*peer, std::move(wire))) fail(client, "QUEUE_LIMIT");
    }
    bool write_one(Client& client) {
        if (client.outgoing.empty()) return true;
        auto& message = client.outgoing.front();
        if (Clock::now() >= message.queued + kWriteTimeout) { fail(client, "WRITE_TIMEOUT", false); return false; }
        std::size_t count = 0;
        const Io result = client.transport.write(message.wire.data() + message.offset,
                                                  message.wire.size() - message.offset, count);
        if (result == Io::eof) { fail(client, "PEER_LEFT", false); return false; }
        if (result == Io::want_read || result == Io::want_write) {
            client.write_retry = true; client.write_want = result;
            return false;
        }
        if (count == 0) throw std::runtime_error("Empty write progress");
        client.write_retry = false;
        message.offset += count;
        if (message.offset == message.wire.size()) {
            account_remove(client, message.wire.size());
            client.outgoing.pop_front();
        }
        return true;
    }
    bool read_one(Client& client) {
        if (client.framer.expired(Clock::now())) { fail(client, "FRAME_TIMEOUT"); return false; }
        const Io result = client.framer.read(client.transport, Clock::now());
        client.read_retry_write = result == Io::want_write;
        if (result == Io::eof) { fail(client, "PEER_LEFT", false); return false; }
        if (result != Io::done) return false;
        if (client.framer.complete()) {
            Bytes payload = client.framer.take();
            if (!client.closing) frame(client, std::move(payload));
        }
        return true;
    }
    void pump(Client& client) {
        const auto now = Clock::now();
        if (client.closing && (now >= client.close_deadline || client.outgoing.empty())) {
            client.transport.close(); client.dead = true; return;
        }
        if (!client.closing && !client.joined && now >= client.accepted + kHelloTimeout) {
            fail(client, "HELLO_TIMEOUT"); return;
        }
        if (!client.closing && config_.idle_timeout_ms > 0 &&
            now >= client.activity + Millis(config_.idle_timeout_ms)) {
            fail(client, "IDLE_TIMEOUT");
            return;
        }
        if (!client.closing && client.framer.expired(now)) { fail(client, "FRAME_TIMEOUT"); return; }
        if (!client.transport.handshake_done) { (void)client.transport.handshake(); return; }
        if (client.read_retry_write) {
            (void)read_one(client);
            if (client.read_retry_write || client.dead) return;
        }
        if (client.write_retry) {
            (void)write_one(client);
            if (client.write_retry || client.dead) return;
        }
        // Fairness bound: one busy room cannot prevent deadline/accept processing.
        for (int i = 0; i < 8 && !client.outgoing.empty() && !client.dead; ++i)
            if (!write_one(client)) break;
        if (client.dead || client.write_retry || client.closing) return;
        for (int i = 0; i < 8 && !client.dead && !client.closing; ++i)
            if (!read_one(client)) break;
    }
    std::set<std::uint64_t> wait_activity(Time deadline) {
        std::vector<pollfd> pfds;
        std::vector<std::uint64_t> ids; // parallel to pfds; 0 = listener
        pfds.push_back(pollfd{listener_.fd, POLLIN, 0});
        ids.push_back(0);
        for (const auto& entry : clients_) {
            const Client& client = *entry.second;
            if (client.dead) continue;
            short events = 0;
            if (!client.transport.handshake_done) {
                events = static_cast<short>(client.transport.handshake_want == Io::want_write ? POLLOUT : POLLIN);
            } else if (client.read_retry_write) {
                events = POLLOUT;
            } else if (client.write_retry) {
                events = static_cast<short>(client.write_want == Io::want_write ? POLLOUT : POLLIN);
            } else {
                if (!client.closing) events = static_cast<short>(events | POLLIN);
                if (!client.outgoing.empty()) events = static_cast<short>(events | POLLOUT);
            }
            if (events == 0) continue;
            pfds.push_back(pollfd{client.transport.fd, events, 0});
            ids.push_back(entry.first);
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        std::set<std::uint64_t> ready;
        if (remaining <= 0) return ready;
        const auto wait =
            static_cast<int>(std::min<std::int64_t>(static_cast<std::int64_t>(remaining), 20));
#ifdef _WIN32
        const int result = ::WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), wait);
#else
        const int result = ::poll(pfds.data(), pfds.size(), wait);
#endif
        if (result < 0 && !interrupted(socket_error())) throw std::runtime_error("Broker poll failed");
        if (result > 0)
            for (std::size_t i = 0; i < pfds.size(); ++i)
                if (pfds[i].revents != 0 && ids[i] != 0)
                    ready.insert(ids[i]);
        return ready;
    }
};
} // namespace

struct SignalChannel::Impl {
    Context context{nullptr, SSL_CTX_free};
    Transport transport;
    Framer framer;
    int timeout_ms = 10000;

    explicit Impl(const Config& config) : timeout_ms(config.timeout_ms) {
        socket_runtime();
        if (config.host.empty() || has_nul(config.host) || has_nul(config.server_name) ||
            has_nul(config.ca_file) || config.port == 0 || timeout_ms <= 0 || timeout_ms > 300000)
            throw std::invalid_argument("Invalid signaling channel configuration");
        if (config.plain && !loopback_name(config.host))
            throw std::invalid_argument("Plain signaling requires 127.0.0.1, ::1 or localhost");
        if (config.plain && !config.https_proxy.empty())
            throw std::invalid_argument("HTTPS proxy requires TLS signaling");
        const auto deadline = Clock::now() + Millis(timeout_ms);
        transport.fd = connect_socket(config.host, config.port, deadline, config.https_proxy,
                                      config.stop_flag);
        if (config.plain) { transport.handshake_done = true; return; }
        context = make_context(false);
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
        if (!config.ca_file.empty()) {
            if (SSL_CTX_load_verify_locations(context.get(), config.ca_file.c_str(), nullptr) != 1)
                throw std::runtime_error("Loading signaling CA file failed");
        } else {
            if (SSL_CTX_set_default_verify_paths(context.get()) != 1)
                throw std::runtime_error("Loading default TLS trust paths failed");
#ifdef _WIN32
            if (SSL_CTX_load_verify_store(context.get(), "org.openssl.winstore:") != 1)
                throw std::runtime_error("Loading Windows TLS root store failed; supply ca_file");
#endif
        }
        transport.attach_tls(context.get(), false);
        const std::string name = config.server_name.empty() ? config.host : config.server_name;
        SSL_set_hostflags(transport.ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (SSL_set1_host(transport.ssl, name.c_str()) != 1)
            throw std::runtime_error("Setting TLS certificate identity failed");
        if (!numeric_address(name) && SSL_set_tlsext_host_name(transport.ssl, name.c_str()) != 1)
            throw std::runtime_error("Setting TLS server name indication failed");
        for (;;) {
            if (config.stop_flag && config.stop_flag->load())
                throw std::runtime_error("TLS handshake cancelled");
            if (Clock::now() >= deadline) throw std::runtime_error("TLS handshake timed out");
            const Io result = transport.handshake();
            if (result == Io::done) break;
            if (!wait_socket(transport.fd, result == Io::want_write, deadline, config.stop_flag))
                throw std::runtime_error("TLS handshake timed out");
        }
        if (SSL_get_verify_result(transport.ssl) != X509_V_OK)
            throw std::runtime_error("TLS certificate verification failed");
    }
};

SignalChannel::SignalChannel(const Config& config) : impl_(std::make_unique<Impl>(config)) {}
SignalChannel::~SignalChannel() = default;
void SignalChannel::close() noexcept { impl_.reset(); }

void SignalChannel::send(const Bytes& payload) {
    Bytes wire = wire_frame(payload); // reject oversized data without touching I/O
    if (!impl_) throw std::runtime_error("Signaling channel is closed");
    try {
        const auto deadline = Clock::now() + Millis(impl_->timeout_ms);
        std::size_t offset = 0;
        while (offset != wire.size()) {
            if (Clock::now() >= deadline) throw std::runtime_error("Signaling write timed out");
            std::size_t count = 0;
            const Io result = impl_->transport.write(wire.data() + offset, wire.size() - offset, count);
            if (result == Io::eof) throw std::runtime_error("Signaling EOF while writing");
            if (result == Io::done) {
                if (count == 0) throw std::runtime_error("Empty signaling write progress");
                offset += count;
            } else if (!wait_socket(impl_->transport.fd, result == Io::want_write, deadline)) {
                throw std::runtime_error("Signaling write timed out");
            }
        }
    } catch (...) { if (impl_) impl_->transport.fatal = true; close(); throw; }
}

std::optional<Bytes> SignalChannel::receive(int timeout_ms) {
    if (timeout_ms < 0) throw std::invalid_argument("Receive timeout must be nonnegative");
    if (!impl_) throw std::runtime_error("Signaling channel is closed");
    try {
        const auto between_deadline = Clock::now() + Millis(timeout_ms);
        for (;;) {
            Framer& framer = impl_->framer;
            if (framer.expired(Clock::now())) throw std::runtime_error("Signaling partial frame timed out");
            const Io result = framer.read(impl_->transport, Clock::now());
            if (result == Io::eof) throw std::runtime_error("Signaling EOF");
            if (result == Io::done) {
                if (framer.complete()) return framer.take();
                continue;
            }
            const auto deadline = framer.started ? *framer.started + kPartialTimeout : between_deadline;
            if (!wait_socket(impl_->transport.fd, result == Io::want_write, deadline)) {
                if (framer.started) throw std::runtime_error("Signaling partial frame timed out");
                if (result == Io::want_write) throw std::runtime_error("TLS read protocol write timed out");
                return std::nullopt;
            }
        }
    } catch (...) { if (impl_) impl_->transport.fatal = true; close(); throw; }
}

Bytes make_hello(std::string_view room, std::string_view role, std::string_view token) {
    if (!valid_room(room)) throw std::invalid_argument("Room must be 1..128 ASCII letters/digits/._-");
    if (role != "offer" && role != "answer") throw std::invalid_argument("Role must be offer or answer");
    if (token.size() > 1024) throw std::invalid_argument("Token exceeds 1024 bytes");
    Bytes bytes(kMagic.begin(), kMagic.end());
    bytes.reserve(11 + room.size() + token.size());
    bytes.push_back(1);
    bytes.push_back(role == "offer" ? 1 : 2);
    append16(bytes, room.size()); append16(bytes, token.size());
    bytes.insert(bytes.end(), room.begin(), room.end());
    bytes.insert(bytes.end(), token.begin(), token.end());
    return bytes;
}
bool is_ready(const Bytes& frame) noexcept { return frame.size() == 6 && control(frame, 2); }
bool is_error(const Bytes& frame) noexcept {
    if (!control(frame, 3) || frame.size() < 9) return false;
    const auto size = read16(frame.data() + 6);
    if (size == 0 || size > 240 || frame.size() != 8U + size) return false;
    return std::all_of(frame.begin() + 8, frame.end(), [](std::uint8_t ch) { return ch >= 0x20 && ch <= 0x7e; });
}
std::string error_message(const Bytes& frame) {
    if (!is_error(frame)) return {};
    return std::string(frame.begin() + 8, frame.end());
}
namespace {
std::string token_mac_hex(std::string_view secret, std::string_view room, std::string_view role,
                           std::int64_t expires) {
    const std::string payload =
        std::string(room) + "|" + std::string(role) + "|" + std::to_string(expires);
    std::array<std::uint8_t, 32> mac{};
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
              reinterpret_cast<const unsigned char*>(payload.data()), payload.size(), mac.data(), &size) ||
        size != mac.size())
        throw std::runtime_error("Token HMAC failed");
    static constexpr char digits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (const std::uint8_t byte : mac) {
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 15]);
    }
    return hex;
}
} // namespace
std::string make_signed_token(std::string_view secret, std::string_view room, std::string_view role,
                              std::int64_t expires_unix) {
    if (secret.empty() || room.empty() || (role != "offer" && role != "answer"))
        throw std::invalid_argument("Invalid signed-token parameters");
    return std::to_string(expires_unix) + "." + token_mac_hex(secret, room, role, expires_unix);
}
bool verify_signed_token(std::string_view secret, std::string_view token, std::string_view room,
                         std::string_view role, std::int64_t now_unix) {
    if (secret.empty() || token.empty() || token.size() > 1024)
        return false;
    const auto dot = token.find('.');
    if (dot == std::string_view::npos || dot == 0)
        return false;
    std::int64_t expires = 0;
    try {
        std::size_t used = 0;
        expires = std::stoll(std::string(token.substr(0, dot)), &used);
        if (used != dot)
            return false;
    } catch (...) {
        return false;
    }
    if (expires < now_unix)
        return false;
    const std::string expected = token_mac_hex(secret, room, role, expires);
    const auto given = token.substr(dot + 1);
    return given.size() == expected.size() &&
           CRYPTO_memcmp(given.data(), expected.data(), expected.size()) == 0;
}
int run_broker(const BrokerConfig& config) { socket_runtime(); return Broker(config).run(); }

} // namespace p2p
