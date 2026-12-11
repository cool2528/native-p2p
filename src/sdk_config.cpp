#include "p2p/sdk_config.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>

namespace p2p {
namespace {

#ifdef _WIN32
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
void socket_runtime() {}
#endif

std::string endpoint_key(const Endpoint &ep) {
    return ep.host + ":" + std::to_string(ep.port);
}

void require(bool condition, const char *message) {
    if (!condition)
        throw std::invalid_argument(message);
}

} // namespace

std::string to_string(TraversalStep step) {
    switch (step) {
    case TraversalStep::LanDiscovery:
        return "lan_discovery";
    case TraversalStep::Ipv6Global:
        return "ipv6_global";
    case TraversalStep::UpnpPcp:
        return "upnp_pcp";
    case TraversalStep::StunSrflx:
        return "stun_srflx";
    case TraversalStep::SameSocketPrediction:
        return "same_socket_prediction";
    case TraversalStep::IceTcp:
        return "ice_tcp";
    case TraversalStep::Relay:
        return "relay";
    }
    return "unknown";
}

std::string to_string(SdkPreset preset) {
    switch (preset) {
    case SdkPreset::FreeDirect:
        return "free-direct";
    case SdkPreset::FreeDirectNoRelay:
        return "free-direct-norelay";
    case SdkPreset::ManualNoServer:
        return "manual-noserver";
    case SdkPreset::LanOnly:
        return "lan-only";
    case SdkPreset::PrivacyOwnStun:
        return "privacy-own";
    case SdkPreset::RelayRequired:
        return "relay-required";
    case SdkPreset::AggressivePunch:
        return "aggressive-punch";
    case SdkPreset::PublicBeta:
        return "public-beta";
    }
    return "unknown";
}

std::string to_string(RelayMode mode) {
    switch (mode) {
    case RelayMode::Off:
        return "off";
    case RelayMode::ManagedTurn:
        return "managed-turn";
    case RelayMode::SelfHostedTurn:
        return "self-hosted-turn";
    case RelayMode::WssRelay:
        return "wss-relay";
    case RelayMode::RelayRequired:
        return "relay-required";
    }
    return "unknown";
}

std::string to_string(DataPlaneMode mode) {
    switch (mode) {
    case DataPlaneMode::Auto:
        return "auto";
    case DataPlaneMode::LegacyV1:
        return "legacy-v1";
    case DataPlaneMode::QuicV1:
        return "quic-v1";
    }
    return "legacy-v1";
}

std::string to_string(PredictionMode mode) {
    switch (mode) {
    case PredictionMode::Off:
        return "off";
    case PredictionMode::Balanced:
        return "balanced";
    case PredictionMode::Aggressive:
        return "aggressive";
    }
    return "unknown";
}

std::vector<TraversalStep> SdkConfig::ladder() const {
    std::vector<TraversalStep> steps;
    if (lan_discovery || signaling_mode == SignalingMode::LanDiscovery)
        steps.push_back(TraversalStep::LanDiscovery);
    if (ipv6_first)
        steps.push_back(TraversalStep::Ipv6Global);
    if (upnp_pcp)
        steps.push_back(TraversalStep::UpnpPcp);
    if (!stun_pool.empty())
        steps.push_back(TraversalStep::StunSrflx);
    if (prediction_mode != PredictionMode::Off && !stun_pool.empty())
        steps.push_back(TraversalStep::SameSocketPrediction);
    if (ice_tcp)
        steps.push_back(TraversalStep::IceTcp);
    if (relay_mode != RelayMode::Off)
        steps.push_back(TraversalStep::Relay);
    return steps;
}

std::vector<Endpoint> builtin_free_stun_pool() {
    // Public, stateless STUN services: a handful of UDP packets per session,
    // unlike TURN they never relay application data. Embedders may replace
    // this pool with their own endpoints (see privacy mode).
    return {endpoint("stun.cloudflare.com:3478"), endpoint("stun.l.google.com:19302"),
            endpoint("stun.nextcloud.com:3478")};
}

bool is_builtin_free_stun(const Endpoint &ep) {
    for (const auto &builtin : builtin_free_stun_pool())
        if (builtin.host == ep.host && builtin.port == ep.port)
            return true;
    return false;
}

namespace {
SdkConfig base_preset() {
    SdkConfig cfg;
    cfg.stun_pool = builtin_free_stun_pool();
    cfg.prediction_mode = PredictionMode::Balanced;
    return cfg;
}
void use_managed_cloudflare(SdkConfig &cfg) {
    cfg.relay_mode = RelayMode::ManagedTurn;
    cfg.managed_turn_provider = ManagedTurnProvider::Cloudflare;
    cfg.managed_turn_host = "turn.cloudflare.com";
    cfg.managed_turn_port = 3478;
    cfg.max_relay_bytes = 256ull * 1024 * 1024;
}
} // namespace

SdkConfig sdk_preset(SdkPreset preset) {
    switch (preset) {
    case SdkPreset::FreeDirect: {
        auto cfg = base_preset();
        use_managed_cloudflare(cfg);
        return cfg;
    }
    case SdkPreset::FreeDirectNoRelay:
        return base_preset();
    case SdkPreset::ManualNoServer: {
        auto cfg = base_preset();
        cfg.data_plane_mode = DataPlaneMode::LegacyV1;
        cfg.signaling_mode = SignalingMode::ManualCode;
        cfg.stun_pool = {endpoint("stun.cloudflare.com:3478")};
        cfg.prediction_mode = PredictionMode::Off; // manual pairing is lite ICE today
        return cfg;
    }
    case SdkPreset::LanOnly: {
        SdkConfig cfg;
        cfg.data_plane_mode = DataPlaneMode::LegacyV1;
        cfg.signaling_mode = SignalingMode::LanDiscovery;
        cfg.lan_discovery = true;
        cfg.prediction_mode = PredictionMode::Off;
        return cfg;
    }
    case SdkPreset::PrivacyOwnStun: {
        auto cfg = base_preset();
        cfg.stun_pool.clear(); // operator endpoints must be supplied by the host app
        cfg.third_party_stun_allowed = false;
        cfg.relay_mode = RelayMode::SelfHostedTurn;
        cfg.max_relay_bytes = 256ull * 1024 * 1024;
        return cfg;
    }
    case SdkPreset::RelayRequired: {
        auto cfg = base_preset();
        cfg.data_plane_mode = DataPlaneMode::LegacyV1;
        cfg.prediction_mode = PredictionMode::Off;
        use_managed_cloudflare(cfg);
        cfg.relay_mode = RelayMode::RelayRequired;
        return cfg;
    }
    case SdkPreset::AggressivePunch: {
        auto cfg = base_preset();
        cfg.prediction_mode = PredictionMode::Aggressive;
        cfg.allow_aggressive_prediction = true;
        return cfg;
    }
    case SdkPreset::PublicBeta: {
        auto cfg = sdk_preset(SdkPreset::FreeDirect);
        cfg.identity_mode = IdentityMode::X25519Identity;
        return cfg;
    }
    }
    throw std::invalid_argument("Unknown SDK preset");
}

SdkPreset sdk_preset_from_string(std::string_view name) {
    const struct {
        SdkPreset preset;
        std::string_view name;
    } table[] = {
        {SdkPreset::FreeDirect, "free-direct"},
        {SdkPreset::FreeDirectNoRelay, "free-direct-norelay"},
        {SdkPreset::ManualNoServer, "manual-noserver"},
        {SdkPreset::LanOnly, "lan-only"},
        {SdkPreset::PrivacyOwnStun, "privacy-own"},
        {SdkPreset::RelayRequired, "relay-required"},
        {SdkPreset::AggressivePunch, "aggressive-punch"},
        {SdkPreset::PublicBeta, "public-beta"},
    };
    for (const auto &row : table)
        if (row.name == name)
            return row.preset;
    throw std::invalid_argument("Unknown --preset value");
}

void validate_sdk_config(const SdkConfig &cfg) {
    require(cfg.quic_max_stream_window_bytes >= 64u * 1024 &&
                cfg.quic_max_stream_window_bytes <= 1024ull * 1024 * 1024,
            "quic_max_stream_window_bytes must be 64 KiB..1 GiB");
    require(cfg.quic_max_conn_window_bytes >= 64u * 1024 &&
                cfg.quic_max_conn_window_bytes <= 1024ull * 1024 * 1024,
            "quic_max_conn_window_bytes must be 64 KiB..1 GiB");
    require(cfg.linear_budget >= 1 && cfg.linear_budget <= 50, "linear_budget must be 1..50");
    require(cfg.random_budget >= 1 && cfg.random_budget <= 100, "random_budget must be 1..100");
    if (cfg.prediction_mode == PredictionMode::Aggressive)
        require(cfg.allow_aggressive_prediction,
                "aggressive prediction requires allow_aggressive_prediction");
    require(cfg.stun_pool.size() <= 16, "STUN pool accepts at most 16 servers");
    std::set<std::string> seen;
    for (const auto &ep : cfg.stun_pool) {
        require(!ep.host.empty() && ep.port != 0, "STUN endpoint host/port must be set");
        require(seen.insert(endpoint_key(ep)).second, "duplicate STUN endpoint in pool");
        if (!cfg.third_party_stun_allowed)
            require(!is_builtin_free_stun(ep),
                    "privacy mode forbids built-in third-party STUN endpoints");
    }
    if (cfg.relay_mode == RelayMode::ManagedTurn) {
        require(static_cast<bool>(cfg.turn_credential_provider),
                "managed TURN requires a credential provider; long-term TURN secrets must not "
                "be embedded in the SDK");
        if (cfg.managed_turn_provider == ManagedTurnProvider::Custom)
            require(!cfg.managed_turn_host.empty() && cfg.managed_turn_port != 0,
                    "custom managed TURN provider requires host/port");
    }
    if (cfg.relay_mode == RelayMode::SelfHostedTurn) {
        require(!cfg.self_hosted_turn_host.empty() && cfg.self_hosted_turn_port != 0,
                "self-hosted TURN requires host/port");
        require(static_cast<bool>(cfg.turn_credential_provider),
                "self-hosted TURN requires a credential provider");
    }
    if (cfg.relay_mode == RelayMode::RelayRequired)
        require(static_cast<bool>(cfg.turn_credential_provider),
                "relay-required mode requires a TURN credential provider");
    if (cfg.relay_mode == RelayMode::WssRelay)
        require(cfg.signaling_mode == SignalingMode::NetworkBroker,
                "WSS relay requires network signaling");
    if (cfg.relay_mode == RelayMode::ManagedTurn &&
        cfg.managed_turn_provider == ManagedTurnProvider::Cloudflare)
        require(cfg.managed_turn_host.empty() || cfg.managed_turn_host == "turn.cloudflare.com",
                "Cloudflare managed TURN host mismatch");
}

std::vector<std::string> unsupported_sdk_features(const SdkConfig &cfg) {
    // The Session engine implements LAN discovery, NAT-PMP/UPnP mapping,
    // signaling-relay fallback, reliable streams, and X25519 identity.
    // ICE-TCP passive/simultaneous-open still needs a libjuice fork
    // (upstream only generates active candidates and has no listener);
    // corporate egress is covered by the TLS signaling-relay path instead.
    std::vector<std::string> out;
    if (cfg.ice_tcp)
        out.push_back("ice_tcp");
    return out;
}

void ensure_sdk_engine_supported(const SdkConfig &cfg) {
    const auto unsupported = unsupported_sdk_features(cfg);
    if (!unsupported.empty())
        throw std::runtime_error("SDK feature(s) not yet supported by this engine build: " +
                                 unsupported.front());
}

std::vector<Endpoint> resolve_stun_pool(const std::vector<Endpoint> &pool, std::size_t max_results) {
    std::vector<Endpoint> out;
    if (pool.empty() || max_results == 0)
        return out;
    socket_runtime();
    std::set<std::string> seen;
    for (const auto &ep : pool) {
        if (out.size() >= max_results)
            break;
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_protocol = IPPROTO_UDP;
        addrinfo *addresses = nullptr;
        const std::string service = std::to_string(ep.port);
        if (getaddrinfo(ep.host.c_str(), service.c_str(), &hints, &addresses) != 0)
            continue; // resilient pool: one dead provider must not sink the rest
        for (auto *addr = addresses; addr && out.size() < max_results; addr = addr->ai_next) {
            if (addr->ai_family != AF_INET && addr->ai_family != AF_INET6)
                continue;
            char ip[128]{};
#ifdef _WIN32
            const int len = static_cast<int>(addr->ai_addrlen);
#else
            const auto len = addr->ai_addrlen;
#endif
            if (getnameinfo(addr->ai_addr, len, ip, sizeof(ip), nullptr, 0, NI_NUMERICHOST) != 0)
                continue;
            Endpoint numeric{ip, ep.port};
            if (seen.insert(endpoint_key(numeric)).second)
                out.push_back(std::move(numeric));
        }
        freeaddrinfo(addresses);
    }
    if (out.empty())
        throw std::runtime_error("STUN pool DNS resolution failed for every configured server");
    return out;
}

namespace {
struct UrlParts {
    bool tls = false;
    std::string host;
    std::uint16_t port = 80;
    std::string path = "/";
};
UrlParts parse_issuer_url(const std::string &url) {
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string::npos)
        throw std::invalid_argument("TURN issuer URL must be http(s)://host[:port]/path");
    UrlParts out;
    const std::string scheme = url.substr(0, scheme_end);
    if (scheme == "https") {
        out.tls = true;
        out.port = 443;
    } else if (scheme != "http") {
        throw std::invalid_argument("TURN issuer URL must be http(s)://host[:port]/path");
    }
    const auto authority_begin = scheme_end + 3;
    const auto slash = url.find('/', authority_begin);
    const std::string authority =
        url.substr(authority_begin, slash == std::string::npos ? slash : slash - authority_begin);
    out.path = slash == std::string::npos ? "/" : url.substr(slash);
    auto parse_port = [](const std::string &s) -> std::uint16_t {
        std::size_t used = 0;
        const unsigned long value = std::stoul(s, &used);
        if (used != s.size() || value == 0 || value > 65535)
            throw std::invalid_argument("Malformed TURN issuer URL port");
        return static_cast<std::uint16_t>(value);
    };
    if (!authority.empty() && authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos)
            throw std::invalid_argument("Malformed TURN issuer URL authority");
        out.host = authority.substr(1, close - 1);
        if (close + 1 < authority.size() && authority[close + 1] == ':')
            out.port = parse_port(authority.substr(close + 2));
    } else {
        const auto colon = authority.rfind(':');
        if (colon != std::string::npos) {
            out.host = authority.substr(0, colon);
            out.port = parse_port(authority.substr(colon + 1));
        } else {
            out.host = authority;
        }
    }
    auto has_ctl = [](std::string_view s) {
        return s.find_first_of("\r\n\0", 0, 3) != std::string_view::npos;
    };
    if (out.host.empty() || out.port == 0 || has_ctl(out.host) || has_ctl(out.path))
        throw std::invalid_argument("Malformed TURN issuer URL authority");
    return out;
}

std::optional<std::string> json_string_field(const std::string &body, const std::string &key) {
    const std::string needle = "\"" + key + "\"";
    const auto at = body.find(needle);
    if (at == std::string::npos)
        return std::nullopt;
    const auto colon = body.find(':', at + needle.size());
    if (colon == std::string::npos)
        return std::nullopt;
    auto pos = body.find_first_not_of(" \t\r\n", colon + 1);
    if (pos == std::string::npos || body[pos] != '"')
        return std::nullopt;
    ++pos;
    std::string out;
    while (pos < body.size()) {
        const char c = body[pos++];
        if (c == '"')
            return out;
        if (c == '\\' && pos < body.size()) {
            const char esc = body[pos++];
            switch (esc) {
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'r': out.push_back('\r'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            default: out.push_back(esc); break;
            }
            continue;
        }
        out.push_back(c);
    }
    return std::nullopt;
}

std::optional<long> json_int_field(const std::string &body, const std::string &key) {
    const std::string needle = "\"" + key + "\"";
    const auto at = body.find(needle);
    if (at == std::string::npos)
        return std::nullopt;
    const auto colon = body.find(':', at + needle.size());
    if (colon == std::string::npos)
        return std::nullopt;
    try {
        return std::stol(body.substr(colon + 1));
    } catch (...) {
        return std::nullopt;
    }
}
} // namespace

TurnCredentials fetch_turn_credentials(const std::string &issuer_url, std::string_view bearer_token,
                                       int timeout_ms) {
    if (bearer_token.find_first_of("\r\n\0", 0, 3) != std::string_view::npos)
        throw std::invalid_argument("TURN issuer bearer token contains control characters");
    const UrlParts url = parse_issuer_url(issuer_url);
    socket_runtime();
    const std::string host_header =
        (url.host.find(':') != std::string::npos ? "[" + url.host + "]" : url.host) + ":" +
        std::to_string(url.port);
    std::string request = "GET " + url.path + " HTTP/1.1\r\nHost: " + host_header +
                          "\r\nAccept: application/json\r\n";
    if (!bearer_token.empty())
        request += "Authorization: Bearer " + std::string(bearer_token) + "\r\n";
    request += "Connection: close\r\n\r\n";

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *addresses = nullptr;
    const std::string service = std::to_string(url.port);
    if (getaddrinfo(url.host.c_str(), service.c_str(), &hints, &addresses) != 0)
        throw std::runtime_error("TURN issuer DNS resolution failed");
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(addresses, freeaddrinfo);
#ifdef _WIN32
    using NativeSocket = SOCKET;
    constexpr NativeSocket kBadSock = INVALID_SOCKET;
#else
    using NativeSocket = int;
    constexpr NativeSocket kBadSock = -1;
#endif
    struct ConnGuard {
        NativeSocket fd = kBadSock;
        SSL_CTX *ctx = nullptr;
        SSL *ssl = nullptr;
        ~ConnGuard() {
            if (ssl) {
                SSL_shutdown(ssl);
                SSL_free(ssl);
            }
            if (ctx)
                SSL_CTX_free(ctx);
            if (fd != kBadSock) {
#ifdef _WIN32
                closesocket(fd);
#else
                ::close(fd);
#endif
            }
        }
    } conn;
    for (auto *addr = addresses; addr; addr = addr->ai_next) {
        conn.fd = ::socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
        if (conn.fd == kBadSock)
            continue;
#ifdef _WIN32
        const DWORD timeout_dword = static_cast<DWORD>(timeout_ms);
        setsockopt(conn.fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeout_dword),
                   sizeof(timeout_dword));
        setsockopt(conn.fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeout_dword),
                   sizeof(timeout_dword));
#else
        timeval timeout_tv{};
        timeout_tv.tv_sec = timeout_ms / 1000;
        timeout_tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(conn.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout_tv, sizeof(timeout_tv));
        setsockopt(conn.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout_tv, sizeof(timeout_tv));
#endif
        if (::connect(conn.fd, addr->ai_addr, static_cast<int>(addr->ai_addrlen)) == 0)
            break;
#ifdef _WIN32
        closesocket(conn.fd);
#else
        ::close(conn.fd);
#endif
        conn.fd = kBadSock;
    }
    if (conn.fd == kBadSock)
        throw std::runtime_error("TURN issuer connect failed");

    if (url.tls) {
        conn.ctx = SSL_CTX_new(TLS_client_method());
        if (!conn.ctx)
            throw std::runtime_error("TURN issuer TLS context failed");
        if (SSL_CTX_set_min_proto_version(conn.ctx, TLS1_2_VERSION) != 1)
            throw std::runtime_error("TURN issuer TLS version setup failed");
        SSL_CTX_set_verify(conn.ctx, SSL_VERIFY_PEER, nullptr);
        if (SSL_CTX_set_default_verify_paths(conn.ctx) != 1)
            throw std::runtime_error("TURN issuer TLS trust paths failed");
#ifdef _WIN32
        if (SSL_CTX_load_verify_store(conn.ctx, "org.openssl.winstore:") != 1)
            throw std::runtime_error("TURN issuer TLS root store failed");
#endif
        conn.ssl = SSL_new(conn.ctx);
        if (!conn.ssl || SSL_set_fd(conn.ssl, static_cast<int>(conn.fd)) != 1)
            throw std::runtime_error("TURN issuer TLS setup failed");
        in_addr v4{};
        in6_addr v6{};
        const bool numeric = inet_pton(AF_INET, url.host.c_str(), &v4) == 1 ||
                             inet_pton(AF_INET6, url.host.c_str(), &v6) == 1;
        if (!numeric && SSL_set_tlsext_host_name(conn.ssl, url.host.c_str()) != 1)
            throw std::runtime_error("TURN issuer TLS SNI setup failed");
        SSL_set_hostflags(conn.ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (SSL_set1_host(conn.ssl, url.host.c_str()) != 1)
            throw std::runtime_error("TURN issuer TLS hostname setup failed");
        if (SSL_connect(conn.ssl) != 1 || SSL_get_verify_result(conn.ssl) != X509_V_OK)
            throw std::runtime_error("TURN issuer TLS handshake/verification failed");
    }
    std::size_t sent = 0;
    while (sent < request.size()) {
        const int rc = conn.ssl ? SSL_write(conn.ssl, request.data() + sent,
                                            static_cast<int>(request.size() - sent))
                                : ::send(conn.fd, request.data() + sent,
                                         static_cast<int>(request.size() - sent), 0);
        if (rc <= 0)
            throw std::runtime_error("TURN issuer request write failed");
        sent += static_cast<std::size_t>(rc);
    }
    std::string response;
    char buffer[4096];
    for (;;) {
        const int rc = conn.ssl ? SSL_read(conn.ssl, buffer, sizeof(buffer))
                                : ::recv(conn.fd, buffer, sizeof(buffer), 0);
        if (rc > 0) {
            response.append(buffer, buffer + rc);
            if (response.size() > 65536)
                break;
            continue;
        }
        break; // EOF or timeout: Connection: close semantics
    }
    const auto header_end = response.find("\r\n\r\n");
    const auto status_end = response.find("\r\n");
    if (header_end == std::string::npos || status_end == std::string::npos ||
        response.compare(0, 5, "HTTP/") != 0 ||
        response.substr(0, status_end).find(" 200") == std::string::npos) {
        OPENSSL_cleanse(response.data(), response.size());
        throw std::runtime_error("TURN issuer returned a non-200 response");
    }
    std::string body = response.substr(header_end + 4);
    OPENSSL_cleanse(response.data(), response.size());
    TurnCredentials out;
    const auto host = json_string_field(body, "host");
    const auto username = json_string_field(body, "username");
    const auto password = json_string_field(body, "password");
    const auto port = json_int_field(body, "port");
    OPENSSL_cleanse(body.data(), body.size());
    if (!host || !username || !password || !port || *port < 1 || *port > 65535)
        throw std::runtime_error("TURN issuer response is missing credential fields");
    out.host = *host;
    out.port = static_cast<std::uint16_t>(*port);
    out.username = *username;
    out.password = *password;
    return out;
}

} // namespace p2p
