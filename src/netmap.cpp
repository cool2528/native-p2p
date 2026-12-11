#include "p2p/netmap.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace p2p {
namespace {
using Clock = std::chrono::steady_clock;
#ifdef _WIN32
using Socket = SOCKET;
using SockLen = int;
constexpr Socket kInvalid = INVALID_SOCKET;
int sock_error() noexcept { return WSAGetLastError(); }
void close_sock(Socket s) noexcept {
    if (s != INVALID_SOCKET)
        closesocket(s);
}
struct Runtime {
    Runtime() {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
            throw std::runtime_error("Winsock initialization failed");
    }
    ~Runtime() { WSACleanup(); }
};
void runtime() {
    static Runtime instance;
    (void)instance;
}
#else
using Socket = int;
using SockLen = socklen_t;
constexpr Socket kInvalid = -1;
int sock_error() noexcept { return errno; }
void close_sock(Socket s) noexcept {
    if (s >= 0)
        ::close(s);
}
void runtime() {}
#endif

struct Owned {
    Socket fd = kInvalid;
    ~Owned() { close_sock(fd); }
    Owned() = default;
    Owned(const Owned &) = delete;
    Owned &operator=(const Owned &) = delete;
};

bool would_block_error(int e) noexcept {
#ifdef _WIN32
    return e == WSAEWOULDBLOCK || e == WSAEINTR;
#else
    return e == EAGAIN || e == EINTR;
#endif
}

bool poll_readable(Socket fd, int timeout_ms) {
#ifdef _WIN32
    pollfd pfd{fd, POLLIN, 0};
    const int rc = WSAPoll(&pfd, 1, timeout_ms);
#else
    pollfd pfd{fd, POLLIN, 0};
    const int rc = ::poll(&pfd, 1, timeout_ms);
#endif
    return rc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
}

std::uint16_t be16(const Bytes &b, std::size_t off) {
    return static_cast<std::uint16_t>((b[off] << 8) | b[off + 1]);
}
void put16(Bytes &b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v >> 8));
    b.push_back(static_cast<std::uint8_t>(v));
}
std::string ipv4_to_string(const std::uint8_t *p) {
    return std::to_string(p[0]) + "." + std::to_string(p[1]) + "." + std::to_string(p[2]) + "." +
           std::to_string(p[3]);
}
bool parse_ipv4(const std::string &s, std::uint8_t out[4]) {
    in_addr addr{};
    if (inet_pton(AF_INET, s.c_str(), &addr) != 1)
        return false;
    const auto *p = reinterpret_cast<const std::uint8_t *>(&addr.s_addr);
    std::copy(p, p + 4, out);
    return true;
}

// One UDP request/response against a gateway endpoint.
std::optional<Bytes> udp_exchange(Socket &sock, const Bytes &request, const sockaddr_storage &dst,
                                  SockLen dst_len, int timeout_ms) {
    if (::sendto(sock, reinterpret_cast<const char *>(request.data()),
                 static_cast<int>(request.size()), 0,
                 reinterpret_cast<const sockaddr *>(&dst), dst_len) < 0)
        return std::nullopt;
    if (!poll_readable(sock, timeout_ms))
        return std::nullopt;
    Bytes response(64);
    const int rc = ::recv(sock, reinterpret_cast<char *>(response.data()),
                          static_cast<int>(response.size()), 0);
    if (rc <= 0)
        return std::nullopt;
    response.resize(static_cast<std::size_t>(rc));
    return response;
}

bool resolve_ipv4(const std::string &host, std::uint16_t port, sockaddr_storage &out, SockLen &len) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    const std::string service = std::to_string(port);
    addrinfo *addresses = nullptr;
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses) != 0)
        return false;
    const bool ok = addresses != nullptr;
    if (ok) {
        std::memcpy(&out, addresses->ai_addr, std::min<std::size_t>(addresses->ai_addrlen, sizeof(out)));
        len = static_cast<SockLen>(std::min<std::size_t>(addresses->ai_addrlen, sizeof(out)));
    }
    if (addresses)
        freeaddrinfo(addresses);
    return ok;
}

std::string trim(const std::string &s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos)
        return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}
std::string lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
std::optional<std::string> xml_tag_text(const std::string &xml, const std::string &tag) {
    const std::string open = "<" + tag + ">";
    const auto begin = xml.find(open);
    if (begin == std::string::npos)
        return std::nullopt;
    const auto start = begin + open.size();
    const auto end = xml.find("</" + tag + ">", start);
    if (end == std::string::npos)
        return std::nullopt;
    return trim(xml.substr(start, end - start));
}

// Minimal HTTP/1.0 exchange over a connected TCP socket; returns full response.
std::optional<std::string> http_exchange(const std::string &host, std::uint16_t port,
                                         const std::string &request, int timeout_ms) {
    Owned sock;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *addresses = nullptr;
    const std::string service = std::to_string(port);
    if (getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses) != 0)
        return std::nullopt;
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(addresses, freeaddrinfo);
    bool connected = false;
    for (auto *addr = addresses; addr && !connected; addr = addr->ai_next) {
        sock.fd = ::socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
        if (sock.fd == kInvalid)
            continue;
#ifdef _WIN32
        u_long nbio = 1;
        ioctlsocket(sock.fd, FIONBIO, &nbio);
#else
        fcntl(sock.fd, F_SETFL, fcntl(sock.fd, F_GETFL, 0) | O_NONBLOCK);
#endif
        if (::connect(sock.fd, addr->ai_addr, static_cast<SockLen>(addr->ai_addrlen)) == 0) {
            connected = true;
            break;
        }
        // Wait briefly for the nonblocking connect to settle.
        pollfd pfd{sock.fd, POLLOUT, 0};
#ifdef _WIN32
        const int rc = WSAPoll(&pfd, 1, timeout_ms);
#else
        const int rc = ::poll(&pfd, 1, timeout_ms);
#endif
        int error = 0;
        SockLen elen = sizeof(error);
        if (rc > 0 && getsockopt(sock.fd, SOL_SOCKET, SO_ERROR,
                                 reinterpret_cast<char *>(&error), &elen) == 0 && error == 0)
            connected = true;
        else
            close_sock(sock.fd), sock.fd = kInvalid;
    }
    if (!connected)
        return std::nullopt;
    std::size_t sent = 0;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (sent < request.size()) {
        if (Clock::now() >= deadline)
            return std::nullopt;
        const int rc = ::send(sock.fd, request.data() + sent,
                              static_cast<int>(request.size() - sent), 0);
        if (rc > 0) {
            sent += static_cast<std::size_t>(rc);
            continue;
        }
        if (rc < 0 && would_block_error(sock_error())) {
            pollfd pfd{sock.fd, POLLOUT, 0};
#ifdef _WIN32
            WSAPoll(&pfd, 1, 100);
#else
            ::poll(&pfd, 1, 100);
#endif
            continue;
        }
        return std::nullopt;
    }
    std::string response;
    char buffer[2048];
    while (Clock::now() < deadline) {
        if (!poll_readable(sock.fd, 200))
            continue;
        const int rc = ::recv(sock.fd, buffer, sizeof(buffer), 0);
        if (rc > 0) {
            response.append(buffer, buffer + rc);
            if (response.size() > 65536)
                break;
            // HTTP/1.0-style close or a complete Content-Length body ends it.
            const auto header_end = response.find("\r\n\r\n");
            if (header_end != std::string::npos) {
                const auto cl = lower_copy(response).find("content-length:");
                if (cl != std::string::npos && cl < header_end) {
                    const auto value = trim(response.substr(cl + 15, header_end - (cl + 15)));
                    try {
                        if (response.size() >= header_end + 4 + std::stoul(value))
                            break;
                    } catch (...) {
                    }
                }
            }
            continue;
        }
        if (rc == 0)
            break;
        if (would_block_error(sock_error()))
            continue;
        break;
    }
    return response.empty() ? std::nullopt : std::optional<std::string>(response);
}

struct HttpUrl {
    std::string host;
    std::uint16_t port = 80;
    std::string path = "/";
};
std::optional<HttpUrl> parse_http_url(const std::string &url) {
    const auto scheme = url.find("://");
    if (scheme == std::string::npos || url.compare(0, scheme, "http") != 0)
        return std::nullopt;
    HttpUrl out;
    const auto authority_begin = scheme + 3;
    const auto slash = url.find('/', authority_begin);
    const std::string authority =
        url.substr(authority_begin, slash == std::string::npos ? slash : slash - authority_begin);
    out.path = slash == std::string::npos ? "/" : url.substr(slash);
    const auto colon = authority.rfind(':');
    if (colon != std::string::npos) {
        out.host = authority.substr(0, colon);
        try {
            const auto port = std::stoul(authority.substr(colon + 1));
            if (port == 0 || port > 65535)
                return std::nullopt;
            out.port = static_cast<std::uint16_t>(port);
        } catch (...) {
            return std::nullopt;
        }
    } else {
        out.host = authority;
    }
    if (out.host.empty())
        return std::nullopt;
    return out;
}
} // namespace

Bytes build_natpmp_mapping_request(std::uint16_t internal_port, std::uint16_t suggested_external) {
    // RFC 6886 section 3.3: 12-byte UDP mapping request (vers=0, op=1,
    // reserved=0, internal_port, suggested_external_port, lifetime=3600s).
    Bytes out{0, 1, 0, 0};
    put16(out, internal_port);
    put16(out, suggested_external);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x0e);
    out.push_back(0x10);
    return out;
}

std::optional<PortMapping> parse_natpmp_mapping_response(const Bytes &packet,
                                                         std::uint16_t expected_internal_port) {
    if (packet.size() < 16 || packet[0] != 0 || packet[1] != 129)
        return std::nullopt;
    if (be16(packet, 2) != 0 || be16(packet, 8) != expected_internal_port)
        return std::nullopt;
    const std::uint16_t ext_port = be16(packet, 10);
    if (ext_port == 0)
        return std::nullopt;
    return PortMapping{{}, ext_port};
}

std::optional<std::string> parse_natpmp_public_address_response(const Bytes &packet) {
    if (packet.size() < 12 || packet[0] != 0 || packet[1] != 128 || be16(packet, 2) != 0)
        return std::nullopt;
    return ipv4_to_string(packet.data() + 8);
}

bool is_private_or_cgnat_ipv4(const std::string &ip) {
    std::uint8_t p[4]{};
    if (!parse_ipv4(ip, p))
        return true; // unparseable is not a usable external address either
    if (p[0] == 10 || p[0] == 127 || p[0] == 0)
        return true;
    if (p[0] == 172 && p[1] >= 16 && p[1] <= 31)
        return true;
    if (p[0] == 192 && p[1] == 168)
        return true;
    if (p[0] == 100 && p[1] >= 64 && p[1] <= 127) // CGNAT 100.64/10
        return true;
    if (p[0] == 169 && p[1] == 254)
        return true;
    return false;
}

std::optional<PortMapping> nat_pmp_map_udp(const std::string &gateway_ip, std::uint16_t local_port,
                                           int timeout_ms, std::uint16_t gateway_port) {
    runtime();
    sockaddr_storage dst{};
    SockLen dst_len = 0;
    if (!resolve_ipv4(gateway_ip, gateway_port, dst, dst_len))
        return std::nullopt;
    Owned sock;
    sock.fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock.fd == kInvalid)
        return std::nullopt;
    const auto mapping = udp_exchange(sock.fd, build_natpmp_mapping_request(local_port, local_port),
                                      dst, dst_len, timeout_ms);
    if (!mapping)
        return std::nullopt;
    auto parsed = parse_natpmp_mapping_response(*mapping, local_port);
    if (!parsed)
        return std::nullopt;
    // RFC 6886 section 3.2: 2-byte external address request (vers=0, op=0).
    const Bytes request{0, 0};
    const auto external = udp_exchange(sock.fd, request, dst, dst_len, timeout_ms);
    if (!external)
        return std::nullopt;
    const auto ip = parse_natpmp_public_address_response(*external);
    if (!ip || is_private_or_cgnat_ipv4(*ip))
        return std::nullopt;
    parsed->external_ip = *ip;
    return parsed;
}

namespace {
std::optional<std::string> upnp_discover_location(int timeout_ms) {
    Owned sock;
    sock.fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock.fd == kInvalid)
        return std::nullopt;
    const std::string search_v1 =
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    const std::string search_v2 =
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\r\n";
    sockaddr_storage dst{};
    SockLen dst_len = 0;
    if (!resolve_ipv4("239.255.255.250", 1900, dst, dst_len))
        return std::nullopt;
    const int s1 = ::sendto(sock.fd, search_v1.data(), static_cast<int>(search_v1.size()), 0,
                            reinterpret_cast<const sockaddr *>(&dst), dst_len);
    const int s2 = ::sendto(sock.fd, search_v2.data(), static_cast<int>(search_v2.size()), 0,
                            reinterpret_cast<const sockaddr *>(&dst), dst_len);
    if (s1 < 0 && s2 < 0)
        return std::nullopt;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    char buffer[4096];
    while (Clock::now() < deadline) {
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count());
        if (remaining <= 0 || !poll_readable(sock.fd, remaining))
            break;
        const int rc = ::recv(sock.fd, buffer, sizeof(buffer), 0);
        if (rc <= 0)
            continue;
        const std::string response(buffer, buffer + rc);
        const auto lowered = lower_copy(response);
        const std::string needle = "\r\nlocation:";
        const auto at = lowered.find(needle);
        if (at == std::string::npos)
            continue;
        const auto begin = response.find_first_not_of(" \t", at + needle.size());
        const auto end = response.find("\r\n", begin);
        if (begin != std::string::npos && end != std::string::npos)
            return trim(response.substr(begin, end - begin));
    }
    return std::nullopt;
}

std::optional<std::string> soap_call(const HttpUrl &url, const std::string &service_type,
                                     const std::string &action, const std::string &body_args,
                                     int timeout_ms) {
    const std::string body =
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:" +
        action + " xmlns:u=\"" + service_type + "\">" + body_args + "</u:" + action +
        "></s:Body></s:Envelope>";
    const std::string request = "POST " + url.path +
                                " HTTP/1.1\r\nHost: " + url.host + ":" + std::to_string(url.port) +
                                "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" +
                                service_type + "#" + action +
                                "\"\r\nContent-Length: " + std::to_string(body.size()) +
                                "\r\nConnection: close\r\n\r\n" + body;
    auto response = http_exchange(url.host, url.port, request, timeout_ms);
    if (!response)
        return std::nullopt;
    const auto line_end = response->find("\r\n");
    if (line_end == std::string::npos || response->substr(0, line_end).find(" 200") == std::string::npos)
        return std::nullopt;
    if (const auto code = xml_tag_text(*response, "errorCode"))
        if (*code != "0")
            return std::nullopt;
    return response;
}
} // namespace

std::optional<PortMapping> upnp_map_udp(std::uint16_t local_port, const std::string &local_ip,
                                        int timeout_ms) {
    runtime();
    const auto location = upnp_discover_location(timeout_ms);
    if (!location)
        return std::nullopt;
    const auto description_url = parse_http_url(*location);
    if (!description_url)
        return std::nullopt;
    const std::string get_request = "GET " + description_url->path +
                                    " HTTP/1.0\r\nHost: " + description_url->host + ":" +
                                    std::to_string(description_url->port) + "\r\n\r\n";
    const auto xml = http_exchange(description_url->host, description_url->port, get_request, timeout_ms);
    if (!xml)
        return std::nullopt;
    std::string service_type;
    std::size_t service_at = std::string::npos;
    for (const char *candidate : {"urn:schemas-upnp-org:service:WANIPConnection:2",
                                  "urn:schemas-upnp-org:service:WANIPConnection:1",
                                  "urn:schemas-upnp-org:service:WANPPPConnection:1"}) {
        service_at = xml->find(candidate);
        if (service_at != std::string::npos) {
            service_type = candidate;
            break;
        }
    }
    if (service_at == std::string::npos)
        return std::nullopt;
    const auto control_at = xml->find("<controlURL>", service_at);
    if (control_at == std::string::npos)
        return std::nullopt;
    const auto path_begin = control_at + std::string("<controlURL>").size();
    const auto path_end = xml->find("</controlURL>", path_begin);
    if (path_end == std::string::npos)
        return std::nullopt;
    HttpUrl control = *description_url;
    const std::string control_text = trim(xml->substr(path_begin, path_end - path_begin));
    if (control_text.compare(0, 7, "http://") == 0) {
        auto parsed = parse_http_url(control_text);
        if (!parsed)
            return std::nullopt;
        control = *parsed;
    } else if (!control_text.empty() && control_text.front() != '/') {
        control.path = "/" + control_text;
    } else {
        control.path = control_text.empty() ? "/" : control_text;
    }
    const std::string args = "<NewRemoteHost></NewRemoteHost><NewExternalPort>" +
                             std::to_string(local_port) +
                             "</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>" +
                             std::to_string(local_port) +
                             "</NewInternalPort><NewInternalClient>" + local_ip +
                             "</NewInternalClient><NewEnabled>1</NewEnabled>"
                             "<NewPortMappingDescription>NativeP2P</NewPortMappingDescription>"
                             "<NewLeaseDuration>3600</NewLeaseDuration>";
    if (!soap_call(control, service_type, "AddPortMapping", args, timeout_ms))
        return std::nullopt;
    const auto external = soap_call(control, service_type, "GetExternalIPAddress", "", timeout_ms);
    if (!external)
        return std::nullopt;
    auto ip = xml_tag_text(*external, "NewExternalIPAddress");
    if (!ip)
        ip = xml_tag_text(*external, "NewExternalIP");
    if (!ip || is_private_or_cgnat_ipv4(*ip))
        return std::nullopt;
    return PortMapping{*ip, local_port};
}

std::string default_gateway_ipv4() {
#ifdef _WIN32
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR || !table)
        return {};
    std::string best;
    std::uint32_t best_metric = ~0u;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &row = table->Table[i];
        if (row.DestinationPrefix.Prefix.si_family != AF_INET || row.DestinationPrefix.PrefixLength != 0)
            continue;
        if (row.Metric >= best_metric)
            continue;
        char buffer[64]{};
        if (inet_ntop(AF_INET, &row.NextHop.Ipv4.sin_addr, buffer, sizeof(buffer)) != nullptr)
            best = buffer;
        best_metric = row.Metric;
    }
    FreeMibTable(table);
    return best;
#elif defined(__linux__)
    std::ifstream routes("/proc/net/route");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line)) {
        std::istringstream fields(line);
        std::string iface, destination, gateway;
        if (!(fields >> iface >> destination >> gateway))
            continue;
        if (destination != "00000000")
            continue;
        unsigned value = 0;
        try {
            value = static_cast<unsigned>(std::stoul(gateway, nullptr, 16));
        } catch (...) {
            continue;
        }
        std::uint8_t bytes[4]{static_cast<std::uint8_t>(value & 0xff),
                              static_cast<std::uint8_t>((value >> 8) & 0xff),
                              static_cast<std::uint8_t>((value >> 16) & 0xff),
                              static_cast<std::uint8_t>((value >> 24) & 0xff)};
        return ipv4_to_string(bytes);
    }
    return {};
#else
    return {}; // BSD/macOS: NAT-PMP multicast and UPnP SSDP need no gateway address
#endif
}

std::string primary_lan_ipv4() {
    runtime();
    Owned sock;
    sock.fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock.fd == kInvalid)
        return "127.0.0.1";
    sockaddr_storage dst{};
    SockLen dst_len = 0;
    if (resolve_ipv4("192.0.2.1", 9, dst, dst_len) &&
        ::connect(sock.fd, reinterpret_cast<const sockaddr *>(&dst), dst_len) == 0) {
        sockaddr_storage local{};
        SockLen len = sizeof(local);
        if (::getsockname(sock.fd, reinterpret_cast<sockaddr *>(&local), &len) == 0) {
            const auto *addr = reinterpret_cast<const sockaddr_in *>(&local);
            std::uint8_t bytes[4];
            std::memcpy(bytes, &addr->sin_addr, 4);
            if (bytes[0] != 127)
                return ipv4_to_string(bytes);
        }
    }
    return "127.0.0.1";
}

std::optional<PortMapping> try_port_mapping_udp(const std::string &local_ip, std::uint16_t local_port,
                                                int timeout_ms) {
    runtime();
    const std::string gateway = default_gateway_ipv4();
    if (auto mapped = nat_pmp_map_udp(gateway.empty() ? "224.0.0.1" : gateway, local_port, timeout_ms))
        return mapped;
    return upnp_map_udp(local_port, local_ip, timeout_ms);
}

} // namespace p2p
