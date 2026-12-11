#include "p2p/netmap.hpp"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <atomic>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>
namespace {
int checks = 0;
void check(bool b, const char *m) {
    ++checks;
    if (!b)
        throw std::runtime_error(m);
}
p2p::Bytes canned_mapping_response(std::uint16_t internal_port, std::uint16_t external_port) {
    return p2p::Bytes{0, 129, 0, 0, 0, 0, 0, 7,
                 static_cast<std::uint8_t>(internal_port >> 8), static_cast<std::uint8_t>(internal_port),
                 static_cast<std::uint8_t>(external_port >> 8), static_cast<std::uint8_t>(external_port),
                 0, 0, 0x0e, 0x10};
}
p2p::Bytes canned_public_response(const std::uint8_t ip[4]) {
    return p2p::Bytes{0, 128, 0, 0, 0, 0, 0, 7, ip[0], ip[1], ip[2], ip[3]};
}
} // namespace
int run_netmap_tests() {
    using namespace p2p;
    const auto request = build_natpmp_mapping_request(54321, 54321);
    check(request == Bytes({0, 1, 0, 0, 0xD4, 0x31, 0xD4, 0x31, 0x00, 0x00, 0x0e, 0x10}),
          "natpmp request bytes wrong");
    const auto parsed = parse_natpmp_mapping_response(canned_mapping_response(54321, 40000), 54321);
    check(parsed && parsed->external_port == 40000, "natpmp mapping parse failed");
    check(!parse_natpmp_mapping_response(canned_mapping_response(54321, 0), 54321),
          "natpmp zero external port accepted");
    check(!parse_natpmp_mapping_response(canned_mapping_response(1111, 40000), 54321),
          "natpmp wrong internal port accepted");
    Bytes error_response = canned_mapping_response(54321, 40000);
    error_response[3] = 2; // result code 2
    check(!parse_natpmp_mapping_response(error_response, 54321), "natpmp error response accepted");
    check(!parse_natpmp_mapping_response(Bytes{0, 129, 0}, 54321), "truncated natpmp accepted");
    const std::uint8_t public_ip[4]{203, 0, 113, 7};
    const auto external = parse_natpmp_public_address_response(canned_public_response(public_ip));
    check(external && *external == "203.0.113.7", "natpmp public address parse failed");

    check(is_private_or_cgnat_ipv4("192.168.1.1"), "RFC1918 not flagged");
    check(is_private_or_cgnat_ipv4("100.70.0.1"), "CGNAT not flagged");
    check(!is_private_or_cgnat_ipv4("203.0.113.7"), "public address flagged");
    check(!is_private_or_cgnat_ipv4("8.8.8.8"), "8.8.8.8 flagged");

    // Live exchange against a fake gateway on loopback (ephemeral UDP port).
    std::atomic<bool> stop{false};
    std::atomic<int> replies{0};
#ifdef _WIN32
    WSADATA data{};
    check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup failed");
#endif
    const int server_sock = static_cast<int>(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
#ifdef _WIN32
    check(server_sock != 0 && server_sock != -1, "fake gateway socket failed");
#else
    check(server_sock >= 0, "fake gateway socket failed");
#endif
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_addr.sin_port = 0;
    check(::bind(server_sock, reinterpret_cast<sockaddr *>(&bind_addr), sizeof(bind_addr)) == 0,
          "fake gateway bind failed");
    socklen_t addr_len = sizeof(bind_addr);
    check(::getsockname(server_sock, reinterpret_cast<sockaddr *>(&bind_addr), &addr_len) == 0,
          "fake gateway getsockname failed");
    const std::uint16_t gateway_port = ntohs(bind_addr.sin_port);
    std::thread server([&] {
        char buffer[64];
        while (!stop.load()) {
#ifdef _WIN32
            pollfd pfd{static_cast<SOCKET>(server_sock), POLLIN, 0};
            if (WSAPoll(&pfd, 1, 100) <= 0)
                continue;
#else
            pollfd pfd{server_sock, POLLIN, 0};
            if (::poll(&pfd, 1, 100) <= 0)
                continue;
#endif
            sockaddr_in src{};
            socklen_t src_len = sizeof(src);
            const int rc = ::recvfrom(server_sock, buffer, sizeof(buffer), 0,
                                      reinterpret_cast<sockaddr *>(&src), &src_len);
            if (rc <= 0)
                continue;
            Bytes response;
            const auto *req = reinterpret_cast<const std::uint8_t *>(buffer);
            if (rc == 12 && req[1] == 1) {
                const std::uint16_t internal =
                    static_cast<std::uint16_t>((req[4] << 8) | req[5]);
                response = canned_mapping_response(internal, internal);
            } else if (rc == 2 && req[1] == 0) {
                response = canned_public_response(public_ip);
            } else {
                continue;
            }
            ::sendto(server_sock, reinterpret_cast<const char *>(response.data()),
                     static_cast<int>(response.size()), 0,
                     reinterpret_cast<const sockaddr *>(&src), src_len);
            ++replies;
        }
    });
    const auto mapped = nat_pmp_map_udp("127.0.0.1", 54321, 3000, gateway_port);
    stop = true;
    server.join();
#ifdef _WIN32
    closesocket(server_sock);
    WSACleanup();
#else
    ::close(server_sock);
#endif
    check(mapped && mapped->external_ip == "203.0.113.7" && mapped->external_port == 54321,
          "natpmp live exchange failed");
    check(replies.load() == 2, "fake gateway reply count wrong");

    std::cout << "{\"suite\":\"netmap\",\"status\":\"PASS\",\"checks\":" << checks << "}"
              << std::endl;
    return 0;
}
