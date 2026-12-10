#pragma once

#include "p2p/crypto.hpp"
#include <cstdint>
#include <optional>
#include <string>

namespace p2p {

struct PortMapping {
    std::string external_ip;
    std::uint16_t external_port = 0;
};

// RFC 6887 NAT-PMP UDP mapping. suggested external port should equal the
// intended local ICE port so the mapping lands on the engine socket itself.
Bytes build_natpmp_mapping_request(std::uint16_t internal_port, std::uint16_t suggested_external);
std::optional<PortMapping> parse_natpmp_mapping_response(const Bytes &packet,
                                                         std::uint16_t expected_internal_port);
std::optional<std::string> parse_natpmp_public_address_response(const Bytes &packet);

// Sends a mapping request plus a public-address request to the gateway and
// returns the external endpoint, or nullopt on any failure/timeout/CGNAT
// (all best-effort: callers must proceed without a mapping on nullopt).
std::optional<PortMapping> nat_pmp_map_udp(const std::string &gateway_ip, std::uint16_t local_port,
                                           int timeout_ms = 1500, std::uint16_t gateway_port = 5351);

// UPnP IGD (SSDP + SOAP AddPortMapping/GetExternalIPAddress) best-effort map.
std::optional<PortMapping> upnp_map_udp(std::uint16_t local_port, const std::string &local_ip,
                                        int timeout_ms = 3000);

// Try NAT-PMP (gateway unicast or multicast discovery) then UPnP.
std::optional<PortMapping> try_port_mapping_udp(const std::string &local_ip, std::uint16_t local_port,
                                                int timeout_ms = 3000);

std::string default_gateway_ipv4(); // "" when unknown (multicast fallback applies)
std::string primary_lan_ipv4();     // routing-selected source address, else 127.0.0.1
bool is_private_or_cgnat_ipv4(const std::string &ip);

} // namespace p2p
