#include "p2p/punch.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace p2p {
namespace {

constexpr std::size_t max_candidate_line = 1024;
constexpr std::size_t max_foundation_length = 32;
constexpr int port_modulus = 65536;

struct NumericAddress {
    int family = 0;
    std::array<unsigned char, 16> bytes{};

    bool operator==(const NumericAddress& other) const noexcept {
        return family == other.family && bytes == other.bytes;
    }
};

bool parse_decimal(std::string_view text, uint64_t maximum, uint64_t& value) {
    if (text.empty()) {
        return false;
    }
    value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        const auto digit = static_cast<uint64_t>(ch - '0');
        if (value > maximum / 10 ||
            (value == maximum / 10 && digit > maximum % 10)) {
            return false;
        }
        value = value * 10 + digit;
    }
    return true;
}

bool parse_ipv4(std::string_view text, std::array<unsigned char, 4>& bytes) {
    std::size_t begin = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        const auto end = text.find('.', begin);
        if ((index < 3 && end == std::string_view::npos) ||
            (index == 3 && end != std::string_view::npos)) {
            return false;
        }
        const auto octet = text.substr(begin, end == std::string_view::npos
                                                 ? text.size() - begin
                                                 : end - begin);
        uint64_t value = 0;
        if (octet.size() > 3 || (octet.size() > 1 && octet.front() == '0') ||
            !parse_decimal(octet, 255, value)) {
            return false;
        }
        bytes[index] = static_cast<unsigned char>(value);
        begin = end == std::string_view::npos ? text.size() : end + 1;
    }
    return true;
}

int hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

bool parse_ipv6_part(std::string_view text, bool allow_ipv4,
                     std::vector<uint16_t>& words) {
    if (text.empty()) {
        return true;
    }
    std::size_t begin = 0;
    while (begin < text.size()) {
        const auto end = text.find(':', begin);
        const auto word = text.substr(begin, end == std::string_view::npos
                                                ? text.size() - begin
                                                : end - begin);
        if (word.empty()) {
            return false;
        }
        if (word.find('.') != std::string_view::npos) {
            std::array<unsigned char, 4> ipv4{};
            if (!allow_ipv4 || end != std::string_view::npos ||
                !parse_ipv4(word, ipv4)) {
                return false;
            }
            words.push_back(static_cast<uint16_t>((ipv4[0] << 8) | ipv4[1]));
            words.push_back(static_cast<uint16_t>((ipv4[2] << 8) | ipv4[3]));
        } else {
            if (word.size() > 4) {
                return false;
            }
            uint16_t value = 0;
            for (const char ch : word) {
                const int digit = hex_digit(ch);
                if (digit < 0) {
                    return false;
                }
                value = static_cast<uint16_t>((value << 4) | digit);
            }
            words.push_back(value);
        }
        if (words.size() > 8) {
            return false;
        }
        if (end == std::string_view::npos) {
            return true;
        }
        begin = end + 1;
        if (begin == text.size()) {
            return false;
        }
    }
    return false;
}

std::optional<NumericAddress> parse_numeric_address(std::string_view text) {
    if (text.empty() || text.size() > 45) {
        return std::nullopt;
    }
    NumericAddress result;
    if (text.find(':') == std::string_view::npos) {
        std::array<unsigned char, 4> ipv4{};
        if (!parse_ipv4(text, ipv4)) {
            return std::nullopt;
        }
        result.family = 4;
        std::copy(ipv4.begin(), ipv4.end(), result.bytes.begin());
        return result;
    }

    std::vector<uint16_t> words;
    const auto compression = text.find("::");
    if (compression == std::string_view::npos) {
        if (!parse_ipv6_part(text, true, words) || words.size() != 8) {
            return std::nullopt;
        }
    } else {
        if (text.find("::", compression + 2) != std::string_view::npos ||
            !parse_ipv6_part(text.substr(0, compression), false, words)) {
            return std::nullopt;
        }
        std::vector<uint16_t> right;
        if (!parse_ipv6_part(text.substr(compression + 2), true, right) ||
            words.size() + right.size() >= 8) {
            return std::nullopt;
        }
        words.resize(8 - right.size(), 0);
        words.insert(words.end(), right.begin(), right.end());
    }
    result.family = 6;
    for (std::size_t index = 0; index < words.size(); ++index) {
        result.bytes[index * 2] = static_cast<unsigned char>(words[index] >> 8);
        result.bytes[index * 2 + 1] = static_cast<unsigned char>(words[index]);
    }
    return result;
}

bool valid_server(std::string_view server) {
    if (server.empty() || server.size() > 255) {
        return false;
    }
    return std::all_of(server.begin(), server.end(), [](unsigned char ch) {
        return ch >= 33 && ch <= 126;
    });
}

bool valid_foundation(std::string_view foundation) {
    if (foundation.empty() || foundation.size() > max_foundation_length) {
        return false;
    }
    return std::all_of(foundation.begin(), foundation.end(), [](char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
    });
}

std::string ascii_lower(std::string_view text) {
    std::string result(text);
    for (char& ch : result) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return result;
}

bool candidate_type(std::string_view type) {
    return type == "host" || type == "srflx" || type == "prflx" || type == "relay";
}

std::optional<std::vector<std::string_view>> candidate_tokens(std::string_view line) {
    if (line.empty() || line.size() > max_candidate_line) {
        return std::nullopt;
    }
    if (line.size() >= 2 && line.substr(line.size() - 2) == "\r\n") {
        line.remove_suffix(2);
    } else if (!line.empty() && line.back() == '\n') {
        line.remove_suffix(1);
    }
    for (const unsigned char ch : line) {
        if ((ch < 32 && ch != '\t') || ch > 126) {
            return std::nullopt;
        }
    }
    if (line.substr(0, 2) == "a=") {
        line.remove_prefix(2);
    }
    constexpr std::string_view prefix = "candidate:";
    if (line.substr(0, prefix.size()) != prefix) {
        return std::nullopt;
    }
    line.remove_prefix(prefix.size());
    if (line.empty() || line.front() == ' ' || line.front() == '\t') {
        return std::nullopt;
    }

    std::vector<std::string_view> tokens;
    std::size_t begin = 0;
    while (begin < line.size()) {
        const auto end = line.find_first_of(" \t", begin);
        tokens.push_back(line.substr(begin, end == std::string_view::npos
                                               ? line.size() - begin
                                               : end - begin));
        if (tokens.size() > 64) {
            return std::nullopt;
        }
        if (end == std::string_view::npos) {
            break;
        }
        begin = line.find_first_not_of(" \t", end);
        if (begin == std::string_view::npos) {
            break;
        }
    }
    return tokens;
}

bool valid_extensions(const std::vector<std::string_view>& tokens) {
    if ((tokens.size() - 8) % 2 != 0) {
        return false;
    }
    std::set<std::string> keys;
    std::optional<NumericAddress> related_address;
    std::optional<uint16_t> related_port;
    for (std::size_t index = 8; index < tokens.size(); index += 2) {
        const auto key = ascii_lower(tokens[index]);
        const auto value = tokens[index + 1];
        if (key == "typ" || key == "tcptype" || !keys.insert(key).second) {
            return false;
        }
        if (key == "raddr") {
            related_address = parse_numeric_address(value);
            if (!related_address) {
                return false;
            }
        } else if (key == "rport") {
            uint64_t port = 0;
            if (value.size() > 5 || !parse_decimal(value, 65535, port)) {
                return false;
            }
            related_port = static_cast<uint16_t>(port);
        } else if (key == "generation" || key == "network-id" || key == "network-cost") {
            uint64_t number = 0;
            if (!parse_decimal(value, std::numeric_limits<uint32_t>::max(), number)) {
                return false;
            }
        }
    }
    if (related_address.has_value() != related_port.has_value()) {
        return false;
    }
    if (!related_port || *related_port != 0) {
        return true;
    }
    return std::all_of(related_address->bytes.begin(), related_address->bytes.end(),
                       [](unsigned char byte) { return byte == 0; });
}

int signed_port_delta(uint16_t previous, uint16_t next) {
    int delta = static_cast<int>(next) - static_cast<int>(previous);
    if (delta > port_modulus / 2) {
        delta -= port_modulus;
    } else if (delta <= -port_modulus / 2) {
        delta += port_modulus;
    }
    return delta;
}

void validate_config(const PredictionConfig& config) {
    if (config.linear_budget == 0 || config.linear_budget > 50 ||
        config.random_budget == 0 || config.random_budget > 100 ||
        config.max_candidates == 0 || config.max_candidates > 128) {
        throw std::invalid_argument("prediction budgets must be linear 1..50, random 1..100, cap 1..128");
    }
}

} // namespace

NatProfile classify_mappings(const std::vector<MappingSample>& samples) {
    std::map<std::string, const MappingSample*> destinations;
    std::vector<uint16_t> ports;
    std::optional<NumericAddress> common_address;
    std::string observed_ip;
    bool evidence_valid = true;

    for (const auto& sample : samples) {
        if (!valid_server(sample.server)) {
            evidence_valid = false;
            continue;
        }
        const auto inserted = destinations.emplace(sample.server, &sample);
        const auto address = parse_numeric_address(sample.ip);
        if (!address || sample.port == 0) {
            evidence_valid = false;
            continue;
        }
        if (!common_address) {
            common_address = address;
            observed_ip = sample.ip;
        } else if (!(*common_address == *address)) {
            evidence_valid = false;
        }
        if (!inserted.second) {
            if (sample.port != inserted.first->second->port) {
                evidence_valid = false;
            }
            continue;
        }
        ports.push_back(sample.port);
    }

    NatProfile result;
    result.distinct_servers = destinations.size();
    if (!evidence_valid || ports.empty()) {
        return result;
    }
    result.ip = std::move(observed_ip);
    result.last_port = ports.back();
    if (ports.size() < 3) {
        return result;
    }
    const int stride = signed_port_delta(ports[0], ports[1]);
    for (std::size_t index = 2; index < ports.size(); ++index) {
        if (signed_port_delta(ports[index - 1], ports[index]) != stride) {
            result.kind = NatKind::Random;
            return result;
        }
    }
    result.kind = stride == 0 ? NatKind::Stable : NatKind::Linear;
    result.stride = stride;
    return result;
}

std::string to_string(NatKind kind) {
    switch (kind) {
    case NatKind::Unknown: return "unknown";
    case NatKind::Stable: return "stable";
    case NatKind::Linear: return "linear";
    case NatKind::Random: return "random";
    }
    return "unknown";
}

std::vector<uint16_t> predict_ports(const NatProfile& profile,
                                  const PredictionConfig& config,
                                  std::mt19937_64& rng) {
    validate_config(config);
    if (profile.kind == NatKind::Unknown || profile.kind == NatKind::Stable) {
        return {};
    }
    if ((profile.kind != NatKind::Linear && profile.kind != NatKind::Random) ||
        !parse_numeric_address(profile.ip) || profile.last_port == 0) {
        throw std::invalid_argument("predictions require a numeric address and a nonzero observed port");
    }

    std::vector<uint16_t> result;
    std::set<uint16_t> seen{profile.last_port};
    if (profile.kind == NatKind::Linear) {
        const int stride = profile.stride % port_modulus;
        if (stride == 0) {
            throw std::invalid_argument("linear predictions require a nonzero modular stride");
        }
        const auto limit = std::min(config.linear_budget, config.max_candidates);
        result.reserve(limit);
        int port = profile.last_port;
        for (std::size_t attempt = 0; attempt < config.linear_budget && result.size() < limit;
             ++attempt) {
            port = (port + stride) % port_modulus;
            if (port < 0) {
                port += port_modulus;
            }
            const auto candidate = static_cast<uint16_t>(port);
            if (candidate != 0 && seen.insert(candidate).second) {
                result.push_back(candidate);
            }
        }
    } else {
        const auto limit = std::min(config.random_budget, config.max_candidates);
        result.reserve(limit);
        while (result.size() < limit) {
            const auto candidate = static_cast<uint16_t>(rng() >> 48);
            if (candidate != 0 && seen.insert(candidate).second) {
                result.push_back(candidate);
            }
        }
    }
    return result;
}

uint64_t PunchEpoch::current() const noexcept {
    return epoch_.load(std::memory_order_acquire);
}

uint64_t PunchEpoch::restart() noexcept {
    auto previous = epoch_.load(std::memory_order_acquire);
    for (;;) {
        const auto next = previous + ((previous & 1U) != 0 ? uint64_t{2} : uint64_t{1});
        if (epoch_.compare_exchange_weak(previous, next, std::memory_order_acq_rel,
                                         std::memory_order_acquire)) {
            return next;
        }
    }
}

void PunchEpoch::cancel() noexcept {
    auto previous = epoch_.load(std::memory_order_acquire);
    while ((previous & 1U) != 0) {
        if (epoch_.compare_exchange_weak(previous, previous + uint64_t{1},
                                         std::memory_order_acq_rel,
                                         std::memory_order_acquire)) {
            return;
        }
    }
}

bool PunchEpoch::valid(uint64_t token) const noexcept {
    return (token & 1U) != 0 && token == epoch_.load(std::memory_order_acquire);
}

std::optional<IceCandidate> parse_candidate(std::string_view line) {
    const auto parsed = candidate_tokens(line);
    if (!parsed || parsed->size() < 8) {
        return std::nullopt;
    }
    const auto& tokens = *parsed;
    uint64_t component = 0;
    uint64_t priority = 0;
    uint64_t port = 0;
    if (!valid_foundation(tokens[0]) || tokens[1].size() > 5 ||
        !parse_decimal(tokens[1], 1, component) || component != 1 ||
        ascii_lower(tokens[2]) != "udp" || tokens[3].size() > 10 ||
        !parse_decimal(tokens[3], std::numeric_limits<uint32_t>::max(), priority) ||
        priority == 0 || !parse_numeric_address(tokens[4]) || tokens[5].size() > 5 ||
        !parse_decimal(tokens[5], 65535, port) || port == 0 || tokens[6] != "typ" ||
        !candidate_type(tokens[7]) || !valid_extensions(tokens)) {
        return std::nullopt;
    }
    IceCandidate result;
    result.foundation = std::string(tokens[0]);
    result.component = static_cast<int>(component);
    result.transport = "UDP";
    result.priority = static_cast<uint32_t>(priority);
    result.address = std::string(tokens[4]);
    result.port = static_cast<uint16_t>(port);
    result.type = std::string(tokens[7]);
    return result;
}

std::string predicted_candidate(const IceCandidate& base, uint16_t port,
                                std::size_t index) {
    if (!valid_foundation(base.foundation) || base.component != 1 ||
        ascii_lower(base.transport) != "udp" || base.priority == 0 ||
        !parse_numeric_address(base.address) || base.port == 0 ||
        base.type != "srflx" || port == 0) {
        throw std::invalid_argument("predicted candidates require a component-1 numeric UDP srflx base and nonzero ports");
    }
    const auto suffix = std::string("p") + std::to_string(index);
    const auto foundation =
        base.foundation.substr(0, max_foundation_length - suffix.size()) + suffix;
    const auto local_preference = uint32_t{127} -
        static_cast<uint32_t>(std::min<std::size_t>(index, 127));
    const auto priority = (uint32_t{100} << 24) | (local_preference << 8) | uint32_t{255};
    return "a=candidate:" + foundation + " " + std::to_string(base.component) +
           " UDP " + std::to_string(priority) + " " + base.address + " " +
           std::to_string(port) + " typ srflx";
}

} // namespace p2p
