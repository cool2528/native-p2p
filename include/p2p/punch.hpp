#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace p2p {

enum class NatKind { Unknown, Stable, Linear, Random };

struct MappingSample {
    std::string server;
    std::string ip;
    uint16_t port = 0;
};

struct NatProfile {
    NatKind kind = NatKind::Unknown;
    std::string ip;
    int stride = 0;
    uint16_t last_port = 0;
    std::size_t distinct_servers = 0;
};

// Samples must describe one local UDP socket, in probe order. A server is a
// destination identity, not a callback identity. Conflicting repeats fail closed.
NatProfile classify_mappings(const std::vector<MappingSample>& samples);
std::string to_string(NatKind kind);

struct PredictionConfig {
    std::size_t linear_budget = 50;
    std::size_t random_budget = 100;
    std::size_t max_candidates = 128;
};

// Linear budgets count advances, including skipped zero/repeated ports. Random
// budgets count distinct results. Invalid configuration throws invalid_argument.
std::vector<uint16_t> predict_ports(const NatProfile& profile,
                                  const PredictionConfig& config,
                                  std::mt19937_64& rng);

class PunchEpoch {
public:
    uint64_t current() const noexcept;
    uint64_t restart() noexcept;
    void cancel() noexcept;
    bool valid(uint64_t token) const noexcept;

private:
    std::atomic<uint64_t> epoch_{1};
};

struct IceCandidate {
    std::string foundation;
    int component = 0;
    std::string transport;
    uint32_t priority = 0;
    std::string address;
    uint16_t port = 0;
    std::string type;
};

// Accepts candidate: or a=candidate:, component 1, UDP, and numeric IPv4/IPv6.
// Input is bounded to 1024 bytes. Optional extension key/value pairs are checked
// but are not retained by IceCandidate. A paired rport 0 is accepted only when
// raddr is an unspecified numeric IPv4/IPv6 address; the main port stays nonzero.
std::optional<IceCandidate> parse_candidate(std::string_view line);

// Builds a low-priority srflx candidate from a numeric UDP srflx base. Invalid
// input (including a relay base or port zero) throws invalid_argument.
std::string predicted_candidate(const IceCandidate& base, uint16_t port,
                                std::size_t index);

} // namespace p2p
