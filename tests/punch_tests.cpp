#include "p2p/punch.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error("punch test: " + message);
    }
}

template <typename Function>
void require_invalid_argument(Function&& function, const std::string& message) {
    try {
        std::forward<Function>(function)();
    } catch (const std::invalid_argument&) {
        return;
    } catch (...) {
        throw std::runtime_error("punch test: wrong exception for " + message);
    }
    throw std::runtime_error("punch test: expected invalid_argument for " + message);
}

p2p::NatProfile linear_profile(uint16_t port, int stride) {
    return {p2p::NatKind::Linear, "198.51.100.7", stride, port, 3};
}

void require_unique_predictions(const std::vector<uint16_t>& ports, uint16_t observed,
                                const std::string& message) {
    const std::set<uint16_t> unique(ports.begin(), ports.end());
    require(unique.size() == ports.size(), message + ": duplicates");
    require(unique.count(0) == 0, message + ": zero port");
    require(unique.count(observed) == 0, message + ": observed last port repeated");
}

void test_classification() {
    using p2p::MappingSample;
    using p2p::NatKind;
    using p2p::classify_mappings;

    const auto empty = classify_mappings({});
    require(empty.kind == NatKind::Unknown && empty.distinct_servers == 0 &&
                empty.ip.empty() && empty.last_port == 0 && empty.stride == 0,
            "empty evidence has no inferred mapping");
    const auto single = classify_mappings({{"stun-a:3478", "198.51.100.7", 40000}});
    require(single.kind == NatKind::Unknown && single.distinct_servers == 1 &&
                single.last_port == 40000 && single.ip == "198.51.100.7",
            "one destination retains observation without classifying");
    const auto two = classify_mappings({{"stun-a:3478", "198.51.100.7", 40000},
                                        {"stun-b:3478", "198.51.100.7", 40000}});
    require(two.kind == NatKind::Unknown && two.distinct_servers == 2,
            "two stable destinations remain insufficient");
    const auto repeated_one = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-a:3478", "198.51.100.7", 40000}});
    require(repeated_one.kind == NatKind::Unknown && repeated_one.distinct_servers == 1,
            "repeating one server is not multi-destination same-socket evidence");

    const auto stable = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-b:3478", "198.51.100.7", 40000},
        {"stun-c:3478", "198.51.100.7", 40000}});
    require(stable.kind == NatKind::Stable && stable.stride == 0 &&
                stable.last_port == 40000 && stable.distinct_servers == 3,
            "stable describes observed mapping, without inferring filtering behavior");

    const auto forward = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-b:3478", "198.51.100.7", 40004},
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-c:3478", "198.51.100.7", 40008},
        {"stun-a:3478", "198.51.100.7", 40000}});
    require(forward.kind == NatKind::Linear && forward.stride == 4 &&
                forward.last_port == 40008 && forward.distinct_servers == 3,
            "identical repeats do not alter first-destination observation order");
    const auto reverse = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 30010},
        {"stun-b:3478", "198.51.100.7", 30006},
        {"stun-c:3478", "198.51.100.7", 30002}});
    require(reverse.kind == NatKind::Linear && reverse.stride == -4 &&
                reverse.last_port == 30002,
            "descending allocation is not sorted into ascending evidence");
    const auto sortable_decoy = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 3000},
        {"stun-b:3478", "198.51.100.7", 3006},
        {"stun-c:3478", "198.51.100.7", 3003}});
    require(sortable_decoy.kind == NatKind::Random && sortable_decoy.stride == 0 &&
                sortable_decoy.last_port == 3003,
            "sorting an irregular sequence must not invent a linear stride");
    const auto wrap = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 65530},
        {"stun-b:3478", "198.51.100.7", 65534},
        {"stun-c:3478", "198.51.100.7", 2}});
    require(wrap.kind == NatKind::Linear && wrap.stride == 4 && wrap.last_port == 2,
            "forward modular stride crosses 65535");
    const auto reverse_wrap = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 6},
        {"stun-b:3478", "198.51.100.7", 2},
        {"stun-c:3478", "198.51.100.7", 65534}});
    require(reverse_wrap.kind == NatKind::Linear && reverse_wrap.stride == -4,
            "negative modular stride crosses zero");
    const auto repeated_then_changed = classify_mappings({
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-b:3478", "198.51.100.7", 40000},
        {"stun-c:3478", "198.51.100.7", 40005}});
    require(repeated_then_changed.kind == NatKind::Random,
            "partially stable ports are irregular rather than stable");

    const std::vector<MappingSample> baseline{
        {"stun-a:3478", "198.51.100.7", 40000},
        {"stun-b:3478", "198.51.100.7", 40004},
        {"stun-c:3478", "198.51.100.7", 40008}};
    auto mixed = baseline;
    mixed[2].ip = "198.51.100.8";
    const auto mixed_result = classify_mappings(mixed);
    require(mixed_result.kind == NatKind::Unknown && mixed_result.ip.empty() &&
                mixed_result.last_port == 0 && mixed_result.distinct_servers == 3,
            "mixed address evidence clears inferred mapping fields");
    auto conflict = baseline;
    conflict.push_back({"stun-a:3478", "198.51.100.7", 40001});
    require(classify_mappings(conflict).kind == NatKind::Unknown,
            "conflicting repeat of one destination invalidates evidence");
    conflict.back() = {"stun-a:3478", "198.51.100.8", 40000};
    require(classify_mappings(conflict).kind == NatKind::Unknown,
            "an address conflict in a repeated destination remains visible");
    conflict.back() = {"stun-a:3478", "198.51.100.7", 0};
    require(classify_mappings(conflict).kind == NatKind::Unknown,
            "invalid repeated evidence is not hidden by de-duplication");

    for (const std::string invalid_ip : {"256.1.2.3", "01.2.3.4", "stun.example",
                                         "2001:db8:::1", "[2001:db8::1]", "fe80::1%3"}) {
        auto invalid = baseline;
        invalid[1].ip = invalid_ip;
        require(classify_mappings(invalid).kind == NatKind::Unknown,
                "invalid mapping address: " + invalid_ip);
    }
    auto invalid = baseline;
    invalid[0].port = 0;
    require(classify_mappings(invalid).kind == NatKind::Unknown, "zero observed port");
    invalid = baseline;
    invalid[0].server.clear();
    require(classify_mappings(invalid).kind == NatKind::Unknown, "empty server identity");
    invalid = baseline;
    invalid[0].server = "stun a";
    require(classify_mappings(invalid).kind == NatKind::Unknown, "whitespace server identity");

    const auto ipv6 = classify_mappings({
        {"stun-a:3478", "2001:db8::1", 41000},
        {"stun-b:3478", "2001:0DB8:0:0:0:0:0:1", 41000},
        {"stun-c:3478", "2001:db8::1", 41000},
        {"stun-a:3478", "2001:db8:0:0::1", 41000}});
    require(ipv6.kind == NatKind::Stable && ipv6.ip == "2001:db8::1" &&
                ipv6.distinct_servers == 3,
            "equivalent numeric IPv6 spellings denote the same mapping address");
    require(p2p::to_string(NatKind::Unknown) == "unknown" &&
                p2p::to_string(NatKind::Stable) == "stable" &&
                p2p::to_string(NatKind::Linear) == "linear" &&
                p2p::to_string(NatKind::Random) == "random" &&
                p2p::to_string(static_cast<NatKind>(99)) == "unknown",
            "stable textual classification labels");
}

void test_predictions() {
    using p2p::NatKind;
    p2p::PredictionConfig config;
    std::mt19937_64 rng(123456);
    const auto untouched_rng = rng;
    require(p2p::predict_ports({}, config, rng).empty(), "unknown has no guesses");
    const p2p::NatProfile stable{NatKind::Stable, "198.51.100.7", 0, 40000, 3};
    require(p2p::predict_ports(stable, config, rng).empty(), "stable has no guesses");

    const auto forward = p2p::predict_ports(linear_profile(40000, 4), config, rng);
    require(forward.size() == 50 && forward.front() == 40004 && forward.back() == 40200,
            "default forward linear budget is fifty advances");
    for (std::size_t index = 0; index < forward.size(); ++index) {
        require(forward[index] == 40004 + index * 4, "ordered linear golden sequence");
    }
    require_unique_predictions(forward, 40000, "linear guesses");
    require(rng == untouched_rng, "only the random strategy consumes the caller RNG");
    const auto reverse = p2p::predict_ports(linear_profile(30002, -4), config, rng);
    require(reverse.size() == 50 && reverse.front() == 29998 && reverse.back() == 29802,
            "negative stride predicts forward in observation order");
    config.linear_budget = 3;
    require(p2p::predict_ports(linear_profile(65534, 1), config, rng) ==
                std::vector<uint16_t>({65535, 1}),
            "zero is skipped and still consumes a linear advance");
    require(p2p::predict_ports(linear_profile(1, -1), config, rng) ==
                std::vector<uint16_t>({65535, 65534}),
            "negative wrap skips zero");
    config = {};
    require(p2p::predict_ports(linear_profile(5, 32768), config, rng) ==
                std::vector<uint16_t>({32773}),
            "short modular cycles exclude duplicates and the observed port");
    config.max_candidates = 3;
    require(p2p::predict_ports(linear_profile(65534, 1), config, rng) ==
                std::vector<uint16_t>({65535, 1, 2}),
            "candidate cap counts emitted ports while the advance budget remains bounded");
    config.linear_budget = 3;
    require(p2p::predict_ports(linear_profile(2, std::numeric_limits<int>::max()), config, rng) ==
                std::vector<uint16_t>({1, 65535}),
            "large signed stride is normalized before addition");

    config = {};
    constexpr uint64_t seed = 987654321;
    std::mt19937_64 collision_reference(seed);
    const auto first_draw = static_cast<uint16_t>(collision_reference() >> 48);
    require(first_draw != 0, "chosen test seed produces a nonzero first draw");
    const p2p::NatProfile random{NatKind::Random, "2001:db8::1", 0, first_draw, 3};
    std::mt19937_64 random_rng(seed);
    std::mt19937_64 replay_rng(seed);
    const auto guesses = p2p::predict_ports(random, config, random_rng);
    const auto replay = p2p::predict_ports(random, config, replay_rng);
    require(guesses.size() == 100 && guesses == replay && random_rng == replay_rng,
            "random default yields one hundred reproducible unique ports");
    require_unique_predictions(guesses, first_draw, "random guesses including an observed-port collision");
    const auto following = p2p::predict_ports(random, config, random_rng);
    require(following != guesses, "caller RNG state advances between random batches");
    require_unique_predictions(following, first_draw, "second random batch");
    config.max_candidates = 7;
    require(p2p::predict_ports(random, config, replay_rng).size() == 7,
            "random strategy obeys output cap");
    config.random_budget = 2;
    require(p2p::predict_ports(random, config, replay_rng).size() == 2,
            "random strategy obeys reduced unique-port budget");

    const auto reject_config = [&](p2p::PredictionConfig invalid_config,
                                   const std::string& reason) {
        require_invalid_argument([&] { p2p::predict_ports({}, invalid_config, rng); }, reason);
    };
    config = {};
    config.linear_budget = 0;
    reject_config(config, "zero linear budget even for Unknown");
    config.linear_budget = 51;
    reject_config(config, "linear budget above fifty");
    config.linear_budget = std::numeric_limits<std::size_t>::max();
    reject_config(config, "huge linear budget");
    config = {};
    config.random_budget = 0;
    reject_config(config, "zero random budget");
    config.random_budget = 101;
    reject_config(config, "random budget above one hundred");
    config = {};
    config.max_candidates = 0;
    reject_config(config, "zero cap");
    config.max_candidates = 129;
    reject_config(config, "cap above one hundred twenty-eight");
    config.max_candidates = std::numeric_limits<std::size_t>::max();
    reject_config(config, "huge cap");

    config = {};
    require_invalid_argument([&] { p2p::predict_ports(linear_profile(40000, 0), config, rng); },
                             "zero linear stride");
    require_invalid_argument([&] { p2p::predict_ports(linear_profile(40000, 65536), config, rng); },
                             "zero modular linear stride");
    require_invalid_argument([&] { p2p::predict_ports(linear_profile(0, 4), config, rng); },
                             "missing last observed port");
    auto invalid_profile = linear_profile(40000, 4);
    invalid_profile.ip = "peer.example";
    require_invalid_argument([&] { p2p::predict_ports(invalid_profile, config, rng); },
                             "prediction address must be numeric");
}

void test_epochs() {
    p2p::PunchEpoch epochs;
    const auto initial = epochs.current();
    require(initial == 1 && epochs.valid(initial), "initial epoch is active");
    require(!epochs.valid(0) && !epochs.valid(2), "inactive tokens are invalid");
    const auto restarted = epochs.restart();
    require(restarted != initial && epochs.current() == restarted && epochs.valid(restarted) &&
                !epochs.valid(initial),
            "restart creates one new valid epoch and invalidates the previous token");
    epochs.cancel();
    const auto cancelled = epochs.current();
    require(cancelled != restarted && !epochs.valid(initial) && !epochs.valid(restarted) &&
                !epochs.valid(cancelled),
            "cancellation also makes current() unusable as a new active token");
    epochs.cancel();
    require(epochs.current() == cancelled && !epochs.valid(cancelled),
            "repeated cancellation is idempotent");
    const auto resumed = epochs.restart();
    require(resumed != cancelled && resumed != restarted && epochs.valid(resumed) &&
                !epochs.valid(restarted),
            "restart after cancellation creates a fresh active token");
    const auto next = epochs.restart();
    require(next != resumed && epochs.valid(next) && !epochs.valid(resumed),
            "restart while active still invalidates outstanding work");
}

void test_candidates() {
    const auto ipv4 = p2p::parse_candidate(
        "a=candidate:abc/12 1 UDP 2130706431 198.51.100.7 34567 typ srflx "
        "raddr 10.0.0.1 rport 5000 generation 0 network-id 1 network-cost 10");
    require(ipv4 && ipv4->foundation == "abc/12" && ipv4->component == 1 &&
                ipv4->transport == "UDP" && ipv4->priority == 2130706431 &&
                ipv4->address == "198.51.100.7" && ipv4->port == 34567 &&
                ipv4->type == "srflx",
            "IPv4 candidate fields and recognized extensions");
    const auto ipv6 = p2p::parse_candidate(
        "candidate:ipv6 1 udp 1694498815 2001:db8::1 65535 typ srflx\r\n");
    require(ipv6 && ipv6->address == "2001:db8::1" && ipv6->port == 65535 &&
                ipv6->transport == "UDP",
            "IPv6 candidate, optional attribute prefix, lowercase UDP and SDP line ending");
    require(p2p::parse_candidate(
                "candidate:f 1 UDP 1 2001:0DB8:0000:0:0:0:0:1 1 typ srflx").has_value(),
            "full IPv6 numeric spelling");
    require(p2p::parse_candidate(
                "candidate:f 1 UDP 1 ::ffff:192.0.2.1 1 typ srflx").has_value(),
            "IPv4-embedded numeric IPv6");
    require(p2p::parse_candidate("candidate:f 1 UDP 4294967295 ::1 1 typ host").has_value(),
            "unsigned priority boundary and host candidate parsing");
    require(p2p::parse_candidate("candidate:f 1 UDP 1 :: 1 typ prflx x-note abc").has_value(),
            "IPv6 all-zero literal and complete unknown extension pair");
    require(p2p::parse_candidate("candidate:f 1 UDP 1 198.51.100.7 1 typ relay").has_value(),
            "relay parsing remains separate from prediction admission");
    const auto unknown_related = p2p::parse_candidate(
        "candidate:f 1 UDP 1 198.51.100.7 40000 typ srflx raddr 0.0.0.0 rport 0");
    require(unknown_related && unknown_related->port == 40000 &&
                unknown_related->address == "198.51.100.7",
            "unspecified IPv4 related address and zero related port preserve the main endpoint");
    require(p2p::parse_candidate(
                "candidate:f 1 UDP 1 198.51.100.7 40000 typ relay raddr 0.0.0.0 rport 0").has_value(),
            "relay permits an unspecified related endpoint");
    require(p2p::parse_candidate(
                "candidate:f 1 UDP 1 2001:db8::1 40000 typ srflx raddr :: rport 0").has_value(),
            "unspecified IPv6 related address permits zero related port");
    require(p2p::parse_candidate(
                "candidate:f 1 UDP 1 2001:db8::1 40000 typ srflx rport 0 raddr 0:0:0:0:0:0:0:0").has_value(),
            "related pair admission uses numeric address bytes and is independent of extension order");
    require(p2p::parse_candidate(
                p2p::predicted_candidate(*unknown_related, 40001, 0)).has_value(),
            "an unknown related endpoint does not invalidate a usable srflx prediction base");
    require(p2p::parse_candidate("candidate:" + std::string(32, 'f') +
                                " 1 UDP 1 198.51.100.7 1 typ srflx\n").has_value(),
            "foundation upper length boundary");

    const std::vector<std::string> bad_candidates{
        "", "a=end-of-candidates", "candidate:", "candidate: f 1 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f 0 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f 2 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f -1 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f 1 TCP 1 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 0 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP -1 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 4294967296 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 0 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 65536 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 -1 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 1x typ srflx",
        "candidate:f 000001 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 00000000001 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 000001 typ srflx",
        "candidate:f 1 UDP 1 peer.example 1 typ srflx",
        "candidate:f 1 UDP 1 256.1.2.3 1 typ srflx",
        "candidate:f 1 UDP 1 01.2.3.4 1 typ srflx",
        "candidate:f 1 UDP 1 192.0.2 1 typ srflx",
        "candidate:f 1 UDP 1 2001:db8:::1 1 typ srflx",
        "candidate:f 1 UDP 1 2001::db8::1 1 typ srflx",
        "candidate:f 1 UDP 1 1:2:3:4:5:6:7 1 typ srflx",
        "candidate:f 1 UDP 1 1:2:3:4:5:6:7:8:9 1 typ srflx",
        "candidate:f 1 UDP 1 1:2:3:4:5:6:7::8 1 typ srflx",
        "candidate:f 1 UDP 1 12345::1 1 typ srflx",
        "candidate:f 1 UDP 1 [2001:db8::1] 1 typ srflx",
        "candidate:f 1 UDP 1 fe80::1%3 1 typ srflx",
        "candidate:f 1 UDP 1 ::ffff:192.0.2.999 1 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 1 srflx",
        "candidate:f 1 UDP 1 198.51.100.7 1 type srflx",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ unknown",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx typ",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx typ host",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx extra",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx tcptype passive",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr 10.0.0.1",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr peer.example rport 1",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr 10.0.0.1 rport 0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr ::1 rport 0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr ::ffff:0.0.0.0 rport 0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx rport 0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr 0.0.0.0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr :: rport 65536",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr 0.0.0.0 rport 000000",
        "candidate:f 1 UDP 1 198.51.100.7 0 typ srflx raddr 0.0.0.0 rport 0",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx raddr 10.0.0.1 rport 65536",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx generation -1",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx generation 0 generation 1",
        "candidate:bad-foundation 1 UDP 1 198.51.100.7 1 typ srflx",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx\ra=second",
        "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx\na=second"};
    for (const auto& bad : bad_candidates) {
        require(!p2p::parse_candidate(bad), "malformed candidate admitted: " + bad);
    }
    require(!p2p::parse_candidate("candidate:" + std::string(33, 'f') +
                                 " 1 UDP 1 198.51.100.7 1 typ srflx"),
            "foundation exceeds grammar length");
    require(!p2p::parse_candidate("candidate:f 1 UDP 1 198.51.100.7 1 typ srflx x-long " +
                                 std::string(1100, 'x')),
            "overlong candidate line");
    std::string embedded_nul = "candidate:f 1 UDP 1 198.51.100.7 1 typ srflx";
    embedded_nul.push_back('\0');
    embedded_nul += " extra data";
    require(!p2p::parse_candidate(embedded_nul), "embedded NUL is not a token separator");

    const auto base = p2p::parse_candidate(
        "a=candidate:base 1 UDP 2130706431 198.51.100.7 40000 typ srflx");
    require(base.has_value(), "prediction base parses");
    const auto serialized = p2p::predicted_candidate(*base, 40004, 0);
    require(serialized ==
                "a=candidate:basep0 1 UDP 1677754367 198.51.100.7 40004 typ srflx",
            "predicted candidate golden serialization uses the supplied actual port");
    const auto predicted = p2p::parse_candidate(serialized);
    require(predicted && predicted->component == base->component &&
                predicted->address == base->address && predicted->port == 40004 &&
                predicted->type == "srflx" && predicted->transport == "UDP" &&
                (predicted->priority >> 24) == 100 &&
                (predicted->priority & 255) == 255 && predicted->priority < base->priority,
            "serialized prediction round-trips with low priority and preserved endpoint fields");
    const auto prediction_v6 = p2p::parse_candidate(p2p::predicted_candidate(*ipv6, 12345, 1));
    require(prediction_v6 && prediction_v6->address == ipv6->address &&
                prediction_v6->component == 1 && prediction_v6->port == 12345,
            "IPv6 prediction preserves the unbracketed literal");
    const auto large_index = p2p::parse_candidate(p2p::predicted_candidate(
        *base, 40005, std::numeric_limits<std::size_t>::max()));
    require(large_index && large_index->foundation.size() <= 32 &&
                large_index->priority == (uint32_t{100} << 24) + 255,
            "large index bounds foundation and local preference without underflow");
    require(p2p::predicted_candidate(*base, 40005, 1) != serialized,
            "prediction index yields a distinct foundation");
    require_invalid_argument([&] { p2p::predicted_candidate(*base, 0, 0); },
                             "zero predicted port");
    const auto reject_base = [&](p2p::IceCandidate invalid, const std::string& reason) {
        require_invalid_argument([&] { p2p::predicted_candidate(invalid, 40001, 0); }, reason);
    };
    auto invalid_base = *base;
    invalid_base.type = "relay";
    reject_base(invalid_base, "relay endpoint is not a srflx prediction base");
    invalid_base.type = "host";
    reject_base(invalid_base, "host endpoint is not a srflx prediction base");
    invalid_base = *base;
    invalid_base.component = 2;
    reject_base(invalid_base, "prediction component other than one");
    invalid_base = *base;
    invalid_base.transport = "TCP";
    reject_base(invalid_base, "prediction transport other than UDP");
    invalid_base = *base;
    invalid_base.address = "peer.example";
    reject_base(invalid_base, "prediction DNS address");
    invalid_base = *base;
    invalid_base.port = 0;
    reject_base(invalid_base, "zero base port");
    invalid_base = *base;
    invalid_base.priority = 0;
    reject_base(invalid_base, "zero base priority");
    invalid_base = *base;
    invalid_base.foundation = "bad\nfoundation";
    reject_base(invalid_base, "foundation injection");
}

} // namespace

int run_punch_tests() {
    test_classification();
    test_predictions();
    test_epochs();
    test_candidates();
    return 0;
}
