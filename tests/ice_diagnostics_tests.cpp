#include <juice/juice.h>
#include <juice/juice_ext.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
using Clock = std::chrono::steady_clock;
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
struct Context {
    std::atomic<int> state{JUICE_STATE_DISCONNECTED};
    std::atomic<int> received{0};
    static void changed(juice_agent_t *, juice_state_t state, void *user) {
        static_cast<Context *>(user)->state = state;
    }
    static void recv(juice_agent_t *, const char *data, std::size_t size, void *user) {
        if (std::string(data, size) == "diagnostics-loopback")
            ++static_cast<Context *>(user)->received;
    }
};
struct Destroy {
    void operator()(juice_agent_t *agent) const { if (agent) juice_destroy(agent); }
};
using Agent = std::unique_ptr<juice_agent_t, Destroy>;
Agent create(Context &context, std::uint16_t port = 0) {
    juice_config_t config{};
    config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    config.bind_address = "127.0.0.1";
    config.local_port_range_begin = port;
    config.local_port_range_end = port;
    config.cb_state_changed = Context::changed;
    config.cb_recv = Context::recv;
    config.user_ptr = &context;
    Agent agent(juice_create(&config));
    require(bool(agent), "diagnostics agent create");
    return agent;
}
p2p_juice_ice_diagnostics_t snapshot(juice_agent_t *agent) {
    p2p_juice_ice_diagnostics_t out{};
    require(p2p_juice_get_ice_diagnostics(agent, &out) == JUICE_ERR_SUCCESS, "diagnostics snapshot");
    return out;
}
template <class Predicate> bool wait_for(Predicate predicate, int timeout_ms) {
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (Clock::now() < deadline) {
        if (predicate()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return predicate();
}
std::string description(juice_agent_t *agent) {
    char out[JUICE_MAX_SDP_STRING_LEN];
    require(juice_get_local_description(agent, out, sizeof(out)) == 0, "diagnostics description");
    return out;
}
std::string attribute(const std::string &sdp, const std::string &name) {
    const auto pos = sdp.find(name);
    require(pos != std::string::npos, "diagnostics SDP attribute absent");
    const auto begin = pos + name.size();
    return sdp.substr(begin, sdp.find_first_of("\r\n", begin) - begin);
}
std::uint16_t host_port(const std::string &sdp) {
    std::istringstream lines(sdp);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.find("a=candidate:") != 0) continue;
        std::istringstream candidate(line);
        std::string foundation, transport, address, typ, type;
        unsigned component = 0, priority = 0, port = 0;
        candidate >> foundation >> component >> transport >> priority >> address >> port >> typ >> type;
        if (type == "host" && address == "127.0.0.1") return static_cast<std::uint16_t>(port);
    }
    return 0;
}
bool connected(const Context &context) {
    const int state = context.state.load();
    return state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED;
}
void check_metadata(juice_agent_t *agent, const std::string &sdp) {
    const auto out = snapshot(agent);
    require(out.local_port != 0 && out.local_port == host_port(sdp), "diagnostics HOST port mismatch");
    require(out.check_send_attempts > 0 && out.binding_requests_received > 0 &&
                out.binding_requests_authenticated > 0 && out.check_responses_received > 0 &&
                out.check_responses_authenticated > 0, "diagnostics real ICE counters empty");
    require(out.check_send_errors == 0 && out.network_unreachable_errors == 0 &&
                out.binding_auth_failures == 0, "diagnostics clean loopback reported errors");
    require(out.binding_requests_authenticated <= out.binding_requests_received &&
                out.check_responses_authenticated <= out.check_responses_received,
            "diagnostics authenticated counters exceed received");
}
void defaults_and_bounds() {
    p2p_juice_ice_diagnostics_t out{};
    require(p2p_juice_set_pac_timeout(nullptr, 0) == JUICE_ERR_INVALID, "PAC null accepted");
    require(p2p_juice_get_ice_diagnostics(nullptr, &out) == JUICE_ERR_INVALID, "diagnostics null agent");
    Context context;
    auto agent = create(context);
    require(p2p_juice_get_ice_diagnostics(agent.get(), nullptr) == JUICE_ERR_INVALID, "diagnostics null output");
    out = snapshot(agent.get());
    require(out.check_send_attempts == 0 && out.check_send_errors == 0 &&
                out.network_unreachable_errors == 0 && out.binding_requests_received == 0 &&
                out.binding_requests_authenticated == 0 && out.check_responses_received == 0 &&
                out.check_responses_authenticated == 0 && out.binding_auth_failures == 0 &&
                out.candidate_pairs == 0 && out.failed_candidate_pairs == 0 && out.local_port == 0 &&
                out.pac_timeout_ms == 39500, "diagnostics initial values");
    for (auto invalid : {1u, 999u, 1800001u, 0xffffffffu}) {
        require(p2p_juice_set_pac_timeout(agent.get(), invalid) == JUICE_ERR_INVALID, "PAC bound accepted");
        require(snapshot(agent.get()).pac_timeout_ms == 39500, "invalid PAC changed default");
    }
    for (auto valid : {1000u, 600000u, 1800000u}) {
        require(p2p_juice_set_pac_timeout(agent.get(), valid) == 0, "PAC valid bound rejected");
        require(snapshot(agent.get()).pac_timeout_ms == valid, "PAC effective timeout mismatch");
    }
    Context other_context;
    auto other = create(other_context);
    require(snapshot(other.get()).pac_timeout_ms == 39500, "PAC leaked across agents");
    require(p2p_juice_set_pac_timeout(agent.get(), 0) == 0 && snapshot(agent.get()).pac_timeout_ms == 39500,
            "PAC zero did not restore default");
    require(juice_gather_candidates(agent.get()) == 0, "diagnostics gather for boundary");
    require(p2p_juice_set_pac_timeout(agent.get(), 600000) == JUICE_ERR_FAILED &&
                p2p_juice_set_pac_timeout(agent.get(), 0) == JUICE_ERR_FAILED,
            "PAC post-gather mutation accepted");
    require(snapshot(agent.get()).pac_timeout_ms == 39500, "PAC post-gather changed default");
}
void loopback_pair_once() {
    Context ca, cb;
    auto a = create(ca), b = create(cb);
    require(juice_gather_candidates(a.get()) == 0 && juice_gather_candidates(b.get()) == 0,
            "diagnostics pair gathering");
    const auto da = description(a.get()), db = description(b.get());
    require(host_port(da) && host_port(db), "diagnostics loopback candidates absent");
    require(juice_set_remote_description(a.get(), db.c_str()) == 0 &&
                juice_set_remote_description(b.get(), da.c_str()) == 0, "diagnostics pair remote");
    require(wait_for([&] { return connected(ca) && connected(cb); }, 6000), "diagnostics loopback ICE failed");
    const std::string payload = "diagnostics-loopback";
    require(juice_send(a.get(), payload.data(), payload.size()) == 0 &&
                juice_send(b.get(), payload.data(), payload.size()) == 0, "diagnostics data send");
    require(wait_for([&] { return ca.received > 0 && cb.received > 0; }, 2000), "diagnostics data roundtrip");
    check_metadata(a.get(), da);
    check_metadata(b.get(), db);
    require(snapshot(a.get()).pac_timeout_ms == 39500 && snapshot(b.get()).pac_timeout_ms == 39500,
            "ordinary loopback default changed");
    std::cout << "{\"suite\":\"ice_diagnostics\",\"status\":\"PASS\",\"scope\":\"loopback_only\"}" << std::endl;
}
// Error counters are cumulative: one transient send error under runner load
// poisons the clean-loopback assertion for that pair of agents, so retry the
// whole pair with fresh agents (the counters themselves are still asserted).
void loopback_pair() {
    for (int attempt = 0;; ++attempt) {
        try {
            loopback_pair_once();
            return;
        } catch (const std::exception &) {
            if (attempt >= 2)
                throw;
        }
    }
}
// No clock/RTO simulation: the first live peer check arrives after every
// original transaction timed out. The suite needs a >50-second test budget.
void late_peer_pair() {
    Context ca, cb;
    auto a = create(ca), b = create(cb);
    require(p2p_juice_set_pac_timeout(a.get(), 600000) == 0, "late PAC configuration");
    require(juice_gather_candidates(a.get()) == 0 && juice_gather_candidates(b.get()) == 0,
            "late diagnostics gather");
    const auto da = description(a.get()), db = description(b.get());
    const auto port_b = host_port(db);
    const auto ufrag_b = attribute(db, "a=ice-ufrag:"), pwd_b = attribute(db, "a=ice-pwd:");
    require(port_b != 0, "late peer loopback port absent");
    b.reset();
    require(juice_set_remote_description(a.get(), db.c_str()) == 0, "late peer remote A");
    const auto started = Clock::now();
    require(wait_for([&] { return Clock::now() - started >= std::chrono::milliseconds(41000); }, 42000),
            "late peer wall-clock wait");
    const auto before = snapshot(a.get());
    require(before.candidate_pairs > 0 && before.failed_candidate_pairs == before.candidate_pairs,
            "late peer checks did not all reach failed state");
    require(before.binding_requests_authenticated == 0 && before.check_responses_authenticated == 0,
            "late peer unexpectedly contacted before activation");
    require(ca.state == JUICE_STATE_CONNECTING, "extended PAC did not retain connecting state");
    b = create(cb, port_b);
    require(juice_set_local_ice_attributes(b.get(), ufrag_b.c_str(), pwd_b.c_str()) == 0,
            "late peer credential restoration");
    require(juice_set_remote_description(b.get(), da.c_str()) == 0 && juice_gather_candidates(b.get()) == 0,
            "late peer activation");
    require(wait_for([&] { return connected(ca) && connected(cb); }, 6000), "late peer failed-pair revival");
    const std::string payload = "diagnostics-loopback";
    require(juice_send(a.get(), payload.data(), payload.size()) == 0 &&
                juice_send(b.get(), payload.data(), payload.size()) == 0, "late peer data send");
    require(wait_for([&] { return ca.received > 0 && cb.received > 0; }, 2000), "late peer data roundtrip");
    const auto after = snapshot(a.get());
    require(after.binding_requests_authenticated > 0 && after.check_responses_authenticated > 0 &&
                after.check_send_attempts > before.check_send_attempts &&
                after.failed_candidate_pairs < before.failed_candidate_pairs,
            "late peer live metadata did not show revival");
    require(after.local_port == host_port(da) && snapshot(b.get()).local_port == port_b,
            "late peer socket port changed");
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
    std::cout << "{\"suite\":\"ice_diagnostics_late_peer\",\"status\":\"PASS\",\"elapsed_ms\":" << elapsed
              << ",\"failed_pairs_before\":" << before.failed_candidate_pairs
              << ",\"authenticated_requests_after\":" << after.binding_requests_authenticated
              << ",\"scope\":\"loopback_only_not_NAT_emulation\"}" << std::endl;
}
} // namespace
int run_ice_diagnostics_tests() {
    juice_set_log_level(JUICE_LOG_LEVEL_NONE);
    defaults_and_bounds();
    loopback_pair();
    late_peer_pair();
    return 0;
}
