#include "p2p/punch.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <iostream>
#include <juice/juice.h>
#include <juice/juice_ext.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
namespace {
using Clock = std::chrono::steady_clock;
void ensure(bool b, const char *msg) {
    if (!b)
        throw std::runtime_error(msg);
}
struct Context {
    std::mutex mutex;
    std::vector<std::string> candidates;
    std::vector<p2p::MappingSample> mappings;
    std::atomic<int> state{0}, received{0};
    static void candidate(juice_agent_t *, const char *s, void *u) {
        auto &c = *static_cast<Context *>(u);
        std::lock_guard<std::mutex> l(c.mutex);
        c.candidates.emplace_back(s);
    }
    static void changed(juice_agent_t *, juice_state_t s, void *u) {
        static_cast<Context *>(u)->state = s;
    }
    static void recv(juice_agent_t *, const char *p, std::size_t n, void *u) {
        if (std::string(p, n) == "integration-payload")
            ++static_cast<Context *>(u)->received;
    }
    static void mapping(const char *server, std::uint16_t port, const char *ip, std::uint16_t p,
                        void *u) {
        auto &c = *static_cast<Context *>(u);
        std::lock_guard<std::mutex> l(c.mutex);
        c.mappings.push_back({std::string(server) + ":" + std::to_string(port), ip, p});
    }
};
struct DestroyAgent {
    void operator()(juice_agent_t *p) const {
        if (p)
            juice_destroy(p);
    }
};
struct DestroyServer {
    void operator()(juice_server_t *p) const {
        if (p)
            juice_server_destroy(p);
    }
};
using Agent = std::unique_ptr<juice_agent_t, DestroyAgent>;
using Server = std::unique_ptr<juice_server_t, DestroyServer>;
Agent agent(Context &c, const char *bind_address = "127.0.0.1") {
    juice_config_t cfg{};
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    cfg.bind_address = bind_address;
    cfg.cb_candidate = Context::candidate;
    cfg.cb_state_changed = Context::changed;
    cfg.cb_recv = Context::recv;
    cfg.user_ptr = &c;
    Agent a(juice_create(&cfg));
    ensure(bool(a), "ICE test agent create");
    return a;
}
template <class F> bool wait(F f, int ms) {
    auto end = Clock::now() + std::chrono::milliseconds(ms);
    while (Clock::now() < end) {
        if (f())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return f();
}
#ifdef _WIN32
bool has_ipv4_host(const char *bind_address) {
    Context ctx;
    auto a = agent(ctx, bind_address);
    ensure(juice_gather_candidates(a.get()) == 0, "gather Windows host candidates");
    std::lock_guard<std::mutex> lock(ctx.mutex);
    return std::any_of(ctx.candidates.begin(), ctx.candidates.end(), [](const std::string &line) {
        const auto c = p2p::parse_candidate(line);
        return c && c->type == "host" && c->address.find(':') == std::string::npos &&
               c->address.compare(0, 4, "127.") != 0;
    });
}
void windows_dual_stack_test() {
    // An offline runner may have loopback only. Use the IPv4 socket as a reference.
    if (has_ipv4_host("0.0.0.0"))
        ensure(has_ipv4_host(nullptr), "dual-stack ICE lost all non-loopback IPv4 hosts");
}
#endif
void mapping_test() {
    std::vector<Server> servers;
    std::vector<std::uint16_t> ports;
    for (int i = 0; i < 3; ++i) {
        juice_server_config_t cfg{};
        cfg.bind_address = "127.0.0.1";
        cfg.port = 0;
        cfg.max_allocations = 4;
        Server s(juice_server_create(&cfg));
        ensure(bool(s), "STUN test server create");
        ports.push_back(juice_server_get_port(s.get()));
        servers.push_back(std::move(s));
    }
    Context ctx;
    auto a = agent(ctx);
    ensure(p2p_juice_probe_stun(a.get(), "127.0.0.1", ports[0], Context::mapping, &ctx) < 0,
           "probe before gather accepted");
    ensure(juice_gather_candidates(a.get()) == 0, "gather for probes");
    ensure(p2p_juice_probe_stun(a.get(), "not-a-numeric-host", ports[0], Context::mapping, &ctx) < 0,
           "DNS probe accepted");
    ensure(p2p_juice_probe_stun(a.get(), "127.0.0.1", 0, Context::mapping, &ctx) < 0,
           "zero probe port accepted");
    for (auto port : ports)
        ensure(p2p_juice_probe_stun(a.get(), "127.0.0.1", port, Context::mapping, &ctx) == 0,
               "same-socket probe registration");
    ensure(p2p_juice_probe_stun(a.get(), "127.0.0.1", ports[0], Context::mapping, &ctx) ==
               JUICE_ERR_IGNORED,
           "duplicate STUN server accepted twice");
    ensure(wait(
               [&] {
                   std::lock_guard<std::mutex> l(ctx.mutex);
                   return ctx.mappings.size() == 3;
               },
               4000),
           "three real STUN responses missing");
    {
        std::lock_guard<std::mutex> l(ctx.mutex);
        auto port = ctx.mappings[0].port;
        ensure(port != 0, "missing source port");
        for (auto &m : ctx.mappings)
            ensure(m.port == port && m.ip == "127.0.0.1", "STUN probes did not share an ICE socket");
        bool matches = false;
        for (auto &s : ctx.candidates) {
            auto c = p2p::parse_candidate(s);
            if (c && c->type == "host" && c->port == port)
                matches = true;
        }
        ensure(matches, "probe mapping differs from actual ICE host port");
        ensure(p2p::classify_mappings(ctx.mappings).kind == p2p::NatKind::Stable,
               "real loopback mapping profile");
    }
    a.reset();
    std::cout << "{\"suite\":\"same_socket_stun\",\"status\":\"PASS\",\"real_servers\":3}" << std::endl;
}
void predicted_ice_pair() {
    Context ca, cb;
    auto a = agent(ca), b = agent(cb);
    char da[JUICE_MAX_SDP_STRING_LEN], db[JUICE_MAX_SDP_STRING_LEN];
    ensure(juice_get_local_description(a.get(), da, sizeof(da)) == 0 &&
               juice_get_local_description(b.get(), db, sizeof(db)) == 0,
           "initial descriptions");
    ensure(juice_gather_candidates(a.get()) == 0, "gather A");
    ensure(juice_set_remote_description(b.get(), da) == 0, "remote description B");
    ensure(juice_gather_candidates(b.get()) == 0, "gather B");
    ensure(juice_set_remote_description(a.get(), db) == 0, "remote description A");
    ensure(wait(
               [&] {
                   std::scoped_lock l(ca.mutex, cb.mutex);
                   return !ca.candidates.empty() && !cb.candidates.empty();
               },
               2000),
           "host candidate gathering");
    auto synthetic = [&](Context &ctx) {
        std::lock_guard<std::mutex> l(ctx.mutex);
        for (auto &s : ctx.candidates) {
            auto c = p2p::parse_candidate(s);
            if (c && c->type == "host" && c->address == "127.0.0.1" && c->port > 1) {
                auto real = c->port;
                c->type = "srflx";
                p2p::NatProfile profile;
                profile.kind = p2p::NatKind::Linear;
                profile.ip = c->address;
                profile.stride = 1;
                profile.last_port = static_cast<std::uint16_t>(real - 1);
                p2p::PredictionConfig cfg;
                cfg.linear_budget = 1;
                std::mt19937_64 rng(7);
                auto ports = p2p::predict_ports(profile, cfg, rng);
                ensure(ports.size() == 1 && ports[0] == real, "predicted test endpoint");
                return p2p::predicted_candidate(*c, ports[0], 0);
            }
        }
        throw std::runtime_error("Loopback host candidate missing");
    };
    auto predicted_a = synthetic(ca), predicted_b = synthetic(cb);
    ensure(juice_add_remote_candidate(a.get(), predicted_b.c_str()) == 0, "predicted B rejected by ICE");
    ensure(juice_add_remote_candidate(b.get(), predicted_a.c_str()) == 0, "predicted A rejected by ICE");
    juice_set_remote_gathering_done(a.get());
    juice_set_remote_gathering_done(b.get());
    ensure(wait(
               [&] {
                   return ca.state >= JUICE_STATE_CONNECTED && ca.state <= JUICE_STATE_COMPLETED &&
                          cb.state >= JUICE_STATE_CONNECTED && cb.state <= JUICE_STATE_COMPLETED;
               },
               6000),
           "ICE pair from injected predicted candidates failed");
    const std::string msg = "integration-payload";
    for (int i = 0; i < 30 && (!ca.received || !cb.received); ++i) {
        juice_send(a.get(), msg.data(), msg.size());
        juice_send(b.get(), msg.data(), msg.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }
    ensure(ca.received > 0 && cb.received > 0, "ICE injected-candidate data roundtrip");
    char local[256], remote[256];
    ensure(juice_get_selected_candidates(a.get(), local, sizeof(local), remote, sizeof(remote)) == 0,
           "selected candidates unavailable");
    auto c = p2p::parse_candidate(remote);
    ensure(c.has_value(), "selected candidate parse");
    a.reset();
    b.reset();
    std::cout << "{\"suite\":\"predicted_candidate_to_real_ice\",\"status\":\"PASS\",\"scope\":"
                 "\"synthetic endpoint prediction over real loopback ICE, not NAT emulation\"}"
              << std::endl;
}
} // namespace
int run_ice_tests() {
    juice_set_log_level(JUICE_LOG_LEVEL_ERROR);
#ifdef _WIN32
    windows_dual_stack_test();
#endif
    mapping_test();
    predicted_ice_pair();
    return 0;
}
