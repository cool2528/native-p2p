#include "p2p/stun_probe.hpp"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#endif
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <juice/juice.h>
#include <juice/juice_ext.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

namespace p2p {
namespace {
using Clock = std::chrono::steady_clock;
#ifdef _WIN32
using NativeAddrLength = int;
#else
using NativeAddrLength = socklen_t;
#endif
struct Observation {
    std::string server, ip;
    std::uint16_t server_port = 0, port = 0;
};
struct ProbeInbox {
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<Observation> observations;
    std::atomic<bool> failed{false};
};
void observed(const char *server, std::uint16_t server_port, const char *ip, std::uint16_t port,
              void *user) noexcept {
    auto &inbox = *static_cast<ProbeInbox *>(user);
    try {
        std::lock_guard<std::mutex> lock(inbox.mutex);
        if (inbox.observations.size() < 8)
            inbox.observations.push_back({server, ip, server_port, port});
    } catch (...) {
        inbox.failed = true;
    }
    inbox.changed.notify_one();
}
struct Destroy {
    void operator()(juice_agent_t *agent) const {
        if (agent)
            juice_destroy(agent);
    }
};
void publish(const Args &args, const std::string &report) {
    event("stun_test_result", "\"result\":" + report);
    if (args.has("--result")) {
        std::ofstream file(args.get("--result"), std::ios::binary);
        if (!file || !(file << report << '\n'))
            throw std::runtime_error("STUN result file write failed");
    }
}
} // namespace
int run_stun_probe(const Args &args) {
    args.validate({"--stun-test", "--stun", "--timeout", "--bind", "--result", "--verbose"});
    if (args.get("--stun-test") != "1")
        throw std::invalid_argument("--stun-test is a flag without a value");
    auto destinations = args.all("--stun");
    if (destinations.size() > 1)
        throw std::invalid_argument("Standalone STUN test accepts one --stun server");
    const auto configured =
        destinations.empty() ? std::string("stun.cloudflare.com:3478") : destinations.front();
    const auto server = endpoint(configured);
    const int seconds = integer(args.get("--timeout", "10"), 1, 60);
    const auto bind = args.get("--bind");
    ProbeInbox inbox;
    juice_config_t config{};
    config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    config.bind_address = bind.empty() ? nullptr : bind.c_str();
    juice_set_log_level(args.has("--verbose") ? JUICE_LOG_LEVEL_DEBUG : JUICE_LOG_LEVEL_WARN);
    std::unique_ptr<juice_agent_t, Destroy> agent(juice_create(&config));
    if (!agent)
        throw std::runtime_error("STUN probe ICE socket creation failed");
    if (juice_gather_candidates(agent.get()) != 0)
        throw std::runtime_error("STUN probe ICE socket gathering failed");

    // The active ICE socket initializes the native socket runtime before DNS.
    // DNS follows the OS resolver timeout; --timeout bounds the UDP probe wait.
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    const auto service = std::to_string(server.port);
    addrinfo *addresses = nullptr;
    if (getaddrinfo(server.host.c_str(), service.c_str(), &hints, &addresses) != 0) {
        agent.reset();
        publish(args,
                "{\"format\":\"NativeP2PStunProbe/"
                "v1\",\"status\":\"FAIL\",\"scope\":\"stun_binding_only\",\"server\":" +
                    json_string(configured) +
                    ",\"stage\":\"dns\",\"response_source_and_transaction_validated\":false,"
                    "\"mappings\":[],\"error\":\"STUN DNS lookup failed for the requested host\"}");
        return 1;
    }
    std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> resolved(addresses, freeaddrinfo);
    const auto start = Clock::now();
    int registered = 0;
    for (auto *item = addresses; item && registered < 8; item = item->ai_next) {
        if (item->ai_family != AF_INET && item->ai_family != AF_INET6)
            continue;
        char ip[128]{};
        if (getnameinfo(item->ai_addr, static_cast<NativeAddrLength>(item->ai_addrlen), ip, sizeof(ip),
                        nullptr, 0, NI_NUMERICHOST) != 0)
            continue;
        const int result = p2p_juice_probe_stun(agent.get(), ip, server.port, observed, &inbox);
        if (result == JUICE_ERR_SUCCESS)
            ++registered;
        else if (result != JUICE_ERR_IGNORED)
            throw std::runtime_error("STUN probe destination registration failed");
    }
    if (!registered)
        throw std::runtime_error("No usable numeric STUN destination was resolved");
    event("stun_test_started", "\"server\":" + json_string(configured) +
                                   ",\"resolved_destinations\":" + std::to_string(registered) +
                                   ",\"timeout_seconds\":" + std::to_string(seconds));
    std::vector<Observation> observations;
    {
        std::unique_lock<std::mutex> lock(inbox.mutex);
        inbox.changed.wait_until(lock, start + std::chrono::seconds(seconds),
                                 [&] { return !inbox.observations.empty() || inbox.failed.load(); });
        observations = inbox.observations;
    }
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
    // Callback storage remains alive until synchronous socket teardown completes.
    agent.reset();
    if (inbox.failed)
        throw std::runtime_error("STUN probe callback storage failed");
    std::string mappings = "[";
    for (std::size_t i = 0; i < observations.size(); ++i) {
        const auto &item = observations[i];
        if (i)
            mappings += ",";
        mappings += "{\"server_ip\":" + json_string(item.server) +
                    ",\"server_port\":" + std::to_string(item.server_port) +
                    ",\"mapped_ip\":" + json_string(item.ip) +
                    ",\"mapped_port\":" + std::to_string(item.port) + "}";
    }
    mappings += "]";
    const bool success = !observations.empty();
    const std::string report =
        "{\"format\":\"NativeP2PStunProbe/v1\",\"status\":" + json_string(success ? "PASS" : "FAIL") +
        ",\"scope\":\"stun_binding_only\",\"server\":" + json_string(configured) +
        ",\"elapsed_ms\":" + std::to_string(elapsed) +
        ",\"response_source_and_transaction_validated\":" + (success ? "true" : "false") +
        ",\"mappings\":" + mappings +
        (success ? "" : ",\"error\":\"No valid STUN Binding response before the UDP deadline\"") + "}";
    publish(args, report);
    return success ? 0 : 2;
}
} // namespace p2p
