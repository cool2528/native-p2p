#include "p2p/util.hpp"
#include <atomic>
#include <csignal>
#include <juice/juice.h>
#include <thread>
namespace {
volatile std::sig_atomic_t stop_requested = 0;
void stop(int) { stop_requested = 1; }
} // namespace
int main(int argc, char **argv) {
    try {
        p2p::Args a(argc, argv);
        a.validate({"--help", "--bind", "--external", "--port", "--seconds", "--user-env", "--pass-env",
                    "--relay-begin", "--relay-end", "--verbose"});
        if (a.has("--help")) {
            std::cout << "p2p_ice_server --bind 127.0.0.1 --port 3478 --seconds 120\n"
                         "  --user-env P2P_TURN_USER --pass-env P2P_TURN_PASS (needed for TURN, never "
                         "logged)\n"
                         "  --external PUBLIC_IP --relay-begin 50000 --relay-end 50100\n";
            return 0;
        }
        std::string bind = a.get("--bind", "127.0.0.1"), external = a.get("--external"),
                    realm = "native-p2p";
        std::string user = p2p::env(a.get("--user-env", "P2P_TURN_USER"), false),
                    pass = p2p::env(a.get("--pass-env", "P2P_TURN_PASS"), false);
        if (user.empty() != pass.empty())
            throw std::invalid_argument("TURN user and password must both be configured");
        juice_server_credentials_t cred{};
        cred.username = user.c_str();
        cred.password = pass.c_str();
        cred.allocations_quota = 8;
        juice_server_config_t cfg{};
        cfg.bind_address = bind.c_str();
        cfg.external_address = external.empty() ? nullptr : external.c_str();
        cfg.port = static_cast<std::uint16_t>(p2p::integer(a.get("--port", "3478"), 0, 65535));
        cfg.realm = realm.c_str();
        cfg.max_allocations = 16;
        cfg.max_peers = 16;
        if (!user.empty()) {
            cfg.credentials = &cred;
            cfg.credentials_count = 1;
        }
        cfg.relay_port_range_begin =
            static_cast<std::uint16_t>(p2p::integer(a.get("--relay-begin", "0"), 0, 65535));
        cfg.relay_port_range_end =
            static_cast<std::uint16_t>(p2p::integer(a.get("--relay-end", "0"), 0, 65535));
        if ((cfg.relay_port_range_begin == 0) != (cfg.relay_port_range_end == 0) ||
            cfg.relay_port_range_begin > cfg.relay_port_range_end)
            throw std::invalid_argument("Invalid TURN relay port range");
        int seconds = p2p::integer(a.get("--seconds", "120"), 1, 86400);
        juice_set_log_level(a.has("--verbose") ? JUICE_LOG_LEVEL_DEBUG : JUICE_LOG_LEVEL_WARN);
        juice_server_t *server = juice_server_create(&cfg);
        if (!server)
            throw std::runtime_error("STUN/TURN server startup failed");
        std::signal(SIGINT, stop);
        std::signal(SIGTERM, stop);
        p2p::event("ice_server_ready", "\"bind\":" + p2p::json_string(bind) +
                                           ",\"port\":" + std::to_string(juice_server_get_port(server)) +
                                           ",\"turn_credentials\":" + (user.empty() ? "false" : "true"));
        auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        while (!stop_requested && std::chrono::steady_clock::now() < end)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        juice_server_destroy(server);
        p2p::event("ice_server_closed");
        return 0;
    } catch (const std::exception &e) {
        p2p::event("fatal", "\"error\":" + p2p::json_string(e.what()));
        return 1;
    }
}
