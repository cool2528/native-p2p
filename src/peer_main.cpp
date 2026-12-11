#include "p2p/crypto.hpp"
#include "p2p/manual_pair.hpp"
#include "p2p/punch.hpp"
#include "p2p/sdk_config.hpp"
#include "p2p/signaling.hpp"
#include "p2p/stun_probe.hpp"
#include "p2p/util.hpp"
#include "p2p/wire.hpp"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <juice/juice.h>
#include <juice/juice_ext.h>
#include <memory>
#include <mutex>
#include <openssl/crypto.h>
#include <random>
#include <thread>

namespace {
using namespace p2p;
using Clock = std::chrono::steady_clock;
struct Event {
    char kind = 0;
    int state = 0;
    std::size_t probe_index = 0;
    std::string text, server;
    std::uint16_t server_port = 0, mapped_port = 0;
    Bytes data;
};
struct Inbox {
    std::mutex mutex;
    std::deque<Event> events;
    std::size_t bytes = 0;
    std::atomic<bool> overflow{false};
    void push(Event e) noexcept {
        try {
            std::lock_guard<std::mutex> l(mutex);
            auto n = e.text.size() + e.server.size() + e.data.size();
            if (events.size() >= 1024 || bytes + n > 2 * 1024 * 1024) {
                overflow = true;
                return;
            }
            bytes += n;
            events.push_back(std::move(e));
        } catch (...) {
            overflow = true;
        }
    }
    std::deque<Event> take() {
        std::lock_guard<std::mutex> l(mutex);
        std::deque<Event> r;
        r.swap(events);
        bytes = 0;
        return r;
    }
};
void state_cb(juice_agent_t *, juice_state_t s, void *u) {
    Event e;
    e.kind = 'S';
    e.state = s;
    static_cast<Inbox *>(u)->push(std::move(e));
}
void candidate_cb(juice_agent_t *, const char *s, void *u) {
    Event e;
    e.kind = 'C';
    e.text = s;
    static_cast<Inbox *>(u)->push(std::move(e));
}
void done_cb(juice_agent_t *, void *u) {
    Event e;
    e.kind = 'G';
    static_cast<Inbox *>(u)->push(std::move(e));
}
void recv_cb(juice_agent_t *, const char *p, std::size_t n, void *u) {
    if (n > 2048)
        return;
    Event e;
    e.kind = 'R';
    e.data.assign(reinterpret_cast<const std::uint8_t *>(p),
                  reinterpret_cast<const std::uint8_t *>(p) + n);
    static_cast<Inbox *>(u)->push(std::move(e));
}
struct ProbeContext {
    Inbox *inbox = nullptr;
    std::size_t index = 0;
};
void mapping_cb(const char *server, std::uint16_t port, const char *ip, std::uint16_t mapped, void *u) {
    auto *c = static_cast<ProbeContext *>(u);
    Event e;
    e.kind = 'M';
    e.probe_index = c->index;
    e.server = server;
    e.server_port = port;
    e.text = ip;
    e.mapped_port = mapped;
    c->inbox->push(std::move(e));
}
struct AgentDelete {
    void operator()(juice_agent_t *p) const {
        if (p)
            juice_destroy(p);
    }
};
void ok(int n, const char *what) {
    if (n < 0)
        throw std::runtime_error(what);
}
Bytes text_message(char type, const std::string &text, std::size_t limit) {
    Bytes b{static_cast<std::uint8_t>(type)};
    put_text(b, text, limit);
    return b;
}
std::string format_endpoint(const std::string &host, std::uint16_t port) {
    return (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
}
void help() {
    std::cout
        << "p2p_peer --role offer|answer --room ROOM [options]\n"
           "  --signal HOST:PORT       default 127.0.0.1:39001\n"
           "  --plain                 plaintext signaling ONLY to loopback (data stays AES-GCM)\n"
           "  --ca FILE --server-name NAME  TLS trust/name for remote signaling\n"
           "  --key-env NAME          64-hex room key env (default P2P_ROOM_KEY)\n"
           "  --token-env NAME        broker bearer env (default P2P_SIGNAL_TOKEN)\n"
           "  --stun IP:PORT          numeric STUN endpoint, repeat up to 8; use >=3 for mapping "
           "profile\n"
           "  --turn HOST:PORT        optional UDP TURN server\n"
           "  --turn-user-env NAME --turn-pass-env NAME\n"
           "  --bind IP               optional ICE socket bind (127.0.0.1 for local tests)\n"
           "  --mode full|lite        full adds bounded predicted candidates from same-socket samples\n"
           "  --linear-budget 1..50 --random-budget 1..100\n"
           "  --relay-only            enforce relayed local ICE pairs; disables predictions\n"
           "  --preset NAME           sdk preset: free-direct|free-direct-norelay|manual-noserver|"
           "lan-only|privacy-own|relay-required|aggressive-punch|public-beta\n"
           "  --timeout SECONDS --rounds N --result FILE\n"
           "  --gen-key               print a new random 256-bit room key\n"
           "  --stun-test             standalone STUN test; no role, room, key or signaling required\n"
           "                          default server: stun.cloudflare.com:3478; timeout bounds UDP "
           "wait\n"
           "  --version                     print runtime version and capabilities\n"
           "  --manual --role offer|answer   copy codes; answer automatically waits, no go required\n"
           "  --wait-go                     opt in to the old manual go confirmation\n"
           "  --pairing-timeout 15..1800     manual input deadline, default 600 seconds\n"
           "  --gather-timeout 1..60        manual candidate gathering deadline, default 30\n"
           "  --no-stun                     manual LAN-only test; default uses Cloudflare STUN\n";
}
int run(const Args &args) {
    args.validate({"--help",
                   "--version",
                   "--wait-go",
                   "--gen-key",
                   "--role",
                   "--room",
                   "--signal",
                   "--plain",
                   "--ca",
                   "--server-name",
                   "--key-env",
                   "--token-env",
                   "--stun",
                   "--turn",
                   "--turn-user-env",
                   "--turn-pass-env",
                   "--bind",
                   "--mode",
                   "--linear-budget",
                   "--random-budget",
                   "--relay-only",
                   "--preset",
                   "--timeout",
                   "--rounds",
                   "--result",
                   "--verbose",
                   "--stun-test",
                   "--manual",
                   "--pairing-timeout",
                   "--gather-timeout",
                   "--no-stun"});
    if (args.has("--help")) {
        help();
        return 0;
    }
    if (args.has("--version")) {
        std::cout << "NativeP2P " << NATIVEP2P_APP_VERSION
                  << " (manual-auto, ice-diagnostics, stun-test)" << std::endl;
        return 0;
    }
    if (args.has("--stun-test"))
        return run_stun_probe(args);
    if (args.has("--manual")) {
        if (args.has("--preset") && args.get("--preset") != "manual-noserver")
            throw std::invalid_argument("Only --preset manual-noserver is compatible with --manual");
        event("runtime_version",
              "\"application\":\"NativeP2P\",\"version\":" + json_string(NATIVEP2P_APP_VERSION) +
                  ",\"manual_auto\":true,\"ice_diagnostics\":true");
        return run_manual_pair(args);
    }
    if (args.has("--gen-key")) {
        auto k = random_key();
        std::cout << hex(k.data(), k.size()) << std::endl;
        OPENSSL_cleanse(k.data(), k.size());
        return 0;
    }
    std::string role = args.get("--role");
    if (role != "offer" && role != "answer")
        throw std::invalid_argument("--role must be offer or answer");
    bool offer = role == "offer";
    std::string room = args.get("--room");
    if (room.empty())
        throw std::invalid_argument("--room is required");
    const bool preset_given = args.has("--preset");
    SdkConfig sdk;
    if (preset_given)
        sdk = sdk_preset(sdk_preset_from_string(args.get("--preset")));
    std::string mode = args.has("--mode")
                           ? args.get("--mode")
                           : (preset_given && sdk.prediction_mode == PredictionMode::Off) ? "lite"
                                                                                            : "full";
    if (mode != "full" && mode != "lite")
        throw std::invalid_argument("--mode must be full or lite");
    bool full = mode == "full", relay_only = args.has("--relay-only");
    PredictionConfig prediction_config;
    prediction_config.linear_budget = static_cast<std::size_t>(
        integer(args.get("--linear-budget", std::to_string(sdk.linear_budget)), 1, 50));
    prediction_config.random_budget = static_cast<std::size_t>(
        integer(args.get("--random-budget", std::to_string(sdk.random_budget)), 1, 100));
    auto signal = endpoint(args.get("--signal", "127.0.0.1:39001"));
    int seconds = integer(args.get("--timeout", "40"), 3, 300),
        rounds = integer(args.get("--rounds", "5"), 1, 1000);
    auto stun_args = args.all("--stun");
    if (stun_args.size() > 8)
        throw std::invalid_argument("At most eight STUN destinations");
    std::vector<Endpoint> stuns;
    std::set<std::string> unique;
    for (auto &s : stun_args) {
        auto ep = endpoint(s);
        if (!unique.insert(format_endpoint(ep.host, ep.port)).second)
            throw std::invalid_argument("Duplicate STUN destination");
        stuns.push_back(std::move(ep));
    }
    if (preset_given && !stun_args.empty())
        sdk.stun_pool = stuns; // explicit --stun replaces the preset pool
    else if (preset_given && !sdk.stun_pool.empty()) {
        // Sampling probes need numeric destinations; lite ICE accepts a hostname.
        stuns = full ? resolve_stun_pool(sdk.stun_pool, 8)
                     : std::vector<Endpoint>{sdk.stun_pool.front()};
    }
    std::string bind = args.get("--bind");
    std::string turn_host, turn_user, turn_password;
    juice_turn_server_t turn{};
    if (args.has("--turn")) {
        auto ep = endpoint(args.get("--turn"));
        turn_host = ep.host;
        turn_user = env(args.get("--turn-user-env", "P2P_TURN_USER"));
        turn_password = env(args.get("--turn-pass-env", "P2P_TURN_PASS"));
        turn.host = turn_host.c_str();
        turn.port = ep.port;
        turn.username = turn_user.c_str();
        turn.password = turn_password.c_str();
    }
    if (relay_only && turn_host.empty())
        throw std::invalid_argument("--relay-only requires --turn");
    if (preset_given) {
        if (sdk.signaling_mode == SignalingMode::ManualCode)
            throw std::invalid_argument("--preset manual-noserver requires --manual");
        if (sdk.signaling_mode == SignalingMode::LanDiscovery)
            throw std::invalid_argument("--preset lan-only requires the SDK Session API (p2p_sdk_demo)");
        if (sdk.identity_mode == IdentityMode::X25519Identity)
            throw std::invalid_argument("--preset public-beta requires the SDK Session API (p2p_peer speaks PSK v1)");
        if (sdk.upnp_pcp)
            throw std::invalid_argument("UPnP/PCP mapping requires the SDK Session API (p2p_sdk_demo)");
        if (!turn_host.empty()) {
            // CLI shim: env-backed TURN credentials stand in for the SDK
            // credential provider a host app would inject.
            sdk.turn_credential_provider = [host = turn_host, port = turn.port, user = turn_user,
                                            pass = turn_password] {
                return TurnCredentials{host, port, user, pass};
            };
            if (sdk.relay_mode == RelayMode::SelfHostedTurn) {
                sdk.self_hosted_turn_host = turn_host;
                sdk.self_hosted_turn_port = turn.port;
            }
        }
        if (relay_only)
            sdk.relay_mode = RelayMode::RelayRequired;
        if (!full)
            sdk.prediction_mode = PredictionMode::Off;
        validate_sdk_config(sdk);
        ensure_sdk_engine_supported(sdk);
        event("sdk_preset", "\"preset\":" + json_string(to_string(sdk_preset_from_string(args.get("--preset")))) +
                                ",\"relay_mode\":" + json_string(to_string(sdk.relay_mode)) +
                                ",\"prediction\":" + json_string(to_string(sdk.prediction_mode)));
    }
    auto psk = key_from_hex(env(args.get("--key-env", "P2P_ROOM_KEY")));
    auto local_nonce = random_key();
    SignalChannel::Config sc;
    sc.host = signal.host;
    sc.port = signal.port;
    sc.plain = args.has("--plain");
    sc.ca_file = args.get("--ca");
    sc.server_name = args.get("--server-name");
    sc.timeout_ms = 10000;
    SignalChannel channel(sc);
    channel.send(make_hello(room, role, env(args.get("--token-env", "P2P_SIGNAL_TOKEN"), false)));
    auto deadline = Clock::now() + std::chrono::seconds(seconds);
    auto next_packet = [&]() {
        while (Clock::now() < deadline) {
            auto p = channel.receive(50);
            if (!p)
                continue;
            if (is_error(*p))
                throw std::runtime_error("Signaling broker rejected session: " + error_message(*p));
            return *p;
        }
        throw std::runtime_error("Peer/signaling deadline elapsed");
    };
    if (!is_ready(next_packet()))
        throw std::runtime_error("Expected signaling READY");
    channel.send(make_auth_hello(psk, room, offer, local_nonce));
    auto peer_nonce = verify_auth_hello(psk, room, !offer, next_packet());
    if (!peer_nonce)
        throw std::runtime_error("Peer room-key authentication failed");
    SessionCipher cipher(psk, offer ? local_nonce : *peer_nonce, offer ? *peer_nonce : local_nonce, room,
                         offer);
    OPENSSL_cleanse(psk.data(), psk.size());
    event("peer_authenticated", "\"role\":" + json_string(role) + ",\"mode\":" + json_string(mode) +
                                    ",\"relay_only\":" + (relay_only ? "true" : "false"));
    Inbox inbox;
    std::vector<ProbeContext> probe_contexts(stuns.size());
    for (std::size_t i = 0; i < probe_contexts.size(); ++i)
        probe_contexts[i] = {&inbox, i};
    juice_config_t cfg{};
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    cfg.bind_address = bind.empty() ? nullptr : bind.c_str();
    if (!stuns.empty() && !full) {
        cfg.stun_server_host = stuns.front().host.c_str();
        cfg.stun_server_port = stuns.front().port;
    }
    if (!turn_host.empty()) {
        cfg.turn_servers = &turn;
        cfg.turn_servers_count = 1;
    }
    cfg.cb_state_changed = state_cb;
    cfg.cb_candidate = candidate_cb;
    cfg.cb_gathering_done = done_cb;
    cfg.cb_recv = recv_cb;
    cfg.user_ptr = &inbox;
    juice_set_log_level(args.has("--verbose") ? JUICE_LOG_LEVEL_DEBUG : JUICE_LOG_LEVEL_WARN);
    std::unique_ptr<juice_agent_t, AgentDelete> agent(juice_create(&cfg));
    if (!agent)
        throw std::runtime_error("ICE agent creation failed");
    if (relay_only)
        ok(p2p_juice_set_relay_only(agent.get(), true), "Relay-only ICE policy initialization failed");
    char description[JUICE_MAX_SDP_STRING_LEN];
    ok(juice_get_local_description(agent.get(), description, sizeof(description)),
       "Local ICE description failed");
    channel.send(cipher.seal(0, text_message('D', description, 4096)));
    ok(juice_gather_candidates(agent.get()), "ICE gathering failed");
    std::size_t next_probe = 0;
    std::optional<std::size_t> active_probe;
    auto probe_started = Clock::now();
    std::set<std::size_t> mapping_indices;
    std::vector<MappingSample> local_samples, remote_samples;
    std::map<std::uint32_t, MappingSample> remote_ordered;
    std::size_t remote_expected_samples = 0;
    std::optional<IceCandidate> remote_srflx;
    std::vector<std::string> pending_candidates;
    bool remote_description = false, remote_end = false, remote_ice_end = false,
         remote_samples_complete = false, gather_done = false, end_sent = false,
         prediction_planned = (!full || relay_only), connected = false;
    std::string selected_local, selected_remote, selected_path = "none";
    PunchEpoch epoch;
    auto token = epoch.current();
    std::vector<std::string> predictions;
    std::size_t prediction_pos = 0, predictions_added = 0;
    auto start = Clock::now(), next_prediction = start, next_ping = start;
    int next_id = 0;
    std::set<int> replies;
    std::set<std::uint32_t> peer_ping_ids;
    std::map<std::uint32_t, Bytes> echo_queue;
    bool local_finished = false, remote_finished = false, finish_ack = false;
    std::size_t peer_pings = 0, rejected_packets = 0;
    std::mt19937_64 rng;
    auto seed = random_key();
    std::seed_seq seedseq(seed.begin(), seed.end());
    rng.seed(seedseq);
    auto next_echo = start, complete_since = Clock::time_point{};
    std::string probe_payload = "hello-" + role + "-" + hex(local_nonce.data(), 8);
    auto signal_send = [&](const Bytes &b) { channel.send(cipher.seal(0, b)); };
    auto accept_candidate = [&](const std::string &s) {
        auto c = parse_candidate(s);
        if (!c)
            throw std::runtime_error("Unsupported/malformed remote ICE candidate");
        if (relay_only && c->type != "relay")
            throw std::runtime_error("Non-relay candidate in relay-only session");
        int n = juice_add_remote_candidate(agent.get(), s.c_str());
        if (n != 0 && n != JUICE_ERR_IGNORED)
            throw std::runtime_error("Remote ICE candidate rejected");
        if (c->type == "srflx")
            remote_srflx = *c;
    };
    while (Clock::now() < deadline) {
        if (inbox.overflow)
            throw std::runtime_error("ICE callback queue limit exceeded");
        for (auto &e : inbox.take()) {
            if (e.kind == 'S') {
                event("ice_state", "\"state\":" + json_string(juice_state_to_string(
                                                      static_cast<juice_state_t>(e.state))));
                if (e.state == JUICE_STATE_FAILED)
                    throw std::runtime_error("ICE failed to find a usable path");
                connected = (e.state == JUICE_STATE_CONNECTED || e.state == JUICE_STATE_COMPLETED);
            } else if (e.kind == 'C') {
                auto c = parse_candidate(e.text);
                if (!c)
                    throw std::runtime_error("Local ICE candidate parse failed");
                if (end_sent)
                    continue;
                if (!relay_only || c->type == "relay") {
                    signal_send(text_message('C', e.text, 1024));
                    event("candidate", "\"direction\":\"local\",\"type\":" + json_string(c->type) +
                                           ",\"address\":" + json_string(c->address) +
                                           ",\"port\":" + std::to_string(c->port));
                }
            } else if (e.kind == 'G') {
                gather_done = true;
            } else if (e.kind == 'M') {
                if (end_sent)
                    continue;
                std::string source = format_endpoint(e.server, e.server_port);
                std::size_t index = e.probe_index;
                if (index >= stuns.size() || !mapping_indices.insert(index).second)
                    throw std::runtime_error("Invalid/duplicate local STUN sample index");
                if (active_probe && *active_probe == index)
                    active_probe.reset();
                MappingSample sample{source, e.text, e.mapped_port};
                local_samples.push_back(sample);
                Bytes b{'M'};
                put_u32(b, static_cast<std::uint32_t>(index));
                put_text(b, source, 80);
                put_text(b, e.text, 64);
                put_u16(b, e.mapped_port);
                signal_send(b);
                event("stun_mapping", "\"server\":" + json_string(source) +
                                          ",\"mapped_ip\":" + json_string(e.text) + ",\"mapped_port\":" +
                                          std::to_string(e.mapped_port) + ",\"same_ice_socket\":true");
            } else if (e.kind == 'R') {
                auto plain = cipher.open(1, e.data);
                if (!plain) {
                    ++rejected_packets;
                    continue;
                }
                WireReader r(*plain);
                auto kind = r.u8();
                auto id = r.u32();
                auto payload = r.text(128);
                r.done();
                if ((kind == 1 || kind == 2) && id >= static_cast<unsigned>(rounds))
                    throw std::runtime_error("Unexpected peer message id (round counts must agree)");
                if (kind == 1) {
                    ++peer_pings;
                    peer_ping_ids.insert(id);
                    auto reply = *plain;
                    reply[0] = 2;
                    auto old = echo_queue.find(id);
                    if (old != echo_queue.end() && old->second != reply)
                        throw std::runtime_error("Peer changed an outstanding echo payload");
                    echo_queue[id] = std::move(reply);
                } else if (kind == 2) {
                    if (payload != probe_payload)
                        throw std::runtime_error("Echo payload mismatch");
                    replies.insert(static_cast<int>(id));
                    event("echo_verified", "\"id\":" + std::to_string(id));
                } else
                    throw std::runtime_error("Unknown encrypted data message");
            }
        }
        if (auto packet = channel.receive(10)) {
            if (is_error(*packet)) {
                if (local_finished && remote_finished && finish_ack &&
                    error_message(*packet) == "PEER_LEFT")
                    break;
                throw std::runtime_error("Signaling room closed: " + error_message(*packet));
            }
            auto plain = cipher.open(0, *packet);
            if (!plain)
                throw std::runtime_error("Encrypted signaling authentication/replay check failed");
            WireReader r(*plain);
            auto kind = r.u8();
            if (kind == 'D') {
                auto s = r.text(4096);
                r.done();
                if (remote_description)
                    throw std::runtime_error("Duplicate remote description");
                ok(juice_set_remote_description(agent.get(), s.c_str()),
                   "Remote ICE description failed");
                remote_description = true;
                for (auto &c : pending_candidates)
                    accept_candidate(c);
                pending_candidates.clear();
            } else if (kind == 'C') {
                if (remote_end)
                    throw std::runtime_error("Candidate after end-of-candidates");
                auto s = r.text(1024);
                r.done();
                if (remote_description)
                    accept_candidate(s);
                else {
                    if (pending_candidates.size() >= 128)
                        throw std::runtime_error("Pending candidate limit");
                    pending_candidates.push_back(std::move(s));
                }
            } else if (kind == 'G') {
                if (remote_end)
                    throw std::runtime_error("Duplicate end-of-candidates");
                auto complete = r.u8();
                remote_expected_samples = r.u8();
                r.done();
                if (complete > 1 || remote_expected_samples > 8)
                    throw std::runtime_error("Invalid sample completion");
                remote_samples_complete = complete == 1;
                remote_end = true;
            } else if (kind == 'M') {
                if (remote_end)
                    throw std::runtime_error("Mapping sample after completion");
                auto index = r.u32();
                auto server = r.text(80);
                auto ip = r.text(64);
                auto port = r.u16();
                r.done();
                if (index >= 8 || !port)
                    throw std::runtime_error("Invalid mapping observation");
                MappingSample sample{server, ip, port};
                auto old = remote_ordered.find(index);
                if (old != remote_ordered.end() &&
                    (old->second.server != server || old->second.ip != ip || old->second.port != port))
                    throw std::runtime_error("Conflicting mapping observation");
                remote_ordered[index] = std::move(sample);
            } else if (kind == 'F') {
                if (r.u32() != static_cast<unsigned>(rounds))
                    throw std::runtime_error("Peer completion round mismatch");
                r.done();
                remote_finished = true;
                Bytes ack{'A'};
                put_u32(ack, static_cast<std::uint32_t>(rounds));
                signal_send(ack);
            } else if (kind == 'A') {
                if (r.u32() != static_cast<unsigned>(rounds) || !local_finished)
                    throw std::runtime_error("Unexpected peer completion ACK");
                r.done();
                finish_ack = true;
            } else
                throw std::runtime_error("Unknown encrypted signaling message");
        }
        auto now = Clock::now();
        // Sequential probes preserve allocation observation order. Late callbacks
        // after the four-second observation window are not signaled as new candidates.
        if (full && !end_sent && !active_probe && next_probe < stuns.size() &&
            now - probe_started < std::chrono::seconds(4)) {
            auto index = next_probe++;
            const auto &ep = stuns[index];
            int n = p2p_juice_probe_stun(agent.get(), ep.host.c_str(), ep.port, mapping_cb,
                                         &probe_contexts[index]);
            if (n != 0)
                throw std::runtime_error(
                    "Same-socket STUN probe registration failed (unique numeric endpoints required)");
            active_probe = index;
        }
        const bool sample_done = !full || stuns.empty() || local_samples.size() == stuns.size();
        if (gather_done && !end_sent && (sample_done || now - probe_started > std::chrono::seconds(4))) {
            Bytes end{'G', static_cast<std::uint8_t>(sample_done ? 1 : 0),
                      static_cast<std::uint8_t>(full ? stuns.size() : 0)};
            signal_send(end);
            end_sent = true;
        }
        auto live_state = juice_get_state(agent.get());
        connected = (live_state == JUICE_STATE_CONNECTED || live_state == JUICE_STATE_COMPLETED);
        if (connected) {
            char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN], remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
            if (juice_get_selected_candidates(agent.get(), local, sizeof(local), remote,
                                              sizeof(remote)) == 0) {
                auto l = parse_candidate(local), r = parse_candidate(remote);
                if (l && r) {
                    std::string path = (l->type == "relay" || r->type == "relay") ? "relay" : "direct";
                    if (selected_local != local || selected_remote != remote) {
                        selected_local = local;
                        selected_remote = remote;
                        selected_path = path;
                        event("selected_pair", "\"path\":" + json_string(path) +
                                                   ",\"local\":" + json_string(local) +
                                                   ",\"remote\":" + json_string(remote));
                    }
                    if (path == "direct" && epoch.valid(token)) {
                        epoch.cancel();
                        event("punch_cancel", "\"reason\":\"writable_direct_path\"");
                    }
                    if (relay_only && l->type != "relay")
                        throw std::runtime_error("Relay-only local-candidate policy violated");
                }
            }
        }
        if (full && !relay_only && !prediction_planned && remote_description && remote_end &&
            now - start > std::chrono::milliseconds(700)) {
            remote_samples.clear();
            for (auto &entry : remote_ordered)
                remote_samples.push_back(entry.second);
            bool samples_complete =
                remote_samples_complete && remote_samples.size() == remote_expected_samples;
            auto profile = samples_complete ? classify_mappings(remote_samples) : NatProfile{};
            event("nat_profile", "\"kind\":" + json_string(to_string(profile.kind)) +
                                     ",\"samples\":" + std::to_string(remote_samples.size()) +
                                     ",\"stride\":" + std::to_string(profile.stride));
            if (epoch.valid(token) && remote_srflx && remote_srflx->address == profile.ip) {
                auto ports = predict_ports(profile, prediction_config, rng);
                for (std::size_t i = 0; i < ports.size(); ++i)
                    predictions.push_back(predicted_candidate(*remote_srflx, ports[i], i));
            }
            prediction_planned = true;
            next_prediction = now;
        }
        if (epoch.valid(token) && prediction_pos < predictions.size() && now >= next_prediction) {
            auto &c = predictions[prediction_pos++];
            int n = juice_add_remote_candidate(agent.get(), c.c_str());
            if (n == 0)
                ++predictions_added;
            else if (n != JUICE_ERR_IGNORED)
                throw std::runtime_error("Predicted ICE candidate rejected");
            next_prediction = now + std::chrono::milliseconds(50);
            event("predicted_candidate", "\"index\":" + std::to_string(prediction_pos) +
                                             ",\"accepted\":" + (n == 0 ? "true" : "false"));
        }
        // The library's end-of-gathering flag is irrevocable: only finalize after
        // all synthesized candidates were submitted or their epoch was canceled.
        if (remote_end && remote_description && prediction_planned && !remote_ice_end &&
            (prediction_pos == predictions.size() || !epoch.valid(token))) {
            ok(juice_set_remote_gathering_done(agent.get()), "Remote gathering flag failed");
            remote_ice_end = true;
        }
        if (connected && now >= next_echo) {
            for (auto it = echo_queue.begin(); it != echo_queue.end();) {
                auto sealed = cipher.seal(1, it->second);
                int n = juice_send(agent.get(), reinterpret_cast<const char *>(sealed.data()),
                                   sealed.size());
                if (n == 0)
                    it = echo_queue.erase(it);
                else
                    break;
            }
            next_echo = now + std::chrono::milliseconds(30);
        }
        if (connected && now >= next_ping && static_cast<int>(replies.size()) < rounds) {
            while (next_id < rounds && replies.count(next_id))
                ++next_id;
            Bytes ping{1};
            put_u32(ping, static_cast<std::uint32_t>(next_id));
            put_text(ping, probe_payload, 128);
            auto sealed = cipher.seal(1, ping);
            (void)juice_send(agent.get(), reinterpret_cast<const char *>(sealed.data()), sealed.size());
            next_ping = now + std::chrono::milliseconds(180);
        }
        if (!local_finished && static_cast<int>(replies.size()) == rounds &&
            peer_ping_ids.size() == static_cast<unsigned>(rounds) && echo_queue.empty() && end_sent &&
            remote_ice_end) {
            Bytes finished{'F'};
            put_u32(finished, static_cast<std::uint32_t>(rounds));
            signal_send(finished);
            local_finished = true;
            event("local_exchange_complete");
        }
        if (local_finished && remote_finished && finish_ack) {
            if (complete_since == Clock::time_point{})
                complete_since = now;
            if (now - complete_since > std::chrono::milliseconds(300))
                break;
        }
    }
    epoch.cancel();
    bool success = local_finished && remote_finished && finish_ack &&
                   static_cast<int>(replies.size()) == rounds &&
                   peer_ping_ids.size() == static_cast<unsigned>(rounds) && selected_path != "none";
    std::string result =
        "{\"status\":" + json_string(success ? "PASS" : "FAIL") + ",\"role\":" + json_string(role) +
        ",\"mode\":" + json_string(mode) + ",\"path\":" + json_string(selected_path) +
        ",\"echo_verified\":" + std::to_string(replies.size()) +
        ",\"peer_ping_packets\":" + std::to_string(peer_pings) + ",\"completion_handshake\":" +
        (local_finished && remote_finished && finish_ack ? "true" : "false") +
        ",\"stun_mapping_count\":" + std::to_string(local_samples.size()) +
        ",\"prediction_candidates_added\":" + std::to_string(predictions_added) +
        ",\"rejected_data_packets\":" + std::to_string(rejected_packets) +
        ",\"encrypted_data\":\"AES-256-GCM\",\"local_candidate\":" + json_string(selected_local) +
        ",\"remote_candidate\":" + json_string(selected_remote) + "}";
    event("result", "\"result\":" + result);
    if (args.has("--result")) {
        std::ofstream f(args.get("--result"), std::ios::binary);
        if (!f || !(f << result << '\n'))
            throw std::runtime_error("Result file write failed");
    }
    // Destroy synchronously while the callback queue still exists.
    agent.reset();
    return success ? 0 : 2;
}
} // namespace
int main(int argc, char **argv) {
    try {
        return run(p2p::Args(argc, argv));
    } catch (const std::exception &e) {
        p2p::event("fatal", "\"error\":" + p2p::json_string(e.what()));
        return 1;
    }
}
