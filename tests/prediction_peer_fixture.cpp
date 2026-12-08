// Test-only answer peer for the real p2p_peer prediction entry-point path.
#include "p2p/crypto.hpp"
#include "p2p/punch.hpp"
#include "p2p/signaling.hpp"
#include "p2p/util.hpp"
#include "p2p/wire.hpp"
#include <juice/juice.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace p2p;
using Clock = std::chrono::steady_clock;
constexpr std::uint32_t rounds = 5;
constexpr auto session_timeout = std::chrono::seconds(15);

struct Event {
    char kind = 0;
    juice_state_t state = JUICE_STATE_DISCONNECTED;
    std::string candidate;
    Bytes data;
};

struct Inbox {
    std::mutex mutex;
    std::deque<Event> events;
    std::size_t bytes = 0;
    std::atomic<bool> overflow{false};

    void push(Event e) noexcept {
        try {
            std::lock_guard<std::mutex> lock(mutex);
            const auto size = e.candidate.size() + e.data.size();
            if (events.size() >= 1024 || size > 2 * 1024 * 1024 - bytes) {
                overflow = true;
                return;
            }
            bytes += size;
            events.push_back(std::move(e));
        } catch (...) { overflow = true; }
    }
    std::deque<Event> take() {
        std::lock_guard<std::mutex> lock(mutex);
        std::deque<Event> batch;
        batch.swap(events);
        bytes = 0;
        return batch;
    }
};

// libjuice invokes callbacks while holding its agent lock. Only copy/enqueue;
// all signaling, cipher operations, and juice API calls belong to the main loop.
void state_cb(juice_agent_t*, juice_state_t state, void* user) noexcept {
    Event e;
    e.kind = 'S';
    e.state = state;
    static_cast<Inbox*>(user)->push(std::move(e));
}
void candidate_cb(juice_agent_t*, const char* candidate, void* user) noexcept {
    auto& inbox = *static_cast<Inbox*>(user);
    try {
        Event e;
        e.kind = 'C';
        e.candidate = candidate;
        inbox.push(std::move(e));
    } catch (...) { inbox.overflow = true; }
}
void done_cb(juice_agent_t*, void* user) noexcept {
    Event e;
    e.kind = 'G';
    static_cast<Inbox*>(user)->push(std::move(e));
}
void recv_cb(juice_agent_t*, const char* data, std::size_t size, void* user) noexcept {
    auto& inbox = *static_cast<Inbox*>(user);
    try {
        if (size > 1200) { inbox.overflow = true; return; }
        Event e;
        e.kind = 'R';
        const auto* begin = reinterpret_cast<const std::uint8_t*>(data);
        e.data.assign(begin, begin + size);
        inbox.push(std::move(e));
    } catch (...) { inbox.overflow = true; }
}
struct AgentDelete {
    void operator()(juice_agent_t* agent) const noexcept {
        if (agent) juice_destroy(agent);
    }
};
struct RoomKey {
    Key value;
    ~RoomKey() {
        volatile std::uint8_t* p = value.data();
        for (std::size_t i = 0; i < value.size(); ++i) p[i] = 0;
    }
};
void require_juice(int status, const char* operation) {
    if (status != JUICE_ERR_SUCCESS) throw std::runtime_error(operation);
}
Bytes text_message(char kind, const std::string& value, std::size_t limit) {
    Bytes out{static_cast<std::uint8_t>(kind)};
    put_text(out, value, limit);
    return out;
}
Bytes round_message(char kind) {
    Bytes out{static_cast<std::uint8_t>(kind)};
    put_u32(out, rounds);
    return out;
}

// Extract only credentials. Reject a changed parent protocol that embeds an
// address in D: set_remote_description must never install a parent candidate.
std::string credentials_only(const std::string& sdp) {
    if (sdp.find("candidate:") != std::string::npos)
        throw std::runtime_error("Fixture requires candidate-free D descriptions");
    std::string credentials;
    bool ufrag = false, password = false;
    for (std::size_t begin = 0; begin < sdp.size();) {
        const auto end = sdp.find('\n', begin);
        auto line = sdp.substr(begin, end == std::string::npos ? sdp.size() - begin : end - begin);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("a=ice-ufrag:", 0) == 0) {
            if (ufrag) throw std::runtime_error("Duplicate ICE ufrag");
            ufrag = true;
            credentials += line + "\r\n";
        } else if (line.rfind("a=ice-pwd:", 0) == 0) {
            if (password) throw std::runtime_error("Duplicate ICE password");
            password = true;
            credentials += line + "\r\n";
        }
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    if (!ufrag || !password) throw std::runtime_error("Missing ICE credentials in D");
    return credentials;
}

struct Report {
    std::uint16_t ice_port = 0;
    bool synthetic_sent = false, real_host_seen = false, connected = false;
    bool remote_finalized = false, local_finished = false, remote_finished = false, finish_ack = false;
    std::size_t received_echo = 0, peer_ping_unique = 0, peer_ping_packets = 0;
    std::size_t buffered_candidates = 0, rejected_data = 0;
    std::string selected_local, selected_remote;

    std::string json(int exit_code, const std::string& error) const {
        const bool handshake = local_finished && remote_finished && finish_ack;
        const bool real_ice = connected && real_host_seen && !selected_local.empty() && !selected_remote.empty();
        return "{\"status\":" + json_string(exit_code == 0 ? "PASS" : "FAIL") +
            ",\"role\":\"answer\",\"synthetic_mapping_profile\":" + (synthetic_sent ? "true" : "false") +
            ",\"real_loopback_ice\":" + (real_ice ? "true" : "false") +
            ",\"exitsuccess\":" + (exit_code == 0 ? "true" : "false") +
            ",\"exit_success\":" + (exit_code == 0 ? "true" : "false") +
            ",\"exit_code\":" + std::to_string(exit_code) +
            ",\"ice_port\":" + std::to_string(ice_port) +
            ",\"received_echo\":" + std::to_string(received_echo) +
            ",\"echo_verified\":" + std::to_string(received_echo) +
            ",\"peer_ping_unique\":" + std::to_string(peer_ping_unique) +
            ",\"peer_ping_packets\":" + std::to_string(peer_ping_packets) +
            ",\"parent_candidates_buffered\":" + std::to_string(buffered_candidates) +
            ",\"parent_candidates_installed\":0,\"real_host_candidate_signaled\":false" +
            ",\"credentials_only_sdp\":true,\"remote_ice_finalized\":" + (remote_finalized ? "true" : "false") +
            ",\"completion_handshake\":" + (handshake ? "true" : "false") +
            ",\"rejected_data_packets\":" + std::to_string(rejected_data) +
            ",\"local_candidate\":" + json_string(selected_local) +
            ",\"remote_candidate\":" + json_string(selected_remote) +
            ",\"error\":" + json_string(error) + "}";
    }
};

int run(const Args& args, Report& report) {
    args.validate({"--signal", "--plain", "--room", "--ice-port", "--result", "--help"});
    if (args.has("--help")) {
        std::cout << "p2p_prediction_fixture --signal 127.0.0.1:PORT --plain --room ROOM "
                     "--ice-port P --result FILE\n"
                     "Test-only answer peer; P2P_ROOM_KEY / P2P_SIGNAL_TOKEN; five rounds, 15 seconds.\n";
        return 0;
    }
    const auto signal = endpoint(args.get("--signal", "127.0.0.1:39001"));
    if (signal.host != "127.0.0.1") throw std::invalid_argument("Fixture signaling host must be 127.0.0.1");
    const auto room = args.get("--room");
    if (room.empty()) throw std::invalid_argument("--room is required");
    report.ice_port = static_cast<std::uint16_t>(integer(args.get("--ice-port"), 4, 65535));
    if (args.get("--result").empty()) throw std::invalid_argument("--result is required");

    // This deadline covers broker READY, HMAC hello, ICE, exchange, and linger.
    const auto deadline = Clock::now() + session_timeout;
    RoomKey psk{key_from_hex(env("P2P_ROOM_KEY"))};
    const auto answer_nonce = random_key();
    SignalChannel::Config signal_config;
    signal_config.host = signal.host;
    signal_config.port = signal.port;
    signal_config.plain = true; // Intentionally loopback test-only, even without --plain.
    signal_config.timeout_ms = 1000;
    SignalChannel channel(signal_config);
    channel.send(make_hello(room, "answer", env("P2P_SIGNAL_TOKEN", false)));
    auto next_packet = [&]() {
        while (Clock::now() < deadline) {
            if (auto packet = channel.receive(20)) {
                if (is_error(*packet)) throw std::runtime_error("Broker error: " + error_message(*packet));
                return *packet;
            }
        }
        throw std::runtime_error("Fixture deadline elapsed during authentication");
    };
    if (!is_ready(next_packet())) throw std::runtime_error("Expected signaling READY");
    channel.send(make_auth_hello(psk.value, room, false, answer_nonce));
    const auto offer_nonce = verify_auth_hello(psk.value, room, true, next_packet());
    if (!offer_nonce) throw std::runtime_error("Parent HMAC hello authentication failed");
    SessionCipher cipher(psk.value, *offer_nonce, answer_nonce, room, false);
    auto signal_send = [&](const Bytes& plain) { channel.send(cipher.seal(0, plain)); };

    // Declaration order is deliberate: the synchronous agent destructor runs
    // before userdata/config/cipher/channel, including on every exception path.
    Inbox inbox;
    juice_config_t config{};
    config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    config.bind_address = "127.0.0.1";
    config.local_port_range_begin = report.ice_port;
    config.local_port_range_end = report.ice_port;
    config.cb_state_changed = state_cb;
    config.cb_candidate = candidate_cb;
    config.cb_gathering_done = done_cb;
    config.cb_recv = recv_cb;
    config.user_ptr = &inbox;
    juice_set_log_level(JUICE_LOG_LEVEL_WARN);
    std::unique_ptr<juice_agent_t, AgentDelete> agent(juice_create(&config));
    if (!agent) throw std::runtime_error("Fixture ICE agent creation failed");
    char description[JUICE_MAX_SDP_STRING_LEN]{};
    require_juice(juice_get_local_description(agent.get(), description, sizeof(description)), "Local ICE description failed");
    signal_send(text_message('D', credentials_only(description), 4096));
    require_juice(juice_gather_candidates(agent.get()), "Fixture ICE gathering failed");

    bool gather_done = false, remote_description = false, remote_end = false;
    std::uint8_t remote_expected = 0;
    std::map<std::uint32_t, std::string> remote_mappings;
    // Intentionally never passed to juice_add_remote_candidate, before OR after
    // connection. The first parent address comes only from authenticated STUN.
    std::vector<std::string> parent_candidates;
    std::set<std::uint32_t> replies, peer_ids, sent_ids;
    std::map<std::uint32_t, Bytes> echo_queue;
    std::map<std::uint32_t, std::string> peer_payloads;
    const auto ping_payload = "fixture" + hex(answer_nonce.data(), 8);
    auto next_ping = Clock::now(), next_echo = next_ping;
    auto complete_since = Clock::time_point{};

    while (Clock::now() < deadline) {
        if (inbox.overflow) throw std::runtime_error("Fixture ICE callback queue limit exceeded");
        for (auto& e : inbox.take()) {
            if (e.kind == 'S') {
                event("fixture_ice_state", "\"state\":" + json_string(juice_state_to_string(e.state)));
                if (e.state == JUICE_STATE_FAILED) throw std::runtime_error("Fixture ICE failed");
            } else if (e.kind == 'C') {
                const auto candidate = parse_candidate(e.candidate);
                if (!candidate || candidate->type != "host" || candidate->address != "127.0.0.1" ||
                    candidate->port != report.ice_port)
                    throw std::runtime_error("Fixture gathered an unexpected local candidate");
                report.real_host_seen = true;
                // Do not send the real host candidate or its port in any D/C/M.
            } else if (e.kind == 'G') {
                gather_done = true;
            } else if (e.kind == 'R') {
                const auto plain = cipher.open(1, e.data);
                if (!plain) { ++report.rejected_data; continue; }
                WireReader reader(*plain);
                const auto kind = reader.u8();
                const auto id = reader.u32();
                const auto payload = reader.text(128);
                reader.done();
                if (id >= rounds) throw std::runtime_error("Parent data id exceeds five rounds");
                if (kind == 1) {
                    const auto old = peer_payloads.find(id);
                    if (old != peer_payloads.end() && old->second != payload)
                        throw std::runtime_error("Parent changed its ping payload");
                    peer_payloads[id] = payload;
                    ++report.peer_ping_packets;
                    peer_ids.insert(id);
                    report.peer_ping_unique = peer_ids.size();
                    auto echo = *plain;
                    echo[0] = 2;
                    echo_queue[id] = std::move(echo);
                } else if (kind == 2) {
                    if (payload != ping_payload || !sent_ids.count(id))
                        throw std::runtime_error("Fixture echo payload/id mismatch");
                    if (replies.insert(id).second)
                        event("fixture_echo_verified", "\"id\":" + std::to_string(id));
                    report.received_echo = replies.size();
                } else { throw std::runtime_error("Unknown encrypted data kind"); }
            }
        }

        if (auto packet = channel.receive(10)) {
            if (is_error(*packet)) {
                if (report.local_finished && report.remote_finished && report.finish_ack &&
                    error_message(*packet) == "PEER_LEFT") break;
                throw std::runtime_error("Signaling room closed: " + error_message(*packet));
            }
            const auto plain = cipher.open(0, *packet);
            if (!plain) throw std::runtime_error("Encrypted signaling authentication/replay check failed");
            WireReader reader(*plain);
            const auto kind = reader.u8();
            if (kind == 'D') {
                const auto sdp = reader.text(4096);
                reader.done();
                if (remote_description) throw std::runtime_error("Duplicate parent D");
                const auto credentials = credentials_only(sdp);
                require_juice(juice_set_remote_description(agent.get(), credentials.c_str()), "Parent ICE credentials rejected");
                remote_description = true;
            } else if (kind == 'C') {
                auto candidate = reader.text(1024);
                reader.done();
                if (remote_end) throw std::runtime_error("Parent candidate after G");
                if (!parse_candidate(candidate)) throw std::runtime_error("Malformed parent candidate");
                if (parent_candidates.size() >= 128) throw std::runtime_error("Parent candidate buffer limit");
                parent_candidates.push_back(std::move(candidate));
                report.buffered_candidates = parent_candidates.size();
            } else if (kind == 'M') {
                const auto index = reader.u32();
                const auto server = reader.text(80);
                const auto ip = reader.text(64);
                const auto port = reader.u16();
                reader.done();
                if (remote_end || index >= 8 || !port) throw std::runtime_error("Invalid parent mapping observation");
                const auto identity = server + "\n" + ip + "\n" + std::to_string(port);
                const auto old = remote_mappings.find(index);
                if (old != remote_mappings.end() && old->second != identity)
                    throw std::runtime_error("Conflicting parent mapping observation");
                remote_mappings[index] = identity;
            } else if (kind == 'G') {
                const auto complete = reader.u8();
                remote_expected = reader.u8();
                reader.done();
                if (remote_end || complete > 1 || remote_expected > 8 ||
                    (complete == 1 && remote_mappings.size() != remote_expected))
                    throw std::runtime_error("Invalid parent G");
                remote_end = true;
            } else if (kind == 'F') {
                if (reader.u32() != rounds) throw std::runtime_error("Parent F round mismatch");
                reader.done();
                report.remote_finished = true;
                signal_send(round_message('A'));
            } else if (kind == 'A') {
                if (reader.u32() != rounds || !report.local_finished)
                    throw std::runtime_error("Unexpected parent completion ACK");
                reader.done();
                report.finish_ack = true;
            } else { throw std::runtime_error("Unknown encrypted signaling kind"); }
        }

        if (gather_done && report.real_host_seen && !report.synthetic_sent) {
            const auto synthetic_port = static_cast<unsigned>(report.ice_port) - 1;
            const std::string candidate = "a=candidate:fixture 1 UDP 1694498815 127.0.0.1 " +
                std::to_string(synthetic_port) + " typ srflx raddr 0.0.0.0 rport 0";
            if (!parse_candidate(candidate)) throw std::runtime_error("Invalid synthetic srflx base");
            signal_send(text_message('C', candidate, 1024));
            const char* servers[] = {"fixture-one", "fixture-two", "fixture-three"};
            for (std::uint32_t i = 0; i < 3; ++i) {
                Bytes mapping{'M'};
                put_u32(mapping, i);
                put_text(mapping, servers[i], 80);
                put_text(mapping, "127.0.0.1", 64);
                put_u16(mapping, static_cast<std::uint16_t>(report.ice_port - 3 + i));
                signal_send(mapping);
            }
            signal_send(Bytes{'G', 1, 3});
            report.synthetic_sent = true;
            event("fixture_synthetic_profile", "\"synthetic_mapping_profile\":true,\"samples\":3,\"stride\":1");
        }

        const auto now = Clock::now();
        const auto state = juice_get_state(agent.get());
        if (state == JUICE_STATE_FAILED) throw std::runtime_error("Fixture ICE failed");
        const bool connected = state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED;
        if (connected) {
            report.connected = true;
            char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN]{}, remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN]{};
            require_juice(juice_get_selected_candidates(agent.get(), local, sizeof(local), remote, sizeof(remote)),
                          "Fixture selected ICE pair unavailable");
            const auto local_candidate = parse_candidate(local), remote_candidate = parse_candidate(remote);
            if (!local_candidate || !remote_candidate || local_candidate->address != "127.0.0.1" ||
                local_candidate->port != report.ice_port || remote_candidate->address != "127.0.0.1" ||
                remote_candidate->type != "prflx")
                throw std::runtime_error("Expected a real loopback pair with learned remote prflx");
            if (report.selected_local != local || report.selected_remote != remote) {
                report.selected_local = local;
                report.selected_remote = remote;
                event("fixture_selected_pair", "\"real_loopback_ice\":true,\"remote_type\":\"prflx\"");
            }
            // Finalizing before an incoming check could let an empty checklist
            // fail early. G is acknowledged internally only after real ICE exists.
            if (remote_end && remote_description && !report.remote_finalized) {
                require_juice(juice_set_remote_gathering_done(agent.get()), "Parent ICE gathering finalization failed");
                report.remote_finalized = true;
            }
            if (now >= next_echo) {
                for (auto it = echo_queue.begin(); it != echo_queue.end();) {
                    const auto sealed = cipher.seal(1, it->second);
                    if (juice_send(agent.get(), reinterpret_cast<const char*>(sealed.data()), sealed.size()) != JUICE_ERR_SUCCESS)
                        break;
                    it = echo_queue.erase(it);
                }
                next_echo = now + std::chrono::milliseconds(30);
            }
            if (now >= next_ping && replies.size() < rounds) {
                std::uint32_t id = 0;
                while (id < rounds && replies.count(id)) ++id;
                Bytes ping{1};
                put_u32(ping, id);
                put_text(ping, ping_payload, 128);
                const auto sealed = cipher.seal(1, ping);
                if (juice_send(agent.get(), reinterpret_cast<const char*>(sealed.data()), sealed.size()) == JUICE_ERR_SUCCESS)
                    sent_ids.insert(id);
                next_ping = now + std::chrono::milliseconds(180);
            }
        }
        if (!report.local_finished && report.received_echo == rounds && report.peer_ping_unique == rounds &&
            echo_queue.empty() && report.synthetic_sent && report.remote_finalized) {
            signal_send(round_message('F'));
            report.local_finished = true;
            event("fixture_local_exchange_complete");
        }
        if (report.local_finished && report.remote_finished && report.finish_ack) {
            if (complete_since == Clock::time_point{}) complete_since = now;
            if (now - complete_since >= std::chrono::milliseconds(300)) break;
        }
    }
    const bool success = report.synthetic_sent && report.real_host_seen && report.connected &&
        report.remote_finalized && report.local_finished && report.remote_finished && report.finish_ack &&
        report.received_echo == rounds && report.peer_ping_unique == rounds && echo_queue.empty() &&
        !report.selected_local.empty() && !report.selected_remote.empty() && !inbox.overflow;
    if (!success) throw std::runtime_error("Fixture 15-second deadline elapsed before complete exchange");
    agent.reset(); // Stop/join callbacks while Inbox still exists.
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    Report report;
    std::string result_path, error;
    int exit_code = 1;
    bool help = false;
    try {
        const Args args(argc, argv);
        help = args.has("--help");
        result_path = args.get("--result");
        exit_code = run(args, report);
    } catch (const std::exception& e) {
        error = e.what();
        event("fixture_fatal", "\"error\":" + json_string(error));
    }
    if (help && exit_code == 0) return 0;
    auto result = report.json(exit_code, error);
    if (!result_path.empty()) {
        std::ofstream output(result_path, std::ios::binary);
        if (!output || !(output << result << '\n')) {
            exit_code = 1;
            error = "Fixture result file write failed";
            result = report.json(exit_code, error);
        }
    }
    event("fixture_result", "\"result\":" + result);
    return exit_code;
}
