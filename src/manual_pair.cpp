#include "p2p/manual_pair.hpp"
#include "p2p/manual_code.hpp"
#include "p2p/manual_input.hpp"
#include "p2p/punch.hpp"
#include "p2p/wire.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <juice/juice.h>
#include <juice/juice_ext.h>
#include <memory>
#include <mutex>
#include <openssl/crypto.h>
#include <set>
#include <thread>

namespace p2p {
namespace {
using Clock = std::chrono::steady_clock;
struct Queued {
    std::mutex mutex;
    std::deque<Bytes> packets;
    std::atomic<bool> gathering{false}, overflow{false}, accept_data{false};
    std::atomic<int> state{JUICE_STATE_DISCONNECTED};
};
void gathered(juice_agent_t *, void *user) { static_cast<Queued *>(user)->gathering = true; }
void changed(juice_agent_t *, juice_state_t state, void *user) {
    static_cast<Queued *>(user)->state = state;
}
void received(juice_agent_t *, const char *data, std::size_t size, void *user) noexcept {
    auto &queue = *static_cast<Queued *>(user);
    if (size > 1200 || !queue.accept_data)
        return;
    try {
        std::lock_guard<std::mutex> lock(queue.mutex);
        if (queue.packets.size() >= 256) {
            queue.overflow = true;
            return;
        }
        queue.packets.emplace_back(reinterpret_cast<const std::uint8_t *>(data),
                                   reinterpret_cast<const std::uint8_t *>(data) + size);
    } catch (...) {
        queue.overflow = true;
    }
}
std::deque<Bytes> drain(Queued &queue) {
    std::lock_guard<std::mutex> lock(queue.mutex);
    std::deque<Bytes> result;
    result.swap(queue.packets);
    return result;
}
struct Destroy {
    void operator()(juice_agent_t *agent) const {
        if (agent)
            juice_destroy(agent);
    }
};
void check(int code, const char *message) {
    if (code < 0)
        throw std::runtime_error(message);
}
std::string read_code(ManualInput &input, bool offer, Clock::time_point deadline) {
    const auto begin = offer ? manual_offer_begin : manual_answer_begin;
    const auto end = offer ? manual_offer_end : manual_answer_end;
    const std::string prefix = offer ? "NP2P1.O." : "NP2P1.A.";
    std::string result;
    bool inside = false;
    while (Clock::now() < deadline) {
        auto line = input.poll(std::chrono::milliseconds(100));
        if (!line) {
            if (input.eof())
                throw std::runtime_error("Input ended before a complete manual code was pasted");
            continue;
        }
        if (!inside) {
            if (line->empty())
                continue;
            if (*line == begin) {
                inside = true;
                result = *line + "\n";
            } else if (line->rfind(prefix, 0) == 0)
                return *line;
            else
                throw std::runtime_error("Paste the complete matching NativeP2P code block");
        } else {
            if (result.size() + line->size() + 1 > max_manual_code_size)
                throw std::runtime_error("Manual code input limit exceeded");
            result += *line + "\n";
            if (*line == end)
                return result;
        }
    }
    throw std::runtime_error(
        "Manual pairing input deadline elapsed; restart both peers with fresh codes");
}
void wait_ready(ManualInput &input, Clock::time_point deadline) {
    while (Clock::now() < deadline) {
        auto line = input.poll(std::chrono::milliseconds(100));
        if (!line) {
            if (input.eof())
                throw std::runtime_error("Input ended before the answer peer was started");
            continue;
        }
        if (*line == "go")
            return;
        if (!line->empty())
            std::cout << "Type go after the offer peer imports the ANSWER." << std::endl;
    }
    throw std::runtime_error("Manual answer start deadline elapsed");
}
Bytes message(std::uint8_t kind, std::uint32_t id, const std::string &payload = "") {
    Bytes bytes{kind};
    put_u32(bytes, id);
    put_text(bytes, payload, 128);
    return bytes;
}
void show_code(const std::string &code) { std::cout << wrap_manual_code(code) << '\n' << std::flush; }
} // namespace
static int manual_pair_impl(const Args &args) {
    args.validate({"--manual", "--role", "--stun", "--no-stun", "--turn", "--turn-user-env",
                   "--turn-pass-env", "--relay-only", "--bind", "--timeout", "--pairing-timeout",
                   "--gather-timeout", "--rounds", "--result", "--verbose", "--mode"});
    if (args.get("--manual") != "1")
        throw std::invalid_argument("--manual is a flag without a value");
    const auto role = args.get("--role");
    if (role != "offer" && role != "answer")
        throw std::invalid_argument("Manual role must be offer or answer");
    const bool is_offer = role == "offer", relay_only = args.has("--relay-only");
    if (args.get("--mode", "lite") != "lite")
        throw std::invalid_argument("Manual pairing currently supports ordinary ICE (--mode lite)");
    const int pairing_seconds = integer(args.get("--pairing-timeout", "600"), 15, 1800);
    const int connect_seconds = integer(args.get("--timeout", "60"), 3, 300);
    const int gather_seconds = integer(args.get("--gather-timeout", "30"), 1, 60);
    auto stuns = args.all("--stun");
    if (stuns.size() > 1)
        throw std::invalid_argument("Manual ordinary ICE accepts one --stun server");
    if (args.has("--no-stun") && !stuns.empty())
        throw std::invalid_argument("Use --no-stun or --stun, not both");
    const auto stun = endpoint(stuns.empty() ? "stun.cloudflare.com:3478" : stuns[0]);
    const auto bind = args.get("--bind");
    ManualInput input;
    auto input_deadline = Clock::now() + std::chrono::seconds(pairing_seconds);
    ManualOffer offer;
    if (is_offer) {
        offer.session_id = random_key();
        offer.psk = random_key();
        offer.nonce = random_key();
        offer.rounds = static_cast<std::uint16_t>(integer(args.get("--rounds", "5"), 1, 1000));
        offer.pairing_seconds = static_cast<std::uint16_t>(pairing_seconds);
    } else {
        if (args.has("--rounds"))
            throw std::invalid_argument("The answer peer takes its round count from the OFFER");
        event("manual_waiting_offer", "\"pairing_timeout_seconds\":" + std::to_string(pairing_seconds));
        std::cout << "Paste the full OFFER block and press Enter after its END line." << std::endl;
        offer = decode_manual_offer(read_code(input, true, input_deadline));
        input_deadline =
            std::min(input_deadline, Clock::now() + std::chrono::seconds(offer.pairing_seconds));
    }
    std::string turn_host, turn_user, turn_password;
    juice_turn_server_t turn{};
    if (args.has("--turn")) {
        auto endpoint_value = endpoint(args.get("--turn"));
        turn_host = endpoint_value.host;
        turn_user = env(args.get("--turn-user-env", "P2P_TURN_USER"));
        turn_password = env(args.get("--turn-pass-env", "P2P_TURN_PASS"));
        turn.host = turn_host.c_str();
        turn.port = endpoint_value.port;
        turn.username = turn_user.c_str();
        turn.password = turn_password.c_str();
    }
    if (relay_only && turn_host.empty())
        throw std::invalid_argument("--relay-only requires --turn");
    Queued queue;
    juice_config_t config{};
    config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
    config.bind_address = bind.empty() ? nullptr : bind.c_str();
    if (!args.has("--no-stun")) {
        config.stun_server_host = stun.host.c_str();
        config.stun_server_port = stun.port;
    }
    if (!turn_host.empty()) {
        config.turn_servers = &turn;
        config.turn_servers_count = 1;
    }
    config.cb_gathering_done = gathered;
    config.cb_state_changed = changed;
    config.cb_recv = received;
    config.user_ptr = &queue;
    juice_set_log_level(args.has("--verbose") ? JUICE_LOG_LEVEL_DEBUG : JUICE_LOG_LEVEL_WARN);
    std::unique_ptr<juice_agent_t, Destroy> agent(juice_create(&config));
    if (!agent)
        throw std::runtime_error("Manual ICE agent creation failed");
    if (relay_only)
        check(p2p_juice_set_relay_only(agent.get(), true), "Manual relay policy failed");
    event("manual_gathering",
          "\"role\":" + json_string(role) + ",\"stun\":" +
              json_string(args.has("--no-stun") ? "disabled"
                                                : stun.host + ":" + std::to_string(stun.port)));
    check(juice_gather_candidates(agent.get()), "Manual candidate gathering failed");
    auto gather_deadline = Clock::now() + std::chrono::seconds(gather_seconds);
    while (!queue.gathering && Clock::now() < gather_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    if (!queue.gathering)
        throw std::runtime_error("Manual gathering deadline elapsed; check STUN/TURN connectivity");
    char sdp[JUICE_MAX_SDP_STRING_LEN];
    check(juice_get_local_description(agent.get(), sdp, sizeof(sdp)), "Manual local description failed");
    std::string local_sdp = sdp;
    if (relay_only) {
        std::string filtered;
        std::size_t position = 0;
        bool any = false;
        while (position < local_sdp.size()) {
            auto end = local_sdp.find('\n', position);
            if (end == std::string::npos)
                throw std::runtime_error("Incomplete gathered SDP line");
            auto line = local_sdp.substr(position, end - position);
            position = end + 1;
            if (line.rfind("a=candidate:", 0) == 0) {
                auto candidate = parse_candidate(line + "\n");
                if (!candidate)
                    throw std::runtime_error("Invalid local manual candidate");
                if (candidate->type != "relay")
                    continue;
                any = true;
            }
            filtered += line + "\n";
        }
        if (!any)
            throw std::runtime_error("No TURN relay candidate was gathered");
        local_sdp = std::move(filtered);
    }
    std::string remote_sdp;
    Key answer_nonce{};
    if (is_offer) {
        offer.sdp = local_sdp;
        std::cout << "Send this temporary OFFER privately to the answer peer. Keep this process running."
                  << std::endl;
        show_code(encode_manual_offer(offer));
        event("manual_waiting_answer", "\"pairing_timeout_seconds\":" + std::to_string(pairing_seconds));
        std::cout << "Paste the full ANSWER block and press Enter after its END line." << std::endl;
        const auto answer = decode_manual_answer(read_code(input, false, input_deadline), offer);
        answer_nonce = answer.nonce;
        remote_sdp = answer.sdp;
    } else {
        ManualAnswer answer;
        answer.session_id = offer.session_id;
        answer.nonce = random_key();
        answer.offer_hash = manual_offer_hash(offer);
        answer.sdp = local_sdp;
        answer_nonce = answer.nonce;
        remote_sdp = offer.sdp;
        std::cout << "Send this ANSWER back to the offer peer. Keep both processes running."
                  << std::endl;
        show_code(encode_manual_answer(answer, offer));
        event("manual_waiting_go");
        std::cout << "After the offer peer imports the ANSWER, type go here and press Enter."
                  << std::endl;
        wait_ready(input, input_deadline);
    }
    SessionCipher cipher(offer.psk, offer.nonce, answer_nonce, manual_room(offer), is_offer);
    OPENSSL_cleanse(offer.psk.data(), offer.psk.size());
    queue.accept_data = true;
    event("manual_connecting", "\"role\":" + json_string(role) + ",\"same_ice_socket\":true");
    check(juice_set_remote_description(agent.get(), remote_sdp.c_str()),
          "Manual remote description failed");
    check(juice_set_remote_gathering_done(agent.get()), "Manual remote gathering flag failed");
    // No other socket or agent is created between gathering, code exchange and data.
    auto deadline = Clock::now() + std::chrono::seconds(connect_seconds);
    auto next_ping = Clock::now(), next_finish = Clock::now(), complete_since = Clock::time_point{};
    std::set<std::uint32_t> replies, peer_ids;
    std::deque<Bytes> outbound;
    const auto rounds = static_cast<std::uint32_t>(offer.rounds);
    std::string path = "none", local_candidate, remote_candidate;
    bool remote_finish = false, finish_ack = false, local_finish = false, finish_ack_sent = false;
    std::size_t rejected = 0;
    int last_state = -1;
    const auto payload = "manual-" + role + "-" + hex(offer.session_id.data(), 8);
    bool linger_done = false;
    while (Clock::now() < deadline ||
           (complete_since != Clock::time_point{} &&
            Clock::now() < complete_since + std::chrono::milliseconds(2500))) {
        if (queue.overflow)
            throw std::runtime_error("Manual receive queue limit exceeded");
        for (auto &packet : drain(queue)) {
            auto plaintext = cipher.open(1, packet);
            if (!plaintext) {
                ++rejected;
                continue;
            }
            WireReader reader(*plaintext);
            auto kind = reader.u8();
            auto id = reader.u32();
            auto text = reader.text(128);
            reader.done();
            if (kind == 1 || kind == 2) {
                if (id >= rounds)
                    throw std::runtime_error("Manual message round is out of range");
                if (kind == 1) {
                    peer_ids.insert(id);
                    outbound.push_back(message(2, id, text));
                } else {
                    if (text != payload)
                        throw std::runtime_error("Manual echo payload mismatch");
                    if (replies.insert(id).second)
                        event("echo_verified", "\"id\":" + std::to_string(id));
                }
            } else if (kind == 4 || kind == 5) {
                if (id != rounds || !text.empty())
                    throw std::runtime_error("Invalid manual completion packet");
                if (kind == 4) {
                    remote_finish = true;
                    outbound.push_back(message(5, rounds));
                } else if (local_finish)
                    finish_ack = true;
            } else
                throw std::runtime_error("Unknown manual data packet");
            if (outbound.size() > 256)
                throw std::runtime_error("Manual outbound queue limit exceeded");
        }
        const auto now = Clock::now();
        const auto state = juice_get_state(agent.get());
        if (state != last_state) {
            last_state = state;
            event("ice_state", "\"state\":" + json_string(juice_state_to_string(state)));
        }
        const bool connected = state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED;
        if (state == JUICE_STATE_FAILED)
            break;
        if (connected) {
            char local[256], remote[256];
            if (juice_get_selected_candidates(agent.get(), local, sizeof(local), remote,
                                              sizeof(remote)) == 0) {
                auto l = parse_candidate(local), r = parse_candidate(remote);
                if (l && r) {
                    if (relay_only && l->type != "relay")
                        throw std::runtime_error("Manual relay-only local policy violated");
                    if (local_candidate != local || remote_candidate != remote) {
                        local_candidate = local;
                        remote_candidate = remote;
                        path = (l->type == "relay" || r->type == "relay") ? "relay" : "direct";
                        event("selected_pair", "\"path\":" + json_string(path) +
                                                   ",\"local\":" + json_string(local_candidate) +
                                                   ",\"remote\":" + json_string(remote_candidate));
                    }
                }
            }
            for (int sent = 0; sent < 16 && !outbound.empty(); ++sent) {
                auto encrypted = cipher.seal(1, outbound.front());
                if (juice_send(agent.get(), reinterpret_cast<const char *>(encrypted.data()),
                               encrypted.size()) != 0)
                    break;
                if (outbound.front()[0] == 5)
                    finish_ack_sent = true;
                outbound.pop_front();
            }
            if (now >= next_ping && replies.size() < rounds) {
                std::uint32_t id = 0;
                while (replies.count(id))
                    ++id;
                auto encrypted = cipher.seal(1, message(1, id, payload));
                (void)juice_send(agent.get(), reinterpret_cast<const char *>(encrypted.data()),
                                 encrypted.size());
                next_ping = now + std::chrono::milliseconds(180);
            }
            if (replies.size() == rounds && peer_ids.size() == rounds && outbound.empty())
                local_finish = true;
            if (local_finish && now >= next_finish) {
                auto encrypted = cipher.seal(1, message(4, rounds));
                (void)juice_send(agent.get(), reinterpret_cast<const char *>(encrypted.data()),
                                 encrypted.size());
                next_finish = now + std::chrono::milliseconds(200);
            }
        }
        if (local_finish && remote_finish && finish_ack && finish_ack_sent && outbound.empty()) {
            if (complete_since == Clock::time_point{})
                complete_since = now;
            if (now - complete_since >= std::chrono::seconds(2)) {
                linger_done = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    const bool success = local_finish && remote_finish && finish_ack && finish_ack_sent && linger_done &&
                         outbound.empty() && path != "none";
    const auto result =
        "{\"status\":" + json_string(success ? "PASS" : "FAIL") +
        ",\"manual\":true,\"role\":" + json_string(role) + ",\"path\":" + json_string(path) +
        ",\"echo_verified\":" + std::to_string(replies.size()) +
        ",\"peer_ping_unique\":" + std::to_string(peer_ids.size()) +
        ",\"completion_handshake\":" + (local_finish && remote_finish && finish_ack ? "true" : "false") +
        ",\"completion_linger_served\":" + (linger_done ? "true" : "false") +
        ",\"encrypted_data\":\"AES-256-GCM\",\"same_ice_socket\":true,\"rejected_data_packets\":" +
        std::to_string(rejected) + ",\"local_candidate\":" + json_string(local_candidate) +
        ",\"remote_candidate\":" + json_string(remote_candidate) + "}";
    event("result", "\"result\":" + result);
    if (args.has("--result")) {
        std::ofstream file(args.get("--result"), std::ios::binary);
        if (!file || !(file << result << '\n'))
            throw std::runtime_error("Manual result file write failed");
    }
    agent.reset();
    return success ? 0 : 2;
}
int run_manual_pair(const Args &args) {
    try {
        return manual_pair_impl(args);
    } catch (const std::exception &error) {
        try {
            if (args.has("--result")) {
                std::ofstream file(args.get("--result"), std::ios::binary);
                file << "{\"status\":\"FAIL\",\"manual\":true,\"error\":" << json_string(error.what())
                     << "}\n";
            }
        } catch (...) {
        }
        throw;
    }
}
} // namespace p2p
