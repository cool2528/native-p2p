#include "p2p/session.hpp"
#include "p2p/transfer.hpp"
#include "p2p/util.hpp"
#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>

namespace {
using namespace p2p;
void help() {
    std::cout
        << "p2p_sdk_demo --role offer|answer --room ROOM [options]\n"
           "  --preset NAME            default free-direct-norelay (see sdk_config)\n"
           "  --signal HOST:PORT       default 127.0.0.1:39001 (broker rendezvous)\n"
           "  --plain | --ca FILE --server-name NAME | --https-proxy HOST:PORT\n"
           "  --token-env NAME         broker token env (default P2P_SIGNAL_TOKEN, optional)\n"
           "  --key-env NAME           64-hex PSK env (default P2P_ROOM_KEY)\n"
           "  --identity-seed-env NAME 64-hex Ed25519 seed env (public-beta preset)\n"
           "  --peer-identity-env NAME 64-hex peer identity public key env (public-beta)\n"
           "  --lan-target IP          directed LAN discovery target (default broadcast)\n"
           "  --stun HOST:PORT         repeatable; replaces preset STUN pool\n"
           "  --turn HOST:PORT         TURN endpoint; creds from --turn-user-env/--turn-pass-env\n"
           "  --turn-issuer URL        fetch short-lived TURN creds from issuer before connect\n"
           "  --fetch-only             fetch TURN creds from --turn-issuer and exit (no password printed)\n"
           "  --message TEXT           datagram sent once connected (default hello-sdk)\n"
           "  --expect TEXT            succeed when a datagram equals TEXT (or echo:TEXT form)\n"
           "  --echo                   echo received datagrams back as echo:<data>\n"
           "  --exit-after-echo        exit successfully after echoing one datagram\n"
           "  --bind IP --timeout SECONDS (default 20)\n"
           "  --send-file PATH         send a file once connected (transfer layer; resumable)\n"
           "  --recv-dir DIR           save received files under DIR (.np2p.part/.state resume)\n"
           "  --chunk-size BYTES       transfer chunk size, default 4194304 (max 16777216)\n"
           "  --allow-relay-bulk       permit bulk sends on relay paths (default: refuse over budget)\n";
}
std::array<std::uint8_t, 32> hex32(const std::string &text) {
    const auto key = key_from_hex(text);
    std::array<std::uint8_t, 32> out{};
    std::copy(key.begin(), key.end(), out.begin());
    return out;
}
} // namespace

int main(int argc, char **argv) {
    try {
        Args args(argc, argv);
        args.validate({"--help", "--role", "--room", "--preset", "--signal", "--plain", "--ca",
                       "--server-name", "--token-env", "--https-proxy", "--key-env",
                       "--identity-seed-env", "--peer-identity-env", "--lan-target", "--stun",
                       "--turn", "--turn-user-env", "--turn-pass-env", "--turn-issuer",
                       "--fetch-only", "--message", "--expect", "--echo", "--exit-after-echo",
                       "--bind", "--timeout", "--send-file", "--recv-dir", "--chunk-size",
                       "--allow-relay-bulk"});
        if (args.has("--help")) {
            help();
            return 0;
        }
        const std::string issuer_url = args.get("--turn-issuer");
        const std::string bearer = env(args.get("--token-env", "P2P_SIGNAL_TOKEN"), false);
        if (args.has("--fetch-only")) {
            if (issuer_url.empty())
                throw std::invalid_argument("--fetch-only requires --turn-issuer URL");
            const auto creds = fetch_turn_credentials(issuer_url, bearer);
            std::cout << "{\"status\":\"PASS\",\"host\":" << json_string(creds.host)
                      << ",\"port\":" << creds.port << ",\"username\":" << json_string(creds.username)
                      << "}" << std::endl; // password intentionally never printed
            return 0;
        }
        SessionConfig cfg;
        cfg.sdk = sdk_preset(args.has("--preset")
                                 ? sdk_preset_from_string(args.get("--preset"))
                                 : SdkPreset::FreeDirectNoRelay);
        const std::string role = args.get("--role");
        if (role != "offer" && role != "answer")
            throw std::invalid_argument("--role must be offer or answer");
        cfg.offer = role == "offer";
        cfg.room = args.get("--room");
        if (cfg.room.empty())
            throw std::invalid_argument("--room is required");
        cfg.connect_timeout_seconds = integer(args.get("--timeout", "20"), 3, 300);
        if (args.has("--signal")) {
            const auto ep = endpoint(args.get("--signal"));
            cfg.signal_host = ep.host;
            cfg.signal_port = ep.port;
        }
        cfg.signal_plain = args.has("--plain");
        cfg.signal_ca_file = args.get("--ca");
        cfg.signal_server_name = args.get("--server-name");
        cfg.https_proxy = args.get("--https-proxy");
        cfg.signal_token = bearer;
        cfg.bind_address = args.get("--bind");
        if (args.has("--lan-target"))
            cfg.lan_discovery_target = args.get("--lan-target");
        const auto stun_args = args.all("--stun");
        if (!stun_args.empty()) {
            cfg.sdk.stun_pool.clear();
            for (const auto &text : stun_args)
                cfg.sdk.stun_pool.push_back(endpoint(text));
        }
        if (cfg.sdk.identity_mode == IdentityMode::X25519Identity) {
            cfg.identity_seed = hex32(env(args.get("--identity-seed-env", "P2P_IDENTITY_SEED")));
            cfg.peer_identity_public =
                hex32(env(args.get("--peer-identity-env", "P2P_PEER_IDENTITY")));
            cfg.pairing_confirm = [](const std::string &sas) {
                event("pairing_sas", "\"sas\":" + json_string(sas));
                return true;
            };
        } else {
            cfg.psk = key_from_hex(env(args.get("--key-env", "P2P_ROOM_KEY")));
        }
        std::string turn_host;
        std::uint16_t turn_port = 3478;
        if (args.has("--turn")) {
            const auto ep = endpoint(args.get("--turn"));
            turn_host = ep.host;
            turn_port = ep.port;
            const std::string user = env(args.get("--turn-user-env", "P2P_TURN_USER"));
            const std::string pass = env(args.get("--turn-pass-env", "P2P_TURN_PASS"));
            cfg.sdk.turn_credential_provider = [turn_host, turn_port, user, pass] {
                return TurnCredentials{turn_host, turn_port, user, pass};
            };
            if (cfg.sdk.relay_mode == RelayMode::Off)
                cfg.sdk.relay_mode = RelayMode::SelfHostedTurn;
            if (cfg.sdk.relay_mode == RelayMode::SelfHostedTurn) {
                cfg.sdk.self_hosted_turn_host = turn_host;
                cfg.sdk.self_hosted_turn_port = turn_port;
            }
        }
        if (!issuer_url.empty()) {
            cfg.sdk.turn_credential_provider = [issuer_url, bearer] {
                return fetch_turn_credentials(issuer_url, bearer);
            };
            if (cfg.sdk.relay_mode == RelayMode::Off)
                cfg.sdk.relay_mode = RelayMode::ManagedTurn;
        }

        std::atomic<int> received{0};
        std::atomic<int> echoed{0};
        std::atomic<bool> expect_ok{false};
        std::atomic<bool> failed{false};
        std::string expect = args.get("--expect");
        std::unique_ptr<Session> session;
        SessionCallbacks cb;
        cb.on_state = [](const std::string &state) { event("session_state", "\"state\":" + json_string(state)); };
        cb.on_path = [](const std::string &path) { event("session_path", "\"path\":" + json_string(path)); };
        cb.on_error = [&](const std::string &error) {
            failed = true;
            event("session_error", "\"error\":" + json_string(error));
        };
        cb.on_datagram = [&](const Bytes &data) {
            const std::string text(data.begin(), data.end());
            ++received;
            event("datagram", "\"data\":" + json_string(text));
            if (text == expect)
                expect_ok = true;
            if (args.has("--echo") && session) {
                Bytes echo{'e', 'c', 'h', 'o', ':'};
                echo.insert(echo.end(), data.begin(), data.end());
                if (session->send_datagram(echo))
                    ++echoed;
            }
        };
        session = std::make_unique<Session>(std::move(cfg), std::move(cb));
        const bool transfer_mode = args.has("--send-file") || args.has("--recv-dir");
        std::atomic<int> transfer_completed{0};
        std::atomic<int> transfer_errors{0};
        std::unique_ptr<TransferManager> transfer;
        if (transfer_mode) {
            TransferConfig tcfg;
            tcfg.save_dir = args.get("--recv-dir");
            if (args.has("--chunk-size"))
                tcfg.chunk_size =
                    static_cast<std::uint32_t>(integer(args.get("--chunk-size"), 1024, 16 * 1024 * 1024));
            tcfg.allow_relay_bulk = args.has("--allow-relay-bulk");
            TransferCallbacks tcb;
            tcb.on_offer = [](const TransferMeta &meta) {
                event("transfer_offer", "\"transfer_id\":" + std::to_string(meta.transfer_id) +
                                            ",\"name\":" + json_string(meta.name) +
                                            ",\"total_size\":" + std::to_string(meta.total_size) +
                                            ",\"chunk_count\":" + std::to_string(meta.chunk_count) +
                                            ",\"resume_from_bytes\":" +
                                            std::to_string(meta.resume_from_bytes));
                return true;
            };
            tcb.on_progress = [](std::uint64_t tid, std::uint64_t done, std::uint64_t total, double speed) {
                event("transfer_progress", "\"transfer_id\":" + std::to_string(tid) +
                                               ",\"done_bytes\":" + std::to_string(done) +
                                               ",\"total_bytes\":" + std::to_string(total) +
                                               ",\"speed_bps\":" + std::to_string(static_cast<long long>(speed)));
            };
            tcb.on_complete = [&](std::uint64_t tid, const std::string &path, const std::string &sha) {
                ++transfer_completed;
                event("transfer_complete", "\"transfer_id\":" + std::to_string(tid) +
                                               ",\"path\":" + json_string(path) +
                                               ",\"sha256\":" + json_string(sha));
            };
            tcb.on_error = [&](std::uint64_t tid, const std::string &error) {
                ++transfer_errors;
                event("transfer_error", "\"transfer_id\":" + std::to_string(tid) +
                                            ",\"error\":" + json_string(error));
            };
            transfer = std::make_unique<TransferManager>(*session, std::move(tcfg), std::move(tcb));
        }
        session->start();
        const Bytes message_text = [&] {
            const std::string text = args.get("--message", "hello-sdk");
            return Bytes(text.begin(), text.end());
        }();
        bool sent = false;
        bool file_started = false;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::seconds(integer(args.get("--timeout", "20"), 3, 300));
        bool success = false;
        while (std::chrono::steady_clock::now() < deadline) {
            if (transfer_mode && transfer_errors.load() > 0 && transfer_completed.load() == 0)
                break;
            if (failed.load())
                break;
            if (session->connected() && !sent && !args.has("--echo") && !transfer_mode) {
                sent = session->send_datagram(message_text);
            }
            if (transfer_mode && session->connected() && !file_started && args.has("--send-file")) {
                file_started = true;
                const std::uint64_t tid = transfer->send_file(args.get("--send-file"));
                event("transfer_started", "\"transfer_id\":" + std::to_string(tid) +
                                              ",\"file\":" + json_string(args.get("--send-file")) +
                                              ",\"path\":" + json_string(session->selected_path()) +
                                              ",\"data_plane\":" + json_string(session->diagnostics().data_plane));
                if (tid == 0)
                    break;
            }
            if (transfer_mode && transfer_completed.load() >= 1) {
                // Grace period so the peer's DONE/ACK flight lands before exit:
                // stopping immediately can drop still-queued outbound frames.
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                success = true;
                break;
            }
            if (args.has("--expect") && expect_ok.load()) {
                success = true;
                break;
            }
            if (args.has("--echo") && args.has("--exit-after-echo") && echoed.load() >= 1) {
                // Grace period: let the worker actually transmit the echo
                // (stop() may drop still-queued outbound datagrams).
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                success = true;
                break;
            }
            if (session->connected() && sent && !args.has("--expect") && !args.has("--echo")) {
                // Brief grace period for the peer to receive before reporting.
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                success = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        const std::string path = session->selected_path();
        const std::string data_plane = session->diagnostics().data_plane;
        transfer.reset();
        session->stop();
        std::cout << "{\"status\":" << json_string(success ? "PASS" : "FAIL")
                  << ",\"path\":" << json_string(path) << ",\"data_plane\":" << json_string(data_plane)
                  << ",\"transfers_completed\":" << transfer_completed.load()
                  << ",\"transfer_errors\":" << transfer_errors.load() << ",\"received\":" << received.load()
                  << ",\"echoed\":" << echoed.load() << "}" << std::endl;
        return success ? 0 : 2;
    } catch (const std::exception &e) {
        event("fatal", "\"error\":" + json_string(e.what()));
        return 1;
    }
}
