#include "nativep2p/nativep2p.h"
#include "nativep2p/external.h"
#include "p2p/session.hpp"
#include "p2p/signaling.hpp"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>
namespace {
using namespace p2p;
int checks = 0;
void check(bool b, const char *m) {
    ++checks;
    if (!b)
        throw std::runtime_error(m);
}
template <typename F> bool wait_until(F &&pred, int seconds) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}
std::uint16_t free_tcp_port() {
#ifdef _WIN32
    WSADATA data{};
    WSAStartup(MAKEWORD(2, 2), &data);
#endif
    const int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0)
        throw std::runtime_error("free port bind failed");
    socklen_t len = sizeof(addr);
    ::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    const std::uint16_t port = ntohs(addr.sin_port);
#ifdef _WIN32
    closesocket(fd);
    WSACleanup();
#else
    ::close(fd);
#endif
    return port;
}
struct Recorder {
    std::mutex mutex;
    std::vector<p2p::Bytes> datagrams;
    std::string stream_bytes;
    bool stream_eof = false;
    std::string sas;
    std::string error;
    std::string path;
    std::size_t datagram_count() {
        std::lock_guard<std::mutex> lock(mutex);
        return datagrams.size();
    }
};

// A silent first STUN server must not consume the entire gathering window.
struct SilentStun {
    decltype(::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    std::string address;
    SilentStun() {
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto *addr = reinterpret_cast<sockaddr *>(&bind_addr);
        socklen_t size = sizeof(bind_addr);
        check(::bind(fd, addr, size) == 0 && ::getsockname(fd, addr, &size) == 0, "STUN fixture bind");
        address = "127.0.0.1:" + std::to_string(ntohs(bind_addr.sin_port));
    }
    ~SilentStun() {
#ifdef _WIN32
        closesocket(fd);
#else
        ::close(fd);
#endif
    }
    bool probed() const {
        fd_set read{};
        FD_ZERO(&read);
        FD_SET(fd, &read);
        timeval timeout{};
        return ::select(static_cast<int>(fd) + 1, &read, nullptr, nullptr, &timeout) == 1;
    }
};

struct CCallbacks {
    static void on_datagram(void *user, const std::uint8_t *data, std::size_t len) {
        auto *rec = static_cast<Recorder *>(user);
        std::lock_guard<std::mutex> lock(rec->mutex);
        rec->datagrams.emplace_back(data, data + len);
    }
    static void on_error(void *user, const char *error) {
        auto *rec = static_cast<Recorder *>(user);
        std::lock_guard<std::mutex> lock(rec->mutex);
        rec->error = error;
    }
};

p2p::SessionConfig broker_config(const std::string &room, bool offer, std::uint16_t port) {
    p2p::SessionConfig cfg;
    cfg.sdk = sdk_preset(SdkPreset::FreeDirectNoRelay);
    cfg.sdk.stun_pool.clear(); // loopback: host candidates only, no DNS/network needed
    cfg.sdk.prediction_mode = PredictionMode::Off;
    cfg.signal_host = "127.0.0.1";
    cfg.signal_port = port;
    cfg.signal_plain = true;
    cfg.room = room;
    cfg.offer = offer;
    cfg.connect_timeout_seconds = 30;
    for (std::size_t i = 0; i < cfg.psk.size(); ++i)
        cfg.psk[i] = static_cast<std::uint8_t>(i * 7 + 3);
    return cfg;
}
} // namespace

int run_session_tests() {
    using namespace p2p;
    // Broker thread (plain loopback) shared by the broker-based cases.
    const std::uint16_t broker_port = free_tcp_port();
    std::thread broker_thread([](std::uint16_t port) {
        try {
            BrokerConfig broker;
            broker.bind = "127.0.0.1";
            broker.port = port;
            broker.plain = true;
            broker.run_seconds = 240;
            run_broker(broker);
        } catch (const std::exception &e) {
            std::cerr << "session test broker: " << e.what() << '\n';
        }
    }, broker_port);
    broker_thread.detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    // --- Case 1: PSK datagram echo over the broker rendezvous ---
    {
        Recorder offer_rec, answer_rec;
        std::unique_ptr<Session> offer, answer;
        SessionCallbacks offer_cb, answer_cb;
        offer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.datagrams.push_back(data);
        };
        offer_cb.on_error = [&](const std::string &e) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.error = e;
        };
        offer_cb.on_path = [&](const std::string &p) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.path = p;
        };
        answer_cb.on_datagram = [&](const Bytes &data) {
            {
                std::lock_guard<std::mutex> lock(answer_rec.mutex);
                answer_rec.datagrams.push_back(data);
            }
            if (answer) {
                Bytes echo{'e', 'c', 'h', 'o', ':'};
                echo.insert(echo.end(), data.begin(), data.end());
                (void)answer->send_datagram(echo);
            }
        };
        answer_cb.on_error = [&](const std::string &e) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.error = e;
        };
        offer = std::make_unique<Session>(broker_config("sess-psk-1", true, broker_port), offer_cb);
        answer = std::make_unique<Session>(broker_config("sess-psk-1", false, broker_port), answer_cb);
        offer->start();
        answer->start();
        check(wait_until([&] { return offer->connected() && answer->connected(); }, 15),
              "PSK sessions did not connect");
        check(offer->send_datagram(Bytes{'h', 'i'}), "send_datagram rejected");
        check(wait_until([&] { return offer_rec.datagram_count() == 1; }, 10),
              "datagram echo missing");
        {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            check(offer_rec.datagrams.front() ==
                      Bytes({'e', 'c', 'h', 'o', ':', 'h', 'i'}),
                  "datagram echo payload wrong");
            check(offer_rec.path == "direct", "PSK session path not direct");
        }
        offer->stop();
        answer->stop();
    }

    // --- Case 2: X25519 identity, SAS confirm, reliable stream under loss ---
    {
        std::array<std::uint8_t, 32> seed_a{}, seed_b{};
        for (std::size_t i = 0; i < 32; ++i) {
            seed_a[i] = static_cast<std::uint8_t>(i + 11);
            seed_b[i] = static_cast<std::uint8_t>(250 - i);
        }
        const auto id_a = identity_from_seed(seed_a);
        const auto id_b = identity_from_seed(seed_b);
        Recorder offer_rec, answer_rec;
        SessionCallbacks offer_cb, answer_cb;
        answer_cb.on_stream_data = [&](std::uint32_t, const Bytes &data) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.stream_bytes.append(reinterpret_cast<const char *>(data.data()), data.size());
        };
        answer_cb.on_stream_eof = [&](std::uint32_t) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.stream_eof = true;
        };
        answer_cb.on_error = [&](const std::string &e) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.error = e;
        };
        offer_cb.on_error = [&](const std::string &e) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.error = e;
        };
        auto xcfg = [&](bool is_offer, const std::array<std::uint8_t, 32> &peer_pub) {
            auto cfg = broker_config("sess-x25519-1", is_offer, broker_port);
            cfg.sdk.identity_mode = IdentityMode::X25519Identity;
            cfg.sdk.transport_mode = TransportMode::ReliableStream;
            cfg.identity_seed = is_offer ? seed_a : seed_b;
            cfg.peer_identity_public = peer_pub;
            cfg.test_drop_percent = 25;
            cfg.test_drop_seed = is_offer ? 42 : 43;
            return cfg;
        };
        auto offer_cfg = xcfg(true, id_b.public_key);
        offer_cfg.pairing_confirm = [&](const std::string &sas) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.sas = sas;
            return true;
        };
        auto answer_cfg = xcfg(false, id_a.public_key);
        answer_cfg.pairing_confirm = [&](const std::string &sas) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.sas = sas;
            return true;
        };
        Session offer{offer_cfg, std::move(offer_cb)};
        Session answer{answer_cfg, std::move(answer_cb)};
        check(offer.identity_public_key() == id_a.public_key, "offer identity pub mismatch");
        offer.start();
        answer.start();
        check(wait_until([&] { return offer.connected() && answer.connected(); }, 15),
              "X25519 sessions did not connect");
        {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            std::lock_guard<std::mutex> lock2(answer_rec.mutex);
            check(!offer_rec.sas.empty() && offer_rec.sas == answer_rec.sas, "SAS mismatch");
        }
        Bytes payload(100000);
        for (std::size_t i = 0; i < payload.size(); ++i)
            payload[i] = static_cast<std::uint8_t>(i % 251);
        check(offer.stream_write(7, payload), "stream_write rejected");
        check(offer.stream_close(7), "stream_close rejected");
        check(wait_until(
                  [&] {
                      std::lock_guard<std::mutex> lock(answer_rec.mutex);
                      return answer_rec.stream_bytes.size() == payload.size() && answer_rec.stream_eof;
                  },
                  60),
              "reliable stream under 25% loss did not complete");
        {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            check(answer_rec.stream_bytes.size() == payload.size() &&
                      std::memcmp(answer_rec.stream_bytes.data(), payload.data(), payload.size()) == 0,
                  "reliable stream payload corrupted");
            check(answer_rec.error.empty(), "answer session error during stream test");
        }
        check(wait_until([&] { return offer.diagnostics().data_plane == "quic-v1"; }, 5),
              "stream did not run over QUIC data plane");
        offer.stop();
        answer.stop();
    }

    // --- Case 3: LAN discovery rendezvous (directed loopback target) ---
    {
        Recorder offer_rec, answer_rec;
        SessionCallbacks offer_cb, answer_cb;
        offer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.datagrams.push_back(data);
        };
        answer_cb.on_error = [&](const std::string &e) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.error = e;
        };
        auto lan_cfg = [&](bool is_offer) {
            auto cfg = broker_config("sess-lan-1", is_offer, broker_port);
            cfg.sdk = sdk_preset(SdkPreset::LanOnly);
            cfg.lan_discovery_target = "127.0.0.1";
            cfg.connect_timeout_seconds = 20;
            for (std::size_t i = 0; i < cfg.psk.size(); ++i)
                cfg.psk[i] = static_cast<std::uint8_t>(i * 3 + 5);
            return cfg;
        };
        Session offer{lan_cfg(true), offer_cb};
        Session answer{lan_cfg(false), answer_cb};
        offer.start();
        answer.start();
        check(wait_until([&] { return offer.connected() && answer.connected(); }, 20),
              "LAN sessions did not connect");
        check(answer.send_datagram(Bytes{'l', 'a', 'n'}), "LAN send rejected");
        check(wait_until([&] { return offer_rec.datagram_count() == 1; }, 10),
              "LAN datagram missing");
        offer.stop();
        answer.stop();
    }

    // --- Case 4: pure C ABI (the interface mobile/desktop hosts embed) ---
    {
        Recorder offer_rec, answer_rec;
        const auto base = broker_config("sess-cabi-1", true, broker_port);
        const std::string psk_hex = hex(base.psk.data(), base.psk.size());
        auto make_cfg = [&](bool is_offer, Recorder *rec) {
            np2p_config_t ccfg{};
            ccfg.preset = "free-direct-norelay";
            ccfg.signal_host = "127.0.0.1";
            ccfg.signal_port = broker_port;
            ccfg.signal_plain = 1;
            ccfg.room = "sess-cabi-1";
            ccfg.offer = is_offer ? 1 : 0;
            ccfg.psk_hex = psk_hex.c_str();
            ccfg.connect_timeout_seconds = 30;
            ccfg.on_datagram = &CCallbacks::on_datagram;
            ccfg.on_error = &CCallbacks::on_error;
            ccfg.user = rec;
            return ccfg;
        };
        const auto ocfg = make_cfg(true, &offer_rec);
        const auto acfg = make_cfg(false, &answer_rec);
        np2p_engine_t *eoffer = np2p_engine_create(&ocfg);
        np2p_engine_t *eanswer = np2p_engine_create(&acfg);
        check(eoffer && eanswer, "C ABI create failed");
        check(np2p_engine_start(eoffer) == 0 && np2p_engine_start(eanswer) == 0, "C ABI start failed");
        check(wait_until([&] { return np2p_connected(eoffer) && np2p_connected(eanswer); }, 15),
              "C ABI sessions did not connect");
        const std::uint8_t payload[4] = {'c', 'a', 'b', 'i'};
        check(np2p_send_datagram(eoffer, payload, sizeof(payload)) == 0, "C ABI send failed");
        check(wait_until([&] { return answer_rec.datagram_count() == 1; }, 10),
              "C ABI datagram missing");
        check(std::string_view(np2p_version()).size() > 0, "C ABI version empty");
        np2p_engine_destroy(eoffer);
        np2p_engine_destroy(eanswer);
    }

    // --- Case 5: stream backpressure is bounded and reported ---
    {
        auto cfg = broker_config("sess-bp-1", true, broker_port);
        cfg.stream_queue_limit_bytes = 1024;
        Session session(cfg, SessionCallbacks{});
        check(session.stream_write(1, Bytes(600, 0xAB)), "backpressure first write rejected");
        check(!session.stream_write(1, Bytes(600, 0xCD)), "backpressure limit not enforced");
        check(session.stream_write(2, Bytes(424, 0xEF)), "backpressure exact-limit write rejected");
    }

    // --- Case 6: diagnostics snapshot + restart re-pairing ---
    {
        Recorder offer_rec, answer_rec;
        std::atomic<int> offer_error_code{-1};
        SessionCallbacks offer_cb, answer_cb;
        offer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.datagrams.push_back(data);
        };
        offer_cb.on_error_code = [&](SessionError code, const std::string &) {
            offer_error_code = static_cast<int>(code);
        };
        answer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(answer_rec.mutex);
            answer_rec.datagrams.push_back(data);
        };
        Session offer{broker_config("sess-restart-1", true, broker_port), offer_cb};
        Session answer{broker_config("sess-restart-1", false, broker_port), answer_cb};
        offer.start();
        answer.start();
        check(wait_until([&] { return offer.connected() && answer.connected(); }, 15),
              "restart-case sessions did not connect");
        check(offer.send_datagram(Bytes{'b', '1'}), "pre-restart send rejected");
        check(wait_until([&] { return answer_rec.datagram_count() == 1; }, 10),
              "pre-restart datagram missing");
        check(wait_until(
                  [&] {
                      const auto diag = offer.diagnostics();
                      return diag.path == "direct" && diag.ice_candidate_pairs >= 1 &&
                             diag.datagrams_sent >= 1 && !diag.selected_remote.empty();
                  },
                  8),
              "diagnostics snapshot incomplete");
        const auto diag = offer.diagnostics();
        check(diag.selected_remote.find("candidate:") != std::string::npos,
              "diagnostics selected_remote malformed");
        offer.restart();
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        answer.restart();
        check(wait_until([&] { return offer.connected() && answer.connected(); }, 15),
              "sessions did not reconnect after restart");
        check(offer.send_datagram(Bytes{'b', '2'}), "post-restart send rejected");
        check(wait_until([&] { return answer_rec.datagram_count() == 2; }, 10),
              "post-restart datagram missing");
        check(offer_error_code.load() == -1, "unexpected error during restart case");
        offer.stop();
        answer.stop();
    }

    // --- Case 7: wrong PSK surfaces the structured AuthFailed code ---
    {
        Recorder rec;
        std::atomic<int> code{-1};
        SessionCallbacks cb;
        cb.on_error_code = [&](SessionError c, const std::string &message) {
            code = static_cast<int>(c);
            std::lock_guard<std::mutex> lock(rec.mutex);
            rec.error = message;
        };
        auto answer_cfg = broker_config("sess-auth-1", false, broker_port);
        answer_cfg.psk[0] ^= 0xFF;
        Session offer{broker_config("sess-auth-1", true, broker_port), cb};
        Session answer{answer_cfg, SessionCallbacks{}};
        offer.start();
        answer.start();
        check(wait_until([&] { return code.load() == static_cast<int>(SessionError::AuthFailed); }, 15),
              "wrong-PSK did not surface AuthFailed");
        offer.stop();
        answer.stop();
    }

    // --- Case 8: broker idle timeout drops silent joined clients ---
    {
        const std::uint16_t idle_port = free_tcp_port();
        std::thread idle_broker([](std::uint16_t port) {
            try {
                BrokerConfig broker;
                broker.bind = "127.0.0.1";
                broker.port = port;
                broker.plain = true;
                broker.idle_timeout_ms = 1200;
                broker.run_seconds = 30;
                run_broker(broker);
            } catch (...) {
            }
        }, idle_port);
        idle_broker.detach();
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        SignalChannel::Config sc;
        sc.host = "127.0.0.1";
        sc.port = idle_port;
        sc.plain = true;
        sc.timeout_ms = 10000;
        SignalChannel offer(sc), answer(sc);
        offer.send(make_hello("idle-room", "offer", ""));
        answer.send(make_hello("idle-room", "answer", ""));
        auto ready = [](SignalChannel &channel) {
            for (int i = 0; i < 50; ++i) {
                auto frame = channel.receive(200);
                if (frame && is_ready(*frame))
                    return true;
            }
            return false;
        };
        check(ready(offer) && ready(answer), "idle-case READY not received");
        std::this_thread::sleep_for(std::chrono::milliseconds(2000));
        auto frame = offer.receive(3000);
        check(frame && is_error(*frame), "idle client was not dropped by broker");
    }

    // --- Case 9: PSK restart against a brand-new peer (zero-key regression) ---
    // If restart() reused a cleansed (all-zero) PSK, this handshake would
    // fail AuthFailed instead of connecting with the real key.
    {
        Recorder offer_rec, answer1_rec, answer2_rec;
        SessionCallbacks offer_cb, answer_cb;
        offer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.datagrams.push_back(data);
        };
        answer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(answer1_rec.mutex);
            answer1_rec.datagrams.push_back(data);
        };
        Session offer{broker_config("sess-psk-restart", true, broker_port), offer_cb};
        auto answer1 = std::make_unique<Session>(
            broker_config("sess-psk-restart", false, broker_port), answer_cb);
        offer.start();
        answer1->start();
        check(wait_until([&] { return offer.connected() && answer1->connected(); }, 15),
              "case9 initial connect failed");
        check(offer.send_datagram(Bytes{'o', 'n', 'e'}), "case9 first send rejected");
        check(wait_until([&] { return answer1_rec.datagram_count() == 1; }, 10),
              "case9 first datagram missing");
        answer1->stop();
        answer1.reset();
        offer.restart();
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        SessionCallbacks answer2_cb;
        answer2_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(answer2_rec.mutex);
            answer2_rec.datagrams.push_back(data);
        };
        Session answer2{broker_config("sess-psk-restart", false, broker_port), answer2_cb};
        answer2.start();
        check(wait_until([&] { return offer.connected() && answer2.connected(); }, 15),
              "case9 reconnect after restart failed (PSK lost?)");
        check(offer.send_datagram(Bytes{'t', 'w', 'o'}), "case9 second send rejected");
        check(wait_until([&] { return answer2_rec.datagram_count() == 1; }, 10),
              "case9 datagram after restart missing");
        offer.stop();
        answer2.stop();
    }

    // --- Case 10: relay byte budget is enforced in WssRelay mode ---
    {
        Recorder rec;
        std::atomic<int> code{-1};
        SessionCallbacks offer_cb;
        offer_cb.on_error_code = [&](SessionError c, const std::string &message) {
            code = static_cast<int>(c);
            std::lock_guard<std::mutex> lock(rec.mutex);
            rec.error = message;
        };
        auto offer_cfg = broker_config("sess-relaybudget", true, broker_port);
        offer_cfg.sdk.relay_mode = RelayMode::WssRelay;
        offer_cfg.sdk.max_relay_bytes = 1;
        offer_cfg.relay_after_seconds = 0;
        Session offer{offer_cfg, offer_cb};
        auto answer_cfg = broker_config("sess-relaybudget", false, broker_port);
        // Unroutable bind: ICE can never connect, so the offer must fall back
        // to signaling relay (deterministic, unlike a loopback ICE race).
        answer_cfg.bind_address = "192.0.2.1";
        Session answer{answer_cfg, SessionCallbacks{}};
        check(offer.send_datagram(Bytes{'x'}), "case10 queued send rejected");
        offer.start();
        answer.start();
        check(wait_until([&] { return code.load() == static_cast<int>(SessionError::ProtocolError); },
                         15),
              "relay budget did not stop the session");
        {
            std::lock_guard<std::mutex> lock(rec.mutex);
            check(rec.error.find("relay byte budget") != std::string::npos,
                  "relay budget error message mismatch");
        }
        offer.stop();
        answer.stop();
    }

    // --- Case 11: LAN broadcast discovery (default target, no directed IP) ---
    {
        Recorder offer_rec;
        SessionCallbacks offer_cb;
        offer_cb.on_datagram = [&](const Bytes &data) {
            std::lock_guard<std::mutex> lock(offer_rec.mutex);
            offer_rec.datagrams.push_back(data);
        };
        auto lan_cfg = [&](bool is_offer) {
            auto cfg = broker_config("sess-lan-bcast", is_offer, broker_port);
            cfg.sdk = sdk_preset(SdkPreset::LanOnly);
            cfg.connect_timeout_seconds = 20;
            for (std::size_t i = 0; i < cfg.psk.size(); ++i)
                cfg.psk[i] = static_cast<std::uint8_t>(i * 3 + 5);
            return cfg;
        };
        Session offer{lan_cfg(true), offer_cb};
        Session answer{lan_cfg(false), SessionCallbacks{}};
        offer.start();
        answer.start();
        if (!wait_until([&] { return offer.connected() && answer.connected(); }, 20)) {
            // Same-host broadcast loopback delivery is platform-specific
            // (e.g. macOS runners do not deliver it locally); directed LAN
            // discovery is covered strictly by Case 3.
            std::cout << "{\"suite\":\"session_engine_lan_broadcast\",\"status\":\"SKIP\","
                         "\"reason\":\"same-host broadcast not delivered on this platform\"}"
                      << std::endl;
            offer.stop();
            answer.stop();
        } else {
            check(answer.send_datagram(Bytes{'b', 'c'}), "LAN broadcast send rejected");
            check(wait_until([&] { return offer_rec.datagram_count() == 1; }, 10),
                  "LAN broadcast datagram missing");
            offer.stop();
            answer.stop();
        }
    }

    // The room only forwards opaque frames. Both hosts must see the same SAS.
    std::unique_ptr<np2p_identity_t, decltype(&np2p_identity_destroy)> identity(
        np2p_identity_create(), np2p_identity_destroy);
    check(identity != nullptr, "in-memory identity");
    Key retained{}, previous_peer{};
    SilentStun silent, backup;
    const char *stun_servers[] = {silent.address.c_str(), backup.address.c_str()};
    for (int scenario = 0; scenario < 5; ++scenario) {
        struct Host {
            np2p_engine_t *remote = nullptr;
            std::string sas;
            std::atomic<int> error{0};
            bool accept = true;
            bool delivery_failed = false;
        } a, b;
        auto create = [&](Host &host, bool offer) {
            np2p_external_config_v1 config{};
            config.abi_version = NP2P_EXTERNAL_ABI_V1;
            config.room = "external-identity-test";
            // Exchange all authenticated ICE signals but leave no common address family.
            config.bind_address = scenario >= 3 && !offer ? "::1" : "127.0.0.1";
            config.connect_timeout_seconds = scenario == 3 ? 3 : 30;
            if (scenario == 3 && offer) {
                config.stun_servers = stun_servers;
                config.stun_count = 2;
            }
            config.offer = offer;
            config.user = &host;
            config.send_signal = [](void *user, const uint8_t *frame, size_t size) {
                auto &self = *static_cast<Host *>(user);
                if (np2p_external_submit(self.remote, frame, size) != 0)
                    self.delivery_failed = true;
            };
            config.confirm_pairing = [](void *user, const char *sas) -> int {
                auto &self = *static_cast<Host *>(user);
                self.sas = sas;
                return self.accept;
            };
            config.on_error = [](void *user, int code) { static_cast<Host *>(user)->error = code; };
            auto *key = offer ? identity.get() : nullptr;
            auto *engine = scenario == 4 ? np2p_external_create_with_ice_timeout(&config, key, 3)
                                        : np2p_external_create_with_identity(&config, key);
            return std::unique_ptr<np2p_engine_t, decltype(&np2p_engine_destroy)>(engine, np2p_engine_destroy);
        };
        auto offer = create(a, true), answer = create(b, false);
        check(offer && answer, "external create");
        a.remote = answer.get();
        b.remote = offer.get();
        a.accept = scenario != 1;
        Key ka{}, kb{};
        check(np2p_identity_public_key(offer.get(), ka.data()) &&
              np2p_identity_public_key(answer.get(), kb.data()), "external public key");
        if (scenario == 0)
            retained = ka;
        check(ka == retained && kb != previous_peer && kb != ka, "external identity scope");
        previous_peer = kb;
        if (scenario == 2)
            kb[0] ^= 1;
        check(np2p_external_start(offer.get(), kb.data()) == 0 &&
              np2p_external_start(answer.get(), ka.data()) == 0, "external start");
        const bool ready = wait_until([&] {
            return a.error.load() || (np2p_connected(offer.get()) && np2p_connected(answer.get()));
        }, 12);
        const bool connected = np2p_connected(offer.get()) && np2p_connected(answer.get());
        char diag[4096]{};
        np2p_diagnostics_json(offer.get(), diag, sizeof(diag));
        np2p_engine_stop(offer.get());
        np2p_engine_stop(answer.get());
        check(ready, "external session timed out");
        check(np2p_external_submit(answer.get(), ka.data(), ka.size()) < 0, "accepted late frame");
        if (!scenario) {
            check(connected && a.sas.size() == 6 && a.sas == b.sas, "external SAS mismatch");
            check(!a.delivery_failed && !b.delivery_failed, "external frame loss");
            check(std::strstr(diag, "quic-v1") != nullptr, "external QUIC missing");
        } else if (scenario >= 3) {
            check(!connected && a.sas.size() == 6 && a.sas == b.sas, "expected verified peers");
            if (scenario == 3)
                check(silent.probed() && backup.probed(), "first silent STUN server blocked backup probe");
            check(a.error == static_cast<int>(SessionError::IceFailed),
                  "authenticated peers with no common ICE path must report ICE failure");
        } else {
            auto expected = scenario == 1 ? SessionError::PairingRejected : SessionError::AuthFailed;
            check(!connected && a.error == static_cast<int>(expected), "external authentication");
            if (scenario == 2)
                check(a.sas.empty(), "unverified key reached confirmation callback");
        }
    }

    std::cout << "{\"suite\":\"session_engine\",\"status\":\"PASS\",\"checks\":" << checks << "}"
              << std::endl;
    return 0;
}
