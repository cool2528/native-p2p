#include "nativep2p/webrtc.h"
#include <juice/juice.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace std::chrono_literals;

void check(bool ok, const char *what) {
    if (!ok)
        throw std::runtime_error(what);
}

struct Event {
    int kind;
    std::string bytes, mid;
};

struct Peer {
    std::mutex mutex;
    std::condition_variable cv;
    std::deque<Event> events;
    std::unique_ptr<np2p_rtc_t, decltype(&np2p_rtc_destroy)> handle{nullptr, np2p_rtc_destroy};

    static void event(void *user, int kind, const uint8_t *data, size_t n, const char *mid, size_t m) {
        auto &self = *static_cast<Peer *>(user);
        std::lock_guard<std::mutex> lock(self.mutex);
        self.events.push_back({kind, n ? std::string(reinterpret_cast<const char *>(data), n) : "",
                               m ? std::string(mid, m) : ""});
        self.cv.notify_one();
    }

    explicit Peer(bool offer, const np2p_rtc_turn_v1 *turn = nullptr) {
        np2p_rtc_config_v1 config{};
        config.abi_version = NP2P_RTC_ABI_V1;
        config.bind_address = "127.0.0.1";
        config.high_water = 128 * 1024;
        config.offer = offer;
        config.user = this;
        config.on_event = event;
        handle.reset(turn ? np2p_rtc_create_turn(&config, turn, 1) : np2p_rtc_create(&config));
        check(handle && np2p_rtc_start(handle.get()) == 0, "start");
    }

    Event next(int kind) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        std::unique_lock<std::mutex> lock(mutex);
        for (;;) {
            check(cv.wait_until(lock, deadline, [&] { return !events.empty(); }), "event timeout");
            auto e = std::move(events.front());
            events.pop_front();
            check(e.kind != NP2P_RTC_ERROR, "connection error");
            if (e.kind == kind && (kind != NP2P_RTC_STATE || e.bytes == "open"))
                return e;
        }
    }

    void signal_to(Peer &other, bool offer, bool relay = false) {
        auto sdp = next(offer ? NP2P_RTC_OFFER : NP2P_RTC_ANSWER);
        // Local events must be in order. Intentionally reverse them in transit.
        auto ice = next(NP2P_RTC_CANDIDATE);
        if (relay)
            check(ice.bytes.find(" typ relay") != std::string::npos &&
                  sdp.bytes.find(" typ host") == std::string::npos, "direct candidate in TURN offer");
        auto *remote = other.handle.get();
        check(np2p_rtc_candidate(remote, ice.bytes.c_str(), ice.mid.c_str()) == 0, "early ICE");
        check(np2p_rtc_candidate(remote, "", ice.mid.c_str()) == 0, "end-of-candidates");
        check(np2p_rtc_description(remote, offer, sdp.bytes.c_str()) == 0, "remote SDP");
        check(np2p_rtc_description(remote, offer, sdp.bytes.c_str()) < 0, "duplicate SDP accepted");
    }

    int send(const std::string &bytes, bool binary) const {
        return np2p_rtc_send(handle.get(), reinterpret_cast<const uint8_t *>(bytes.data()),
                             bytes.size(), binary);
    }

    np2p_rtc_stats_v1 stats() const {
        np2p_rtc_stats_v1 out{};
        check(np2p_rtc_get_stats(handle.get(), &out) == 0, "stats");
        return out;
    }
};

struct Server {
    std::unique_ptr<juice_server_t, decltype(&juice_server_destroy)> server{nullptr, juice_server_destroy};
    Server() {
        juice_server_credentials_t credential{"test", "local-only", 4};
        juice_server_config_t cfg{};
        cfg.bind_address = cfg.external_address = "127.0.0.1";
        cfg.max_allocations = cfg.max_peers = 4;
        cfg.credentials = &credential;
        cfg.credentials_count = 1;
        cfg.realm = "local";
        server.reset(juice_server_create(&cfg));
        check(bool(server), "local STUN/TURN server");
    }
    uint16_t port() const { return juice_server_get_port(server.get()); }
};

void observe_ice() {
    Server a, b;
    Peer peer(true);
    peer.next(NP2P_RTC_CANDIDATE);
    auto *handle = peer.handle.get();
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    for (const auto port : {a.port(), b.port()}) {
        int result;
        while ((result = np2p_rtc_probe_stun(handle, "127.0.0.1", port)) == 0 &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(5ms);
        check(result == 1, "same-socket probe");
    }
    check(np2p_rtc_probe_stun(handle, "127.0.0.1", a.port()) < 0, "duplicate probe");
    while (peer.stats().mappings_ipv4 < 2 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(5ms);
    const auto stats = peer.stats();
    check(stats.probes_sent == 2 && stats.mappings_ipv4 == 2 && stats.local_port &&
          stats.mapping_ipv4 == NP2P_RTC_STABLE, "expected stable socket mapping");
}

void relay_only() {
    Server relay;
    const auto url = "turn:127.0.0.1:" + std::to_string(relay.port()) + "?transport=udp";
    np2p_rtc_turn_v1 turn{url.c_str(), "test", "local-only"};
    Peer answer(false), offer(true, &turn);
    check(np2p_rtc_probe_stun(offer.handle.get(), "127.0.0.1", relay.port()) < 0, "relay probe");
    offer.signal_to(answer, true, true);
    answer.signal_to(offer, false);
    offer.next(NP2P_RTC_STATE);
    answer.next(NP2P_RTC_STATE);
    check(offer.send("via TURN", true) == 1 && answer.next(NP2P_RTC_BINARY).bytes == "via TURN", "TURN data");
    check(offer.stats().local_type == NP2P_RTC_RELAY, "unexpected direct TURN pair");
    np2p_rtc_config_v1 config{};
    config.abi_version = NP2P_RTC_ABI_V1;
    config.on_event = Peer::event;
    turn.url = "turn:127.0.0.1:3478?transport=tcp";
    check(!np2p_rtc_create_turn(&config, &turn, 1), "unsupported TURN transport");
}

void exchange() {
    Peer answer(false), offer(true);
    check(offer.send("too early", false) < 0, "early send");
    offer.signal_to(answer, true);
    answer.signal_to(offer, false);
    offer.next(NP2P_RTC_STATE);
    answer.next(NP2P_RTC_STATE);
    check(offer.send(std::string(65537, 'x'), true) < 0, "oversized message");
    const std::string text("hello\0webrtc", 12);
    check(answer.send(text, false) == 1 && offer.next(NP2P_RTC_TEXT).bytes == text, "text mismatch");
    for (int i = 0; i < 192; ++i) {
        std::string block(16384, static_cast<char>(i));
        int result;
        while ((result = offer.send(block, true)) == 0)
            offer.next(NP2P_RTC_WRITABLE);
        check(result == 1, "binary send");
    }
    for (int i = 0; i < 192; ++i)
        check(answer.next(NP2P_RTC_BINARY).bytes == std::string(16384, static_cast<char>(i)),
              "binary corruption or duplicate");
    const auto stats = offer.stats();
    check(stats.local_type == NP2P_RTC_HOST && stats.family == 4 && stats.pairs &&
          stats.bytes_sent >= 192 * 16384 && stats.bytes_received >= text.size(), "selected pair stats");
    np2p_rtc_close(offer.handle.get());
    np2p_rtc_close(offer.handle.get());
    check(offer.send("late", false) < 0, "late send");
}
} // namespace

int main() {
    try {
        np2p_rtc_config_v1 invalid{};
        invalid.on_event = Peer::event;
        check(!np2p_rtc_create(&invalid), "unknown ABI accepted");
        {
            Peer peer(false);
            check(np2p_rtc_description(peer.handle.get(), 1, "invalid") < 0, "invalid SDP accepted");
        }
        observe_ice();
        relay_only();
        for (int i = 0; i < 3; ++i) {
            Peer cancelled(true);
            np2p_rtc_close(cancelled.handle.get());
            exchange();
        }
        np2p_rtc_cleanup();
        std::cout << "WebRTC C ABI exchanges passed\n";
    } catch (const std::exception &e) {
        np2p_rtc_cleanup();
        std::cerr << e.what() << '\n';
        return 1;
    }
}
