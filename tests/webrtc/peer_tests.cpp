#include "nativep2p/webrtc.h"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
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

    explicit Peer(bool offer) {
        np2p_rtc_config_v1 config{};
        config.abi_version = NP2P_RTC_ABI_V1;
        config.bind_address = "127.0.0.1";
        config.high_water = 128 * 1024;
        config.offer = offer;
        config.user = this;
        config.on_event = event;
        handle.reset(np2p_rtc_create(&config));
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

    void signal_to(Peer &other, bool offer) {
        auto sdp = next(offer ? NP2P_RTC_OFFER : NP2P_RTC_ANSWER);
        // Local events must be in order. Intentionally reverse them in transit.
        auto ice = next(NP2P_RTC_CANDIDATE);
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
};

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
