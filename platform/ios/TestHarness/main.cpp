// iOS simulator runtime harness: in-process broker thread + two SDK
// sessions (PSK datagram echo). Prints IOS_RUNTIME_PASS and exits 0 on
// success so CI can assert on it via `simctl spawn`.
#include "p2p/session.hpp"
#include "p2p/signaling.hpp"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

namespace {
bool wait_until(const std::function<bool()> &pred, int seconds) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return pred();
}
} // namespace

int main() {
    using namespace p2p;
    const std::uint16_t port = 39061;
    std::thread broker([] {
        try {
            BrokerConfig config;
            config.bind = "127.0.0.1";
            config.port = port;
            config.plain = true;
            config.run_seconds = 120;
            run_broker(config);
        } catch (const std::exception &e) {
            std::cerr << "harness broker: " << e.what() << '\n';
        }
    });
    broker.detach();
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    std::mutex mutex;
    std::vector<Bytes> offer_datagrams;
    std::string offer_error;
    SessionCallbacks offer_cb, answer_cb;
    offer_cb.on_datagram = [&](const Bytes &data) {
        std::lock_guard<std::mutex> lock(mutex);
        offer_datagrams.push_back(data);
    };
    offer_cb.on_error = [&](const std::string &error) {
        std::lock_guard<std::mutex> lock(mutex);
        offer_error = error;
    };
    std::unique_ptr<Session> answer;
    answer_cb.on_datagram = [&](const Bytes &data) {
        if (answer) {
            Bytes echo{'e', 'c', 'h', 'o', ':'};
            echo.insert(echo.end(), data.begin(), data.end());
            (void)answer->send_datagram(echo);
        }
    };

    auto make_config = [&](bool offer) {
        SessionConfig cfg;
        cfg.sdk = sdk_preset(SdkPreset::FreeDirectNoRelay);
        cfg.sdk.stun_pool.clear();
        cfg.sdk.prediction_mode = PredictionMode::Off;
        cfg.signal_host = "127.0.0.1";
        cfg.signal_port = port;
        cfg.signal_plain = true;
        cfg.room = "ios-sim-harness";
        cfg.offer = offer;
        cfg.connect_timeout_seconds = 30;
        for (std::size_t i = 0; i < cfg.psk.size(); ++i)
            cfg.psk[i] = static_cast<std::uint8_t>(i * 5 + 1);
        return cfg;
    };

    try {
        Session offer{make_config(true), offer_cb};
        answer = std::make_unique<Session>(make_config(false), answer_cb);
        offer.start();
        answer->start();
        const bool connected = wait_until([&] { return offer.connected() && answer->connected(); }, 20);
        bool echoed = false;
        if (connected && offer.send_datagram(Bytes{'h', 'i', 'o', 's'}))
            echoed = wait_until(
                [&] {
                    std::lock_guard<std::mutex> lock(mutex);
                    return !offer_datagrams.empty();
                },
                15);
        const std::string path = offer.selected_path();
        std::string error;
        {
            std::lock_guard<std::mutex> lock(mutex);
            error = offer_error;
        }
        offer.stop();
        answer->stop();
        if (connected && echoed) {
            std::printf("IOS_RUNTIME_PASS path=%s\n", path.c_str());
            return 0;
        }
        std::printf("IOS_RUNTIME_FAIL connected=%d echoed=%d error=%s\n", connected ? 1 : 0,
                    echoed ? 1 : 0, error.c_str());
        return 1;
    } catch (const std::exception &e) {
        std::printf("IOS_RUNTIME_FAIL exception=%s\n", e.what());
        return 2;
    }
}
