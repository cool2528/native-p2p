#include "p2p/signaling.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
void check(bool condition, const char* description) {
    if (!condition) throw std::runtime_error(description);
}
template<class Function>
void invalid(Function&& function) {
    bool caught = false;
    try { function(); }
    catch (const std::invalid_argument&) { caught = true; }
    check(caught, "expected invalid_argument");
}
Bytes error(std::string text) {
    Bytes frame{0x50, 0x32, 0x50, 0x53, 0x01, 0x03,
                static_cast<std::uint8_t>(text.size() >> 8U), static_cast<std::uint8_t>(text.size())};
    frame.insert(frame.end(), text.begin(), text.end());
    return frame;
}
} // namespace

// The parent test runner calls this function; this translation unit has no main.
// Network/TLS/slow-peer integration is driven by the parent's PowerShell harness.
int run_signaling_tests() {
    int failed = 0;
    const auto test = [&failed](const char* name, const std::function<void()>& body) {
        try { body(); }
        catch (const std::exception& problem) {
            ++failed;
            std::cerr << "signaling test " << name << ": " << problem.what() << '\n';
        }
    };
    test("exact HELLO bytes", [] {
        const Bytes expected{0x50, 0x32, 0x50, 0x53, 0x01, 0x01, 0x01,
                             0x00, 0x01, 0x00, 0x01, 'r', 't'};
        check(p2p::make_hello("r", "offer", "t") == expected, "HELLO byte contract changed");
        auto answer = expected;
        answer[6] = 2;
        check(p2p::make_hello("r", "answer", "t") == answer, "answer role encoding");
    });
    test("HELLO field bounds", [] {
        invalid([] { (void)p2p::make_hello("", "offer", ""); });
        invalid([] { (void)p2p::make_hello(std::string(129, 'a'), "offer", ""); });
        invalid([] { (void)p2p::make_hello("room", "Offer", ""); });
        invalid([] { (void)p2p::make_hello("room", "peer", ""); });
        invalid([] { (void)p2p::make_hello("room", "offer", std::string(1025, 't')); });
        const auto frame = p2p::make_hello(std::string(128, 'a'), "answer", std::string(1024, 't'));
        check(frame.size() == 1163 && frame[7] == 0 && frame[8] == 128 &&
              frame[9] == 4 && frame[10] == 0, "HELLO maximum lengths");
    });
    test("room encoding", [] {
        (void)p2p::make_hello("AZaz09._-", "offer", "");
        for (const auto* room : {"a/b", "a b", "a\nb", "a:b", "\xc3\xa9"})
            invalid([room] { (void)p2p::make_hello(room, "offer", ""); });
        const std::string with_nul("a\0b", 3);
        invalid([&] { (void)p2p::make_hello(with_nul, "offer", ""); });
    });
    test("binary token length", [] {
        const std::string token("x\0y", 3);
        const auto frame = p2p::make_hello("r", "offer", token);
        check(frame.size() == 15 && frame[9] == 0 && frame[10] == 3 &&
              frame[12] == 'x' && frame[13] == 0 && frame[14] == 'y', "binary token truncated");
    });
    test("exact READY", [] {
        Bytes frame{0x50, 0x32, 0x50, 0x53, 0x01, 0x02};
        check(p2p::is_ready(frame), "READY not detected");
        check(!p2p::is_error(frame), "READY detected as ERROR");
        frame.push_back(0);
        check(!p2p::is_ready(frame), "READY accepted trailing data");
        frame.pop_back(); frame[4] = 2;
        check(!p2p::is_ready(frame), "READY accepted wrong version");
        check(!p2p::is_ready({}), "empty READY");
    });
    test("ERROR parser", [] {
        auto frame = error("AUTH_FAILED");
        check(p2p::is_error(frame), "ERROR not detected");
        check(p2p::error_message(frame) == "AUTH_FAILED", "ERROR message changed");
        check(!p2p::is_ready(frame), "ERROR detected as READY");
        frame.push_back('!');
        check(!p2p::is_error(frame) && p2p::error_message(frame).empty(), "ERROR accepted trailing bytes");
        frame = error("X"); frame[8] = '\n';
        check(!p2p::is_error(frame), "ERROR accepted control character");
        check(!p2p::is_error(error("")), "ERROR accepted empty message");
        check(!p2p::is_error(error(std::string(241, 'x'))), "ERROR accepted long message");
        check(p2p::is_error(error(std::string(240, 'x'))), "ERROR rejected maximum message");
        check(p2p::error_message(Bytes{0, 1, 2}).empty(), "non-ERROR has message");
        frame = error("X"); frame[6] = 1;
        check(!p2p::is_error(frame), "ERROR accepted mismatched length");
    });
    test("plain remote denied before network", [] {
        for (const auto* host : {"192.0.2.1", "0.0.0.0", "127.0.0.2", "example.invalid", "::"}) {
            p2p::SignalChannel::Config config;
            config.host = host; config.plain = true;
            invalid([&] { p2p::SignalChannel channel(config); });
        }
    });
    test("channel configuration", [] {
        p2p::SignalChannel::Config config;
        config.port = 0;
        invalid([&] { p2p::SignalChannel channel(config); });
        config.port = 39001; config.timeout_ms = 0;
        invalid([&] { p2p::SignalChannel channel(config); });
        config.timeout_ms = 300001;
        invalid([&] { p2p::SignalChannel channel(config); });
        config.timeout_ms = 10000; config.server_name.assign("a\0b", 3);
        invalid([&] { p2p::SignalChannel channel(config); });
    });
    test("broker configuration", [] {
        p2p::BrokerConfig config;
        config.plain = true; config.bind = "0.0.0.0"; config.token = "present";
        invalid([&] { (void)p2p::run_broker(config); });
        config.plain = false; config.token.clear();
        invalid([&] { (void)p2p::run_broker(config); });
        config.bind = "127.0.0.1"; config.plain = true; config.max_clients = 100001;
        invalid([&] { (void)p2p::run_broker(config); });
        config.max_clients = 0;
        invalid([&] { (void)p2p::run_broker(config); });
        config.max_clients = 16; config.run_seconds = 0;
        invalid([&] { (void)p2p::run_broker(config); });
        config.run_seconds = 86401;
        invalid([&] { (void)p2p::run_broker(config); });
        config.run_seconds = 60; config.token.assign(1025, 'x');
        invalid([&] { (void)p2p::run_broker(config); });
        config.token.assign(4, 'x'); config.idle_timeout_ms = -1;
        invalid([&] { (void)p2p::run_broker(config); });
        config.idle_timeout_ms = 60000; config.global_queue_frames = 0;
        invalid([&] { (void)p2p::run_broker(config); });
        config.global_queue_frames = 512; config.global_queue_bytes = 0;
        invalid([&] { (void)p2p::run_broker(config); });
        config.global_queue_bytes = 1073741825;
        invalid([&] { (void)p2p::run_broker(config); });
    });
    test("frame maximum constant", [] {
        check(p2p::signal_max_frame_size == 65536, "frame maximum must be exactly 64 KiB");
    });
    test("signed tokens", [] {
        const auto token = p2p::make_signed_token("issuer-secret", "room-1", "offer", 2000000000);
        check(p2p::verify_signed_token("issuer-secret", token, "room-1", "offer", 1999999999),
              "signed token rejected");
        check(!p2p::verify_signed_token("issuer-secret", token, "room-1", "offer", 2000000001),
              "expired signed token accepted");
        check(!p2p::verify_signed_token("issuer-secret", token, "room-1", "answer", 1999999999),
              "wrong-role signed token accepted");
        check(!p2p::verify_signed_token("other-secret", token, "room-1", "offer", 1999999999),
              "wrong-secret signed token accepted");
        auto tampered = token;
        tampered.back() = tampered.back() == '0' ? '1' : '0';
        check(!p2p::verify_signed_token("issuer-secret", tampered, "room-1", "offer", 1999999999),
              "tampered signed token accepted");
    });
    return failed;
}
