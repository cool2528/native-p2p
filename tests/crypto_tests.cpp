#include "p2p/crypto.hpp"
#include "p2p/wire.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
namespace {
int checks = 0;
void check(bool b, const char *m) {
    ++checks;
    if (!b)
        throw std::runtime_error(m);
}
} // namespace
int run_crypto_tests() {
    using namespace p2p;
    const Key key = key_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    Key a{}, b{};
    for (std::size_t i = 0; i < 32; ++i) {
        a[i] = static_cast<std::uint8_t>(i + 32);
        b[i] = static_cast<std::uint8_t>(i + 96);
    }
    Key wrong = key;
    wrong[0] ^= 1;
    auto hello = make_auth_hello(key, "unit-room", true, a);
    check(verify_auth_hello(key, "unit-room", true, hello) == a, "hello verification");
    check(!verify_auth_hello(wrong, "unit-room", true, hello), "wrong handshake key accepted");
    check(!verify_auth_hello(key, "another-room", true, hello), "cross-room handshake accepted");
    check(!verify_auth_hello(key, "unit-room", false, hello), "reflection handshake accepted");
    hello[10] ^= 1;
    check(!verify_auth_hello(key, "unit-room", true, hello), "tampered handshake accepted");
    SessionCipher offer(key, a, b, "unit-room", true), answer(key, a, b, "unit-room", false),
        bad(wrong, a, b, "unit-room", false), other(key, a, b, "other", false);
    Bytes plain{0, 1, 2, 0, 255, 37};
    auto packet = offer.seal(1, plain);
    check(!bad.open(1, packet), "wrong key accepted");
    check(!other.open(1, packet), "cross-room data accepted");
    check(!offer.open(1, packet), "reflected packet accepted");
    check(!answer.open(0, packet), "cross-channel packet accepted");
    auto tampered = packet;
    tampered[16] ^= 1;
    check(!answer.open(1, tampered), "tampered ciphertext accepted");
    tampered = packet;
    tampered.back() ^= 1;
    check(!answer.open(1, tampered), "tampered tag accepted");
    auto decoded = answer.open(1, packet);
    check(decoded && *decoded == plain, "GCM roundtrip mismatch");
    check(!answer.open(1, packet), "replay accepted");
    auto reply = answer.seal(1, plain);
    check(offer.open(1, reply) == plain, "reverse direction mismatch");
    auto x = offer.seal(0, Bytes{'x'}), y = offer.seal(0, Bytes{'y'});
    check(answer.open(0, y) == Bytes{'y'}, "new sequence rejected");
    check(answer.open(0, x) == Bytes{'x'}, "in-window reordering rejected");
    check(!answer.open(0, x), "reordered replay accepted");
    auto old = offer.seal(0, Bytes{'o'});
    Bytes newest;
    for (int i = 0; i < 70; ++i)
        newest = offer.seal(0, Bytes{'n'});
    check(answer.open(0, newest).has_value(), "newest sequence rejected");
    check(!answer.open(0, old), "expired replay window accepted");
    auto empty = offer.seal(1, {});
    check(answer.open(1, empty) == Bytes{}, "empty GCM message rejected");
    auto short_packet = offer.seal(1, plain);
    short_packet.resize(31);
    check(!answer.open(1, short_packet), "truncated packet accepted");
    bool threw = false;
    try {
        (void)key_from_hex("bad");
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "malformed key accepted");
    threw = false;
    try {
        (void)offer.seal(1, Bytes(1001));
    } catch (const std::invalid_argument &) {
        threw = true;
    }
    check(threw, "oversized datagram accepted");
    // Context separation for the exact 32-byte PSK API (not an RFC 5869 golden vector).
    auto one = hkdf_sha256(key, Bytes{1, 2, 3}, "channel-a"),
         two = hkdf_sha256(key, Bytes{1, 2, 3}, "channel-b");
    check(one != two, "HKDF context separation failed");
    Bytes frame{'C'};
    put_text(frame, "candidate-data", 32);
    WireReader r(frame);
    check(r.u8() == 'C', "wire kind");
    check(r.text(32) == "candidate-data", "wire text");
    r.done();
    threw = false;
    frame.pop_back();
    try {
        WireReader q(frame);
        q.u8();
        q.text(32);
    } catch (const std::runtime_error &) {
        threw = true;
    }
    check(threw, "truncated wire string accepted");
    std::cout << "{\"suite\":\"crypto_and_wire\",\"status\":\"PASS\",\"checks\":" << checks << "}"
              << std::endl;
    return 0;
}
