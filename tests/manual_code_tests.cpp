#include "p2p/manual_code.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdexcept>

namespace {
using namespace p2p;
constexpr std::string_view digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const std::string fixture_sdp =
    "a=ice-ufrag:abcd\r\n"
    "a=ice-pwd:abcdefghijklmnopqrstuv\r\n"
    "a=candidate:1 1 UDP 2122260223 127.0.0.1 5000 typ host\r\n"
    "a=end-of-candidates\r\n"
    "a=ice-options:ice2\r\n";
int checks = 0;
void check(bool value, const char *message) {
    ++checks;
    if (!value)
        throw std::runtime_error(message);
}
template <class F> void reject(F &&action, const char *message) {
    bool threw = false;
    try {
        action();
    } catch (const std::exception &) {
        threw = true;
    }
    check(threw, message);
}
ManualOffer fixture() {
    ManualOffer offer;
    for (std::size_t i = 0; i < 32; ++i) {
        offer.session_id[i] = static_cast<std::uint8_t>(i);
        offer.psk[i] = static_cast<std::uint8_t>(i + 32);
        offer.nonce[i] = static_cast<std::uint8_t>(i + 64);
    }
    offer.sdp = fixture_sdp;
    return offer;
}
ManualAnswer answer_for(const ManualOffer &offer) {
    ManualAnswer answer;
    answer.session_id = offer.session_id;
    answer.offer_hash = manual_offer_hash(offer);
    for (std::size_t i = 0; i < 32; ++i)
        answer.nonce[i] = static_cast<std::uint8_t>(i + 96);
    answer.sdp = fixture_sdp;
    return answer;
}
std::string b64(const Bytes &bytes) {
    std::string out;
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const auto n = std::min<std::size_t>(3, bytes.size() - i);
        const auto word = (static_cast<unsigned>(bytes[i]) << 16) |
                          (n > 1 ? static_cast<unsigned>(bytes[i + 1]) << 8 : 0U) |
                          (n > 2 ? bytes[i + 2] : 0U);
        out.push_back(digits[(word >> 18) & 63]);
        out.push_back(digits[(word >> 12) & 63]);
        if (n > 1)
            out.push_back(digits[(word >> 6) & 63]);
        if (n > 2)
            out.push_back(digits[word & 63]);
    }
    return out;
}
Bytes unb64(std::string_view code) {
    code.remove_prefix(8);
    Bytes out;
    unsigned word = 0, bits = 0;
    for (const auto ch : code) {
        word = (word << 6) | static_cast<unsigned>(digits.find(ch));
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>(word >> bits));
        }
    }
    return out;
}
std::string signed_frame(Bytes frame, const Key &key, char kind) {
    frame.resize(frame.size() - 32);
    Key tag{};
    unsigned int length = 0;
    check(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), frame.data(), frame.size(),
               tag.data(), &length) != nullptr && length == 32, "test HMAC failed");
    frame.insert(frame.end(), tag.begin(), tag.end());
    return std::string("NP2P1.") + kind + "." + b64(frame);
}
std::string replace(std::string text, std::string_view from, std::string_view to) {
    const auto pos = text.find(from);
    if (pos == std::string::npos)
        throw std::runtime_error("test fixture replacement failed");
    text.replace(pos, from.size(), to);
    return text;
}
std::string offer_with_sdp(const ManualOffer &offer, std::string_view sdp) {
    auto frame = unb64(encode_manual_offer(offer));
    frame.resize(112);
    const auto size = static_cast<std::uint32_t>(sdp.size());
    for (int i = 0; i < 4; ++i)
        frame[108 + i] = static_cast<std::uint8_t>(size >> ((3 - i) * 8));
    frame.insert(frame.end(), sdp.begin(), sdp.end());
    frame.resize(frame.size() + 32);
    return signed_frame(std::move(frame), offer.psk, 'O');
}
void invalid_sdp(const ManualOffer &offer, const std::string &sdp) {
    auto bad = offer;
    bad.sdp = sdp;
    reject([&] { (void)encode_manual_offer(bad); }, "invalid SDP accepted by encoder");
    const auto forged = offer_with_sdp(offer, sdp);
    reject([&] { (void)decode_manual_offer(forged); }, "authenticated invalid SDP accepted");
}
} // namespace

int run_manual_code_tests() {
    using namespace p2p;
    checks = 0;
    const auto offer = fixture();
    const auto answer = answer_for(offer);
    const auto code = encode_manual_offer(offer);
    const auto reply = encode_manual_answer(answer, offer);
    const auto decoded = decode_manual_offer(code);
    check(decoded.session_id == offer.session_id && decoded.psk == offer.psk &&
              decoded.nonce == offer.nonce && decoded.rounds == 5 && decoded.pairing_seconds == 600 &&
              decoded.sdp == fixture_sdp, "offer roundtrip failed");
    const auto decoded_reply = decode_manual_answer(reply, offer);
    check(decoded_reply.session_id == answer.session_id && decoded_reply.nonce == answer.nonce &&
              decoded_reply.offer_hash == answer.offer_hash && decoded_reply.sdp == fixture_sdp,
          "answer roundtrip failed");
    const auto hash = manual_offer_hash(offer);
    check(hex(hash.data(), hash.size()) ==
              "a4a439f28e6d4fff8db548248f2dd5dabbba66737873642406b6216f75f2f685",
          "canonical offer SHA-256 golden mismatch");
    // Independent Python hashlib/hmac/base64 golden using fixed public test bytes, no random keys.
    check(reply ==
              "NP2P1.A.TlBNMQECAAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5_pKQ58o5tT_-NtUgkjy3V2ru6ZnN4c2QkBrYhb3Xy9oUAAACVYT1pY2UtdWZyYWc6YWJjZA0KYT1pY2UtcHdkOmFiY2RlZmdoaWprbG1ub3BxcnN0dXYNCmE9Y2FuZGlkYXRlOjEgMSBVRFAgMjEyMjI2MDIyMyAxMjcuMC4wLjEgNTAwMCB0eXAgaG9zdA0KYT1lbmQtb2YtY2FuZGlkYXRlcw0KYT1pY2Utb3B0aW9uczppY2UyDQpRTNRNdkme5ANik4Z3wIhI7DfA236QxwprSTfnHbW6pA",
          "answer framing and HMAC golden mismatch");
    check(encode_manual_offer(offer) == code && manual_offer_hash(decoded) == hash,
          "encoding is not deterministic");
    check(code.find_first_of("\r\n \t=+/") == std::string::npos, "code is not one-line base64url");
    check(manual_room(offer) == "manual-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" &&
              manual_room(offer).size() == 71, "manual room mismatch");

    for (const bool is_offer : {true, false}) {
        const auto &one_line = is_offer ? code : reply;
        const auto wrapped = wrap_manual_code(one_line);
        check(wrapped.substr(0, is_offer ? manual_offer_begin.size() : manual_answer_begin.size()) ==
                  (is_offer ? manual_offer_begin : manual_answer_begin), "wrapper begin mismatch");
        std::size_t begin = wrapped.find('\n') + 1;
        while (begin < wrapped.size() && wrapped[begin] != '-') {
            const auto end = wrapped.find('\n', begin);
            check(end != std::string::npos && end - begin <= 64, "wrapped line exceeds 64 ASCII bytes");
            if (end + 1 < wrapped.size() && wrapped[end + 1] != '-')
                check(end - begin == 64, "non-final wrapped line is not 64 bytes");
            begin = end + 1;
        }
        check(wrap_manual_code(wrapped) == wrapped, "rewrapping is not idempotent");
        if (is_offer)
            check(encode_manual_offer(decode_manual_offer(" \t\n" + wrapped + "\r\n")) == code,
                  "wrapped offer roundtrip failed");
        else
            check(encode_manual_answer(decode_manual_answer(wrapped, offer), offer) == reply,
                  "wrapped answer roundtrip failed");
    }
    std::string spaced;
    for (std::size_t i = 0; i < code.size(); ++i) {
        spaced.push_back(code[i]);
        if (i % 13 == 0)
            spaced += " \t\r\n";
    }
    check(decode_manual_offer(spaced).sdp == fixture_sdp, "ASCII whitespace rejected");
    auto wrapped = wrap_manual_code(code);
    const std::string begin(manual_offer_begin), end(manual_offer_end);
    const std::string answer_end(manual_answer_end);
    for (const auto &bad : {"prefix" + wrapped, wrapped + "suffix", begin + "\n" + code,
                            begin + "\n" + code + "\n" + answer_end, wrapped + "\n" + wrapped,
                            begin + "\n" + begin + "\n" + code + "\n" + end + "\n" + end,
                            begin + code + "\n" + end, begin + "\n" + code + end,
                            code + code, "\xef\xbb\xbf" + code})
        reject([&] { (void)decode_manual_offer(bad); }, "malformed or multiple wrapper accepted");
    reject([&] { (void)decode_manual_offer(reply); }, "answer accepted as offer");
    reject([&] { (void)decode_manual_answer(code, offer); }, "offer accepted as answer");
    reject([&] { (void)decode_manual_offer(wrap_manual_code(reply)); }, "wrong wrapped role accepted");
    reject([&] { (void)decode_manual_offer(std::string(max_manual_code_size + 1, ' ')); },
           "oversized whitespace accepted");
    reject([&] { (void)decode_manual_offer("NP2P1.O." + std::string(max_manual_code_size, 'A')); },
           "oversized payload accepted");
    reject([&] { (void)decode_manual_offer(std::string(max_manual_code_size, 'A')); },
           "oversized base64 payload accepted");
    for (const auto &bad : {std::string{}, std::string("NP2P1.O.A"), code + "=", code + "+",
                            code + "/", code + ".", std::string("NP2P2.O.") + code.substr(8)})
        reject([&] { (void)decode_manual_offer(bad); }, "malformed base64 or prefix accepted");
    auto noncanonical = code;
    const auto last = digits.find(noncanonical.back());
    noncanonical.back() = digits[last | 1U];
    reject([&] { (void)decode_manual_offer(noncanonical); }, "nonzero base64 pad bits accepted");

    const auto original = unb64(code);
    for (const auto offset : {0U, 4U, 5U, 6U, 7U, 8U, 40U, 72U, 104U, 108U, 112U}) {
        auto changed = original;
        changed[offset] ^= 0x80;
        reject([&] { (void)decode_manual_offer("NP2P1.O." + b64(changed)); }, "tampered offer accepted");
    }
    auto changed = original;
    changed.back() ^= 1;
    reject([&] { (void)decode_manual_offer("NP2P1.O." + b64(changed)); }, "tampered offer tag accepted");
    for (std::size_t length = 0; length < original.size(); ++length) {
        const Bytes cut(original.begin(), original.begin() + length);
        reject([&] { (void)decode_manual_offer("NP2P1.O." + b64(cut)); }, "truncated offer accepted");
    }
    for (const auto offset : {0U, 4U, 5U, 6U, 7U}) {
        changed = original;
        changed[offset] ^= 1;
        const auto forged = signed_frame(changed, offer.psk, 'O');
        reject([&] { (void)decode_manual_offer(forged); }, "authenticated bad header accepted");
    }
    changed = original;
    changed.insert(changed.end() - 32, 0);
    auto forged = signed_frame(changed, offer.psk, 'O');
    reject([&] { (void)decode_manual_offer(forged); }, "authenticated trailing byte accepted");
    changed = original;
    changed[108] = 0xff;
    forged = signed_frame(changed, offer.psk, 'O');
    reject([&] { (void)decode_manual_offer(forged); }, "oversized SDP length accepted");
    for (const auto rounds : {0, 1001}) {
        auto bad = offer;
        bad.rounds = static_cast<std::uint16_t>(rounds);
        reject([&] { (void)encode_manual_offer(bad); }, "invalid rounds accepted");
        changed = original;
        changed[104] = static_cast<std::uint8_t>(rounds >> 8);
        changed[105] = static_cast<std::uint8_t>(rounds);
        forged = signed_frame(changed, offer.psk, 'O');
        reject([&] { (void)decode_manual_offer(forged); }, "authenticated invalid rounds accepted");
    }
    for (const auto seconds : {14, 1801}) {
        auto bad = offer;
        bad.pairing_seconds = static_cast<std::uint16_t>(seconds);
        reject([&] { (void)encode_manual_offer(bad); }, "invalid pairing window accepted");
    }
    auto limits = offer;
    limits.rounds = 1000;
    limits.pairing_seconds = 1800;
    check(decode_manual_offer(encode_manual_offer(limits)).rounds == 1000, "upper pairing limits rejected");
    limits.rounds = 1;
    limits.pairing_seconds = 15;
    check(decode_manual_offer(encode_manual_offer(limits)).pairing_seconds == 15, "lower limits rejected");

    const auto answer_frame = unb64(reply);
    for (std::size_t length = 0; length < answer_frame.size(); ++length) {
        const Bytes cut(answer_frame.begin(), answer_frame.begin() + length);
        reject([&] { (void)decode_manual_answer("NP2P1.A." + b64(cut), offer); },
               "truncated answer accepted");
    }
    for (const auto offset : {0U, 4U, 5U, 6U, 7U}) {
        auto frame = answer_frame;
        frame[offset] ^= 1;
        const auto signed_bad = signed_frame(frame, offer.psk, 'A');
        reject([&] { (void)decode_manual_answer(signed_bad, offer); },
               "authenticated bad answer header accepted");
    }
    {
        auto frame = answer_frame;
        frame.insert(frame.end() - 32, 0);
        const auto signed_bad = signed_frame(frame, offer.psk, 'A');
        reject([&] { (void)decode_manual_answer(signed_bad, offer); },
               "authenticated answer trailing byte accepted");
        frame = answer_frame;
        frame.back() ^= 1;
        reject([&] { (void)decode_manual_answer("NP2P1.A." + b64(frame), offer); },
               "tampered answer tag accepted");
    }
    for (const auto offset : {8U, 40U, 72U, 108U}) {
        auto frame = unb64(reply);
        frame[offset] ^= 1;
        reject([&] { (void)decode_manual_answer("NP2P1.A." + b64(frame), offer); }, "tampered answer accepted");
        if (offset == 8 || offset == 72) {
            const auto signed_bad = signed_frame(frame, offer.psk, 'A');
            reject([&] { (void)decode_manual_answer(signed_bad, offer); }, "authenticated SID/hash mismatch accepted");
        }
    }
    auto bad_answer = answer;
    bad_answer.session_id[0] ^= 1;
    reject([&] { (void)encode_manual_answer(bad_answer, offer); }, "encoder accepted wrong session");
    bad_answer = answer;
    bad_answer.offer_hash[0] ^= 1;
    reject([&] { (void)encode_manual_answer(bad_answer, offer); }, "encoder accepted wrong offer hash");
    for (int field = 0; field < 6; ++field) {
        auto other = offer;
        if (field == 0) other.psk[0] ^= 1;
        if (field == 1) other.session_id[0] ^= 1;
        if (field == 2) other.nonce[0] ^= 1;
        if (field == 3) ++other.rounds;
        if (field == 4) other.sdp += "a=ice-lite\r\n";
        if (field == 5) ++other.pairing_seconds;
        check(manual_offer_hash(other) != hash, "offer hash omitted a binding field");
        reject([&] { (void)decode_manual_answer(reply, other); }, "answer accepted with wrong offer context");
    }

    invalid_sdp(offer, "");
    invalid_sdp(offer, fixture_sdp + std::string(4097, 'x'));
    invalid_sdp(offer, fixture_sdp + std::string("a=x:\0hidden\r\n", 14));
    invalid_sdp(offer, fixture_sdp.substr(0, fixture_sdp.size() - 1));
    invalid_sdp(offer, replace(fixture_sdp, "abcd", "abc"));
    invalid_sdp(offer, replace(fixture_sdp, "abcd", std::string(257, 'a')));
    invalid_sdp(offer, replace(fixture_sdp, "abcdefghijklmnopqrstuv", std::string(21, 'a')));
    invalid_sdp(offer, replace(fixture_sdp, "abcdefghijklmnopqrstuv", std::string(257, 'a')));
    invalid_sdp(offer, replace(fixture_sdp, "abcdefghijklmnopqrstuv", "abcdefghijklmnopqrstu_"));
    invalid_sdp(offer, fixture_sdp + "a=ice-pwd:abcdefghijklmnopqrstuv\r\n");
    invalid_sdp(offer, replace(fixture_sdp, "a=candidate:1 1 UDP 2122260223 127.0.0.1 5000 typ host\r\n", ""));
    for (const auto address : {"peer.example", "127.0.0.1;id", "999.0.0.1", "127.01.0.1",
                               "[::1]", "::1%eth0", "1::2::3"})
        invalid_sdp(offer, replace(fixture_sdp, "127.0.0.1", address));
    invalid_sdp(offer, replace(fixture_sdp, " UDP ", " TCP "));
    invalid_sdp(offer, replace(fixture_sdp, "1 1 UDP", "1 2 UDP"));
    invalid_sdp(offer, replace(fixture_sdp, " 5000 ", " 0 "));
    invalid_sdp(offer, replace(fixture_sdp, " 5000 ", " 65536 "));
    invalid_sdp(offer, replace(fixture_sdp, "typ host", "typ srflx raddr peer.example rport 80"));
    invalid_sdp(offer, fixture_sdp + "a=candidate:bad\r\n");
    std::string many = fixture_sdp;
    for (int i = 0; i < 128; ++i)
        many += "a=candidate:1 1 UDP 1 ::1 1 typ host\r\n";
    invalid_sdp(offer, many);
    auto compatible = offer;
    compatible.sdp = replace(fixture_sdp, "127.0.0.1", "2001:db8::1") +
        "a=candidate:2 1 UDP 1686052607 192.0.2.1 5001 typ srflx raddr 0.0.0.0 rport 0\r\n"
        "a=candidate:3 1 UDP 1 ::1 5002 typ relay raddr 0.0.0.0 rport 0\r\n"
        "a=ice-options:ice2,trickle\r\na=ice-lite\r\na=x-future:value\r\n";
    check(decode_manual_offer(encode_manual_offer(compatible)).sdp == compatible.sdp,
          "libjuice IPv6/srflx/relay/opaque attributes rejected");
    compatible.sdp = replace(fixture_sdp, "abcd", std::string(256, '+'));
    compatible.sdp = replace(compatible.sdp, "abcdefghijklmnopqrstuv", std::string(256, '/'));
    check(decode_manual_offer(encode_manual_offer(compatible)).sdp == compatible.sdp,
          "valid maximum ICE credentials rejected");
    compatible.sdp = fixture_sdp;
    compatible.sdp.erase(std::remove(compatible.sdp.begin(), compatible.sdp.end(), '\r'), compatible.sdp.end());
    check(decode_manual_offer(encode_manual_offer(compatible)).sdp == compatible.sdp, "LF SDP rejected");
    check(manual_offer_hash(compatible) != hash, "canonical hash lost exact SDP bytes");
    compatible.sdp = fixture_sdp;
    while (compatible.sdp.size() + 100 < 4096)
        compatible.sdp += "a=x:" + std::string(94, 'x') + "\r\n";
    const auto remaining = 4096 - compatible.sdp.size();
    compatible.sdp += "a=x:" + std::string(remaining - 6, 'x') + "\r\n";
    check(compatible.sdp.size() == 4096 &&
              decode_manual_offer(encode_manual_offer(compatible)).sdp.size() == 4096,
          "maximum SDP size rejected");
    std::cout << "{\"suite\":\"manual_code\",\"status\":\"PASS\",\"checks\":" << checks << "}\n";
    return 0;
}
