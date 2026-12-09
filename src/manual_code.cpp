#include "p2p/manual_code.hpp"
#include "p2p/punch.hpp"

#include <algorithm>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdexcept>
#include <utility>

namespace p2p {
namespace {
constexpr std::size_t max_sdp_size = 4096;
constexpr std::size_t max_payload_size = 144 + max_sdp_size;
constexpr std::string_view offer_prefix = "NP2P1.O.";
constexpr std::string_view answer_prefix = "NP2P1.A.";
constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

[[noreturn]] void invalid(const char *message) {
    throw std::invalid_argument(message);
}
bool starts(std::string_view text, std::string_view prefix) {
    return text.substr(0, prefix.size()) == prefix;
}
bool space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f';
}
std::string_view trim(std::string_view text) {
    while (!text.empty() && space(static_cast<unsigned char>(text.front())))
        text.remove_prefix(1);
    while (!text.empty() && space(static_cast<unsigned char>(text.back())))
        text.remove_suffix(1);
    return text;
}
std::string compact_code(std::string_view input, char expected = 0) {
    if (input.empty() || input.size() > max_manual_code_size)
        invalid("Manual code size is invalid");
    input = trim(input);
    char wrapped_kind = 0;
    std::string_view begin, end;
    if (starts(input, manual_offer_begin)) {
        wrapped_kind = 'O';
        begin = manual_offer_begin;
        end = manual_offer_end;
    } else if (starts(input, manual_answer_begin)) {
        wrapped_kind = 'A';
        begin = manual_answer_begin;
        end = manual_answer_end;
    }
    if (wrapped_kind) {
        if ((expected && expected != wrapped_kind) || input.size() <= begin.size() + end.size() ||
            input.substr(input.size() - end.size()) != end)
            invalid("Manual code boundary mismatch");
        input.remove_prefix(begin.size());
        input.remove_suffix(end.size());
        // Markers occupy complete lines. Body whitespace may include CRLF or indentation.
        if (input.empty() || (input.front() != '\n' && !starts(input, "\r\n")) ||
            input.back() != '\n')
            invalid("Manual code boundary must occupy a complete line");
    }
    std::string result;
    result.reserve(input.size());
    for (const unsigned char ch : input) {
        if (space(ch))
            continue;
        if (ch < 33 || ch > 126)
            invalid("Manual code contains a non-ASCII character");
        result.push_back(static_cast<char>(ch));
    }
    const char kind = starts(result, offer_prefix) ? 'O' : starts(result, answer_prefix) ? 'A' : 0;
    if (!kind || (expected && kind != expected) || (wrapped_kind && wrapped_kind != kind))
        invalid("Manual code role or prefix mismatch");
    return result;
}
int base64_value(char ch) {
    const auto pos = alphabet.find(ch);
    return pos == std::string_view::npos ? -1 : static_cast<int>(pos);
}
std::string base64_encode(const Bytes &data) {
    std::string out;
    out.reserve((data.size() * 4 + 2) / 3);
    std::uint32_t bits = 0;
    unsigned count = 0;
    for (const auto byte : data) {
        bits = (bits << 8) | byte;
        count += 8;
        while (count >= 6) {
            count -= 6;
            out.push_back(alphabet[(bits >> count) & 63]);
        }
    }
    if (count)
        out.push_back(alphabet[(bits << (6 - count)) & 63]);
    return out;
}
Bytes base64_decode(std::string_view text) {
    if (text.empty() || text.size() % 4 == 1 || text.size() > (max_payload_size * 4 + 2) / 3)
        invalid("Manual code base64 size is invalid");
    Bytes out;
    out.reserve(text.size() * 3 / 4);
    std::uint32_t bits = 0;
    unsigned count = 0;
    for (const char ch : text) {
        const int value = base64_value(ch);
        if (value < 0)
            invalid("Manual code has malformed base64url");
        bits = (bits << 6) | static_cast<unsigned>(value);
        count += 6;
        if (count >= 8) {
            count -= 8;
            out.push_back(static_cast<std::uint8_t>(bits >> count));
        }
    }
    if ((count && (bits & ((1U << count) - 1U))) || out.size() > max_payload_size)
        invalid("Manual code has noncanonical base64url");
    return out;
}
Key mac(const Key &key, const std::uint8_t *data, std::size_t size) {
    Key out{};
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data, size,
              out.data(), &length) || length != out.size())
        throw std::runtime_error("Manual code HMAC-SHA256 failed");
    return out;
}
bool equal_key(const Key &a, const Key &b) {
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
void append_key(Bytes &out, const Key &key) {
    out.insert(out.end(), key.begin(), key.end());
}
void append_u16(Bytes &out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}
void append_text(Bytes &out, std::string_view text) {
    const auto size = static_cast<std::uint32_t>(text.size());
    for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<std::uint8_t>(size >> (i * 8)));
    out.insert(out.end(), text.begin(), text.end());
}
bool ice_char(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
}
void credential(std::string_view value, std::size_t minimum) {
    if (value.size() < minimum || value.size() > 256 ||
        !std::all_of(value.begin(), value.end(), ice_char))
        invalid("Manual SDP has invalid ICE credentials");
}
void validate_sdp(std::string_view sdp) {
    if (sdp.empty() || sdp.size() > max_sdp_size || sdp.back() != '\n')
        invalid("Manual SDP size or line termination is invalid");
    bool ufrag = false, pwd = false;
    std::size_t candidates = 0;
    while (!sdp.empty()) {
        const auto pos = sdp.find('\n');
        auto line = sdp.substr(0, pos);
        sdp.remove_prefix(pos + 1);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line.empty())
            continue;
        if (line.size() > 1024 || line.size() < 2 || line[0] < 'a' || line[0] > 'z' || line[1] != '=')
            invalid("Manual SDP has an invalid line");
        for (const unsigned char ch : line)
            if ((ch < 32 && ch != '\t') || ch > 126)
                invalid("Manual SDP has an invalid character");
        if (starts(line, "a=ice-ufrag")) {
            if (ufrag || !starts(line, "a=ice-ufrag:"))
                invalid("Manual SDP has duplicate or malformed ICE ufrag");
            credential(line.substr(12), 4);
            ufrag = true;
        } else if (starts(line, "a=ice-pwd")) {
            if (pwd || !starts(line, "a=ice-pwd:"))
                invalid("Manual SDP has duplicate or malformed ICE password");
            credential(line.substr(10), 22);
            pwd = true;
        } else if (starts(line, "a=candidate")) {
            if (++candidates > 128 || !parse_candidate(line))
                invalid("Manual SDP has an invalid numeric UDP candidate");
        }
        // Other SDP records are opaque printable attributes; libjuice ignores them.
    }
    if (!ufrag || !pwd || candidates == 0)
        invalid("Manual SDP requires ICE credentials and at least one candidate");
}
void validate_offer(const ManualOffer &offer) {
    if (offer.rounds < 1 || offer.rounds > 1000 || offer.pairing_seconds < 15 ||
        offer.pairing_seconds > 1800)
        invalid("Manual offer pairing parameters are invalid");
    validate_sdp(offer.sdp);
}
Bytes header(std::uint8_t kind) {
    return Bytes{'N', 'P', 'M', '1', 1, kind, 0, 0};
}
Bytes offer_body(const ManualOffer &offer) {
    validate_offer(offer);
    auto out = header(1);
    append_key(out, offer.session_id);
    append_key(out, offer.nonce);
    append_key(out, offer.psk);
    append_u16(out, offer.rounds);
    append_u16(out, offer.pairing_seconds);
    append_text(out, offer.sdp);
    return out;
}
std::string encode_body(Bytes body, const Key &key, std::string_view prefix) {
    append_key(body, mac(key, body.data(), body.size()));
    return std::string(prefix) + base64_encode(body);
}
class Reader {
  public:
    explicit Reader(const Bytes &data, std::uint8_t kind) : data_(data), limit_(data.size()) {
        if (limit_ < 8 + 32 || !std::equal(data.begin(), data.begin() + 4, "NPM1") ||
            data[4] != 1 || data[5] != kind || data[6] != 0 || data[7] != 0)
            invalid("Manual code frame header is invalid");
        limit_ -= 32;
        position_ = 8;
    }
    Key key() {
        need(32);
        Key out{};
        std::copy_n(data_.begin() + position_, out.size(), out.begin());
        position_ += out.size();
        return out;
    }
    std::uint16_t u16() {
        need(2);
        const auto out = static_cast<std::uint16_t>((data_[position_] << 8) | data_[position_ + 1]);
        position_ += 2;
        return out;
    }
    std::string text() {
        need(4);
        std::uint32_t length = 0;
        for (int i = 0; i < 4; ++i)
            length = (length << 8) | data_[position_++];
        if (length == 0 || length > max_sdp_size)
            invalid("Manual SDP length is invalid");
        need(length);
        std::string out(data_.begin() + position_, data_.begin() + position_ + length);
        position_ += length;
        return out;
    }
    void done(const Key &key) const {
        if (position_ != limit_)
            invalid("Manual code contains trailing bytes");
        const auto tag = mac(key, data_.data(), limit_);
        if (CRYPTO_memcmp(tag.data(), data_.data() + limit_, tag.size()) != 0)
            invalid("Manual code authentication failed");
    }
  private:
    void need(std::size_t n) const {
        if (n > limit_ - position_)
            invalid("Manual code frame is truncated");
    }
    const Bytes &data_;
    std::size_t limit_, position_ = 0;
};
Bytes decode_frame(std::string_view code, char kind) {
    const auto compact = compact_code(code, kind);
    return base64_decode(std::string_view(compact).substr(offer_prefix.size()));
}
void validate_answer_binding(const ManualAnswer &answer, const ManualOffer &offer) {
    const auto hash = manual_offer_hash(offer);
    const bool sid_ok = equal_key(answer.session_id, offer.session_id);
    const bool hash_ok = equal_key(answer.offer_hash, hash);
    if (!sid_ok || !hash_ok)
        invalid("Manual answer does not match the offer");
}
} // namespace

std::string encode_manual_offer(const ManualOffer &offer) {
    return encode_body(offer_body(offer), offer.psk, offer_prefix);
}
ManualOffer decode_manual_offer(std::string_view code) {
    const auto frame = decode_frame(code, 'O');
    Reader reader(frame, 1);
    ManualOffer out;
    out.session_id = reader.key();
    out.nonce = reader.key();
    out.psk = reader.key();
    out.rounds = reader.u16();
    out.pairing_seconds = reader.u16();
    out.sdp = reader.text();
    reader.done(out.psk);
    validate_offer(out);
    return out;
}
Key manual_offer_hash(const ManualOffer &offer) {
    const auto body = offer_body(offer);
    Key out{};
    unsigned int size = 0;
    if (EVP_Digest(body.data(), body.size(), out.data(), &size, EVP_sha256(), nullptr) != 1 ||
        size != out.size())
        throw std::runtime_error("Manual offer SHA-256 failed");
    return out;
}
std::string encode_manual_answer(const ManualAnswer &answer, const ManualOffer &offer) {
    validate_answer_binding(answer, offer);
    validate_sdp(answer.sdp);
    auto body = header(2);
    append_key(body, answer.session_id);
    append_key(body, answer.nonce);
    append_key(body, answer.offer_hash);
    append_text(body, answer.sdp);
    return encode_body(std::move(body), offer.psk, answer_prefix);
}
ManualAnswer decode_manual_answer(std::string_view code, const ManualOffer &offer) {
    validate_offer(offer);
    const auto frame = decode_frame(code, 'A');
    Reader reader(frame, 2);
    ManualAnswer out;
    out.session_id = reader.key();
    out.nonce = reader.key();
    out.offer_hash = reader.key();
    out.sdp = reader.text();
    reader.done(offer.psk);
    validate_answer_binding(out, offer);
    validate_sdp(out.sdp);
    return out;
}
std::string manual_room(const ManualOffer &offer) {
    return "manual-" + hex(offer.session_id.data(), offer.session_id.size());
}
std::string wrap_manual_code(std::string_view code) {
    const auto compact = compact_code(code);
    const bool offer = starts(compact, offer_prefix);
    // Check the binary envelope too, so malformed base64 or role headers are never rewrapped.
    const auto frame = base64_decode(std::string_view(compact).substr(offer_prefix.size()));
    Reader reader(frame, offer ? 1 : 2);
    (void)reader;
    if (offer)
        (void)decode_manual_offer(compact);
    const auto begin = offer ? manual_offer_begin : manual_answer_begin;
    const auto end = offer ? manual_offer_end : manual_answer_end;
    std::string out(begin);
    out.push_back('\n');
    for (std::size_t offset = 0; offset < compact.size(); offset += 64) {
        out.append(compact, offset, 64);
        out.push_back('\n');
    }
    out.append(end);
    if (out.size() > max_manual_code_size)
        invalid("Wrapped manual code exceeds the size limit");
    return out;
}
} // namespace p2p
