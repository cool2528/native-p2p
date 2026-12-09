#pragma once

#include "p2p/crypto.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace p2p {

inline constexpr std::size_t max_manual_code_size = 16384;
inline constexpr std::string_view manual_offer_begin = "-----BEGIN NATIVEP2P OFFER-----";
inline constexpr std::string_view manual_offer_end = "-----END NATIVEP2P OFFER-----";
inline constexpr std::string_view manual_answer_begin = "-----BEGIN NATIVEP2P ANSWER-----";
inline constexpr std::string_view manual_answer_end = "-----END NATIVEP2P ANSWER-----";

struct ManualOffer {
    Key session_id{};
    Key psk{};
    Key nonce{};
    std::uint16_t rounds = 5;
    std::uint16_t pairing_seconds = 600;
    std::string sdp;
};

struct ManualAnswer {
    Key session_id{};
    Key nonce{};
    Key offer_hash{};
    std::string sdp;
};

// Invalid, oversized, unauthenticated or mismatched input throws; diagnostics omit input data.
std::string encode_manual_offer(const ManualOffer &offer);
ManualOffer decode_manual_offer(std::string_view code);
Key manual_offer_hash(const ManualOffer &offer);
std::string encode_manual_answer(const ManualAnswer &answer, const ManualOffer &offer);
ManualAnswer decode_manual_answer(std::string_view code, const ManualOffer &offer);
std::string manual_room(const ManualOffer &offer);
std::string wrap_manual_code(std::string_view code);

} // namespace p2p
