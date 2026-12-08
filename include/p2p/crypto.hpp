#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace p2p {
using Bytes = std::vector<std::uint8_t>;
using Key = std::array<std::uint8_t, 32>;
Key key_from_hex(std::string_view text);
Key random_key();
std::string hex(const std::uint8_t *data, std::size_t size);
Key hkdf_sha256(const Key &psk, const Bytes &salt, std::string_view info);
Bytes make_auth_hello(const Key &psk, std::string_view room, bool offer, const Key &nonce);
std::optional<Key> verify_auth_hello(const Key &psk, std::string_view room, bool expected_offer,
                                     const Bytes &packet);

// AES-GCM keys are separated by channel and direction. Instances are thread-confined.
// A fresh pair of random session nonces is REQUIRED for every new connection.
class SessionCipher {
  public:
    SessionCipher(const Key &psk, const Key &offer_nonce, const Key &answer_nonce, std::string_view room,
                  bool offer);
    ~SessionCipher();
    SessionCipher(const SessionCipher &) = delete;
    SessionCipher &operator=(const SessionCipher &) = delete;
    Bytes seal(std::uint8_t channel, const Bytes &plaintext);
    std::optional<Bytes> open(std::uint8_t channel, const Bytes &packet);

  private:
    struct Replay {
        bool initialized = false;
        std::uint64_t latest = 0, bitmap = 0;
    };
    std::array<Key, 2> send_keys_{}, receive_keys_{};
    std::array<std::uint64_t, 2> sequence_{};
    std::array<Replay, 2> replay_{};
    bool offer_;
};
} // namespace p2p
