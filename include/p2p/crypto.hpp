#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;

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

// Protocol v2 identity layer: a long-term Ed25519 identity signs an ephemeral
// X25519 key exchange, giving forward secrecy for the derived session secret.
// The identity seed never leaves the host app (store it in the OS keychain);
// only the 32-byte identity public key is exchanged, and it must be pinned by
// the caller (pairing code / QR / safety number) before verification.
struct IdentityKeys {
    std::array<std::uint8_t, 32> seed{};
    std::array<std::uint8_t, 32> public_key{};
};
IdentityKeys identity_from_seed(const std::array<std::uint8_t, 32> &seed);
IdentityKeys generate_identity();

struct EphemeralKeys {
    Key secret{};
    Key public_key{};
};
EphemeralKeys generate_x25519();
// Throws on low-order/invalid peer keys or derivation failure.
Key x25519_shared(const Key &secret, const Key &peer_public);

Bytes make_auth_hello_v2(const IdentityKeys &identity, const EphemeralKeys &ephemeral,
                         std::string_view room, bool offer, const Key &nonce);

struct VerifiedHelloV2 {
    Key nonce{};
    Key shared_secret{};
};

// Returns nullopt on any malformed, mis-roled, unpinned-identity, or bad
// signature input. shared_secret is the X25519 result: feed it to
// SessionCipher in place of a PSK (fresh ephemeral keys per session).
std::optional<VerifiedHelloV2> verify_auth_hello_v2(const EphemeralKeys &local_ephemeral,
                                                    std::string_view room, bool expected_offer,
                                                    const std::array<std::uint8_t, 32> &expected_identity_public,
                                                    const Bytes &packet);

// Six-digit short authentication string over the transcript, for out-of-band
// confirmation (both sides must compute the identical value).
std::string pairing_sas(const Key &shared, std::string_view room, const Key &offer_ephemeral_public,
                        const Key &answer_ephemeral_public, const Key &offer_nonce,
                        const Key &answer_nonce);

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
    EVP_CIPHER_CTX *ctx_ = nullptr; // reused across seal/open (thread-confined)
};
} // namespace p2p
