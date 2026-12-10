#include "p2p/crypto.hpp"
#include <algorithm>
#include <climits>
#include <limits>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace p2p {
namespace {
void require(int value, const char *what) {
    if (value != 1)
        throw std::runtime_error(what);
}
int nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}
void append_u32(Bytes &out, std::uint32_t v) {
    for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}
void append_u64(Bytes &out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i)
        out.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}
std::uint64_t read_u64(const std::uint8_t *p) {
    std::uint64_t out = 0;
    for (int i = 0; i < 8; ++i)
        out = (out << 8) | p[i];
    return out;
}
Bytes hello_mac_input(std::string_view room, bool offer, const Key &nonce) {
    const std::string domain = "native-p2p-hello";
    Bytes out(domain.begin(), domain.end());
    out.push_back(1);
    append_u32(out, static_cast<std::uint32_t>(room.size()));
    out.insert(out.end(), room.begin(), room.end());
    out.push_back(offer ? 1 : 2);
    out.insert(out.end(), nonce.begin(), nonce.end());
    return out;
}
Key hmac256(const Key &key, const Bytes &data) {
    Key out{};
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(), data.size(),
              out.data(), &size) ||
        size != out.size())
        throw std::runtime_error("HMAC-SHA256 failed");
    return out;
}
std::size_t max_plaintext(std::uint8_t channel) {
    if (channel > 1)
        throw std::invalid_argument("Invalid cipher channel");
    return channel == 0 ? 64000 : 1000;
}
} // namespace
Key key_from_hex(std::string_view text) {
    if (text.size() != 64)
        throw std::invalid_argument("Data key must have exactly 64 hex characters");
    Key out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            throw std::invalid_argument("Data key contains a non-hex character");
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}
Key random_key() {
    Key out{};
    require(RAND_bytes(out.data(), static_cast<int>(out.size())), "CSPRNG failed");
    return out;
}
std::string hex(const std::uint8_t *p, std::size_t size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(digits[p[i] >> 4]);
        out.push_back(digits[p[i] & 15]);
    }
    return out;
}
Key hkdf_sha256(const Key &psk, const Bytes &salt, std::string_view info) {
    if (salt.size() > INT_MAX || info.size() > INT_MAX)
        throw std::invalid_argument("HKDF input too large");
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    if (!ctx)
        throw std::runtime_error("HKDF context failed");
    require(EVP_PKEY_derive_init(ctx.get()), "HKDF init failed");
    require(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()), "HKDF digest failed");
    require(EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt.data(), static_cast<int>(salt.size())),
            "HKDF salt failed");
    require(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), psk.data(), static_cast<int>(psk.size())),
            "HKDF key failed");
    require(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), reinterpret_cast<const unsigned char *>(info.data()),
                                        static_cast<int>(info.size())),
            "HKDF info failed");
    Key out{};
    std::size_t n = out.size();
    require(EVP_PKEY_derive(ctx.get(), out.data(), &n), "HKDF derive failed");
    if (n != out.size())
        throw std::runtime_error("HKDF output size mismatch");
    return out;
}
Bytes make_auth_hello(const Key &psk, std::string_view room, bool offer, const Key &nonce) {
    if (room.empty() || room.size() > 128)
        throw std::invalid_argument("Room length is invalid");
    Bytes out{'N', 'P', 'H', '1', static_cast<std::uint8_t>(offer ? 1 : 2)};
    out.insert(out.end(), nonce.begin(), nonce.end());
    auto tag = hmac256(psk, hello_mac_input(room, offer, nonce));
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}
std::optional<Key> verify_auth_hello(const Key &psk, std::string_view room, bool expected_offer,
                                     const Bytes &packet) {
    if (room.empty() || room.size() > 128 || packet.size() != 69 ||
        !std::equal(packet.begin(), packet.begin() + 4, "NPH1") || packet[4] != (expected_offer ? 1 : 2))
        return {};
    Key nonce{};
    std::copy_n(packet.begin() + 5, 32, nonce.begin());
    auto tag = hmac256(psk, hello_mac_input(room, expected_offer, nonce));
    if (CRYPTO_memcmp(tag.data(), packet.data() + 37, tag.size()) != 0)
        return {};
    return nonce;
}
namespace {
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
PkeyPtr raw_pkey(int id, const std::uint8_t *data, std::size_t size, bool priv) {
    EVP_PKEY *raw = priv ? EVP_PKEY_new_raw_private_key(id, nullptr, data, size)
                         : EVP_PKEY_new_raw_public_key(id, nullptr, data, size);
    if (!raw)
        throw std::runtime_error("Raw key import failed");
    return PkeyPtr(raw, &EVP_PKEY_free);
}
Key raw_public(const EVP_PKEY *key) {
    Key out{};
    std::size_t size = out.size();
    if (EVP_PKEY_get_raw_public_key(key, out.data(), &size) != 1 || size != out.size())
        throw std::runtime_error("Raw public key export failed");
    return out;
}
Bytes hello_v2_transcript(std::string_view room, bool offer, const Key &eph, const Key &nonce,
                          const std::array<std::uint8_t, 32> &identity_pub) {
    const std::string domain = "native-p2p-x25519-v2";
    Bytes out(domain.begin(), domain.end());
    out.push_back(1);
    append_u32(out, static_cast<std::uint32_t>(room.size()));
    out.insert(out.end(), room.begin(), room.end());
    out.push_back(offer ? 1 : 2);
    out.insert(out.end(), eph.begin(), eph.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), identity_pub.begin(), identity_pub.end());
    return out;
}
std::array<std::uint8_t, 64> ed_sign(const std::array<std::uint8_t, 32> &seed, const Bytes &data) {
    auto key = raw_pkey(EVP_PKEY_ED25519, seed.data(), seed.size(), true);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1)
        throw std::runtime_error("Ed25519 sign init failed");
    std::array<std::uint8_t, 64> sig{};
    std::size_t size = sig.size();
    if (EVP_DigestSign(ctx.get(), sig.data(), &size, data.data(), data.size()) != 1 || size != sig.size())
        throw std::runtime_error("Ed25519 sign failed");
    return sig;
}
bool ed_verify(const std::array<std::uint8_t, 32> &pub, const Bytes &data, const std::uint8_t *sig,
               std::size_t sig_size) {
    auto key = raw_pkey(EVP_PKEY_ED25519, pub.data(), pub.size(), false);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1)
        return false;
    return EVP_DigestVerify(ctx.get(), sig, sig_size, data.data(), data.size()) == 1;
}
} // namespace

IdentityKeys identity_from_seed(const std::array<std::uint8_t, 32> &seed) {
    auto key = raw_pkey(EVP_PKEY_ED25519, seed.data(), seed.size(), true);
    IdentityKeys out;
    out.seed = seed;
    const auto pub = raw_public(key.get());
    std::copy(pub.begin(), pub.end(), out.public_key.begin());
    return out;
}
IdentityKeys generate_identity() {
    std::array<std::uint8_t, 32> seed{};
    require(RAND_bytes(seed.data(), static_cast<int>(seed.size())), "CSPRNG failed");
    return identity_from_seed(seed);
}
EphemeralKeys generate_x25519() {
    EphemeralKeys out;
    require(RAND_bytes(out.secret.data(), static_cast<int>(out.secret.size())), "CSPRNG failed");
    auto key = raw_pkey(EVP_PKEY_X25519, out.secret.data(), out.secret.size(), true);
    out.public_key = raw_public(key.get());
    return out;
}
Key x25519_shared(const Key &secret, const Key &peer_public) {
    if (std::all_of(peer_public.begin(), peer_public.end(), [](std::uint8_t b) { return b == 0; }))
        throw std::invalid_argument("X25519 peer key is low-order");
    auto priv = raw_pkey(EVP_PKEY_X25519, secret.data(), secret.size(), true);
    auto peer = raw_pkey(EVP_PKEY_X25519, peer_public.data(), peer_public.size(), false);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new(priv.get(), nullptr),
                                                                     &EVP_PKEY_CTX_free);
    Key out{};
    std::size_t size = out.size();
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1 ||
        EVP_PKEY_derive(ctx.get(), out.data(), &size) != 1 || size != out.size() ||
        std::all_of(out.begin(), out.end(), [](std::uint8_t b) { return b == 0; }))
        throw std::invalid_argument("X25519 derivation failed");
    return out;
}
Bytes make_auth_hello_v2(const IdentityKeys &identity, const EphemeralKeys &ephemeral,
                         std::string_view room, bool offer, const Key &nonce) {
    if (room.empty() || room.size() > 128)
        throw std::invalid_argument("Room length is invalid");
    Bytes out{'N', 'P', 'X', '1', 1, static_cast<std::uint8_t>(offer ? 1 : 2)};
    out.insert(out.end(), ephemeral.public_key.begin(), ephemeral.public_key.end());
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), identity.public_key.begin(), identity.public_key.end());
    const auto sig = ed_sign(identity.seed, hello_v2_transcript(room, offer, ephemeral.public_key, nonce,
                                                               identity.public_key));
    out.insert(out.end(), sig.begin(), sig.end());
    return out;
}
std::optional<VerifiedHelloV2> verify_auth_hello_v2(const EphemeralKeys &local_ephemeral,
                                                    std::string_view room, bool expected_offer,
                                                    const std::array<std::uint8_t, 32> &expected_identity_public,
                                                    const Bytes &packet) {
    constexpr std::size_t kSize = 4 + 1 + 1 + 32 + 32 + 32 + 64;
    if (room.empty() || room.size() > 128 || packet.size() != kSize ||
        !std::equal(packet.begin(), packet.begin() + 4, "NPX1") || packet[4] != 1 ||
        packet[5] != (expected_offer ? 1 : 2))
        return {};
    Key peer_eph{}, nonce{};
    std::copy_n(packet.begin() + 6, 32, peer_eph.begin());
    std::copy_n(packet.begin() + 38, 32, nonce.begin());
    std::array<std::uint8_t, 32> identity_pub{};
    std::copy_n(packet.begin() + 70, 32, identity_pub.begin());
    if (CRYPTO_memcmp(identity_pub.data(), expected_identity_public.data(), 32) != 0)
        return {};
    const auto transcript = hello_v2_transcript(room, expected_offer, peer_eph, nonce, identity_pub);
    if (!ed_verify(identity_pub, transcript, packet.data() + 102, 64))
        return {};
    VerifiedHelloV2 out;
    out.nonce = nonce;
    try {
        out.shared_secret = x25519_shared(local_ephemeral.secret, peer_eph);
    } catch (const std::invalid_argument &) {
        return {};
    }
    return out;
}
std::string pairing_sas(const Key &shared, std::string_view room, const Key &offer_ephemeral_public,
                        const Key &answer_ephemeral_public, const Key &offer_nonce,
                        const Key &answer_nonce) {
    Bytes input;
    const std::string domain = "native-p2p-sas-v1";
    input.insert(input.end(), domain.begin(), domain.end());
    append_u32(input, static_cast<std::uint32_t>(room.size()));
    input.insert(input.end(), room.begin(), room.end());
    for (const Key *part : {&offer_ephemeral_public, &answer_ephemeral_public, &offer_nonce, &answer_nonce})
        input.insert(input.end(), part->begin(), part->end());
    const auto tag = hmac256(shared, input);
    const std::uint32_t value = (std::uint32_t(tag[0]) << 24 | std::uint32_t(tag[1]) << 16 |
                                 std::uint32_t(tag[2]) << 8 | tag[3]) %
                                1000000u;
    std::string out = std::to_string(value);
    return std::string(6 - out.size(), '0') + out;
}

SessionCipher::SessionCipher(const Key &psk, const Key &a, const Key &b, std::string_view room,
                             bool offer)
    : offer_(offer) {
    if (room.empty() || room.size() > 128)
        throw std::invalid_argument("Room length is invalid");
    Bytes salt(a.begin(), a.end());
    salt.insert(salt.end(), b.begin(), b.end());
    for (int c = 0; c < 2; ++c) {
        std::string context = "native-p2p-v1/" + std::to_string(room.size()) + "/" + std::string(room) +
                              "/channel-" + std::to_string(c) + "/";
        auto ab = hkdf_sha256(psk, salt, context + "offer-to-answer");
        auto ba = hkdf_sha256(psk, salt, context + "answer-to-offer");
        send_keys_[c] = offer ? ab : ba;
        receive_keys_[c] = offer ? ba : ab;
        OPENSSL_cleanse(ab.data(), ab.size());
        OPENSSL_cleanse(ba.data(), ba.size());
    }
}
SessionCipher::~SessionCipher() {
    OPENSSL_cleanse(send_keys_.data(), sizeof(send_keys_));
    OPENSSL_cleanse(receive_keys_.data(), sizeof(receive_keys_));
}
Bytes SessionCipher::seal(std::uint8_t channel, const Bytes &plain) {
    if (plain.size() > max_plaintext(channel))
        throw std::invalid_argument("Cipher plaintext limit exceeded");
    if (sequence_[channel] == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("Cipher sequence exhausted; create a new session");
    std::uint64_t seq = sequence_[channel]++;
    Bytes out{'N', 'P', 'P', '1', 1, channel, static_cast<std::uint8_t>(offer_ ? 1 : 2), 0};
    append_u64(out, seq);
    std::array<std::uint8_t, 12> iv{'p', '2', channel, out[6]};
    std::copy_n(out.begin() + 8, 8, iv.begin() + 4);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        EVP_CIPHER_CTX_free);
    if (!ctx)
        throw std::runtime_error("Cipher allocation failed");
    require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr),
            "AES-GCM init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr), "AES-GCM IV failed");
    require(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, send_keys_[channel].data(), iv.data()),
            "AES-GCM key failed");
    int n = 0;
    require(EVP_EncryptUpdate(ctx.get(), nullptr, &n, out.data(), 16), "AES-GCM AAD failed");
    out.resize(16 + plain.size() + 16);
    int written = 0;
    if (!plain.empty())
        require(EVP_EncryptUpdate(ctx.get(), out.data() + 16, &written, plain.data(),
                                  static_cast<int>(plain.size())),
                "AES-GCM encrypt failed");
    require(EVP_EncryptFinal_ex(ctx.get(), out.data() + 16 + written, &n), "AES-GCM final failed");
    if (static_cast<std::size_t>(written + n) != plain.size())
        throw std::runtime_error("Unexpected GCM size");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + 16 + plain.size()),
            "AES-GCM tag failed");
    return out;
}
std::optional<Bytes> SessionCipher::open(std::uint8_t channel, const Bytes &packet) {
    std::size_t limit = max_plaintext(channel);
    if (packet.size() < 32 || packet.size() > limit + 32 ||
        !std::equal(packet.begin(), packet.begin() + 4, "NPP1") || packet[4] != 1 ||
        packet[5] != channel || packet[6] != (offer_ ? 2 : 1) || packet[7] != 0)
        return {};
    auto seq = read_u64(packet.data() + 8);
    auto &replay = replay_[channel];
    if (replay.initialized && seq <= replay.latest) {
        auto gap = replay.latest - seq;
        if (gap >= 64 || (replay.bitmap & (std::uint64_t(1) << gap)))
            return {};
    }
    std::array<std::uint8_t, 12> iv{'p', '2', channel, packet[6]};
    std::copy_n(packet.begin() + 8, 8, iv.begin() + 4);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        EVP_CIPHER_CTX_free);
    if (!ctx)
        throw std::runtime_error("Cipher allocation failed");
    require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr),
            "AES-GCM decrypt init failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr),
            "AES-GCM decrypt IV failed");
    require(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, receive_keys_[channel].data(), iv.data()),
            "AES-GCM decrypt key failed");
    int n = 0;
    require(EVP_DecryptUpdate(ctx.get(), nullptr, &n, packet.data(), 16), "AES-GCM decrypt AAD failed");
    std::size_t size = packet.size() - 32;
    Bytes plain(size + 16);
    int written = 0;
    if (size)
        require(EVP_DecryptUpdate(ctx.get(), plain.data(), &written, packet.data() + 16,
                                  static_cast<int>(size)),
                "AES-GCM decrypt failed");
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<std::uint8_t *>(packet.data() + 16 + size)),
            "AES-GCM decrypt tag failed");
    if (EVP_DecryptFinal_ex(ctx.get(), plain.data() + written, &n) != 1) {
        OPENSSL_cleanse(plain.data(), plain.size());
        return {};
    }
    if (static_cast<std::size_t>(written + n) != size)
        return {};
    if (!replay.initialized) {
        replay.initialized = true;
        replay.latest = seq;
        replay.bitmap = 1;
    } else if (seq > replay.latest) {
        auto delta = seq - replay.latest;
        replay.bitmap = delta >= 64 ? 1 : ((replay.bitmap << delta) | 1);
        replay.latest = seq;
    } else
        replay.bitmap |= std::uint64_t(1) << (replay.latest - seq);
    plain.resize(size);
    return plain;
}
} // namespace p2p
