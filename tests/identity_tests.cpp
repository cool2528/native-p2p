#include "p2p/crypto.hpp"
#include <iostream>
#include <stdexcept>
namespace {
int checks = 0;
void check(bool b, const char *m) {
    ++checks;
    if (!b)
        throw std::runtime_error(m);
}
p2p::Key filled(std::uint8_t start) {
    p2p::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<std::uint8_t>(start + i);
    return k;
}
} // namespace
int run_identity_tests() {
    using namespace p2p;
    std::array<std::uint8_t, 32> seed_a{}, seed_b{};
    for (std::size_t i = 0; i < 32; ++i) {
        seed_a[i] = static_cast<std::uint8_t>(i + 1);
        seed_b[i] = static_cast<std::uint8_t>(200 - i);
    }
    const auto id_a = identity_from_seed(seed_a);
    const auto id_b = identity_from_seed(seed_b);
    check(id_a.public_key == identity_from_seed(seed_a).public_key, "identity not deterministic");
    check(id_a.public_key != id_b.public_key, "distinct seeds share identity key");
    check(generate_identity().public_key != id_a.public_key, "generated identity collides");

    const auto eph_a = generate_x25519();
    const auto eph_b = generate_x25519();
    check(x25519_shared(eph_a.secret, eph_b.public_key) ==
              x25519_shared(eph_b.secret, eph_a.public_key),
          "X25519 shared secrets differ");
    bool low_order = false;
    try {
        (void)x25519_shared(eph_a.secret, Key{});
    } catch (const std::invalid_argument &) {
        low_order = true;
    }
    check(low_order, "low-order X25519 peer key accepted");

    const Key nonce_a = filled(0xA0), nonce_b = filled(0x40);
    const auto hello_a = make_auth_hello_v2(id_a, eph_a, "room-1", true, nonce_a);
    const auto hello_b = make_auth_hello_v2(id_b, eph_b, "room-1", false, nonce_b);
    check(hello_a.size() == 166, "v2 hello size wrong");
    const auto verified_b = verify_auth_hello_v2(eph_b, "room-1", true, id_a.public_key, hello_a);
    const auto verified_a = verify_auth_hello_v2(eph_a, "room-1", false, id_b.public_key, hello_b);
    check(verified_a && verified_b, "v2 hello roundtrip failed");
    check(verified_a->nonce == nonce_b && verified_b->nonce == nonce_a, "v2 nonce mismatch");
    check(verified_a->shared_secret == verified_b->shared_secret, "v2 shared secret mismatch");

    check(!verify_auth_hello_v2(eph_b, "room-1", true, id_b.public_key, hello_a),
          "unpinned identity accepted");
    check(!verify_auth_hello_v2(eph_b, "other-room", true, id_a.public_key, hello_a),
          "cross-room v2 hello accepted");
    check(!verify_auth_hello_v2(eph_b, "room-1", false, id_a.public_key, hello_a),
          "reflected v2 hello accepted");
    auto tampered = hello_a;
    tampered.back() ^= 1;
    check(!verify_auth_hello_v2(eph_b, "room-1", true, id_a.public_key, tampered),
          "tampered signature accepted");

    // SAS must agree when computed from either side (canonical offer/answer order).
    const std::string sas_offer =
        pairing_sas(verified_a->shared_secret, "room-1", eph_a.public_key, eph_b.public_key, nonce_a, nonce_b);
    const std::string sas_answer =
        pairing_sas(verified_b->shared_secret, "room-1", eph_a.public_key, eph_b.public_key, nonce_a, nonce_b);
    check(sas_offer == sas_answer && sas_offer.size() == 6, "SAS mismatch");
    check(pairing_sas(verified_a->shared_secret, "room-2", eph_a.public_key, eph_b.public_key, nonce_a,
                      nonce_b) != sas_offer,
          "SAS insensitive to room");

    // The ECDH secret keys SessionCipher exactly like a fresh PSK would.
    SessionCipher offer_cipher(verified_a->shared_secret, nonce_a, nonce_b, "room-1", true);
    SessionCipher answer_cipher(verified_b->shared_secret, nonce_a, nonce_b, "room-1", false);
    const Bytes plain{9, 8, 7};
    auto packet = offer_cipher.seal(1, plain);
    auto opened = answer_cipher.open(1, packet);
    check(opened && *opened == plain, "v2-derived cipher roundtrip failed");

    std::cout << "{\"suite\":\"identity_v2\",\"status\":\"PASS\",\"checks\":" << checks << "}"
              << std::endl;
    return 0;
}
