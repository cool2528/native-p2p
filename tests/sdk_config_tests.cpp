#include "p2p/sdk_config.hpp"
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
template <typename F> bool throws_invalid(F &&f) {
    try {
        f();
    } catch (const std::invalid_argument &) {
        return true;
    }
    return false;
}
bool has_step(const p2p::SdkConfig &cfg, p2p::TraversalStep step) {
    const auto ladder = cfg.ladder();
    return std::find(ladder.begin(), ladder.end(), step) != ladder.end();
}
} // namespace
int run_sdk_config_tests() {
    using namespace p2p;
    // Built-in free STUN pool: well-known stateless public services.
    const auto pool = builtin_free_stun_pool();
    check(pool.size() >= 2, "builtin STUN pool too small");
    check(is_builtin_free_stun(endpoint("stun.cloudflare.com:3478")), "cloudflare STUN missing");
    check(is_builtin_free_stun(endpoint("stun.l.google.com:19302")), "google STUN missing");
    check(!is_builtin_free_stun(endpoint("127.0.0.1:3478")), "loopback misclassified as builtin");

    // free-direct preset: full ladder, managed relay declared.
    auto free_direct = sdk_preset(SdkPreset::FreeDirect);
    check(has_step(free_direct, TraversalStep::Ipv6Global), "free-direct missing ipv6 rung");
    check(has_step(free_direct, TraversalStep::StunSrflx), "free-direct missing srflx rung");
    check(has_step(free_direct, TraversalStep::SameSocketPrediction),
          "free-direct missing prediction rung");
    check(has_step(free_direct, TraversalStep::Relay), "free-direct missing relay rung");
    check(!has_step(free_direct, TraversalStep::LanDiscovery), "free-direct unexpectedly LAN");
    check(throws_invalid([&] { validate_sdk_config(free_direct); }),
          "managed TURN without credential provider accepted");
    free_direct.turn_credential_provider = [] { return TurnCredentials{"turn.example.test", 3478, "u", "p"}; };
    validate_sdk_config(free_direct);
    ensure_sdk_engine_supported(free_direct);

    // free-direct-norelay works with no credentials at all.
    auto norelay = sdk_preset(SdkPreset::FreeDirectNoRelay);
    validate_sdk_config(norelay);
    ensure_sdk_engine_supported(norelay);
    check(!has_step(norelay, TraversalStep::Relay), "norelay preset still relays");

    // manual-noserver: single builtin STUN, prediction off, still valid.
    auto manual = sdk_preset(SdkPreset::ManualNoServer);
    validate_sdk_config(manual);
    check(manual.signaling_mode == SignalingMode::ManualCode, "manual preset signaling mode");
    check(manual.prediction_mode == PredictionMode::Off, "manual preset prediction must be off");
    check(!has_step(manual, TraversalStep::SameSocketPrediction), "manual ladder predicts");

    // lan-only: supported by the Session engine's LAN rendezvous.
    auto lan = sdk_preset(SdkPreset::LanOnly);
    validate_sdk_config(lan);
    ensure_sdk_engine_supported(lan);
    check(has_step(lan, TraversalStep::LanDiscovery), "lan-only ladder missing LAN rung");

    // privacy mode: builtin third-party endpoints rejected until replaced.
    auto privacy = sdk_preset(SdkPreset::PrivacyOwnStun);
    check(throws_invalid([&] { validate_sdk_config(privacy); }),
          "privacy preset accepted without own TURN endpoint");
    privacy.self_hosted_turn_host = "turn.example.test";
    privacy.turn_credential_provider = [] { return TurnCredentials{}; };
    privacy.stun_pool = {endpoint("stun.example.test:3478")};
    validate_sdk_config(privacy);
    privacy.stun_pool = {endpoint("stun.cloudflare.com:3478")};
    check(throws_invalid([&] { validate_sdk_config(privacy); }),
          "privacy mode accepted third-party STUN");

    // relay-required: prediction off, credentials mandatory.
    auto relay_req = sdk_preset(SdkPreset::RelayRequired);
    check(relay_req.prediction_mode == PredictionMode::Off, "relay-required must disable prediction");
    check(throws_invalid([&] { validate_sdk_config(relay_req); }), "relay-required w/o credentials");
    relay_req.turn_credential_provider = [] { return TurnCredentials{}; };
    validate_sdk_config(relay_req);
    ensure_sdk_engine_supported(relay_req);

    // aggressive punch needs the explicit ack flag.
    auto aggressive = sdk_preset(SdkPreset::AggressivePunch);
    validate_sdk_config(aggressive);
    aggressive.allow_aggressive_prediction = false;
    check(throws_invalid([&] { validate_sdk_config(aggressive); }), "aggressive prediction w/o ack");

    // public-beta: X25519 identity is supported by the Session engine.
    auto beta = sdk_preset(SdkPreset::PublicBeta);
    check(beta.identity_mode == IdentityMode::X25519Identity, "public-beta identity mode");
    check(unsupported_sdk_features(beta).empty(), "public-beta identity reported unsupported");
    beta.turn_credential_provider = [] { return TurnCredentials{}; };
    validate_sdk_config(beta);
    ensure_sdk_engine_supported(beta);

    // Budget and pool validation.
    auto bad = sdk_preset(SdkPreset::FreeDirectNoRelay);
    bad.linear_budget = 51;
    check(throws_invalid([&] { validate_sdk_config(bad); }), "linear budget 51 accepted");
    bad = sdk_preset(SdkPreset::FreeDirectNoRelay);
    bad.random_budget = 0;
    check(throws_invalid([&] { validate_sdk_config(bad); }), "random budget 0 accepted");
    bad = sdk_preset(SdkPreset::FreeDirectNoRelay);
    bad.stun_pool.push_back(bad.stun_pool.front());
    check(throws_invalid([&] { validate_sdk_config(bad); }), "duplicate STUN endpoint accepted");

    // Preset name parsing round-trips and rejects unknowns.
    check(sdk_preset_from_string("free-direct") == SdkPreset::FreeDirect, "preset parse free-direct");
    check(sdk_preset_from_string("manual-noserver") == SdkPreset::ManualNoServer, "preset parse manual");
    check(throws_invalid([] { (void)sdk_preset_from_string("nope"); }), "unknown preset accepted");
    check(to_string(SdkPreset::AggressivePunch) == "aggressive-punch", "preset to_string");

    // Numeric pool resolution is DNS-free and deduplicates.
    const auto numeric = resolve_stun_pool({endpoint("127.0.0.1:3478"), endpoint("127.0.0.1:3478"),
                                            endpoint("[::1]:3478")});
    check(numeric.size() == 2, "numeric resolve dedup failed");
    check(numeric.front().host == "127.0.0.1" && numeric.front().port == 3478, "numeric resolve value");
    check(resolve_stun_pool({}).empty(), "empty pool must resolve empty");
    bool resolve_threw = false;
    try {
        (void)resolve_stun_pool({endpoint("nonexistent.invalid:3478")});
    } catch (const std::runtime_error &) {
        resolve_threw = true;
    }
    check(resolve_threw, "unresolvable pool silently accepted");

    std::cout << "{\"suite\":\"sdk_config\",\"status\":\"PASS\",\"checks\":" << checks << "}"
              << std::endl;
    return 0;
}
