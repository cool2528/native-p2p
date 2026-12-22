#pragma once

#include "p2p/util.hpp"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace p2p {

// One rung of the traversal ladder (see docs/public-sdk-design.md). The engine
// tries enabled rungs in this canonical order; the first usable path wins.
enum class TraversalStep {
    LanDiscovery,
    Ipv6Global,
    UpnpPcp,
    StunSrflx,
    SameSocketPrediction,
    IceTcp,
    Relay,
};

enum class PredictionMode { Off, Balanced, Aggressive };
enum class RelayMode { Off, ManagedTurn, SelfHostedTurn, WssRelay, RelayRequired };
enum class ManagedTurnProvider { Cloudflare, Twilio, Custom };
enum class TransportMode { Datagram, ReliableStream };
// Data plane selection. Auto negotiates quic-v1 when both peers support it
// (via the authenticated channel-0 capability frame) and falls back to the
// legacy SessionCipher stream otherwise; QuicV1 requires QUIC support.
enum class DataPlaneMode { Auto, LegacyV1, QuicV1 };
enum class QuicCcAlgo { Bbr, Cubic, Reno };
enum class SignalingMode { NetworkBroker, ManualCode, LanDiscovery, External };
enum class IdentityMode { PskShared, X25519Identity };
enum class SdkPreset {
    FreeDirect,
    FreeDirectNoRelay,
    ManualNoServer,
    LanOnly,
    PrivacyOwnStun,
    RelayRequired,
    AggressivePunch,
    PublicBeta,
};

std::string to_string(TraversalStep step);
std::string to_string(SdkPreset preset);
std::string to_string(RelayMode mode);
std::string to_string(PredictionMode mode);
std::string to_string(DataPlaneMode mode);

// Ephemeral TURN credentials. Long-term TURN secrets must never be embedded in
// an application; this is filled by the host app / operator credential service.
struct TurnCredentials {
    std::string host;
    std::uint16_t port = 3478;
    std::string username;
    std::string password;
};
using TurnCredentialProvider = std::function<TurnCredentials()>;

// Selectable traversal/transport configuration for SDK embedders. Structural
// validity is checked by validate_sdk_config(); features the current engine
// build cannot honor yet are reported by unsupported_sdk_features() and
// rejected by ensure_sdk_engine_supported() instead of being silently ignored.
struct SdkConfig {
    SignalingMode signaling_mode = SignalingMode::NetworkBroker;
    IdentityMode identity_mode = IdentityMode::PskShared;
    TransportMode transport_mode = TransportMode::Datagram;

    bool lan_discovery = false;
    bool ipv6_first = true;
    bool upnp_pcp = false;
    bool ice_tcp = false;
    bool third_party_stun_allowed = true;

    // STUN servers as configured (host may be a DNS name). Sampling uses a
    // numeric snapshot from resolve_stun_pool().
    std::vector<Endpoint> stun_pool;

    PredictionMode prediction_mode = PredictionMode::Balanced;
    std::size_t linear_budget = 50;
    std::size_t random_budget = 100;
    bool allow_aggressive_prediction = false;

    RelayMode relay_mode = RelayMode::Off;
    DataPlaneMode data_plane_mode = DataPlaneMode::Auto;
    std::uint64_t quic_max_stream_window_bytes = 32u * 1024 * 1024;
    std::uint64_t quic_max_conn_window_bytes = 32u * 1024 * 1024;
    QuicCcAlgo quic_cc_algo = QuicCcAlgo::Bbr;
    // Explicit opt-in allowing bulk transfers over relayed paths (the
    // transfer layer otherwise refuses large files on relay paths).
    bool allow_relay_bulk = false;
    ManagedTurnProvider managed_turn_provider = ManagedTurnProvider::Cloudflare;
    std::string managed_turn_host;
    std::uint16_t managed_turn_port = 3478;
    std::string self_hosted_turn_host;
    std::uint16_t self_hosted_turn_port = 3478;
    TurnCredentialProvider turn_credential_provider;
    // Session relay budget in bytes; 0 means unset (host decides).
    std::uint64_t max_relay_bytes = 0;

    std::vector<TraversalStep> ladder() const;
};

// Well-known free STUN services (stateless, a few UDP packets per session).
std::vector<Endpoint> builtin_free_stun_pool();
bool is_builtin_free_stun(const Endpoint &endpoint);

SdkConfig sdk_preset(SdkPreset preset);
SdkPreset sdk_preset_from_string(std::string_view name); // throws on unknown

void validate_sdk_config(const SdkConfig &config); // throws invalid_argument
std::vector<std::string> unsupported_sdk_features(const SdkConfig &config);
void ensure_sdk_engine_supported(const SdkConfig &config); // throws runtime_error

// Resolve a STUN pool to deduplicated numeric endpoints (for same-socket
// sampling, which never uses DNS). Hosts that fail to resolve are skipped;
// throws only when a non-empty pool yields no usable endpoint.
std::vector<Endpoint> resolve_stun_pool(const std::vector<Endpoint> &pool,
                                         std::size_t max_results = 8);

// Fetch short-lived TURN credentials from the operator/host-app issuer
// (GET issuer_url with "Authorization: Bearer <bearer_token>", JSON response
// {host, port, username, password}). Supports http:// and https:// issuers.
// The response password is a credential: callers must not log or persist it.
TurnCredentials fetch_turn_credentials(const std::string &issuer_url,
                                       std::string_view bearer_token, int timeout_ms = 10000);

} // namespace p2p
