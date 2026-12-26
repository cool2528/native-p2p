#pragma once
#include "nativep2p.h"

#ifdef __cplusplus
extern "C" {
#endif

// Direct QUIC with host-provided signaling. Exchange np2p_identity_public_key
// with the peer, then start with the expected 32-byte peer key. The callback
// runs after the peer's signed hello has been verified against that key.
// For unknown identities both users must compare the SAS independently.
#define NP2P_EXTERNAL_ABI_V1 1
typedef struct {
    uint32_t abi_version;
    const char *room;              // unique session ID, not a secret
    int offer;
    const char *bind_address;
    const char *const *stun_servers; // host:port or [IPv6]:port
    size_t stun_count;
    int connect_timeout_seconds;   // zero = 30
    int named_transfer_ids;        // opt in on both ends to bind transfer IDs to content + wire name
    void (*send_signal)(void *user, const uint8_t *frame, size_t size);
    int (*confirm_pairing)(void *user, const char *sas);
    void (*on_state)(void *user, const char *state);
    void (*on_error)(void *user, int code); // SessionError
    void *user;
} np2p_external_config_v1;

np2p_engine_t *np2p_external_create(const np2p_external_config_v1 *config);
// The plain create function generates a new identity per engine. To remember
// paired devices in one process, share this immutable, in-memory handle.
// Engines copy its key during creation. The host never sees the private seed.
typedef struct np2p_identity np2p_identity_t;
np2p_identity_t *np2p_identity_create(void);
void np2p_identity_destroy(np2p_identity_t *identity);
np2p_engine_t *np2p_external_create_with_identity(const np2p_external_config_v1 *config,
                                                 const np2p_identity_t *identity);
// Optional early ICE failure for hosts with another direct transport. Count
// from completed candidate exchange, only if no authenticated check was ever
// received. Use 0 (disabled) or 3..connect_timeout_seconds. Identity may be NULL.
np2p_engine_t *np2p_external_create_with_ice_timeout(const np2p_external_config_v1 *config,
                                                    const np2p_identity_t *identity,
                                                    int no_response_seconds);
int np2p_external_start(np2p_engine_t *engine, const uint8_t peer_public[32]);
// Copy and deliver exactly one frame, in order. Reject oversized frames,
// stale generations (host responsibility), and submission after stop.
int np2p_external_submit(np2p_engine_t *engine, const uint8_t *frame, size_t size);
// Use np2p_engine_stop/destroy and np2p_transfer_* as usual. Wake a pending
// confirm_pairing callback before stopping the engine.

#ifdef __cplusplus
}
#endif
