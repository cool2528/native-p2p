#pragma once
#include "nativep2p.h"

#ifdef __cplusplus
extern "C" {
#endif

// Direct QUIC with host-provided signaling. A fresh local identity is
// generated per handle. Exchange np2p_identity_public_key with the peer,
// then start with the expected 32-byte peer key. Both users must compare the
// SAS over an independent channel. Only accept after explicit confirmation.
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
int np2p_external_start(np2p_engine_t *engine, const uint8_t peer_public[32]);
// Copy and deliver exactly one frame, in order. Reject oversized frames,
// stale generations (host responsibility), and submission after stop.
int np2p_external_submit(np2p_engine_t *engine, const uint8_t *frame, size_t size);
// Use np2p_engine_stop/destroy and np2p_transfer_* as usual. Wake a pending
// confirm_pairing callback before stopping the engine.

#ifdef __cplusplus
}
#endif
