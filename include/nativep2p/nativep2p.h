#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct np2p_engine np2p_engine_t;

typedef struct {
    const char *preset; // NULL = default config; see SdkPreset names
    const char *signal_host;
    uint16_t signal_port;
    int signal_plain;
    const char *signal_ca_file;
    const char *signal_server_name;
    const char *signal_token;
    const char *https_proxy;
    const char *room;
    int offer;
    const char *psk_hex;                    // 64 hex chars (PSK mode)
    const char *identity_seed_hex;          // 64 hex chars (X25519 mode)
    const char *peer_identity_public_hex;   // 64 hex chars (X25519 mode, pinned)
    const char *lan_discovery_target;       // NULL = broadcast (lan-only preset)
    const char *turn_host;                  // NULL = no TURN; otherwise the
    uint16_t turn_port;                     // host app supplies short-lived
    const char *turn_username;              // credentials fetched from its
    const char *turn_password;              // own issuer (see SDK config)
    int connect_timeout_seconds;            // 0 = default 30
    int transport_reliable_stream;          // advisory; streams always available
    void (*on_state)(void *user, const char *state);
    void (*on_datagram)(void *user, const uint8_t *data, size_t len);
    void (*on_stream_data)(void *user, uint32_t stream_id, const uint8_t *data, size_t len);
    void (*on_stream_eof)(void *user, uint32_t stream_id);
    void (*on_path)(void *user, const char *path);
    void (*on_error)(void *user, const char *error);
    int (*confirm_pairing)(void *user, const char *sas); // NULL = accept
    // Structured error twin of on_error with the SessionError code values
    // (0 none, 1 invalid_config, 2 signaling_connect, 3 signaling_rejected,
    // 4 auth_failed, 5 pairing_rejected, 6 ice_failed, 7 connect_timeout,
    // 8 peer_left, 9 protocol_error, 10 internal).
    void (*on_error_code)(void *user, int code, const char *error);
    void *user;
} np2p_config_t;

const char *np2p_version(void);
const char *np2p_last_error(void); // thread-local, valid until next API call

np2p_engine_t *np2p_engine_create(const np2p_config_t *config); // NULL on error
int np2p_engine_start(np2p_engine_t *engine);                   // 0 ok, -1 error
int np2p_engine_restart(np2p_engine_t *engine);                 // re-pair transport, 0 ok
// Writes a JSON diagnostics snapshot; returns the required length (excluding
// NUL), or -1 on error. Pass buffer=NULL to query the length.
int np2p_diagnostics_json(np2p_engine_t *engine, char *buffer, size_t capacity);
void np2p_engine_stop(np2p_engine_t *engine);
void np2p_engine_destroy(np2p_engine_t *engine); // stops first

int np2p_send_datagram(np2p_engine_t *engine, const uint8_t *data, size_t len);
int np2p_stream_write(np2p_engine_t *engine, uint32_t stream_id, const uint8_t *data, size_t len);
int np2p_stream_close(np2p_engine_t *engine, uint32_t stream_id);
int np2p_connected(np2p_engine_t *engine);
int np2p_identity_public_key(np2p_engine_t *engine, uint8_t out_public_key[32]); // 1 if X25519, else 0

#ifdef __cplusplus
}
#endif
