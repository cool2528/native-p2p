#pragma once
#include <stddef.h>
#include <stdint.h>

#include "nativep2p.h"

#ifdef __cplusplus
extern "C" {
#endif

// GB-scale reliable file transfer over an np2p engine (legacy or QUIC data
// plane). Create after np2p_engine_create (before or after engine start);
// destroy the transfer before destroying the engine. Callbacks fire on
// engine/session threads: do not block them and do not destroy the transfer
// or engine from inside a callback.
typedef struct np2p_transfer np2p_transfer_t;
typedef struct np2p_prepared_file np2p_prepared_file_t;
typedef struct np2p_file_preparation np2p_file_preparation_t;

typedef struct {
    const char *save_dir;          // required for receiving; NULL = send-only peer rejects offers
    uint32_t chunk_size;           // 0 = default (4 MiB); max 16 MiB
    uint64_t relay_limit_bytes;    // 0 = fall back to engine max_relay_bytes
    int allow_relay_bulk;          // nonzero permits bulk sends on relay paths
    // Return nonzero to accept an incoming offer; NULL accepts all offers.
    int (*on_offer)(void *user, uint64_t transfer_id, const char *name, uint64_t total_size,
                    uint32_t chunk_size, uint64_t chunk_count, const char *merkle_root_hex,
                    uint64_t resume_from_bytes);
    void (*on_progress)(void *user, uint64_t transfer_id, uint64_t done_bytes, uint64_t total_bytes,
                        double speed_bps);
    void (*on_complete)(void *user, uint64_t transfer_id, const char *path, const char *sha256_hex);
    void (*on_error)(void *user, uint64_t transfer_id, const char *error);
    void *user;
} np2p_transfer_config_t;

np2p_transfer_t *np2p_transfer_create(np2p_engine_t *engine, const np2p_transfer_config_t *config);
// Same configuration layout as create(). Optional notifications of the
// remote sender's pause state, on the authenticated control stream.
typedef void (*np2p_on_pause_t)(void *user, uint64_t transfer_id, int paused);
np2p_transfer_t *np2p_transfer_create_with_pause(np2p_engine_t *engine,
                                                 const np2p_transfer_config_t *config,
                                                 np2p_on_pause_t on_pause);
// Local verification is distinct from delivery. resuming != 0 reports checking
// previously saved chunks (before on_offer); 0 reports final verification.
// Only on_complete means the file was verified and committed.
typedef void (*np2p_on_verify_t)(void *user, uint64_t transfer_id, const char *name, int resuming,
                                 uint64_t processed, uint64_t total);
np2p_transfer_t *np2p_transfer_create_with_events(np2p_engine_t *engine,
                                                  const np2p_transfer_config_t *config,
                                                  np2p_on_pause_t on_pause, np2p_on_verify_t on_verify);
// NULL on error (np2p_last_error() describes it). Only one transfer manager may
// be attached to an engine at a time; a second attach fails with NULL.
void np2p_transfer_destroy(np2p_transfer_t *transfer);
// Returns the transfer id (nonzero) or 0 on error. Hashing the file happens
// synchronously before the background send starts.
uint64_t np2p_transfer_send_file(np2p_transfer_t *transfer, const char *file_path);
// Send a UTF-8 source path under a single, caller-selected wire filename.
// The optional cancellation callback is used synchronously during hashing.
uint64_t np2p_transfer_send_file_as(np2p_transfer_t *transfer, const char *file_path,
                                    const char *name, int (*cancelled)(void *user), void *user);
// Hash once, then share the immutable result across transfers with the same
// chunk size. The cancellation callback is synchronous. Releasing a prepared
// handle after the send calls return does not interrupt the background sends.
np2p_prepared_file_t *np2p_transfer_prepare(np2p_transfer_t *transfer, const char *file_path,
                                            int (*cancelled)(void *user), void *user);
// Independent of any engine. Use the sending manager's chunk size (0 = default).
// One caller at a time. Each step processes at most one chunk and sets both
// byte counts. Returns 0 while pending, 1 with an owned *result on completion
// (including an empty file), or -1 on error. Only step again after a 0.
// Destroy the preparation after success, error or cancellation. The completed
// result is independent and must be released with np2p_prepared_file_destroy.
np2p_file_preparation_t *np2p_file_preparation_create(const char *file_path, uint32_t chunk_size);
int np2p_file_preparation_step(np2p_file_preparation_t *preparation, uint64_t *processed,
                               uint64_t *total, np2p_prepared_file_t **result);
void np2p_file_preparation_destroy(np2p_file_preparation_t *preparation);

uint64_t np2p_transfer_send_prepared(np2p_transfer_t *transfer, const np2p_prepared_file_t *file,
                                    const char *name);
void np2p_prepared_file_destroy(np2p_prepared_file_t *file);
// Pause/resume new reads on one outgoing file. Already queued data may drain.
// Returns 1 if active, 0 if already finished or absent, -1 on error.
int np2p_transfer_set_paused(np2p_transfer_t *transfer, uint64_t transfer_id, int paused);
// 0 ok, -1 on error.
int np2p_transfer_cancel(np2p_transfer_t *transfer, uint64_t transfer_id);

#ifdef __cplusplus
}
#endif
