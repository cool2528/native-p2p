#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NP2P_RTC_ABI_V1 1
typedef struct np2p_rtc np2p_rtc_t;
enum np2p_rtc_event {
    NP2P_RTC_OFFER = 1, NP2P_RTC_ANSWER, NP2P_RTC_CANDIDATE,
    NP2P_RTC_STATE, NP2P_RTC_TEXT, NP2P_RTC_BINARY, NP2P_RTC_WRITABLE, NP2P_RTC_ERROR
};

// One handle and one user context per negotiation. The callback can run
// concurrently on transport threads. Copy borrowed data before returning.
// Only np2p_rtc_send may be called from a callback. State strings include
// connecting, connected (transport), open (channel), disconnected and closed.
typedef struct {
    uint32_t abi_version;
    int offer;
    const char *label;           // NULL = lumen-file
    const char *bind_address;    // NULL = all interfaces
    const char *const *stun_urls;
    size_t stun_count;
    uint16_t port_begin;         // both zero = 1024..65535
    uint16_t port_end;
    size_t high_water;           // zero = 2 MiB, minimum 128 KiB
    void (*on_event)(void *user, int event, const uint8_t *data, size_t size,
                     const char *mid, size_t mid_size);
    void *user;
} np2p_rtc_config_v1;

np2p_rtc_t *np2p_rtc_create(const np2p_rtc_config_v1 *config);
// Start/signaling return 0 on success, -1 on error. Candidates may precede SDP.
int np2p_rtc_start(np2p_rtc_t *peer);
int np2p_rtc_description(np2p_rtc_t *peer, int offer, const char *sdp);
// An empty candidate marks the end of gathering for a browser ICE generation.
int np2p_rtc_candidate(np2p_rtc_t *peer, const char *candidate, const char *mid);
// 1 accepted (even if internally queued), 0 retry after WRITABLE, -1 error.
// Message limit is 64 KiB or the negotiated limit, whichever is smaller.
int np2p_rtc_send(np2p_rtc_t *peer, const uint8_t *data, size_t size, int binary);
void np2p_rtc_close(np2p_rtc_t *peer);
void np2p_rtc_destroy(np2p_rtc_t *peer); // closes and waits for callbacks
void np2p_rtc_cleanup(void); // process shutdown only, after all peers are destroyed

#ifdef __cplusplus
}
#endif
