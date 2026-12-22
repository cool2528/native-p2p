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

typedef struct {
    const char *url; // turn:host:port or turn:host:port?transport=udp
    const char *username;
    const char *credential;
} np2p_rtc_turn_v1;

enum np2p_rtc_candidate_type {
    NP2P_RTC_UNKNOWN = 0, NP2P_RTC_HOST, NP2P_RTC_SRFLX, NP2P_RTC_PRFLX, NP2P_RTC_RELAY
};
enum np2p_rtc_mapping {
    NP2P_RTC_UNOBSERVED = 0, NP2P_RTC_SINGLE, NP2P_RTC_STABLE, NP2P_RTC_PORT_CHANGED,
    NP2P_RTC_ADDRESS_CHANGED
};

// No credentials, SDP, addresses or payloads. Mapping samples compare only
// replies from distinct UDP destinations on the same socket and IP family.
typedef struct {
    uint64_t bytes_sent, bytes_received;
    uint64_t checks_sent, checks_failed, unreachable, requests_received, responses_received;
    uint32_t pairs, pairs_failed, rtt_ms, probes_sent, mappings_ipv4, mappings_ipv6;
    uint16_t local_port, remote_port;
    uint8_t local_type, remote_type, family, mapping_ipv4, mapping_ipv6;
} np2p_rtc_stats_v1;

np2p_rtc_t *np2p_rtc_create(const np2p_rtc_config_v1 *config);
// Dedicated relay-only sender. One or two TURN/UDP endpoints. No STUN URLs,
// host candidates, or direct local pairs. Never silently switches to direct.
np2p_rtc_t *np2p_rtc_create_turn(const np2p_rtc_config_v1 *config,
                                 const np2p_rtc_turn_v1 *servers, size_t count);
// On the host control thread. 1 queued, 0 not gathered yet, -1 invalid,
// duplicate, over the eight-destination limit, closed or relay-only.
int np2p_rtc_probe_stun(np2p_rtc_t *peer, const char *numeric_host, uint16_t port);
int np2p_rtc_get_stats(np2p_rtc_t *peer, np2p_rtc_stats_v1 *stats);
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
