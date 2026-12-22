#include "nativep2p/webrtc.h"
#include "p2p/webrtc.hpp"

#include <exception>
#include <utility>

struct np2p_rtc {
    p2p::WebRtcPeer peer;
};

namespace {
template <class F> int control(np2p_rtc_t *handle, F action) {
    if (!handle)
        return -1;
    try {
        action(handle->peer);
        return 0;
    } catch (const std::exception &) {
        // Transport exceptions may include SDP and ephemeral credentials.
        return -1;
    }
}
} // namespace

extern "C" {

static np2p_rtc_t *create_peer(const np2p_rtc_config_v1 *c, const np2p_rtc_turn_v1 *turn, size_t count) {
    if (!c || c->abi_version != NP2P_RTC_ABI_V1 || !c->on_event ||
        c->stun_count > 16 || (c->stun_count && !c->stun_urls))
        return nullptr;
    try {
        p2p::WebRtcConfig cfg;
        cfg.offer = c->offer != 0;
        if (c->label)
            cfg.label = c->label;
        if (c->bind_address)
            cfg.bind_address = c->bind_address;
        if (c->port_begin || c->port_end) {
            cfg.port_begin = c->port_begin;
            cfg.port_end = c->port_end;
        }
        if (c->high_water)
            cfg.high_water = c->high_water;
        for (size_t i = 0; i < c->stun_count; ++i) {
            if (!c->stun_urls[i])
                return nullptr;
            cfg.stun_urls.emplace_back(c->stun_urls[i]);
        }
        for (size_t i = 0; i < count; ++i) {
            if (!turn[i].url || !turn[i].username || !turn[i].credential)
                return nullptr;
            cfg.turn_only.push_back({turn[i].url, turn[i].username, turn[i].credential});
        }
        auto callback = [fn = c->on_event, user = c->user](
                            p2p::WebRtcEvent event, std::string_view data, std::string_view mid) {
            fn(user, static_cast<int>(event), reinterpret_cast<const uint8_t *>(data.data()),
               data.size(), mid.data(), mid.size());
        };
        return new np2p_rtc{{std::move(cfg), std::move(callback)}};
    } catch (const std::exception &) {
        return nullptr;
    }
}

np2p_rtc_t *np2p_rtc_create(const np2p_rtc_config_v1 *config) {
    return create_peer(config, nullptr, 0);
}

np2p_rtc_t *np2p_rtc_create_turn(const np2p_rtc_config_v1 *config,
                                 const np2p_rtc_turn_v1 *servers, size_t count) {
    if (!servers || !count || count > 2)
        return nullptr;
    return create_peer(config, servers, count);
}

int np2p_rtc_probe_stun(np2p_rtc_t *peer, const char *numeric_host, uint16_t port) {
    if (!peer || !numeric_host || !port)
        return -1;
    return peer->peer.probe_stun(numeric_host, port);
}

int np2p_rtc_get_stats(np2p_rtc_t *peer, np2p_rtc_stats_v1 *stats) {
    if (!stats)
        return -1;
    return control(peer, [&](auto &p) { *stats = p.stats(); });
}

int np2p_rtc_start(np2p_rtc_t *peer) {
    return control(peer, [](auto &p) { p.start(); });
}

int np2p_rtc_description(np2p_rtc_t *peer, int offer, const char *sdp) {
    if (!sdp)
        return -1;
    return control(peer, [&](auto &p) { p.set_remote_description(offer != 0, sdp); });
}

int np2p_rtc_candidate(np2p_rtc_t *peer, const char *candidate, const char *mid) {
    if (!candidate)
        return -1;
    return control(peer, [&](auto &p) { p.add_remote_candidate(candidate, mid ? mid : "0"); });
}

int np2p_rtc_send(np2p_rtc_t *peer, const uint8_t *data, size_t size, int binary) {
    if (!peer || (!data && size))
        return -1;
    try {
        return static_cast<int>(peer->peer.send(
            {data ? reinterpret_cast<const char *>(data) : "", size}, binary != 0));
    } catch (const std::exception &) {
        return -1;
    }
}

void np2p_rtc_close(np2p_rtc_t *peer) {
    if (peer)
        peer->peer.close();
}
void np2p_rtc_destroy(np2p_rtc_t *peer) { delete peer; }
void np2p_rtc_cleanup(void) { p2p::WebRtcPeer::cleanup(); }

} // extern "C"
