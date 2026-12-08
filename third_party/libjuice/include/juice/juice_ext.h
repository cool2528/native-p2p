/**
 * Same-socket STUN mapping extension for the pinned libjuice 1.7.0 fork.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef P2P_JUICE_EXT_H
#define P2P_JUICE_EXT_H

#include "juice.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Freeze the local ICE pair policy before gathering and before installing any
 * remote candidates/description. The default is false. With enabled=true,
 * only pairs with a RELAYED local candidate and a UDP remote can be created;
 * connectivity checks and application data use the associated TURN entry.
 * Peer-reflexive discovery and STUN authentication remain enabled.
 *
 * Serialize with all other agent API calls during configuration.
 * JUICE_ERR_INVALID: NULL agent.
 * JUICE_ERR_FAILED: gathering started or candidate pairs already exist.
 * JUICE_ERR_SUCCESS: configured (can be changed again until the above boundary).
 */
JUICE_EXPORT int p2p_juice_set_relay_only(juice_agent_t *agent, bool enabled);

/* Lifetime limit per agent; completed and failed entries are not recycled. */
#define P2P_JUICE_MAX_STUN_PROBES 8

/*
 * Called at most once per accepted probe, on a valid Binding success response
 * from its exact numeric destination. Both host strings contain only a numeric
 * IP address, without brackets or a port, and are borrowed for this call only.
 *
 * The callback runs on the libjuice connection thread WITH THE AGENT LOCK HELD.
 * Copy/enqueue the observation and return promptly. Do not call any juice API
 * (including this extension or juice_destroy) or wait for a thread using one.
 * Keep user and the callback valid until juice_destroy has returned.
 */
typedef void (*p2p_juice_mapping_cb)(const char *server_host, uint16_t server_port,
                                     const char *mapped_ip, uint16_t mapped_port, void *user);

/*
 * Queue a bounded STUN Binding probe on the agent's existing ICE UDP socket.
 * Call after juice_gather_candidates has returned successfully; serialize with
 * gathering and destruction. numeric_host accepts an unbracketed IPv4/IPv6
 * literal only (no DNS, zone suffix, or embedded port). cb must be non-NULL;
 * user may be NULL. No extra socket is created, and no periodic keepalive is
 * started for a custom probe. Failure/timeout has no mapping callback.
 *
 * JUICE_ERR_SUCCESS: queued (not a guarantee that a response will arrive).
 * JUICE_ERR_INVALID: invalid agent, numeric host, zero port, or NULL callback.
 * JUICE_ERR_NOT_AVAIL: gathering has not created the agent connection.
 * JUICE_ERR_IGNORED: the same numeric UDP destination already has a SERVER entry.
 * JUICE_ERR_AGAIN: the eight-probe lifetime quota or entry capacity is full.
 * JUICE_ERR_FAILED: the connection wakeup failed; this probe was rolled back.
 */
JUICE_EXPORT int p2p_juice_probe_stun(juice_agent_t *agent, const char *numeric_host, uint16_t port,
                                     p2p_juice_mapping_cb cb, void *user);

#ifdef __cplusplus
}
#endif

#endif /* P2P_JUICE_EXT_H */
