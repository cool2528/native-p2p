/**
 * Same-socket STUN mapping extension for libjuice 1.7.0, commit
 * 5948a4162d37bc213d6051b67ee2876ccc5a99a6. Uses private fork interfaces.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent.h"
#include "addr.h"
#include "conn.h"
#include "juice_ext.h"
#include "random.h"

#include <string.h>

JUICE_EXPORT int p2p_juice_set_relay_only(juice_agent_t *agent, bool enabled) {
	if (!agent)
		return JUICE_ERR_INVALID;

	/* Initialization-only, just like other pre-gather libjuice settings. */
	if (agent->conn_impl || agent->state != JUICE_STATE_DISCONNECTED ||
	    agent->candidate_pairs_count != 0)
		return JUICE_ERR_FAILED;

	agent->relay_only = enabled;
	return JUICE_ERR_SUCCESS;
}

JUICE_EXPORT int p2p_juice_set_pac_timeout(juice_agent_t *agent, uint32_t timeout_ms) {
	if (!agent || (timeout_ms != 0 && (timeout_ms < 1000 || timeout_ms > 1800000)))
		return JUICE_ERR_INVALID;

	/* Configuration is serialized by the caller, as for relay-only policy. */
	conn_lock(agent);
	if (agent->conn_impl || agent->state != JUICE_STATE_DISCONNECTED ||
	    agent->candidate_pairs_count != 0) {
		conn_unlock(agent);
		return JUICE_ERR_FAILED;
	}
	agent->custom_pac_timeout_ms = timeout_ms;
	conn_unlock(agent);
	return JUICE_ERR_SUCCESS;
}

JUICE_EXPORT int p2p_juice_get_ice_diagnostics(juice_agent_t *agent,
                                             p2p_juice_ice_diagnostics_t *out) {
	if (!agent || !out)
		return JUICE_ERR_INVALID;

	conn_lock(agent);
	*out = agent->ice_diagnostics;
	out->candidate_pairs = (uint32_t)agent->candidate_pairs_count;
	out->failed_candidate_pairs = 0;
	for (int i = 0; i < agent->candidate_pairs_count; ++i)
		if (agent->candidate_pairs[i].state == ICE_CANDIDATE_PAIR_STATE_FAILED)
			++out->failed_candidate_pairs;
	out->pac_timeout_ms = agent->custom_pac_timeout_ms ? agent->custom_pac_timeout_ms : ICE_PAC_TIMEOUT;
	out->local_port = 0;
	for (int i = 0; i < agent->local.candidates_count; ++i) {
		const ice_candidate_t *candidate = agent->local.candidates + i;
		if (candidate->type == ICE_CANDIDATE_TYPE_HOST && candidate->resolved.len) {
			out->local_port = addr_get_port((const struct sockaddr *)&candidate->resolved.addr);
			break;
		}
	}
	conn_unlock(agent);
	return JUICE_ERR_SUCCESS;
}

/* Parse literals directly: no resolver call and no DNS/network timeout. */
static int probe_numeric_record(const char *host, uint16_t port, addr_record_t *record) {
	if (!host || !port || !record)
		return JUICE_ERR_INVALID;

	size_t length = 0;
	while (length < ADDR_MAX_NUMERICHOST_LEN && host[length])
		++length;
	if (!length || length >= ADDR_MAX_NUMERICHOST_LEN)
		return JUICE_ERR_INVALID;

	memset(record, 0, sizeof(*record));
	struct sockaddr_in *sin = (struct sockaddr_in *)&record->addr;
	if (inet_pton(AF_INET, host, &sin->sin_addr) == 1) {
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		record->len = sizeof(*sin);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&record->addr;
		if (inet_pton(AF_INET6, host, &sin6->sin6_addr) != 1)
			return JUICE_ERR_INVALID;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		record->len = sizeof(*sin6);
		/* Canonicalize IPv4-mapped literals for destination de-duplication. */
		addr_unmap_inet6_v4mapped((struct sockaddr *)&record->addr, &record->len);
	}
	record->socktype = SOCK_DGRAM;
	if (!record->len || record->len > (socklen_t)sizeof(record->addr) ||
	    addr_is_any((const struct sockaddr *)&record->addr))
		return JUICE_ERR_INVALID;

	return JUICE_ERR_SUCCESS;
}

JUICE_EXPORT int p2p_juice_probe_stun(juice_agent_t *agent, const char *numeric_host, uint16_t port,
                                     p2p_juice_mapping_cb cb, void *user) {
	if (!agent || !cb || agent->config.concurrency_mode < JUICE_CONCURRENCY_MODE_POLL ||
	    agent->config.concurrency_mode > JUICE_CONCURRENCY_MODE_THREAD)
		return JUICE_ERR_INVALID;

	addr_record_t record;
	int ret = probe_numeric_record(numeric_host, port, &record);
	if (ret != JUICE_ERR_SUCCESS)
		return ret;

	/* Gathering/destruction must be serialized by the caller, as for libjuice. */
	if (!agent->conn_impl)
		return JUICE_ERR_NOT_AVAIL;

	conn_lock(agent);
	if (!agent->conn_impl || agent->state == JUICE_STATE_DISCONNECTED ||
	    agent->state == JUICE_STATE_GATHERING) {
		ret = JUICE_ERR_NOT_AVAIL;
		goto unlock;
	}
	if (agent->entries_count < 0 || agent->entries_count > MAX_STUN_ENTRIES_COUNT) {
		ret = JUICE_ERR_FAILED;
		goto unlock;
	}

	int probe_count = 0;
	int server_count = 0;
	for (int i = 0; i < agent->entries_count; ++i) {
		agent_stun_entry_t *entry = agent->entries + i;
		if (entry->custom_probe)
			++probe_count;
		if (entry->type == AGENT_STUN_ENTRY_TYPE_SERVER) {
			++server_count;
			if (addr_record_is_equal(&entry->record, &record, true)) {
				ret = JUICE_ERR_IGNORED;
				goto unlock;
			}
		}
	}
	if (probe_count >= P2P_JUICE_MAX_STUN_PROBES || server_count >= MAX_SERVER_ENTRIES_COUNT ||
	    agent->entries_count >= MAX_STUN_ENTRIES_COUNT) {
		ret = JUICE_ERR_AGAIN;
		goto unlock;
	}

	agent_stun_entry_t *entry = agent->entries + agent->entries_count;
	memset(entry, 0, sizeof(*entry));
	entry->type = AGENT_STUN_ENTRY_TYPE_SERVER;
	entry->state = AGENT_STUN_ENTRY_STATE_PENDING;
	entry->record = record;
	entry->custom_probe = true;
	entry->mapping_cb = cb;
	entry->mapping_user = user;
	juice_random(entry->transaction_id, STUN_TRANSACTION_ID_SIZE);
	++agent->entries_count;

	/* The existing scheduler later uses agent_send_stun_binding -> conn_send. */
	agent_arm_transmission(agent, entry, 0);
	if (conn_interrupt(agent) < 0) {
		/* Still locked: the connection thread has not observed this entry. */
		--agent->entries_count;
		memset(entry, 0, sizeof(*entry));
		ret = JUICE_ERR_FAILED;
		goto unlock;
	}
	ret = JUICE_ERR_SUCCESS;

unlock:
	conn_unlock(agent);
	return ret;
}
