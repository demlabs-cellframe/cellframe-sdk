/*
* Authors:
* DeM Labs Inc.   https://demlabs.net
* Cellframe       https://cellframe.net
* Copyright  (c) 2017-2026
* All rights reserved.

This file is part of CellFrame SDK the open source project

CellFrame SDK is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

CellFrame SDK is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with any CellFrame SDK based project.  If not, see <http://www.gnu.org/licenses/>.
*/

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "dap_common.h"

/*
 * Versioned protocol rules.
 *
 * Every check that must apply only from a given consensus version is declared
 * once in this table: the rule's introduction version is the consensus version
 * at which it starts to bind. Call sites ask for the semantic rule at a chain
 * position instead of comparing version literals themselves.
 *
 * Adding a protocol change later = add an enum entry and its introduction
 * version in the table below; no new "fixed"/"legacy" constants or config
 * switches are needed. Consensus versions 0/1 (no version decree) are the
 * pre-decree era: none of these rules is in force.
 */
typedef enum dap_chain_protocol_rule {
    DAP_CHAIN_RULE_ACTIVE_STAKE_SIGNERS = 0,
    DAP_CHAIN_RULE_COMMITTEE_METADATA,
    DAP_CHAIN_RULE_STRICT_START_SYNC,
    DAP_CHAIN_RULE_DIRECTIVE_PENALTY_LIFT,
    DAP_CHAIN_RULE_REWARD_TIME_CAP,
    DAP_CHAIN_RULE_HAL_CHAIN_SCOPE,
    DAP_CHAIN_RULE_STRICT_SUMS,
    DAP_CHAIN_RULE_VOTING_ANSWER_INDEX,
    DAP_CHAIN_RULE_COUNT
} dap_chain_protocol_rule_t;

typedef struct dap_chain_protocol_rule_info {
    const char *name;
    uint64_t version;   // consensus version introducing this rule
} dap_chain_protocol_rule_info_t;

// One consensus-version transition as recorded by a decree. A chain keeps the
// history so a later version bump does not retroactively apply its rules to
// blocks that were produced between the earlier and the later boundaries.
typedef struct dap_chain_protocol_version_era {
    uint64_t version;
    uint64_t height;    // first block of the era; 0 = timestamp boundary
    uint64_t since;     // ts_created of the decree (or 0 = whole chain)
} dap_chain_protocol_version_era_t;

DAP_STATIC_INLINE const dap_chain_protocol_rule_info_t *dap_chain_protocol_rule_info(dap_chain_protocol_rule_t a_rule)
{
    static const dap_chain_protocol_rule_info_t s_rules[DAP_CHAIN_RULE_COUNT] = {
        [DAP_CHAIN_RULE_ACTIVE_STAKE_SIGNERS]   = { "active_stake_signers",   2 },
        [DAP_CHAIN_RULE_COMMITTEE_METADATA]     = { "committee_metadata",     2 },
        [DAP_CHAIN_RULE_STRICT_START_SYNC]      = { "strict_start_sync",      2 },
        [DAP_CHAIN_RULE_DIRECTIVE_PENALTY_LIFT] = { "directive_penalty_lift", 2 },
        [DAP_CHAIN_RULE_REWARD_TIME_CAP]        = { "reward_time_cap",        2 },
        [DAP_CHAIN_RULE_HAL_CHAIN_SCOPE]        = { "hal_chain_scope",        2 },
        [DAP_CHAIN_RULE_STRICT_SUMS]            = { "strict_sums",            2 },
        [DAP_CHAIN_RULE_VOTING_ANSWER_INDEX]    = { "voting_answer_index",    2 },
    };
    return (unsigned)a_rule < DAP_CHAIN_RULE_COUNT ? &s_rules[a_rule] : NULL;
}

DAP_STATIC_INLINE uint64_t dap_chain_protocol_rule_version(dap_chain_protocol_rule_t a_rule)
{
    const dap_chain_protocol_rule_info_t *l_info = dap_chain_protocol_rule_info(a_rule);
    return l_info ? l_info->version : UINT64_MAX;
}

// Earliest consensus version that introduces any protocol rule. Used by the
// version-era helpers and decree validation instead of a hard-coded 2; versions
// below it are the pre-decree era and no table rule is in force there.
DAP_STATIC_INLINE uint64_t dap_chain_protocol_min_version(void)
{
    uint64_t l_min = UINT64_MAX;
    for (unsigned i = 0; i < DAP_CHAIN_RULE_COUNT; ++i) {
        const dap_chain_protocol_rule_info_t *l_info = dap_chain_protocol_rule_info(i);
        if (l_info && l_info->version < l_min)
            l_min = l_info->version;
    }
    return l_min;
}

// Single-era decision (a chain that only has the scalar version/boundary, e.g.
// an old snapshot without the era history). Free of chain state so the whole
// boundary matrix can be tested without a live consensus.
DAP_STATIC_INLINE bool dap_chain_protocol_era_decision(uint64_t a_version, uint64_t a_height,
        uint64_t a_ts_boundary, uint64_t a_block_num, uint64_t a_block_ts)
{
    if (a_version < dap_chain_protocol_min_version())
        return false;
    if (a_height)
        return a_block_num >= a_height;
    return !a_ts_boundary || a_block_ts >= a_ts_boundary;
}

// Consensus version in force at a position, given the latest scalar fields and
// the recorded era history. A height boundary wins over the timestamp because
// it binds at the same chain position on every node; a timestamp-only decree
// keeps its ts_created boundary. An empty era list falls back to the scalar
// fields (monotonic state restored from an older snapshot).
DAP_STATIC_INLINE uint64_t dap_chain_protocol_version_in_force_at(
        uint64_t a_latest_version, uint64_t a_latest_height, uint64_t a_latest_since,
        const dap_chain_protocol_version_era_t *a_eras, size_t a_era_count,
        uint64_t a_at_height, uint64_t a_at_ts)
{
    if (!a_eras)
        a_era_count = 0;
    if (!a_era_count)
        return dap_chain_protocol_era_decision(a_latest_version, a_latest_height, a_latest_since,
                a_at_height, a_at_ts) ? a_latest_version : 0;
    uint64_t l_applicable = 0;
    for (size_t i = 0; i < a_era_count; ++i) {
        const dap_chain_protocol_version_era_t *l_e = &a_eras[i];
        if (l_e->version < dap_chain_protocol_min_version())
            continue;
        bool l_reached;
        if (l_e->height)
            l_reached = a_at_height >= l_e->height;
        else if (l_e->since)
            l_reached = a_at_ts >= l_e->since;
        else
            l_reached = true;
        if (l_reached && l_e->version > l_applicable)
            l_applicable = l_e->version;
    }
    return l_applicable;
}

// Is a semantic rule active in a given consensus version? The only place a
// call site's rule name meets the version table.
DAP_STATIC_INLINE bool dap_chain_protocol_rule_in_version(dap_chain_protocol_rule_t a_rule,
        uint64_t a_version)
{
    const dap_chain_protocol_rule_info_t *l_info = dap_chain_protocol_rule_info(a_rule);
    return l_info && a_version >= l_info->version;
}

// --- Pure per-rule decision helpers ---------------------------------------
// Each corrected check calls its helper with the boolean result of its rule
// query. Keeping the branch itself pure lets the pre-v2/v2 behavior matrix be
// tested directly, while the call site remains the only production path.

// Reward timestamp cap: applied only once the rule is in force and the block
// is at/after the historical release date (the lower bound for unversioned
// nets and historical blocks).
DAP_STATIC_INLINE bool dap_chain_protocol_reward_time_cap_applies(bool a_rule_in_force,
        uint64_t a_block_time, uint64_t a_cap_since)
{
    return a_rule_in_force && a_block_time >= a_cap_since;
}

// Voting answer index: the legacy era accepted the reserved tally slot at
// index == options_count; counted eras accept only 0..options_count-1.
DAP_STATIC_INLINE bool dap_chain_protocol_voting_answer_index_valid(bool a_rule_in_force,
        uint64_t a_answer_idx, uint64_t a_options_count)
{
    return a_rule_in_force ? a_answer_idx < a_options_count
                           : a_answer_idx <= a_options_count;
}

// START_SYNC membership: pre-v2 accepts any delegated key (state -1 or 1);
// version 2+ requires an active delegated stake (state 1). State 0 means not
// delegated and is rejected in both eras.
DAP_STATIC_INLINE bool dap_chain_protocol_start_sync_key_accepted(bool a_strict_rule,
        int a_key_state)
{
    return a_strict_rule ? a_key_state == 1 : a_key_state != 0;
}

// Automatic penalty lift is the pre-v2 simplification: it is enabled exactly
// while the directive penalty rule is not yet in force.
DAP_STATIC_INLINE bool dap_chain_protocol_penalty_auto_lift(bool a_directive_rule_in_force)
{
    return !a_directive_rule_in_force;
}

// HAL/HRL entry scope: pre-v2 treats every net list as global; v2+ applies an
// entry only to its own chain (or when either side has no chain context).
DAP_STATIC_INLINE bool dap_chain_protocol_hal_scope_matches(bool a_rule_in_force,
        uint64_t a_scope_chain_id, uint64_t a_item_chain_id)
{
    if (!a_rule_in_force || !a_scope_chain_id || !a_item_chain_id)
        return true;
    return a_scope_chain_id == a_item_chain_id;
}

// Strict in/out ticker-count sum check: returns true when the counts are
// acceptable (the rule is off, or they match).
DAP_STATIC_INLINE bool dap_chain_protocol_strict_sums_tickers_match(bool a_rule_in_force,
        uint32_t a_in_ticker_count, uint32_t a_out_ticker_count)
{
    return !a_rule_in_force || a_in_ticker_count == a_out_ticker_count;
}
