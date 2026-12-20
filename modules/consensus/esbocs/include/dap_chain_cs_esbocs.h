/*
* Authors:
* Roman Khlopkov <roman.khlopkov@demlabs.net>
* Cellframe       https://cellframe.net
* DeM Labs Inc.   https://demlabs.net
* Copyright  (c) 2017-2023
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

#include <stdatomic.h>
#include "dap_timerfd.h"
#include "dap_chain.h"
#include "dap_chain_block.h"
#include "dap_chain_cs_blocks.h"
#include "dap_global_db_driver.h"
#include "dap_chain_protocol.h"

#define DAP_STREAM_CH_ESBOCS_ID                     'E'

#define DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY    8
#define DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT   9
#define DAP_CHAIN_ESBOCS_PROTOCOL_VERSION           DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT
#define DAP_CHAIN_ESBOCS_CS_TYPE_STR                "esbocs"
// Default empty block period (in empty rounds) when not set by config or decree.
// A non-zero default keeps an idle chain alive and prevents long stall gaps
#define DAP_CHAIN_ESBOCS_EMPTY_BLOCK_PERIOD_DEFAULT 10
#define DAP_CHAIN_ESBOCS_GDB_GROUPS_PREFIX          DAP_CHAIN_ESBOCS_CS_TYPE_STR
#define DAP_CHAIN_CLUSTER_ID_ESBOCS                 0x8000

#define DAP_CHAIN_ESBOCS_MSG_TYPE_SUBMIT            0x04
#define DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE           0x08
#define DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT            0x12
#define DAP_CHAIN_ESBOCS_MSG_TYPE_COMMIT_SIGN       0x16
#define DAP_CHAIN_ESBOCS_MSG_TYPE_PRE_COMMIT        0x28
#define DAP_CHAIN_ESBOCS_MSG_TYPE_DIRECTIVE         0x20
#define DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR          0x22
#define DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST      0x24
#define DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC        0x32

#define DAP_CHAIN_BLOCKS_SESSION_ROUND_ID_SIZE		8
#define DAP_CHAIN_BLOCKS_SESSION_MESSAGE_ID_SIZE	8

#define DAP_CHAIN_CS_ESBOCS_DIRECTIVE_SUPPORT     // Uncomment it for enable directve supporting
#define DAP_CHAIN_ESBOCS_DIRECTIVE_VERSION          1
#define DAP_CHAIN_ESBOCS_DIRECTIVE_KICK             0x10
#define DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT             0x11

#define DAP_CHAIN_ESBOCS_DIRECTIVE_TSD_TYPE_ADDR    0x01

#define PKT_SIGN_N_HDR_OVERHEAD (15 * 1024)

typedef struct dap_chain_esbocs_session dap_chain_esbocs_session_t;


/**
 * @brief Set custom metadata for block
 * @details This function sets custom binary data to be added to block metadata.
 * @param a_block Block
 * @param a_meta_type Metadata type
 * @param a_data_size Output parameter for data size
 * @return Pointer to binary data or NULL if no data available
 */
typedef uint8_t *(*dap_chain_esbocs_callback_set_custom_metadata_t)(dap_chain_block_t *a_block, uint8_t *a_meta_type, size_t *a_data_size);
/**
 * @brief Additional check metadata for block
 * @details This function checks custom binary data to be added to block metadata.
 * @param a_block Block
 * @return True if metadata is valid, false otherwise
 */
typedef bool (*dap_chain_esbocs_callback_presign_t)(dap_chain_block_t *a_block);

/* consensus messages
• Sync(round, last block, sync attempt) - try to synchronize validators before first round attempt start
• Submit(round, candidate, body) — suggest a new block candidate *** candiate body in data section
• Approve(round, candidate) — a block candidate has passed local validation
• Reject(round, candidate) — a block candidate has failed local validation
• CommitSign(round, candidate, signature) — a block candidate has been accepted and signed *** sign in data section
• PreCommit(round, candidate, final_hash) — a preliminary commitment to a block candidate *** candidate with signs hash in data section
• Directive(round, body) — a directive to change consensus parameters *** directive body in data section
• VoteFor(round, directive) — a vote for a directive in this round
• VoteAgainst(round, directive) — a vote against a directive in this round
*/

typedef struct dap_chain_esbocs_message_hdr {
    uint16_t version;
    uint8_t type;
    uint8_t attempt_num;
    uint64_t round_id;
    uint64_t sign_size;
    uint64_t message_size;
    dap_time_t ts_created;
    dap_chain_net_id_t net_id;
    dap_chain_id_t chain_id;
    dap_chain_cell_id_t cell_id;
    dap_stream_node_addr_t recv_addr;
    dap_hash_fast_t candidate_hash;
} DAP_ALIGN_PACKED dap_chain_esbocs_message_hdr_t;

typedef struct dap_chain_esbocs_message {
    dap_chain_esbocs_message_hdr_t hdr;
    uint8_t msg_n_sign[];
} DAP_ALIGN_PACKED dap_chain_esbocs_message_t;

typedef struct dap_chain_esbocs_message_item {
    dap_hash_fast_t message_hash;
    dap_chain_esbocs_message_t *message;
    dap_chain_addr_t signing_addr;
    bool unprocessed;   // Do not count one message twice
    UT_hash_handle hh;
} dap_chain_esbocs_message_item_t;

typedef struct dap_chain_esbocs_sync_item {
    dap_hash_fast_t last_block_hash;
    dap_list_t *messages;
    UT_hash_handle hh;
} dap_chain_esbocs_sync_item_t;

typedef struct dap_chain_esbocs_store {
    dap_hash_fast_t candidate_hash;
    dap_hash_fast_t precommit_candidate_hash;
    dap_chain_block_t *candidate;
    size_t candidate_size;
    dap_list_t *candidate_signs;
    uint16_t approve_count;
    uint16_t reject_count;
    uint16_t precommit_count;
    bool decide_reject;
    bool decide_approve;
    bool decide_commit;
    UT_hash_handle hh;
} dap_chain_esbocs_store_t;

typedef struct dap_chain_esbocs {
    dap_chain_t *chain;
    dap_chain_cs_blocks_t *blocks;
    dap_chain_esbocs_session_t *session;
    dap_time_t last_directive_vote_timestamp;
    dap_time_t last_directive_accept_timestamp;
    dap_time_t last_submitted_candidate_timestamp;
    dap_time_t last_accepted_block_timestamp;
    dap_chain_esbocs_callback_set_custom_metadata_t callback_set_custom_metadata;
    dap_chain_esbocs_callback_presign_t callback_presign;
    void *_pvt;
} dap_chain_esbocs_t;

typedef struct dap_chain_esbocs_directive {
    uint8_t version;
    uint8_t type;
    uint16_t pad;
    uint32_t size;
    dap_nanotime_t timestamp;
    byte_t tsd[];
} DAP_ALIGN_PACKED dap_chain_esbocs_directive_t;

typedef struct dap_chain_esbocs_round {
    uint64_t id;
    uint64_t sync_attempt;
    dap_time_t round_start_ts;
    dap_time_t prev_round_start_ts;

    dap_hash_fast_t last_block_hash;
    dap_hash_fast_t directive_hash;
    dap_hash_fast_t attempt_candidate_hash;
    dap_chain_addr_t attempt_submit_validator;

    dap_list_t *all_validators;
    dap_chain_esbocs_store_t *store_items;
    dap_chain_esbocs_message_item_t *message_items;
    dap_chain_esbocs_directive_t *directive;
    uint16_t *excluded_list;
    dap_list_t *validators_list;


    uint16_t votes_for_count;
    uint16_t votes_against_count;
    uint16_t validators_synced_count;
    uint16_t validators_rejected_count;
    uint16_t total_validators_synced;

    bool directive_applied;
    bool sync_sent;
    uint8_t attempt_num;
} dap_chain_esbocs_round_t;

typedef enum {
    DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_NONE = 0,
    DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK,
    DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_REJECTED
} dap_chain_esbocs_validator_sync_status_t;

typedef struct dap_chain_esbocs_validator {
    dap_chain_node_addr_t node_addr;
    dap_chain_addr_t signing_addr;
    uint256_t weight;
    dap_chain_esbocs_validator_sync_status_t sync_status;
    bool is_chosen;
} dap_chain_esbocs_validator_t;

typedef struct dap_chain_esbocs_penalty_item {
        dap_chain_addr_t signing_addr;
        uint16_t miss_count;
        UT_hash_handle hh;
} dap_chain_esbocs_penalty_item_t;

typedef struct dap_chain_esbocs_peer_version_item {
    dap_chain_addr_t signing_addr;
    uint16_t version;
    UT_hash_handle hh;
} dap_chain_esbocs_peer_version_item_t;

#define DAP_CHAIN_ESBOCS_PENALTY_KICK   3U      // Number of missed rounds to kick

typedef struct dap_chain_esbocs_session {
    dap_proc_thread_t *proc_thread;
    dap_chain_block_t *processing_candidate;
    dap_chain_t *chain;
    dap_chain_esbocs_t *esbocs;
    dap_time_t ts_round_sync_start, ts_stage_entry, ts_fast_path_ready;
    dap_chain_esbocs_sync_item_t *sync_items;
    dap_chain_esbocs_penalty_item_t *penalty;
    dap_global_db_cluster_t *db_cluster;
    struct dap_chain_esbocs_session *prev, *next;
    dap_chain_esbocs_round_t cur_round;
    unsigned int listen_ensure;
    dap_chain_node_addr_t my_addr;
    uint8_t state, old_state;
    uint8_t sync_backoff_level;
    bool round_fast_forward, sync_failed, round_setup_in_progress, is_actual_hash;
    uint64_t penalty_db_gen_seen;   // global penalty-GroupDB change generation consumed by this session
    bool committee_retry_fast_forward;
    dap_time_t committee_retry_at;
    // Zero is stopped; the low bit records first successful timer delivery.
    atomic_uint_fast64_t timer_generation;
    atomic_bool timer_eligible, stopping;
    atomic_uint_fast32_t inflight_callbacks;
    atomic_uint_fast32_t pending_mempool_count;
    atomic_bool mempool_wakeup_enqueued;
    void *atom_notifier_ctx;
    void *mempool_notifier_ctx;
    char *mempool_gdb_group;
    dap_global_db_driver_hash_t db_hash;
    dap_global_db_driver_hash_t db_hash_legacy;
    dap_chain_esbocs_peer_version_item_t *peer_version_items;
    dap_chain_addr_t my_signing_addr;
} dap_chain_esbocs_session_t;

typedef struct dap_chain_esbocs_block_collect{
    uint256_t collecting_level;
    uint256_t minimum_fee;
    dap_chain_t *chain;
    dap_enc_key_t * blocks_sign_key;
    dap_pkey_t * block_sign_pkey;
    dap_chain_addr_t * collecting_addr;
    dap_chain_cell_id_t cell_id;
    // Minimum candidates per batch; 0 means the automatic default (10). The
    // explicit "block autocollect renew" command sets 1 so it withdraws what
    // can be covered by the fee instead of waiting for the auto threshold.
    size_t min_blocks;
}dap_chain_esbocs_block_collect_t;

typedef enum s_com_esbocs_err{
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_OK = 0,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHAIN_TYPE_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_CERT_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_PVT_KEY_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_UNREC_COM_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_MINVALSET_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_FORMAT_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_ADD_DEL_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_SUB_ERR,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_NET,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_CANT_FIND_NET,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_SESSION,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_STAKE,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_WRONG_CHAIN,
    DAP_CHAIN_NODE_CLI_COM_ESBOCS_BLOCKGEN_PERIOD_ERR,

    /* add custom codes here */

    DAP_CHAIN_NODE_CLI_COM_ESBOCS_UNKNOWN /* MAX */
} s_com_esbocs_err_t;

#define DAP_CHAIN_ESBOCS(a) ((dap_chain_esbocs_t *)(a)->_inheritor)

typedef enum dap_chain_block_autocollect_type {
    DAP_CHAIN_BLOCK_COLLECT_BOTH = 0,
    DAP_CHAIN_BLOCK_COLLECT_FEES = 1,
    DAP_CHAIN_BLOCK_COLLECT_REWARDS = 2
} dap_chain_block_autocollect_type_t;

int dap_chain_cs_esbocs_init();
void dap_chain_cs_esbocs_deinit(void);

bool dap_chain_esbocs_started(dap_chain_net_id_t a_net_id);
void dap_chain_esbocs_stop_timer(dap_chain_net_id_t a_net_id);
void dap_chain_esbocs_start_timer(dap_chain_net_id_t a_net_id);

dap_pkey_t *dap_chain_esbocs_get_sign_pkey(dap_chain_net_id_t a_net_id);
uint256_t dap_chain_esbocs_get_fee(dap_chain_net_id_t a_net_id);
bool dap_chain_esbocs_get_autocollect_status(dap_chain_net_id_t a_net_id);
// Human-readable reason behind dap_chain_esbocs_get_autocollect_status().
const char *dap_chain_esbocs_get_autocollect_status_reason(dap_chain_net_id_t a_net_id);
// Store eligible candidates; return a mask of the stored FEE/REWARD types, or -1 on a storage/read failure.
int dap_chain_esbocs_add_block_collect(dap_chain_block_cache_t *a_block_cache,
                                       dap_chain_esbocs_block_collect_t *a_block_collect_params,
                                       dap_chain_block_autocollect_type_t a_type);
// Run collection on the stored candidates; returns true when at least one
// collect transaction was submitted to the mempool.
bool dap_chain_esbocs_run_block_collect(dap_chain_esbocs_block_collect_t *a_block_collect_params);
bool dap_chain_esbocs_add_validator_to_clusters(dap_chain_net_id_t a_net_id, dap_stream_node_addr_t *a_validator_addr);
bool dap_chain_esbocs_remove_validator_from_clusters(dap_chain_net_id_t a_net_id, dap_stream_node_addr_t *a_validator_addr);

uint256_t dap_chain_esbocs_get_collecting_level(dap_chain_t *a_chain);
dap_enc_key_t *dap_chain_esbocs_get_sign_key(dap_chain_t *a_chain);
int dap_chain_esbocs_set_min_validators_count(dap_chain_t *a_chain, uint16_t a_new_value);
/**
 * @brief Set the committee threshold from a decree, recording the moment it became
 *        binding (@a a_effective_ts - the anchor's timestamp; 0 means "now").
 *
 * The parameter is era-dependent: a replay applies every decree of the zerochain
 * before the main chain, so without this history every historical block would be
 * checked against today's threshold and blocks with a smaller committee would be
 * rejected as short (Backbone block 144150: three signatures on chain, threshold 5).
 */
int dap_chain_esbocs_set_min_validators_count_at(dap_chain_t *a_chain, uint16_t a_new_value, uint64_t a_effective_ts);
/**
 * @brief The committee threshold in force at @a a_ts (0 = the current value) - the
 *        same lookup the block verifier uses.
 */
uint16_t dap_chain_esbocs_get_min_validators_count_at(dap_chain_net_id_t a_net_id, uint64_t a_ts);
uint16_t dap_chain_esbocs_get_min_validators_count(dap_chain_net_id_t a_net_id);
int dap_chain_esbocs_set_emergency_validator(dap_chain_t *a_chain, bool a_add, uint32_t a_sign_type, dap_hash_fast_t *a_validator_hash);
int dap_chain_esbocs_set_signs_struct_check(dap_chain_t *a_chain, bool a_enable);

/**
 * @brief dap_chain_esbocs_set_consensus_version
 *        Apply a consensus-version decree: rule versions from
 *        dap_chain_protocol.h bind from the decree boundary onwards (strict
 *        signer/metadata checks, fixed ledger/voting/HAL/reward rules).
 *        Older blocks keep the pre-decree semantics.
 * @param a_chain Chain the decree applies to
 * @param a_version Consensus version from the decree (>= the first rule version)
 * @param a_decree_ts ts_created of the decree datum: the strict-era boundary
 * @return 0 on success
 */
int dap_chain_esbocs_set_consensus_version(dap_chain_t *a_chain, uint64_t a_version, uint64_t a_decree_ts);
// Reverts a version transition when the decree's anchor is removed by a reorg.
int dap_chain_esbocs_remove_consensus_version(dap_chain_t *a_chain, uint64_t a_version);
/**
 * @brief Apply a consensus-version decree with a block-height activation.
 *
 * @param a_activate_height Block at which the decree's rules begin to bind; 0 keeps
 *        the timestamp boundary of the legacy decrees.
 * @param a_decree_ts ts_created of the decree datum (fallback boundary, and the
 *        value older builds compare against).
 */
int dap_chain_esbocs_set_consensus_version_at(dap_chain_t *a_chain, uint64_t a_version,
                                              uint64_t a_activate_height, uint64_t a_decree_ts);
/**
 * @brief Is a versioned protocol rule in force at this chain position?
 *
 * Resolves the consensus version in force at @p a_height and compares it with
 * the rule's introduction version from dap_chain_protocol.h. The rule table is
 * the single place a protocol change and its version are declared.
 * @p a_height = 0 means "no block context" (mempool, zerochain event): the
 * current chain position is used.
 */
bool dap_chain_esbocs_rule_in_force_at(dap_chain_t *a_chain, dap_chain_protocol_rule_t a_rule, uint64_t a_height);
// Position-aware variant: @p a_block_ts is the block's own timestamp (0 = no
// block context, use the current chain time). Block verification must pass the
// block's timestamp so a timestamp-only decree judges the block by its own time.
bool dap_chain_esbocs_rule_in_force_at_position(dap_chain_t *a_chain, dap_chain_protocol_rule_t a_rule,
        uint64_t a_height, uint64_t a_block_ts);
// Applicable consensus version at a chain position (0 = pre-decree era).
uint64_t dap_chain_esbocs_version_in_force_at(dap_chain_t *a_chain, uint64_t a_height);
uint64_t dap_chain_esbocs_version_in_force_at_position(dap_chain_t *a_chain, uint64_t a_height,
        uint64_t a_block_ts);
// Compatibility wrapper around the pure helper in dap_chain_protocol.h.
DAP_STATIC_INLINE bool dap_chain_esbocs_era_decision(uint64_t a_version, uint64_t a_height,
        uint64_t a_ts_boundary, uint64_t a_block_num, uint64_t a_block_ts)
{
    return dap_chain_protocol_era_decision(a_version, a_height, a_ts_boundary,
            a_block_num, a_block_ts);
}

#ifdef DAP_LEDGER_TEST
// Test-only constructor: attach a minimal ESBOCS private state to a chain
// whose "blocks" consensus was already created by s_callback_new (which returns
// early in test builds). Lets integration tests exercise the real version-era
// restore and rule queries without a full configured network.
int dap_chain_esbocs_test_init_chain(dap_chain_t *a_chain);
int dap_chain_esbocs_test_state_dump(dap_chain_t *a_chain, dap_string_t *a_out);
int dap_chain_esbocs_test_state_load(dap_chain_t *a_chain, const uint8_t *a_data, size_t a_size);
#endif
/* Format versions of the esbocs_state snapshot payload, and the header size each
 * one starts with. The header grew twice, and a payload keeps the layout of the
 * version that wrote it: reading a v1 file with the v2/v3 size shifts the record
 * pointer by four bytes, the bounds check then rejects a perfectly valid section
 * and the complete-state claim is withdrawn - every start replays the chain. The
 * .c asserts these numbers against the real struct, so a field added later
 * cannot silently invalidate the payloads already on disk. */
#define DAP_CHAIN_ESBOCS_STATE_FORMAT_V1    1
#define DAP_CHAIN_ESBOCS_STATE_FORMAT_V2    2
#define DAP_CHAIN_ESBOCS_STATE_FORMAT_V3    3
#define DAP_CHAIN_ESBOCS_STATE_FORMAT       DAP_CHAIN_ESBOCS_STATE_FORMAT_V3
// v1: through the emergency-list count and its reserved word;
// v2: appends the era-history count; v3: appends the activation height.
#define DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V1  64
#define DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V2  68
#define DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V3  76

/** @brief Header size of an esbocs_state payload; 0 = a format this build does not know. */
DAP_STATIC_INLINE size_t dap_chain_esbocs_state_hdr_size(uint32_t a_format)
{
    switch (a_format) {
        case DAP_CHAIN_ESBOCS_STATE_FORMAT_V1: return DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V1;
        case DAP_CHAIN_ESBOCS_STATE_FORMAT_V2: return DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V2;
        case DAP_CHAIN_ESBOCS_STATE_FORMAT_V3: return DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V3;
        default: return 0;
    }
}
/** @brief Applied consensus version (0/1 = no version decree yet). */
uint64_t dap_chain_esbocs_get_consensus_version(dap_chain_t *a_chain);

void dap_chain_esbocs_change_debug_mode(dap_chain_t *a_chain, bool a_enable);

/**
 * @brief Set custom metadata callback for ESBOCS consensus
 * @details This function sets a callback that will be called to get custom metadata
 *          for each block before SUBMIT message is sent
 * @param a_net_id Network ID
 * @param a_callback Callback function pointer or NULL to disable
 * @return 0 on success, negative error code on failure
 */
int dap_chain_esbocs_set_custom_metadata_callback(dap_chain_net_id_t a_net_id, 
                                                  dap_chain_esbocs_callback_set_custom_metadata_t a_callback);

/**
 * @brief Set presign callback for ESBOCS consensus
 * @details This function sets a callback that will be called to validate custom metadata
 *          in blocks during verification process
 * @param a_net_id Network ID
 * @param a_callback Callback function pointer or NULL to disable
 * @return 0 on success, negative error code on failure
 */
int dap_chain_esbocs_set_presign_callback(dap_chain_net_id_t a_net_id,
                                          dap_chain_esbocs_callback_presign_t a_callback);

int dap_chain_esbocs_set_empty_block_every_times(dap_chain_t *a_chain, uint16_t a_blockgen_period);
