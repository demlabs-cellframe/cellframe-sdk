/*
* Authors:
* Dmitriy Gerasimov <naeper@demlabs.net>
* Aleksandr Lysikov <alexander.lysikov@demlabs.net>
* Cellframe       https://cellframe.net
* DeM Labs Inc.   https://demlabs.net
* Copyright  (c) 2017-2019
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
#include <string.h>
#include "dap_math_ops.h"
#include "dap_strfuncs.h"
#include "dap_string.h"
#include "dap_list.h"
#include "dap_chain_common.h"
#include "dap_chain_protocol.h"
#include "dap_chain.h"
#include "dap_chain_node.h"
#include "dap_global_db_cluster.h"
#include "dap_json_rpc_errors.h"

#define DAP_CHAIN_NET_NAME_MAX 32
#define DAP_CHAIN_NET_MEMPOOL_TTL 4 * 3600  // 4 hours
#define DAP_CHAIN_NET_NODES_TTL 14 * 24 * 3600   // 2 weeks
#define DAP_CHAIN_NET_SYNC_ACTIVITY_TIMEOUT 90  // 90 sec
#define DAP_CHAIN_NET_SYNC_PROGRESS_TIMEOUT 180 // 3 min

typedef struct dap_chain_node_client dap_chain_node_client_t;
typedef struct dap_ledger dap_ledger_t;
typedef struct dap_chain_net_decree dap_chain_net_decree_t;
typedef struct decree_table decree_table_t;
typedef struct anchor_table anchor_table_t;
typedef enum dap_chain_net_state {
    NET_STATE_LOADING = 0,
    NET_STATE_OFFLINE,
    NET_STATE_LINKS_PREPARE,
    NET_STATE_LINKS_CONNECTING,
    NET_STATE_LINKS_ESTABLISHED,
    NET_STATE_SYNC_CHAINS,
    NET_STATE_ONLINE    
} dap_chain_net_state_t;

static const char s_gdb_nodes_postfix[] = "nodes.list";

typedef struct dap_chain_net {
    struct {
        dap_chain_net_id_t id;
        char name[DAP_CHAIN_NET_NAME_MAX + 1], gdb_nodes[DAP_CHAIN_NET_NAME_MAX + sizeof(s_gdb_nodes_postfix) + 1];
        const char *gdb_groups_prefix, *native_ticker;
        dap_list_t *keys;               // List of PoA certs for net
        dap_chain_t *chains;            // double-linked list of chains
        dap_ledger_t *ledger;
        uint256_t fee_value;            // Net fee
        dap_chain_addr_t fee_addr;
        dap_chain_net_id_t *bridged_networks;   // List of bridged network ID's allowed to cross-network TX
        uint16_t bridged_networks_count;
        dap_config_t *config;
        bool mempool_autoproc;
    } pub;
    UT_hash_handle hh, hh2;
    // Private state follows the public part in the same allocation. It holds
    // _Atomic uint64_t sync counters/ids; armhf compiles those as ldrexd/strexd
    // which fault with SIGBUS if the field is only 4-byte aligned. Keep the
    // flexible array 8-byte aligned (sizeof(dap_chain_net_t) was 300 on armhf).
    _Alignas(8) uint8_t pvt[];
} dap_chain_net_t;

enum dap_chain_net_json_rpc_error_list{
    DAP_CHAIN_NET_JSON_RPC_OK,
    DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_HASH = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_PARAMETER_NET_REQUIRE,
    DAP_CHAIN_NET_JSON_RPC_WRONG_NET,
    DAP_CHAIN_NET_JSON_RPC_MANY_ARGUMENT_FOR_COMMAND_NET_LIST,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_STATS,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_GO,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_ADDR_COMMAND_INFO,
    DAP_CHAIN_NET_JSON_RPC_CANT_CALCULATE_HASH_FOR_ADDR,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_GET_CLUSTER,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_COMMAND_LINK,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_COMMAND_SYNC,
    DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_CA_ADD,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_ADD,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_KEY_IN_CERT_CA_ADD,
    DAP_CHAIN_NET_JSON_RPC_CAN_SERIALIZE_PUBLIC_KEY_CERT_CA_ADD,
    DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_ADD,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_SAVE_PUBLIC_KEY_IN_DATABASE,
    DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_LIST,
    DAP_CHAIN_NET_JSON_RPC_UNKNOWN_HASH_CA_DEL,
    DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_DEL,
    DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_DEL,
    DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_COMMAND_CA,
    DAP_CHAIN_NET_JSON_RPC_NO_POA_CERTS_FOUND_POA_CERTS,
    DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS
};

#ifdef __cplusplus
extern "C" {
#endif

DAP_STATIC_INLINE int dap_chain_net_id_parse(const char *a_id_str, dap_chain_net_id_t *a_id)
{
    uint64_t l_id;
    int res = dap_id_uint64_parse(a_id_str, &l_id);
    if (!res)
        a_id->uint64 = l_id;
    return res;
}

typedef bool (dap_chain_datum_filter_func_t)(dap_chain_datum_t *a_datum, dap_chain_t * a_chain, void *a_filter_func_param);

int dap_chain_net_init(void);
void dap_chain_net_deinit(void);
/* Optional directory with per-network overlays named <net>.cfg. Applied after
 * the base network config is opened and before the network role is parsed.
 * Pass NULL or an empty string to disable overlays. */
void dap_chain_net_set_config_overlay_dir(const char *a_dir);
#ifdef DAP_LEDGER_TEST
int dap_chain_net_test_init();
// Test-only counterpart to the mempool cluster registration
// dap_chain_net_init() normally performs itself (see its DL_FOREACH over
// a_net->pub.chains in dap_chain_net.c) - fixtures that build a
// dap_chain_net_t by hand (test_net_fixture_create() et al.) create the
// per-chain mempool GDB clusters but have no access to the private
// dap_chain_net_pvt_t.mempool_clusters field to link them in, so
// dap_chain_net_get_mempool_cluster()/dap_chain_add_mempool_notify_callback()
// silently fail to find them for any hand-built test network. Call this
// once per chain, in chain-list order, right after creating that chain's
// mempool cluster.
void dap_chain_net_test_set_mempool_cluster(dap_chain_net_t *a_net, dap_global_db_cluster_t *a_cluster);
// Test-only counterpart to the state transition dap_chain_net_load() performs: puts the network
// into (or out of) the loading state, so ledger cache tests can exercise the "a chain load
// continues on top of the restored cache" path of dap_ledger_tx_load().
void dap_chain_net_test_set_load_mode(dap_chain_net_t *a_net, bool a_load_mode);
// Drives the state machine directly (tests only): state_go_to is asynchronous
// and refuses transitions out of LOADING.
void dap_chain_net_test_set_state(dap_chain_net_t *a_net, dap_chain_net_state_t a_state);
#endif

DAP_STATIC_INLINE uint64_t dap_chain_net_get_cur_addr_int(dap_chain_net_t *a_net) { return g_node_addr.uint64; }

int dap_chain_net_load_all(void);
void dap_chain_net_try_online_all();

int dap_chain_net_state_go_to(dap_chain_net_t * a_net, dap_chain_net_state_t a_new_state);
dap_chain_net_state_t dap_chain_net_get_target_state(dap_chain_net_t *a_net);
dap_chain_net_state_t dap_chain_net_get_state ( dap_chain_net_t * l_net);

inline static int dap_chain_net_start(dap_chain_net_t * a_net){ return dap_chain_net_state_go_to(a_net,NET_STATE_ONLINE); }
bool dap_chain_net_stop(dap_chain_net_t *a_net);
inline static int dap_chain_net_links_establish(dap_chain_net_t * a_net) { return dap_chain_net_state_go_to(a_net,NET_STATE_LINKS_ESTABLISHED); }
inline static int dap_chain_net_sync(dap_chain_net_t * a_net) { return dap_chain_net_state_go_to(a_net,NET_STATE_SYNC_CHAINS); }

void dap_chain_net_delete( dap_chain_net_t * a_net);
void dap_chain_net_proc_mempool(dap_chain_net_t *a_net);
void dap_chain_net_set_flag_sync_from_zero(dap_chain_net_t * a_net, bool a_flag_sync_from_zero);
bool dap_chain_net_get_flag_sync_from_zero( dap_chain_net_t * a_net);

dap_chain_net_t * dap_chain_net_by_name( const char * a_name);
dap_chain_net_t * dap_chain_net_by_id( dap_chain_net_id_t a_id);
uint16_t dap_chain_net_get_acl_idx(dap_chain_net_t *a_net);
dap_chain_net_id_t dap_chain_net_id_by_name( const char * a_name);
dap_ledger_t * dap_ledger_by_net_name( const char * a_net_name);
dap_string_t* dap_cli_list_net();

dap_chain_t * dap_chain_net_get_chain_by_name( dap_chain_net_t * l_net, const char * a_name);
dap_chain_t *dap_chain_net_get_chain_by_id(dap_chain_net_t *l_net, dap_chain_id_t a_chain_id);

uint64_t dap_chain_net_get_cur_addr_int(dap_chain_net_t * l_net);
dap_chain_cell_id_t * dap_chain_net_get_cur_cell( dap_chain_net_t * l_net);

// Get inintial authorized nodes pointed by config
dap_chain_node_role_t dap_chain_net_get_role(dap_chain_net_t * a_net);
dap_chain_node_info_t *dap_chain_net_get_my_node_info(dap_chain_net_t *a_net);
bool dap_chain_net_is_my_node_authorized(dap_chain_net_t *a_net);
dap_stream_node_addr_t *dap_chain_net_get_authorized_nodes(dap_chain_net_t *a_net, size_t *a_nodes_count);

int dap_chain_net_add_auth_nodes_to_cluster(dap_chain_net_t *a_net, dap_global_db_cluster_t *a_cluster);
bool dap_chain_net_add_validator_to_clusters(dap_chain_t *a_chain, dap_stream_node_addr_t *a_addr);
bool dap_chain_net_remove_validator_from_clusters(dap_chain_t *a_chain, dap_stream_node_addr_t *a_addr);
dap_global_db_cluster_t *dap_chain_net_get_mempool_cluster(dap_chain_t *a_chain);

int dap_chain_net_add_reward(dap_chain_net_t *a_net, uint256_t a_reward, uint64_t a_block_num);
void dap_chain_net_remove_last_reward(dap_chain_net_t *a_net);
uint256_t dap_chain_net_get_reward(dap_chain_net_t *a_net, uint64_t a_block_num);
// Walks the reward history from the oldest entry to the newest one; the list
// lives in the net's private part, so the snapshot section uses this exporter.
void dap_chain_net_enum_rewards(dap_chain_net_t *a_net,
        void (*a_cb)(uint64_t a_block_num, uint256_t a_reward, void *a_arg), void *a_arg);
int dap_chain_net_link_add(dap_chain_net_t *a_net, dap_stream_node_addr_t *a_addr, const char *a_host, uint16_t a_port);

// Balancer seed selection with per-seed failure cooldown. Returns 0 and fills
// the chosen seed (index + resolved host/port), -1 when no seeds are
// configured, or -2 when every seed is cooling down after failures.
int dap_chain_net_balancer_seed_pick(dap_chain_net_t *a_net, uint16_t *a_index,
        const char **a_host, uint16_t *a_port);
// Report result of a request to the seed selected by seed_pick(): success
// clears the cooldown, failure backs it off exponentially (60s..1800s) so a
// dead/blocked root is not hammered every request tick.
void dap_chain_net_balancer_seed_report(dap_chain_net_t *a_net, uint16_t a_index, bool a_success);

// Permanent-link policy: a non-root node keeps a configured permanent link to
// a root only when there is no non-root permanent peer to use instead. Root
// nodes keep their configured list (they need root peers for DAG-PoA).
DAP_STATIC_INLINE bool dap_chain_net_permanent_link_allowed(bool a_local_is_root,
        bool a_peer_is_root, bool a_has_nonroot_permanent_peer)
{
    return a_local_is_root || !a_peer_is_root || !a_has_nonroot_permanent_peer;
}

void dap_chain_net_purge(dap_chain_net_t *l_net);
bool dap_chain_net_reload_async(dap_chain_net_t *a_net);

/**
 * @brief dap_chain_net_get_gdb_group_mempool
 * @param l_chain
 * @return
 */
DAP_STATIC_INLINE char *dap_chain_net_get_gdb_group_mempool_new(dap_chain_t *a_chain)
{
    dap_chain_net_t *l_net = a_chain ? dap_chain_net_by_id(a_chain->net_id) : NULL;
    return l_net
            ? dap_strdup_printf("%s.chain-%s.mempool", l_net->pub.gdb_groups_prefix, a_chain->name)
            : NULL;
}

DAP_STATIC_INLINE char *dap_chain_net_get_gdb_group_nochain_new(dap_chain_t *a_chain)
{
    dap_chain_net_t *l_net = a_chain ? dap_chain_net_by_id(a_chain->net_id) : NULL;
    return l_net ? dap_strdup_printf("%s.chain-%s.data", l_net->pub.name, a_chain->name) : NULL;
}

dap_chain_t *dap_chain_net_get_chain_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type);
dap_chain_t *dap_chain_net_get_default_chain_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type);
char *dap_chain_net_get_gdb_group_mempool_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type);
size_t dap_chain_net_count();
dap_chain_net_t *dap_chain_net_iter_start();
dap_chain_net_t *dap_chain_net_iter_next(dap_chain_net_t*);

int dap_chain_net_verify_datum_for_add(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, dap_hash_fast_t *a_datum_hash);
const char *dap_chain_net_verify_datum_err_code_to_str(dap_chain_datum_t *a_datum, int a_code);

void dap_chain_add_mempool_notify_callback(dap_chain_t *a_chain, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg);
void dap_chain_net_add_nodelist_notify_callback(dap_chain_net_t *a_net, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg);
void dap_chain_net_srv_order_add_notify_callback(dap_chain_net_t *a_net, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg);

/**
 * @brief dap_chain_datum_list
 * Get datum list by filter
 * @param a_net
 * @param a_chain  if NULL, then for all chains
 * @param a_filter_func
 * @param a_filter_func_param
 */
dap_list_t *dap_chain_datum_list(dap_chain_net_t *a_net, dap_chain_t *a_chain, dap_chain_datum_filter_func_t *a_filter_func, void *a_filter_func_param);

int dap_chain_datum_add(dap_chain_t * a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size, dap_hash_fast_t *a_datum_hash, void *a_datum_index_data);

// Ledger replay statistics: every TX datum of a chain passes through
// dap_ledger_tx_load() during a load pass, and the result distribution shows what a
// from-scratch replay does with the chain (applied / already cached / rejected by code).
void dap_chain_net_tx_replay_tally(int a_result, const dap_hash_fast_t *a_tx_hash);
void dap_chain_net_tx_replay_summary(void);

// Replay order merge ([ledger] replay_merged_order): a from-scratch load applies the
// whole zerochain before main, so historical main datums are validated against the
// present token permissions and get ADDR_FORBIDDEN (a ~646k tx cascade). Deferring
// the zerochain token permission UPDATES (not declarations, not emissions) and
// releasing them at main's block time restores the live order without turning
// emissions into "not found" seeds. Off unless the config flag is set.
void dap_chain_net_replay_defer_begin(dap_chain_net_t *a_net);
void dap_chain_net_replay_defer_end(dap_chain_net_t *a_net);
bool dap_chain_net_replay_defer_try(dap_chain_t *a_chain, dap_time_t a_ts, uint64_t a_file_offset,
                                    uint32_t a_event_size, const dap_hash_fast_t *a_datum_hash);
void dap_chain_net_replay_drain_until(dap_chain_net_t *a_net, dap_time_t a_ts);

// The block a replayed datum belongs to. The tally gives only the distribution of
// replay results; this ties a rejection to the block that produced it, so the first
// non-cascade root is found in block order instead of guessed from the totals.
// The blocks loader sets it around its datum loop; 0 means "not in a block".
void dap_chain_net_replay_note_block(uint64_t a_block_num);
uint64_t dap_chain_net_replay_block_num(void);

// Loader context: the calling thread is applying datums that came out of an accepted
// chain (cell block load, DAG event, merged-order drain, chain-cache rebuild).
// Trusted replay gates its check bypasses on this - NOT on the net state alone -
// so a mempool/live-RPC submission during a resync keeps full validation.
void dap_chain_net_replay_loader_push(void);
void dap_chain_net_replay_loader_pop(void);
bool dap_chain_net_replay_in_loader(void);

/**
 * @brief Flat record of one token datum of a chain, from the per-chain token
 * datum registry maintained at datum add/remove (see dap_chain_net.c).
 */
typedef struct dap_chain_token_datum_info {
    dap_hash_fast_t hash;
    uint64_t ts_create;
    int ret_code;
    uint16_t token_type;
    char ticker[DAP_CHAIN_TICKER_SIZE_MAX];
} dap_chain_token_datum_info_t;

/**
 * @brief List the token datums of a chain, ordered by creation time.
 * @param a_out Receives a newly allocated array (DAP_DELETE it when done)
 * @return Number of records in *a_out
 */
size_t dap_chain_token_datum_list(dap_chain_t *a_chain, dap_chain_token_datum_info_t **a_out);
int dap_chain_datum_remove(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size, dap_hash_fast_t *a_datum_hash);

bool dap_chain_net_get_load_mode(dap_chain_net_t * a_net);
// True while the network reproduces canonical history instead of processing
// live blocks: the local load pass (NET_STATE_LOADING) and a peer-driven
// catch-up (NET_STATE_SYNC_CHAINS). Live-only guards (mempool-era duplicate
// checks and the like) must key off THIS accessor - and every such guard
// carries a regression test proving it still rejects in ONLINE mode.
bool dap_chain_net_is_replay(dap_chain_net_t * a_net);
/**
 * @brief Consensus version in force at a chain position.
 *
 * Resolves the active version from the net's versioned protocol history
 * (ESBOCS consent state). A net without versioned consensus returns UINT64_MAX
 * so every versioned rule applies unconditionally.
 * @param a_block_num block height, 0 = no block context (mempool/current tip)
 */
uint64_t dap_chain_net_protocol_version_in_force_at(dap_chain_net_t *a_net, uint64_t a_block_num);
/**
 * @brief Is a versioned protocol rule in force at a block position?
 *
 * The universal query for every protocol change: the rule's introduction
 * version comes from dap_chain_protocol.h, and the active version at
 * @p a_block_num is resolved by the consensus version history. Call sites only
 * name the semantic rule; no version literals or legacy-mode switches are
 * needed.
 */
bool dap_chain_net_protocol_rule_in_force_at(dap_chain_net_t *a_net,
        dap_chain_protocol_rule_t a_rule, uint64_t a_block_num);
/** @brief Applied (latest) consensus version of the net's ESBOCS chain (0 = no decree). */
uint64_t dap_chain_net_consensus_version(dap_chain_net_t *a_net);

// Saves the ledger snapshot of every net (graceful shutdown). Idempotent.
void dap_chain_net_snapshot_save_all(void);
void dap_chain_net_announce_addr(dap_chain_net_t *a_net);
void dap_chain_net_announce_addr_all();
char *dap_chain_net_links_dump(dap_chain_net_t*);
struct json_object *dap_chain_net_states_json_collect(dap_chain_net_t * l_net, int a_version);
struct json_object *dap_chain_net_list_json_collect(int a_version);
struct json_object *dap_chain_nets_info_json_collect(int a_version);

dap_chain_net_decree_t *dap_chain_net_get_net_decree(dap_chain_net_t *a_net);
void dap_chain_net_set_net_decree(dap_chain_net_t *a_net, dap_chain_net_decree_t *a_decree);
decree_table_t **dap_chain_net_get_decrees(dap_chain_net_t *a_net);
anchor_table_t **dap_chain_net_get_anchors(dap_chain_net_t *a_net);

#ifdef __cplusplus
}
#endif