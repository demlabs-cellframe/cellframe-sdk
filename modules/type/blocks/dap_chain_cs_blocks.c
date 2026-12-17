/*
 * Authors:
 * Dmitriy A. Gearasimov <gerasimov.dmitriy@demlabs.net>
 * DeM Labs Ltd   https://demlabs.net
 * Copyright  (c) 2017-2020
 * All rights reserved.

 This file is part of DAP SDK the open source project

    DAP SDK is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    DAP SDK is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with any DAP SDK based project.  If not, see <http://www.gnu.org/licenses/>.
*/
#include <dirent.h>
#include <sys/stat.h> // fstat/S_ISREG for the sidecar-behind check
#include <stdlib.h>
#include <pthread.h>
#include <errno.h>
#include "dap_common.h"
#include "dap_chain.h"
#include "dap_chain_ledger_snapshot.h"
#include "dap_chain_cell.h"
#include "dap_chain_cs.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_state.h"
#include "dap_rpc_cache.h"
#include "dap_chain_block.h"
#include "dap_chain_block_cache.h"
#include "dap_cli_server.h"
#include "dap_chain_node_cli_cmd.h"
#include "dap_chain_mempool.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_chain_datum.h"
#include "dap_enc_base58.h"
#include "dap_crc64.h"
#include "dap_chain_wallet_cache.h"

#define LOG_TAG "dap_chain_cs_blocks"

// Set while an administrative rebuild re-applies datums: the wallet cache is
// already in sync, so replaying one notification per datum would only rebuild
// the pending queue the restart path avoids.
static _Thread_local bool s_no_datum_notify;

// Where the current datum application comes from (walk / live / fork-switch /
// rebuild), set by the call sites and printed by the DAP_APPLY_TRACE_HASH
// diagnostics. "The walk applied it out of order" needs the path name as
// evidence, not a hypothesis.
static _Thread_local const char *s_apply_src;



#ifndef DAP_CHAIN_BLOCKS_TEST
#define DAP_FORK_MAX_DEPTH_DEFAULT 10
#else
#define DAP_FORK_MAX_DEPTH_DEFAULT 5
#endif




struct cs_blocks_hal_item {
    dap_chain_hash_fast_t hash;
    UT_hash_handle hh;
};

typedef struct dap_chain_cs_blocks_pvt {
    // Parent link
    dap_chain_cs_blocks_t *cs_blocks;

    // All the blocks are here
    dap_chain_block_cache_t *blocks;
    dap_chain_block_cache_t *blocks_num;
    _Atomic uint64_t blocks_count;

    // Brnches and forks
    size_t forked_br_cnt;
    dap_chain_block_forked_branch_t **forked_branches; // list of lists with atoms in side branches
    pthread_rwlock_t forked_branches_rwlock;

    // Datum search in blocks (the index itself lives in dap_chain_state)
    pthread_rwlock_t datums_rwlock;

    dap_chain_hash_fast_t genesis_block_hash;
    dap_chain_hash_fast_t static_genesis_block_hash;

    pthread_rwlock_t rwlock;
    // Owner of rwlock (0 if none) and the count of the owner's nested acquisitions.
    // Ledger verification run from s_add_atom_datums()/s_delete_atom_datums() under
    // that wrlock re-enters the chain for block lookups (lazy datum attach ->
    // dap_chain_cs_blocks_datum_at(), s_callback_calc_reward() for IN_REWARD items,
    // dap_chain_cs_blocks_get_pkey_by_hash()). pthread rwlocks are not recursive: a
    // nested acquisition by the owner fails with EDEADLK while the paired unlock
    // releases the OUTER lock - the counter underflows and every later wrlock blocks
    // forever (live: Backbone wedged in SYNC_CHAINS with __readers=0xFFFFFFFA, sync
    // FSM restarting every ~2 s, peers timing out). All acquisitions in this file go
    // through the wrappers below: nested acquisitions by the owner are counted and
    // touch no lock; only the outermost unlock releases the real lock. The wrappers
    // serve both write and read nesting - a nested reader under the owner never takes
    // the reader state, so one counter is enough.
    _Atomic uintptr_t rwlock_writer;
    _Atomic uint32_t rwlock_depth;   // owner's nested acquisitions
    struct cs_blocks_hal_item *hal;
    // Number of blocks for one block confirmation
    uint64_t block_confirm_cnt;

    // Chain-state layer object (dap_chain_state): the linear block index sidecar
    // and its tip. It arms the load-time verification skip even when the ledger
    // snapshot is absent, so the ledger cache and the chain cache stay independent.
    dap_chain_state_t *state;
    bool state_loaded;
    struct s_blocks_restore_ctx *staged_sidecar;
    dap_chain_state_result_t sidecar_result;
    dap_chain_state_scan_t sidecar_scan;
    // Set when the block index was restored from the sidecar instead of a cell
    // walk: the ledger then knows it must rebuild the datum index from its own
    // snapshot atom links (the tail's few entries are not enough).
    bool index_restored;
} dap_chain_cs_blocks_pvt_t;

typedef struct dap_chain_block_fork_resolved_notificator{
    dap_chain_cs_blocks_callback_fork_resolved_t callback;
    void *arg;
} dap_chain_block_fork_resolved_notificator_t;

typedef struct s_fork_switch_notify {
    bool pending;
    dap_hash_fast_t block_before_fork_hash;
    dap_list_t *reverted_blocks_list;
    uint64_t reverted_blocks_cnt;
    uint64_t main_blocks_cnt;
} s_fork_switch_notify_t;

#define PVT(a) ((dap_chain_cs_blocks_pvt_t *)(a)->_pvt )

// Recursion-safe wrappers for PVT->rwlock. The chain's own threads re-enter
// themselves here: the ledger applies datums called from s_callback_atom_add()
// while it still holds the write lock, and those code paths come back for block
// lookups (datum_at, calc_reward, get_pkey_by_hash, ensure-from-listings). A
// pthread rwlock is not recursive - a nested acquisition by the lock owner fails
// with EDEADLK, and the paired unlock then releases the OUTER lock: the reader
// counter underflows and every following wrlock waits forever (observed live as
// Backbone stuck in SYNC_CHAINS, __readers=0xFFFFFFFA). These wrappers make
// owner re-entry a counted no-op; only the outermost owner unlock touches the
// lock itself. Both read and write nesting by the owner share one counter: a
// nested acquisition never takes the real reader state, so no ordering matters.
static void s_blocks_rdlock(dap_chain_cs_blocks_pvt_t *a_pvt)
{
    if (atomic_load_explicit(&a_pvt->rwlock_writer, memory_order_acquire) == (uintptr_t)pthread_self()) {
        atomic_fetch_add_explicit(&a_pvt->rwlock_depth, 1, memory_order_relaxed);
        return;
    }
    int l_rc = pthread_rwlock_rdlock(&a_pvt->rwlock);
    if (l_rc == EDEADLK) {
        // The thread already owns this lock for writing but the owner marker is not
        // set (lock taken by a path older than the marker): treat as nested so the
        // paired unlock does not release the outer lock early.
        atomic_store_explicit(&a_pvt->rwlock_writer, (uintptr_t)pthread_self(), memory_order_release);
        atomic_fetch_add_explicit(&a_pvt->rwlock_depth, 1, memory_order_relaxed);
    } else if (l_rc)
        log_it(L_ERROR, "Chain blocks rdlock failed with code %d on thread %lu", l_rc, (unsigned long)pthread_self());
}

static void s_blocks_wrlock(dap_chain_cs_blocks_pvt_t *a_pvt)
{
    if (atomic_load_explicit(&a_pvt->rwlock_writer, memory_order_acquire) == (uintptr_t)pthread_self()) {
        // Nested write acquisition by the current owner: the outer lock already
        // gives exclusive access, so only the depth counter moves.
        atomic_fetch_add_explicit(&a_pvt->rwlock_depth, 1, memory_order_relaxed);
        return;
    }
    int l_rc = pthread_rwlock_wrlock(&a_pvt->rwlock);
    if (l_rc == EDEADLK) {
        atomic_store_explicit(&a_pvt->rwlock_writer, (uintptr_t)pthread_self(), memory_order_release);
        atomic_fetch_add_explicit(&a_pvt->rwlock_depth, 1, memory_order_relaxed);
    } else if (l_rc)
        log_it(L_ERROR, "Chain blocks wrlock failed with code %d on thread %lu", l_rc, (unsigned long)pthread_self());
    else {
        atomic_store_explicit(&a_pvt->rwlock_writer, (uintptr_t)pthread_self(), memory_order_release);
        atomic_store_explicit(&a_pvt->rwlock_depth, 0, memory_order_relaxed);
    }
}

static void s_blocks_unlock(dap_chain_cs_blocks_pvt_t *a_pvt)
{
    if (atomic_load_explicit(&a_pvt->rwlock_writer, memory_order_acquire) == (uintptr_t)pthread_self()) {
        uint32_t l_depth = atomic_load_explicit(&a_pvt->rwlock_depth, memory_order_relaxed);
        if (l_depth) {
            atomic_fetch_sub_explicit(&a_pvt->rwlock_depth, 1, memory_order_relaxed);
            return;
        }
        atomic_store_explicit(&a_pvt->rwlock_writer, 0, memory_order_release);
    }
    int l_rc = pthread_rwlock_unlock(&a_pvt->rwlock);
    if (l_rc)
        log_it(L_ERROR, "Chain blocks unlock failed with code %d on thread %lu", l_rc, (unsigned long)pthread_self());
}

#define print_rdlock(blocks) log_it(L_DEBUG, "Try to rdlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());\
        s_blocks_rdlock(PVT(blocks));\
        log_it(L_DEBUG, "Locked rdlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());

#define print_wrlock(blocks) log_it(L_DEBUG, "Try to wrlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());\
        s_blocks_wrlock(PVT(blocks));\
        log_it(L_DEBUG, "Locked wrlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());

#define print_unlock(blocks) log_it(L_DEBUG, "Try to unlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());\
        s_blocks_unlock(PVT(blocks));\
        log_it(L_DEBUG, "Unlocked rwqlock, %s, %d, thread_id=%lu", __FUNCTION__, __LINE__, (unsigned long)pthread_self());

static int s_cli_parse_cmd_hash(char ** a_argv, int a_arg_index, int a_argc, void **a_str_reply,const char * a_param, dap_chain_hash_fast_t * a_datum_hash);
static void s_cli_meta_hash_print(  json_object* a_json_obj_out, const char * a_meta_title, dap_chain_block_meta_t * a_meta, const char *a_hash_out_type);
static int s_cli_blocks(int a_argc, char ** a_argv, void **a_str_reply, int a_version);

// Setup BFT consensus and select the longest chunk
static void s_bft_consensus_setup(dap_chain_cs_blocks_t * a_blocks);

static bool s_chain_find_atom(dap_chain_block_cache_t* a_blocks, dap_chain_hash_fast_t* a_atom_hash);

// Callbacks
static void s_callback_delete(dap_chain_t * a_chain);
// Accept new block
static dap_chain_atom_verify_res_t s_callback_atom_add(dap_chain_t * a_chain, dap_chain_atom_ptr_t , size_t, dap_hash_fast_t * a_atom_hash, bool a_atom_new);
static dap_chain_state_t *s_chain_state_get(dap_chain_cs_blocks_t *a_blocks);
static void s_blocks_hash_find_locked(dap_chain_cs_blocks_t *a_blocks, dap_hash_fast_t *a_block_hash,
                                     dap_chain_block_cache_t **a_block_cache);
//    Verify new block
static dap_chain_atom_verify_res_t s_callback_atom_verify(dap_chain_t * a_chain, dap_chain_atom_ptr_t , size_t, dap_hash_fast_t * a_atom_hash);

//    Get block header size
static size_t s_callback_atom_get_static_hdr_size(void);

static dap_chain_atom_iter_t *s_callback_atom_iter_create(dap_chain_t *a_chain, dap_chain_cell_id_t a_cell_id, dap_hash_fast_t *a_hash_from);
static dap_chain_atom_ptr_t s_callback_atom_iter_find_by_hash(dap_chain_atom_iter_t * a_atom_iter ,
                                                                       dap_chain_hash_fast_t * a_atom_hash, size_t * a_atom_size);

/*
 * Serialized-reply cache for `block dump`: a finalized block's dump JSON is
 * immutable (the hash binds the content), yet the explorer proxy re-dumps the
 * same blocks around the clock and each dump walks every datum and signature
 * with 256-bit reward math. Keyed by net/chain/hash/-H/flags; entries are
 * invalidated when the block cache entry is deleted (purge/fork rollback) and
 * bounded by an entry/byte LRU. Small by design - block dumps are megabyte
 * scale, so the default caps hold a couple dozen popular blocks.
 */
// Serialized-reply cache for `block dump` (immutable, hash-bound content) now lives in
// the universal RPC response cache engine (dap_rpc_cache) as the "block_dump" class:
// TTL/LRU policy comes from [rpc_cache] class_block_dump_* (preset: 300 s / 64 MB / 32).
// Purge and fork rollback drop the whole class: block removals are rare and the class is
// small, so a class epoch bump is cheaper than a per-hash scan.
static dap_rpc_cache_class_t *s_block_dump_cache_class;

static dap_rpc_cache_class_t *s_block_dump_cache_class_get(void)
{
    if (!s_block_dump_cache_class)
        s_block_dump_cache_class = dap_rpc_cache_class_get("block_dump");
    return s_block_dump_cache_class;
}

static char *s_block_dump_cache_get(const char *a_key)
{
    return dap_rpc_cache_get(s_block_dump_cache_class_get(), a_key, NULL);
}

static void s_block_dump_cache_put(const char *a_key, const char *a_json)
{
    dap_rpc_cache_put(s_block_dump_cache_class_get(), a_key, a_json, 0);
}

static json_object *s_callback_atom_dump_json(json_object **a_arr_out, dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom_ptr, size_t a_atom_size, const char *a_hash_out_type, int a_version);
static dap_chain_atom_ptr_t s_callback_atom_iter_get_by_num(dap_chain_atom_iter_t *a_atom_iter, uint64_t a_atom_num);
static dap_chain_datum_t *s_callback_datum_find_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                        dap_chain_hash_fast_t *a_block_hash, int *a_ret_code);
static dap_chain_datum_t *s_callback_datum_peek_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                        void *a_handle);
static void s_callback_datum_peek_free(dap_chain_t *a_chain, void *a_handle);
static bool s_callback_datum_exists_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash);

static dap_chain_atom_ptr_t s_callback_block_find_by_tx_hash(dap_chain_t * a_chain, dap_chain_hash_fast_t * a_tx_hash, size_t *a_block_size);

static dap_chain_datum_t** s_callback_atom_get_datums(dap_chain_atom_ptr_t a_atom, size_t a_atom_size, size_t * a_datums_count);
static dap_time_t s_chain_callback_atom_get_timestamp(dap_chain_atom_ptr_t a_atom) { return ((dap_chain_block_t *)a_atom)->hdr.ts_created; }
static bool s_callback_calc_reward(dap_chain_t *a_chain, dap_hash_fast_t *a_block_hash,
                                   dap_pkey_t *a_block_sign_pkey, uint256_t *a_value_out);
//    Get blocks
static dap_chain_atom_ptr_t s_callback_atom_iter_get(dap_chain_atom_iter_t *a_atom_iter, dap_chain_iter_op_t a_operation, size_t *a_atom_size);
static dap_chain_atom_ptr_t *s_callback_atom_iter_get_links( dap_chain_atom_iter_t * a_atom_iter , size_t *a_links_size,
                                                                  size_t ** a_links_size_ptr );  //    Get list of linked blocks
//Get list of hashes
static dap_list_t *s_block_parse_str_list(char *a_hash_str, size_t * a_hash_size, dap_chain_t * a_chain);

// Delete iterator
static void s_callback_atom_iter_delete(dap_chain_atom_iter_t * a_atom_iter );                  //    Get the fisrt block

// Datum ops
static dap_chain_datum_iter_t *s_chain_callback_datum_iter_create(dap_chain_t *a_chain);
static void s_chain_callback_datum_iter_delete(dap_chain_datum_iter_t *a_datum_iter);
static dap_chain_datum_t *s_chain_callback_datum_iter_get_first(dap_chain_datum_iter_t *a_datum_iter); // Get the fisrt datum from blocks
static dap_chain_datum_t *s_chain_callback_datum_iter_get_last(dap_chain_datum_iter_t *a_datum_iter); // Get the last datum from blocks
static dap_chain_datum_t *s_chain_callback_datum_iter_get_next(dap_chain_datum_iter_t *a_datum_iter); // Get the next datum from blocks
static dap_chain_datum_t *s_chain_callback_datum_iter_get_prev(dap_chain_datum_iter_t *a_datum_iter); // Get the prev datum from blocks

static size_t s_callback_add_datums(dap_chain_t * a_chain, dap_chain_datum_t ** a_datums, size_t a_datums_count);

static void s_callback_cs_blocks_purge(dap_chain_t *a_chain);
static void s_blocks_discard_staged(dap_chain_cs_blocks_t *a_blocks);

static dap_chain_block_t *s_new_block_move(dap_chain_cs_blocks_t *a_blocks, size_t *a_new_block_size);
static dap_chain_block_t *s_block_create(dap_chain_cs_blocks_t *a_blocks, size_t *a_new_block_size);

//Work with atoms
static uint64_t s_callback_count_atom(dap_chain_t *a_chain);
static dap_list_t *s_callback_get_atoms(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse);
// Get TXs callbacks
static uint64_t s_callback_count_txs(dap_chain_t *a_chain);
static uint64_t s_callback_count_tx_increase(dap_chain_t *a_chain);
static uint64_t s_callback_count_tx_decrease(dap_chain_t *a_chain);
static dap_list_t *s_callback_get_txs(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse);
static int s_chain_cs_blocks_new(dap_chain_t * a_chain, dap_config_t * a_chain_config);

static bool s_seed_mode = false;
static bool s_debug_more = false;

static dap_list_t *s_fork_resolved_notificators = NULL;

// CLI dispatcher cost class: "list" and "find" walk the whole chain,
// everything else touches a single block or in-memory counters.
static bool s_cli_blocks_is_heavy(int a_argc, char **a_argv)
{
    for (int i = 1; i < a_argc; i++)
        if (a_argv[i] && (!strcmp(a_argv[i], "list") || !strcmp(a_argv[i], "find")))
            return true;
    return false;
}

/**
 * @brief dap_chain_cs_blocks_init
 * @return
 */
int dap_chain_cs_blocks_init()
{
    dap_chain_block_init();
    dap_chain_cs_type_add("blocks", s_chain_cs_blocks_new, NULL);
    s_seed_mode = dap_config_get_item_bool_default(g_config,"general","seed_mode",false);
    s_debug_more = dap_config_get_item_bool_default(g_config, "blocks", "debug_more", false);
    dap_cli_server_cmd_add ("block", s_cli_blocks, NULL, "Create and explore blockchains",
        "New block create, fill and complete commands:\n"
            "block -net <net_name> [-chain <chain_name>] new\n"
                "\t\tCreate new block and flush memory if was smth formed before\n\n"

            "block -net <net_name> [-chain <chain_name>] new_datum_add <datum_hash>\n"
                "\t\tAdd block section from datum <datum hash> taken from the mempool\n\n"

            "block -net <net_name> [-chain <chain_name>] new_datum_del <datum_hash>\n"
                "\t\tDel block section with datum <datum hash>\n\n"

            "block -net <net_name> [-chain <chain_name>] new_datum_list\n"
                "\t\tList block sections and show their datums hashes\n\n"

            "block -net <net_name> [-chain <chain_name>] new_datum\n\n"
                "\t\tComplete the current new round, verify it and if everything is ok - publish new blocks in chain\n\n"

        "Blockchain explorer:\n"
            "block -net <net_name> [-chain <chain_name>] [-brief] dump {-hash <block_hash> | -num <block_number>}\n"
                "\t\tDump block info\n\n"

            "block -net <net_name> [-chain <chain_name>] list [{signed | first_signed}] [-limit] [-offset] [-head]"
            " [-from_hash <block_hash>] [-to_hash <block_hash>] [-from_date <YYMMDD>] [-to_date <YYMMDD>]"
            " [{-cert <signing_cert_name> | -pkey_hash <signing_cert_pkey_hash>}] [-unspent] [-h]\n"
                "\t\t List blocks. Filter priority: date range -> hash range -> offset/limit.\n"
                "\t\t Date and hash ranges cannot be mixed. Limit/offset paginates within filtered results.\n\n"

            "block -net <net_name> [-chain <chain_name>] count\n"
                "\t\t Show count block\n\n"

            "block -net <net_name> -chain <chain_name> last\n\n"
                "\t\tShow last block in chain\n\n"

            "block -net <net_name> -chain <chain_name> find -datum <datum_hash>\n\n"
                "\t\tSearches and shows blocks that contains specify datum\n\n"

        "Commission collect:\n"
            "block -net <net_name> [-chain <chain_name>] fee collect"
            " -cert <priv_cert_name> -addr <addr> -hashes <hashes_list> -fee <value>\n"
                "\t\t Take delegated part of commission\n\n"

        "Reward for block signs:\n"
            "block -net <net_name> [-chain <chain_name>] reward set"
            " -poa_cert <poa_cert_name> -value <value>\n"
                "\t\t Set base reward for sign for one block at one minute\n\n"

            "block -net <net_name> [-chain <chain_name>] reward show\n"
                "\t\t Show base reward for sign for one block at one minute\n\n"

            "block -net <net_name> [-chain <chain_name>] reward collect"
            " -cert <priv_cert_name> -addr <addr> -hashes <hashes_list> -fee <value>\n"
                "\t\t Take delegated part of reward\n\n"

        "Rewards and fees autocollect status:\n"
            "block -net <net_name> [-chain <chain_name>] autocollect status\n"
                "\t\t Show rewards and fees automatic collecting status (enabled or not)."
                    " Show prepared blocks for collecting rewards and fees if status is enabled\n\n"

        "Rewards and fees autocollect renew:\n"
            "block -net <net_name> [-chain <chain_name>] autocollect renew\n"
            " -cert <priv_cert_name> -addr <addr>\n"
                "\t\t Update reward and fees block table."
                    " Automatic collection of commission in case of triggering of the setting\n\n"

        "Fork compaction:\n"
            "block -net <net_name> [-chain <chain_name>] compact\n"
                "\t\t Schedule a fork compaction of the chain's cell file: it keeps\n"
                "\t\t the main branch and the atoms carrying union-list datums, and\n"
                "\t\t is rewritten on the next node start, before the loaders run.\n\n"

                                        );
    dap_cli_server_cmd_heavy_check_set("block", s_cli_blocks_is_heavy);
    if( dap_chain_block_cache_init() ) {
        log_it(L_WARNING, "Can't init blocks cache");
        return -1;
    }
    log_it(L_NOTICE,"Initialized blocks(m) chain type");

    return 0;
}

/**
 * @brief dap_chain_cs_blocks_deinit
 */
void dap_chain_cs_blocks_deinit()
{
    dap_chain_block_cache_deinit();
}

static int s_chain_cs_blocks_new(dap_chain_t *a_chain, dap_config_t *a_chain_config)
{
    dap_chain_cs_blocks_t * l_cs_blocks = DAP_NEW_Z(dap_chain_cs_blocks_t);
    if (!l_cs_blocks) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }
    a_chain->_inheritor = l_cs_blocks;
    l_cs_blocks->chain = a_chain;

    a_chain->callback_delete = s_callback_delete;

    // Atom element callbacks
    a_chain->callback_atom_add = s_callback_atom_add ;  // Accept new element in chain
    a_chain->callback_atom_verify = s_callback_atom_verify ;  // Verify new element in chain
    a_chain->callback_restore_index = dap_chain_cs_blocks_restore_index; // No-scan startup
    a_chain->callback_atom_get_hdr_static_size = s_callback_atom_get_static_hdr_size; // Get block hdr size

    a_chain->callback_atom_iter_create = s_callback_atom_iter_create;
    a_chain->callback_atom_iter_delete = s_callback_atom_iter_delete;
    a_chain->callback_atom_iter_get = s_callback_atom_iter_get; // Linear pass through

    a_chain->callback_atom_iter_get_links = s_callback_atom_iter_get_links;

    // Datum operations callbacks
    a_chain->callback_datum_iter_create = s_chain_callback_datum_iter_create; // Datum iterator create
    a_chain->callback_datum_iter_delete = s_chain_callback_datum_iter_delete; // Datum iterator delete
    a_chain->callback_datum_iter_get_first = s_chain_callback_datum_iter_get_first; // Get the fisrt datum from chain
    a_chain->callback_datum_iter_get_last = s_chain_callback_datum_iter_get_last; // Get the last datum from chain
    a_chain->callback_datum_iter_get_next = s_chain_callback_datum_iter_get_next; // Get the next datum from chain from the current one
    a_chain->callback_datum_iter_get_prev = s_chain_callback_datum_iter_get_prev; // Get the next datum from chain from the current one

    a_chain->callback_atom_get_datums = s_callback_atom_get_datums;
    a_chain->callback_atom_get_timestamp = s_chain_callback_atom_get_timestamp;

    a_chain->callback_atom_find_by_hash = s_callback_atom_iter_find_by_hash;
    a_chain->callback_atom_dump_json = s_callback_atom_dump_json;
    a_chain->callback_atom_get_by_num = s_callback_atom_iter_get_by_num;
    a_chain->callback_datum_find_by_hash = s_callback_datum_find_by_hash;
    a_chain->callback_datum_peek_by_hash = s_callback_datum_peek_by_hash;
    a_chain->callback_datum_peek_free = s_callback_datum_peek_free;
    a_chain->callback_datum_exists_by_hash = s_callback_datum_exists_by_hash;
//    a_chain->callback_atom_dump_json =

    a_chain->callback_block_find_by_tx_hash = s_callback_block_find_by_tx_hash;
    a_chain->callback_calc_reward = s_callback_calc_reward;

    a_chain->callback_add_datums = s_callback_add_datums;
    a_chain->callback_purge = s_callback_cs_blocks_purge;

    a_chain->callback_count_atom = s_callback_count_atom;
    a_chain->callback_get_atoms = s_callback_get_atoms;
    a_chain->callback_count_tx = s_callback_count_txs;
    a_chain->callback_count_tx_increase = s_callback_count_tx_increase;
    a_chain->callback_count_tx_decrease = s_callback_count_tx_decrease;
    a_chain->callback_get_txs = s_callback_get_txs;


    l_cs_blocks->callback_new_block_move = s_new_block_move;
    l_cs_blocks->callback_block_create = s_block_create;

    dap_chain_cs_blocks_pvt_t *l_cs_blocks_pvt = DAP_NEW_Z(dap_chain_cs_blocks_pvt_t);
    if (!l_cs_blocks_pvt) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }
    l_cs_blocks->_pvt = l_cs_blocks_pvt;
    pthread_rwlock_init(&l_cs_blocks_pvt->rwlock,NULL);
    pthread_rwlock_init(&l_cs_blocks_pvt->datums_rwlock, NULL);
    pthread_rwlock_init(&l_cs_blocks_pvt->forked_branches_rwlock, NULL);

    
    l_cs_blocks_pvt->block_confirm_cnt = dap_config_get_item_uint64_default(a_chain_config,"blocks","blocks_for_confirmation",DAP_FORK_MAX_DEPTH_DEFAULT);
    const char * l_genesis_blocks_hash_str = dap_config_get_item_str_default(a_chain_config,"blocks","genesis_block",NULL);
    if ( l_genesis_blocks_hash_str ){
        int lhr;
        if ( (lhr= dap_chain_hash_fast_from_str(l_genesis_blocks_hash_str,&l_cs_blocks_pvt->genesis_block_hash) )!= 0 ){
            log_it( L_ERROR, "Can't read hash from genesis_block \"%s\", ret code %d ", l_genesis_blocks_hash_str, lhr);
        }
    }
    const char * l_static_genesis_blocks_hash_str = dap_config_get_item_str_default(a_chain_config,"blocks","static_genesis_block",NULL);
    if ( l_static_genesis_blocks_hash_str ){
        int lhr;
        if ( (lhr= dap_chain_hash_fast_from_str(l_static_genesis_blocks_hash_str,&l_cs_blocks_pvt->static_genesis_block_hash) )!= 0 ){
            log_it( L_ERROR, "Can't read hash from static_genesis_block \"%s\", ret code %d ", l_static_genesis_blocks_hash_str, lhr);
        }
    }

    uint16_t l_list_len = 0;
    const char **l_hard_accept_list = dap_config_get_array_str(a_chain_config, "blocks", "hard_accept_list", &l_list_len);
    log_it(L_MSG, "HAL for blocks contains %d whitelisted events", l_list_len);
    for (uint16_t i = 0; i < l_list_len; i++) {
        struct cs_blocks_hal_item *l_hal_item = DAP_NEW_Z(struct cs_blocks_hal_item);
        if (!l_hal_item){
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            DAP_DEL_Z(l_cs_blocks_pvt);
            DAP_DELETE(l_cs_blocks);
            return -10;
        }
        dap_chain_hash_fast_from_str(l_hard_accept_list[i], &l_hal_item->hash);
        HASH_ADD(hh, l_cs_blocks_pvt->hal, hash, sizeof(l_hal_item->hash), l_hal_item);
    }

    return 0;
}

/**
 * @brief dap_chain_block_cache_get_by_hash
 * @param a_blocks
 * @param a_block_hash
 * @return
 */
dap_chain_block_cache_t * dap_chain_block_cache_get_by_hash(dap_chain_cs_blocks_t * a_blocks,  dap_chain_hash_fast_t *a_block_hash)
{
    dap_chain_block_cache_t * l_ret = NULL;
    s_blocks_rdlock(PVT(a_blocks));
    HASH_FIND(hh, PVT(a_blocks)->blocks,a_block_hash, sizeof (*a_block_hash), l_ret );
    s_blocks_unlock(PVT(a_blocks));
    // Index-restored thin entry: parse before use. If the body cannot be read,
    // hand out NULL rather than an entry whose block is NULL: callers use this
    // as "a usable block" and go straight to block->hdr / dap_chain_block_sign_get
    // (mempool, stake delegation, the block listing), where a NULL block is a
    // SEGV in release builds (asserts are compiled out).
    if (l_ret && !l_ret->block && dap_chain_block_cache_ensure(l_ret))
        return NULL;
    return l_ret;
}

/**
 * @brief dap_chain_block_cache_get_by_number
 * @param a_blocks
 * @param a_block_number
 * @return
 */
dap_chain_block_cache_t * dap_chain_block_cache_get_by_number(dap_chain_cs_blocks_t * a_blocks,  uint64_t a_block_number)
{
    dap_chain_block_cache_t * l_ret = NULL;
    s_blocks_rdlock(PVT(a_blocks));
    HASH_FIND_BYHASHVALUE(hh2, PVT(a_blocks)->blocks_num, &a_block_number, sizeof (a_block_number), a_block_number, l_ret);
    s_blocks_unlock(PVT(a_blocks));
    // Same rule as get_by_hash: never hand out an entry without a body.
    if (l_ret && !l_ret->block && dap_chain_block_cache_ensure(l_ret))
        return NULL;
    return l_ret;
}

int dap_chain_block_add_fork_notificator(dap_chain_cs_blocks_callback_fork_resolved_t a_callback, void *a_arg)
{
    if (!a_callback)
        return -100;

    dap_chain_block_fork_resolved_notificator_t *l_notificator = DAP_NEW_Z(dap_chain_block_fork_resolved_notificator_t);
    if (!l_notificator) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }

    l_notificator->arg = a_arg;
    l_notificator->callback = a_callback;

    s_fork_resolved_notificators = dap_list_append(s_fork_resolved_notificators, l_notificator);

    return 0;
}

static char *s_blocks_decree_set_reward(dap_chain_net_t *a_net, dap_chain_t *a_chain, uint256_t a_value, dap_cert_t *a_cert)
{
    dap_return_val_if_fail(a_net && a_cert && a_cert->enc_key &&
                           a_cert->enc_key->priv_key_data && a_cert->enc_key->priv_key_data_size, NULL);
    dap_chain_t *l_chain_anchor = a_chain ? a_chain : dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_ANCHOR);
    if (!l_chain_anchor) {
        log_it(L_ERROR, "Can't find chain with anchor support");
        return NULL;
    }
    dap_chain_t *l_chain_decree = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_DECREE);
    if (!l_chain_decree) {
        log_it(L_ERROR, "Can't find chain with decree support");
        return NULL;
    }
    // Create decree
    size_t l_tsd_total_size = sizeof(dap_tsd_t) + sizeof(uint256_t);
    size_t l_decree_size = sizeof(dap_chain_datum_decree_t) + l_tsd_total_size;
    dap_chain_datum_decree_t *l_decree = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(dap_chain_datum_decree_t, l_decree_size, NULL);
    // Fill the header
    l_decree->decree_version = DAP_CHAIN_DATUM_DECREE_VERSION;
    l_decree->header.ts_created = dap_time_now();
    l_decree->header.type = DAP_CHAIN_DATUM_DECREE_TYPE_COMMON;
    l_decree->header.common_decree_params.net_id = a_net->pub.id;
    l_decree->header.common_decree_params.chain_id = l_chain_anchor->id;
    l_decree->header.common_decree_params.cell_id = *dap_chain_net_get_cur_cell(a_net);
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_REWARD;
    l_decree->header.data_size = l_tsd_total_size;
    // Fill a TSD section
    dap_tsd_t *l_tsd = (dap_tsd_t *)l_decree->data_n_signs;
    l_tsd->type = DAP_CHAIN_DATUM_DECREE_TSD_TYPE_VALUE;
    l_tsd->size = sizeof(uint256_t);
    *(uint256_t*)(l_tsd->data) = a_value;
    // Sign it
    dap_sign_t *l_sign = dap_cert_sign(a_cert, l_decree, l_decree_size);
    if (!l_sign) {
        log_it(L_ERROR, "Decree signing failed");
        DAP_DELETE(l_decree);
        return NULL;
    }
    log_it(L_NOTICE, "<-- Signed with '%s'", a_cert->name);
    size_t l_sign_size = dap_sign_get_size(l_sign);
    l_decree_size += l_sign_size;
    l_decree->header.signs_size = l_sign_size;
    dap_chain_datum_decree_t *l_decree_rl = DAP_REALLOC_RET_VAL_IF_FAIL(l_decree, l_decree_size, NULL, l_decree, l_sign);
    l_decree = l_decree_rl;
    memcpy(l_decree->data_n_signs + l_tsd_total_size, l_sign, l_sign_size);
    DAP_DELETE(l_sign);

    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_DECREE, l_decree, l_decree_size);
    // Processing will be made according to autoprocess policy
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain_decree, "hex");
    DAP_DELETE(l_datum);
    DAP_DEL_Z(l_decree);
    return l_ret;
}

/**
 * @brief s_cli_parse_cmd_hash
 * @param a_argv
 * @param a_arg_index
 * @param a_argc
 * @param a_str_reply
 * @param a_param
 * @param a_datum_hash
 * @return
 */
static int s_cli_parse_cmd_hash(char ** a_argv, int a_arg_index, int a_argc, void **a_str_reply,const char * a_param,
                                dap_chain_hash_fast_t * a_datum_hash)
{
    assert(a_datum_hash);

    const char *l_datum_hash_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, a_arg_index, a_argc, a_param, &l_datum_hash_str);

    return dap_chain_hash_fast_from_str(l_datum_hash_str, a_datum_hash);
}

/**
 * @brief s_cli_meta_hash_print
 * @param a_str_tmp
 * @param a_meta_title
 * @param a_meta
 * @param a_hash_out_type
 */
static void s_cli_meta_hash_print(json_object* a_json_obj_out, const char *a_meta_title, dap_chain_block_meta_t *a_meta, const char *a_hash_out_type)
{
    if (a_meta->hdr.data_size == sizeof (dap_chain_hash_fast_t)) {
        json_object_object_add(a_json_obj_out, a_meta_title, json_object_new_string(!dap_strcmp(a_hash_out_type, "base58")
            ? dap_enc_base58_encode_hash_to_str_static((dap_chain_hash_fast_t*)a_meta->data)
            : dap_chain_hash_fast_to_str_static((dap_chain_hash_fast_t*)a_meta->data)));
//        if (dap_strcmp(a_hash_out_type, "base58")) {
//            const char *l_hash_str = dap_enc_base58_encode_hash_to_str_static(a_meta->data);
            //
//        } else {
//            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
//            dap_chain_hash_fast_to_str((dap_chain_hash_fast_t *) a_meta->data, l_hash_str, sizeof(l_hash_str));
//        }
    } else
        json_object_object_add(a_json_obj_out, a_meta_title, json_object_new_string("Error, hash size is incorrect"));
}

/**
 * @brief s_cli_meta_hex_print
 * @param a_str_tmp
 * @param a_meta_title
 * @param a_meta
 */
static void s_cli_meta_hex_print(json_object* a_json_obj_out, const char * a_meta_title, dap_chain_block_meta_t * a_meta)
{
    char l_str[a_meta->hdr.data_size * 2 + 3];
    strcpy(l_str, "0x");
    dap_bin2hex(l_str + 2, a_meta->data, a_meta->hdr.data_size);
    json_object_object_add(a_json_obj_out, a_meta_title, json_object_new_string(l_str));
}

static void s_print_autocollect_table(dap_chain_net_t *a_net, json_object *a_json_obj_out, const char *a_table_name, int a_version)
{
    size_t l_objs_count = 0;
    char *l_group = dap_strcmp(a_table_name, a_version == 1 ? "Fees" : "fees") ? dap_chain_cs_blocks_get_reward_group(a_net->pub.name)
                                                     : dap_chain_cs_blocks_get_fee_group(a_net->pub.name);
    dap_global_db_obj_t *l_objs = l_group ? dap_global_db_get_all_sync(l_group, &l_objs_count) : NULL;
    DAP_DELETE(l_group);
    bool l_read_failed = !l_objs && l_objs_count;
    size_t l_valid = 0;
    json_object *json_arr_out = json_object_new_array();
    for (size_t i = 0; l_objs && i < l_objs_count; i++) {
        dap_global_db_obj_t *l_obj_cur = l_objs + i;
        dap_hash_fast_t l_hash;
        if (!l_obj_cur->key || !l_obj_cur->value || l_obj_cur->value_len != sizeof(uint256_t) ||
            dap_chain_hash_fast_from_hex_str(l_obj_cur->key, &l_hash))
            continue;
        uint256_t l_cur_value;
        memcpy(&l_cur_value, l_obj_cur->value, sizeof(l_cur_value));
        const char *l_value_str; dap_uint256_to_char(l_cur_value, &l_value_str);
        json_object *json_obj_t = json_object_new_object();
        json_object_object_add(json_obj_t, "obj_key", json_object_new_string(l_obj_cur->key));
        json_object_object_add(json_obj_t, "obj_val", json_object_new_string(l_value_str));
        json_object_array_add(json_arr_out, json_obj_t);
        l_valid++;
    }
    dap_global_db_objs_delete(l_objs, l_objs_count);
    char *l_val = dap_strdup_printf("Autocollect tables content for === %s ===", a_table_name);
    json_object_object_add(a_json_obj_out, l_val, json_arr_out);
    DAP_DEL_Z(l_val);
    if (l_read_failed)
        l_val = dap_strdup("Unable to read candidate records");
    else if (l_objs_count)
        l_val = dap_strdup_printf("%zu candidate records (%zu invalid); values are historical, not available balances",
                                  l_valid, l_objs_count - l_valid);
    char *l_key = NULL;
    if (a_version == 1) {
        l_key = dap_strdup_printf("%s status", a_table_name);
        json_object_object_add(a_json_obj_out, l_key, json_object_new_string(l_val ? l_val : "Empty"));
    } else {
        l_key = dap_strdup_printf("%s_status", a_table_name);
        json_object_object_add(a_json_obj_out, l_key, json_object_new_string(l_val ? l_val : "empty"));
    }
    DAP_DEL_MULTY(l_key, l_val);
}



// "block list" may span the whole chain (hundreds of thousands of blocks).
// Keeping one json_object per block alive just to sort and then serialize the
// array costs gigabytes, so rows are collected as compact snapshots instead and
// serialized one at a time (dap_cli_cmd_reply_add): peak memory is bounded by
// sizeof(s_block_list_row_t) per block instead of a json-c object tree.
typedef struct s_block_list_row {
    dap_time_t ts;
    uint64_t block_number;
    char block_hash[DAP_CHAIN_HASH_FAST_STR_SIZE];
} s_block_list_row_t;

static int s_block_list_row_cmp_asc(const void *a, const void *b)
{
    const s_block_list_row_t *l_a = a, *l_b = b;
    if (l_a->ts != l_b->ts)
        return l_a->ts < l_b->ts ? -1 : 1;
    // Equal timestamps are ordered by block number to keep the output stable
    if (l_a->block_number != l_b->block_number)
        return l_a->block_number < l_b->block_number ? -1 : 1;
    return 0;
}

static int s_block_list_row_cmp_desc(const void *a, const void *b)
{
    return -s_block_list_row_cmp_asc(a, b);
}

/**
 * @brief s_cli_blocks
 * @param argc
 * @param argv
 * @param arg_func
 * @param a_str_reply
 * @return
 */
static int s_cli_blocks(int a_argc, char ** a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;

    //char ** a_str_reply = (char **) reply;    
    enum {
        SUBCMD_UNDEFINED =0,
        SUBCMD_NEW_FLUSH,
        SUBCMD_NEW_DATUM_ADD,
        SUBCMD_NEW_DATUM_DEL,
        SUBCMD_NEW_DATUM_LIST,
        SUBCMD_NEW_COMPLETE,
        SUBCMD_DUMP,
        SUBCMD_LIST,
        SUBCMD_FEE,
        SUBCMD_DROP,
        SUBCMD_REWARD,
        SUBCMD_AUTOCOLLECT,
        SUBCMD_COUNT,
        SUBCMD_LAST,
        SUBCMD_FIND,
        SUBCMD_COMPACT
    } l_subcmd={0};

    const char* l_subcmd_strs[]={
        [SUBCMD_NEW_FLUSH]="new",
        [SUBCMD_NEW_DATUM_ADD]="new_datum_add",
        [SUBCMD_NEW_DATUM_DEL]="new_datum_del",
        [SUBCMD_NEW_DATUM_LIST]="new_datum_list",
        [SUBCMD_NEW_COMPLETE]="new_complete",
        [SUBCMD_DUMP]="dump",
        [SUBCMD_LIST]="list",
        [SUBCMD_FEE]="fee",
        [SUBCMD_DROP]="drop",
        [SUBCMD_REWARD] = "reward",
        [SUBCMD_AUTOCOLLECT] = "autocollect",
        [SUBCMD_COUNT] = "count",
        [SUBCMD_LAST] = "last",
        [SUBCMD_FIND] = "find",
        [SUBCMD_COMPACT] = "compact",
        [SUBCMD_UNDEFINED]=NULL
    };
    const size_t l_subcmd_str_count = sizeof(l_subcmd_strs) / sizeof(*l_subcmd_strs);
    const char *l_subcmd_str_args[SUBCMD_COMPACT + 1] = {0};
    const char* l_subcmd_str_arg = NULL, *l_subcmd_str = NULL;

    int arg_index = 1;

    dap_chain_t * l_chain = NULL;
    dap_chain_cs_blocks_t * l_blocks = NULL;
    dap_chain_net_t * l_net = NULL;

    // Parse default values
    if (dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index, a_argc, a_argv, &l_chain, &l_net, CHAIN_TYPE_TX))
        return -DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;

    const char *l_chain_type = dap_chain_get_cs_type(l_chain);

    if (!strstr(l_chain_type, "block_") && strcmp(l_chain_type, "esbocs")){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CHAIN_TYPE_ERR, "Type of chain %s is not block. This chain with type %s is not supported by this command",
                        l_chain->name, l_chain_type);
        return DAP_CHAIN_NODE_CLI_COM_BLOCK_CHAIN_TYPE_ERR;
    }

    l_blocks = DAP_CHAIN_CS_BLOCKS(l_chain);

    // Parse commands
    for (size_t i=0; i<l_subcmd_str_count; i++){
        int l_opt_idx = dap_cli_server_cmd_check_option(a_argv, arg_index,a_argc, l_subcmd_strs[i]);
        if( l_opt_idx >= 0 ){
            dap_cli_server_cmd_find_option_val(a_argv, l_opt_idx, a_argc, l_subcmd_strs[i], &l_subcmd_str_args[i] );
            l_subcmd = i;
            l_subcmd_str = l_subcmd_strs[i];
            l_subcmd_str_arg = l_subcmd_str_args[i];
        }
    }
    int ret = 0;
    // Do subcommand action
    switch ( l_subcmd ){
        // Schedule a fork compaction for the next start: the cell file keeps every
        // atom ever accepted, abandoned branches included, and two repair nodes
        // carry more of them than a clean node's whole chain. The rewrite needs
        // the file quiescent, so it runs on the next start (the ledger snapshot and
        // the block index are rebuilt from the compacted file by that same start).
        case SUBCMD_COMPACT: {
            const char *l_cstorage = DAP_CHAIN_PVT(l_chain)->file_storage_dir;
            if (!l_cstorage || !*l_cstorage) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                       "Chain %s has no storage directory", l_chain->name);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            char l_cdir[MAX_PATH + 1] = {};
            dap_strncpy(l_cdir, l_cstorage, sizeof(l_cdir));
            size_t l_clen = strlen(l_cdir);
            while (l_clen && l_cdir[l_clen - 1] == '/')
                l_cdir[--l_clen] = '\0';
            char *l_req = dap_strdup_printf("%s/compact.request", l_cdir);
            FILE *l_f = l_req ? fopen(l_req, "w") : NULL;
            if (!l_f) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                       "Can't write %s", l_req ? l_req : "-");
                DAP_DELETE(l_req);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            fclose(l_f);
            log_it(L_NOTICE, "Chain %s: fork compaction scheduled for the next start (%s)", l_chain->name, l_req);
            dap_json_rpc_error_add(*a_json_arr_reply, 0,
                                   "Compaction of %s.%s scheduled: restart the node to rewrite the cell file. "
                                   "The original is kept as 0.dchaincell.precompact until you remove it.",
                                   l_chain->net_name, l_chain->name);
            DAP_DELETE(l_req);
        } break;
        // Flush memory for the new block
        case SUBCMD_NEW_FLUSH:{
            s_blocks_wrlock(PVT(l_blocks));
            if ( l_blocks->block_new )
                DAP_DELETE( l_blocks->block_new );
            dap_chain_block_cache_t *l_bcache_last = PVT(l_blocks)->blocks ? PVT(l_blocks)->blocks->hh.tbl->tail->prev : NULL;
            l_bcache_last = l_bcache_last ? l_bcache_last->hh.next : PVT(l_blocks)->blocks;
            l_blocks->block_new = dap_chain_block_new(l_bcache_last ? &l_bcache_last->block_hash : NULL,
                                                      &l_blocks->block_new_size);
            s_blocks_unlock(PVT(l_blocks));
        } break;

        // Add datum to the forming new block
        case SUBCMD_NEW_DATUM_LIST:{
            s_blocks_wrlock(PVT(l_blocks));
            s_blocks_unlock(PVT(l_blocks));
        }break;
        case SUBCMD_NEW_DATUM_DEL:{
            s_blocks_wrlock(PVT(l_blocks));
            if ( l_blocks->block_new ){
                dap_chain_hash_fast_t l_datum_hash;
                s_cli_parse_cmd_hash(a_argv,arg_index,a_argc,a_str_reply,"-datum", &l_datum_hash );
                l_blocks->block_new_size=dap_chain_block_datum_del_by_hash( &l_blocks->block_new, l_blocks->block_new_size, &l_datum_hash );
            }else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_DATUM_DEL_ERR, "Error! Can't delete datum from hash because no forming new block! Check pls you role, it must be MASTER NODE or greater");
                ret = DAP_CHAIN_NODE_CLI_COM_BLOCK_DATUM_DEL_ERR;
            }
            s_blocks_unlock(PVT(l_blocks));
        }break;
        case SUBCMD_NEW_DATUM_ADD:{
            size_t l_datums_count=1;
            char * l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(l_chain);
            dap_chain_datum_t ** l_datums = DAP_NEW_Z_SIZE(dap_chain_datum_t*,
                                                           sizeof(dap_chain_datum_t*)*l_datums_count);
            if (!l_datums) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR, "Out of memory in s_cli_blocks");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR;
            }
            size_t l_datum_size = 0;

            dap_chain_datum_t * l_datum = (dap_chain_datum_t*) dap_global_db_get_sync(l_gdb_group_mempool, l_subcmd_str_arg ,
                                                                                              &l_datum_size, NULL, NULL);
            l_datums[0] = l_datum;
            for (size_t i = 0; i < l_datums_count; i++) {
                if ( dap_chain_node_mempool_process(l_chain, l_datums[i], l_subcmd_str_arg, NULL) ) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_VERIF_ERR, "Error! Datum %s doesn't pass verifications, examine node log files",
                                                      l_subcmd_str_arg);
                    DAP_DEL_MULTY(l_datum, l_datums, l_gdb_group_mempool);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_VERIF_ERR;
                }
                log_it(L_INFO, "Pass datum %s from mempool to block in the new forming round ",
                               l_subcmd_str_arg);
            }
            json_object* json_obj_out = json_object_new_string("All datums processed");
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
            ret = DAP_CHAIN_NODE_CLI_COM_BLOCK_OK;
            DAP_DEL_MULTY(l_datum, l_datums, l_gdb_group_mempool);
        } break;

        case SUBCMD_NEW_COMPLETE:{
            // TODO
        } break;

        case SUBCMD_DROP:{
            // TODO
        }break;

        case SUBCMD_DUMP:{
            const char *l_hash_out_type = NULL;
            const char *l_hash_str = NULL;
            const char *l_num_str = NULL;
            dap_chain_hash_fast_t l_block_hash={0};
            bool l_brief = (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "-brief") != -1) ? true : false;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
            if(!l_hash_out_type)
                l_hash_out_type = "hex";
            if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "invalid parameter -H, valid values: -H <hex | base58>");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            // The identity of the request must be known before the cache key is built:
            // -hash/-num used to be read only after the lookup, so the key was constant per
            // (net, chain, flags) and the second dump of a different block got the first one's
            // reply (reproduced: `block dump -num 11` returned block 10).
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-num", &l_num_str);
            // Serialized-reply cache: keyed by the raw request; validity is the
            // block-hash identity (a dump of block H never changes unless H is
            // purged, which drops the entry in s_callback_purge).
            char l_dump_ckey[256];
            snprintf(l_dump_ckey, sizeof(l_dump_ckey), "%s|%s|%s|%s|%s|%d",
                     l_chain->net_name, l_chain->name,
                     l_hash_str ? l_hash_str : "-", l_num_str ? l_num_str : "-",
                     l_hash_out_type, l_brief ? 1 : 0);
            char *l_dump_hit = s_block_dump_cache_get(l_dump_ckey);
            if (l_dump_hit) {
                // The cached string is byte-for-byte what a fresh pass would serialize: hand it
                // to the executor raw instead of parsing it into a tree for the executor to
                // serialize right back.
                dap_cli_cmd_reply_set_raw_json(l_dump_hit);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_OK;
            }
            if (!l_hash_str && !l_num_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR, "Enter block hash or block number");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR;
            }

            dap_chain_hash_fast_from_str(l_hash_str, &l_block_hash);
            dap_chain_block_cache_t *l_block_cache = NULL;
            if (l_hash_str)
                l_block_cache = dap_chain_block_cache_get_by_hash(l_blocks, &l_block_hash);
            else {
                uint64_t num = 0;
                dap_digit_from_string(l_num_str, &num, sizeof(uint64_t));
                if (!num && dap_strcmp(l_num_str, "0")) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR, "Invalid block number %s", l_num_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR;
                }
                l_block_cache = dap_chain_block_cache_get_by_number(l_blocks, num);
            }
            if (!l_block_cache) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_FIND_ERR, "Can't find block %s ", l_hash_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_FIND_ERR;
            }
            // Thin index-restored entry: read and parse the body before dumping it.
            if ((!l_block_cache->parsed && dap_chain_block_cache_ensure(l_block_cache)) || !l_block_cache->parsed) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_FIND_ERR,
                        "Can't read the body of block %s from the cell file", l_block_cache->block_hash_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_FIND_ERR;
            }
            dap_chain_block_t *l_block = l_block_cache->block;

            char l_time_buf[DAP_TIME_STR_SIZE], l_hexbuf[32] = { '\0' };
            // Header
            json_object* json_obj_inf = json_object_new_object();
            json_object_object_add(json_obj_inf, a_version == 1 ? "Block number" : "block_num", json_object_new_uint64(l_block_cache->block_number));
            json_object_object_add(json_obj_inf, a_version == 1 ? "hash" : "block_hash", json_object_new_string(l_block_cache->block_hash_str));
            snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%04X",l_block->hdr.version);
            
            json_object_object_add(json_obj_inf, "version", json_object_new_string(l_hexbuf));
            snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%016"DAP_UINT64_FORMAT_X"",l_block->hdr.cell_id.uint64);
            json_object_object_add(json_obj_inf, "cell_id", json_object_new_string(l_hexbuf));
            snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%016"DAP_UINT64_FORMAT_X"",l_block->hdr.chain_id.uint64);
            json_object_object_add(json_obj_inf, "chain_id", json_object_new_string(l_hexbuf));
            dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_block->hdr.ts_created);
            json_object_object_add(json_obj_inf, "ts_created", json_object_new_string(l_time_buf));

            // Dump Metadata
            size_t l_offset = 0;
            json_object_object_add(json_obj_inf, a_version == 1 ? "Metadata: count" : "metadata_count", json_object_new_int(l_block->hdr.meta_count));
            json_object* json_arr_meta_out = json_object_new_array();
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_inf);
            for (uint32_t i=0; i < l_block->hdr.meta_count; i++) {
                json_object* json_obj_meta = json_object_new_object();
                dap_chain_block_meta_t *l_meta = (dap_chain_block_meta_t *)(l_block->meta_n_datum_n_sign + l_offset);
                switch (l_meta->hdr.type) {
                case DAP_CHAIN_BLOCK_META_GENESIS:
                    json_object_object_add(json_obj_meta,  a_version == 1 ? "GENESIS" : "genesis", json_object_new_string(a_version == 1 ? "GENESIS" : ""));
                    break;
                case DAP_CHAIN_BLOCK_META_PREV:
                    s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "PREV" : "prev", l_meta, l_hash_out_type);
                    break;
                case DAP_CHAIN_BLOCK_META_ANCHOR:
                    s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "ANCHOR" : "anchor", l_meta, l_hash_out_type);
                    break;
                case DAP_CHAIN_BLOCK_META_LINK:
                    s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "LINK" : "link", l_meta, l_hash_out_type);
                    break;
                case DAP_CHAIN_BLOCK_META_NONCE:
                    s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "NONCE" : "nonce", l_meta);
                    break;
                case DAP_CHAIN_BLOCK_META_NONCE2:
                    s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "NONCE2" : "nonce2", l_meta);
                    break;
                case DAP_CHAIN_BLOCK_META_EVM_DATA:
                    s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "EVM_DATA" : "evm_data", l_meta);
                    break;
                case DAP_CHAIN_BLOCK_META_BLOCKGEN:
                    json_object_object_add(json_obj_meta, "blockgen", json_object_new_string(""));
                    break;
                default: {
                    snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%0X", i);
                    json_object_object_add(json_obj_meta, a_version == 1 ? "# -" : "num", json_object_new_string(l_hexbuf));
                    int l_len = l_meta->hdr.data_size * 2 + 5;
                    char *l_data_hex = DAP_NEW_STACK_SIZE(char, l_len);
                    strcpy(l_data_hex, "0x");
                    dap_bin2hex(l_data_hex + 2, l_meta->data, l_meta->hdr.data_size);
                    json_object_object_add(json_obj_meta, a_version == 1 ? "Data hex - " : "data_hex", json_object_new_string(l_data_hex)); }
                }
                json_object_array_add(json_arr_meta_out, json_obj_meta);
                l_offset += sizeof(l_meta->hdr) + l_meta->hdr.data_size;
            }
            if (a_version == 1)
                dap_cli_cmd_reply_add(a_json_arr_reply, json_arr_meta_out); 
            else
                json_object_object_add(json_obj_inf, "metadata", json_arr_meta_out);
            
            if (a_version == 1) {
                json_object* json_obj_datum = json_object_new_object();
                dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_datum);
                json_object_object_add(json_obj_datum, "Datums: count", json_object_new_uint64(l_block_cache->datum_count));
            } else {
                json_object_object_add(json_obj_inf, "datums_count", json_object_new_uint64(l_block_cache->datum_count));
            }

            json_object* json_arr_datum_out = json_object_new_array();
            for (uint32_t i=0; i < l_block_cache->datum_count ; i++){
                json_object* json_obj_tx = json_object_new_object();
                dap_chain_datum_t * l_datum = l_block_cache->datum[i];
                size_t l_datum_size =  dap_chain_datum_size(l_datum);
                if (l_brief){
                    json_object_object_add(json_obj_tx, "num",json_object_new_uint64(i));
                    json_object_object_add(json_obj_tx, a_version == 1 ? "hash" : "datum_hash",json_object_new_string(dap_strcmp(l_hash_out_type, "hex")
                        ? dap_enc_base58_encode_hash_to_str_static(&l_block_cache->datum_hash[i])
                        : dap_chain_hash_fast_to_str_static(&l_block_cache->datum_hash[i])));
                } else {
                    json_object_object_add(json_obj_tx, a_version == 1 ? "datum size " : "datum_size",json_object_new_uint64(l_datum_size));
                    if (l_datum_size < sizeof (l_datum->header) ){
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_DATUM_SIZE_ERR, "ERROR: datum size %zu is smaller than header size %zu \n",l_datum_size,
                                                sizeof (l_datum->header));
                        break;
                    }
                    // Nested datums
                    snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%02X",l_datum->header.version_id);
                    json_object_object_add(json_obj_tx, "version",json_object_new_string(l_hexbuf));
                    const char * l_datum_type_str = "UNKNOWN";
                    DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_datum_type_str);
                    json_object_object_add(json_obj_tx, "type_id",json_object_new_string(l_datum_type_str));
                    dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_datum->header.ts_create);
                    json_object_object_add(json_obj_tx, "ts_create",json_object_new_string(l_time_buf));
                    json_object_object_add(json_obj_tx, "data_size",json_object_new_int(l_datum->header.data_size));
                    dap_chain_datum_dump_json(*a_json_arr_reply, json_obj_tx,l_datum,l_hash_out_type,l_net->pub.id, true, a_version);
                }            
                json_object_array_add(json_arr_datum_out, json_obj_tx);
            }
            // Datums
            if (a_version == 1)
                dap_cli_cmd_reply_add(a_json_arr_reply, json_arr_datum_out);
            else
                json_object_object_add(json_obj_inf, "datums", json_arr_datum_out);
            // Signatures
            if (a_version == 1) {
                json_object* json_obj_sig = json_object_new_object();
                json_object_object_add(json_obj_sig, "signatures count", json_object_new_uint64(l_block_cache->sign_count));
                dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_sig);
            } else {
                json_object_object_add(json_obj_inf, "sig_count", json_object_new_uint64(l_block_cache->sign_count));
            }
            json_object* json_arr_sign_out = json_object_new_array();
            for (uint32_t i=0; i < l_block_cache->sign_count ; i++) {
                json_object* json_obj_sign = json_object_new_object();
                dap_sign_t * l_sign = dap_chain_block_sign_get(l_block_cache->block, l_block_cache->block_size, i);
                size_t l_sign_size = dap_sign_get_size(l_sign);
                dap_chain_hash_fast_t l_pkey_hash;
                dap_sign_get_pkey_hash(l_sign, &l_pkey_hash);
                json_object_object_add(json_obj_sign, a_version == 1 ? "type" : "sig_type", json_object_new_string(dap_sign_type_to_str( l_sign->header.type )));
                json_object_object_add(json_obj_sign, a_version == 1 ? "size" : "sig_size",json_object_new_uint64(l_sign_size));
                json_object_object_add(json_obj_sign, a_version == 1 ? "pkey_hash" : "sig_pkey_hash",json_object_new_string(!dap_strcmp(l_hash_out_type, "base58")
                    ? dap_enc_base58_encode_hash_to_str_static(&l_pkey_hash)
                    : dap_chain_hash_fast_to_str_static(&l_pkey_hash)));
                dap_pkey_t *l_pkey = dap_pkey_get_from_sign(l_sign);
                uint256_t l_reward = uint256_0;
                bool l_reward_ok = l_chain->callback_calc_reward(l_chain, &l_block_cache->block_hash,
                                                                l_pkey, &l_reward);
                if (!l_reward_ok) {
                    DAP_DELETE(l_pkey);
                    continue;   // value unavailable locally: do not print a guessed amount
                }
                DAP_DELETE(l_pkey);
                const char *l_reward_coins_str = NULL;
                const char *l_reward_value_str = dap_uint256_to_char(l_reward, &l_reward_coins_str);
                json_object* json_obj_reward = json_object_new_object();
                json_object_object_add(json_obj_reward, "coins", json_object_new_string(l_reward_coins_str));
                json_object_object_add(json_obj_reward, "value", json_object_new_string(l_reward_value_str));
                json_object_object_add(json_obj_sign, "reward", json_obj_reward);
                json_object_array_add(json_arr_sign_out, json_obj_sign);
            }
            if (a_version == 1)
                dap_cli_cmd_reply_add(a_json_arr_reply, json_arr_sign_out);
            else
                json_object_object_add(json_obj_inf, "signs", json_arr_sign_out);
            {
                const char *l_serialized = json_object_to_json_string(*a_json_arr_reply);
                if (l_serialized)
                    s_block_dump_cache_put(l_dump_ckey, l_serialized);
            }
        } break;

        case SUBCMD_LIST:{
            const char *l_cert_name = NULL, *l_from_hash_str = NULL, *l_to_hash_str = NULL, *l_head_str = NULL,
                        *l_from_date_str = NULL, *l_to_date_str = NULL, *l_pkey_hash_str = NULL, *l_limit_str = NULL, *l_offset_str = NULL,
                        *l_after_hash_str = NULL;
            bool l_unspent_flag = false, l_first_signed_flag = false, l_signed_flag = false, l_hash_flag = false;
            dap_pkey_t * l_pub_key = NULL;
            dap_hash_fast_t l_from_hash = {}, l_to_hash = {}, l_pkey_hash = {}, l_after_hash = {};
            dap_time_t l_from_time = 0, l_to_time = 0;
            l_signed_flag = dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "signed") > 0;
            l_first_signed_flag = dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "first_signed") > 0;
            l_unspent_flag = dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "-unspent") > 0;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_name);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-pkey_hash", &l_pkey_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-from_hash", &l_from_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-to_hash", &l_to_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-after_hash", &l_after_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-from_date", &l_from_date_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-to_date", &l_to_date_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
            bool l_head = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-head", &l_head_str) ? true : false;
            size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;
            size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;

            bool l_has_dates = (l_from_date_str != NULL) || (l_to_date_str != NULL);
            bool l_has_hashes = (l_from_hash_str != NULL) || (l_to_hash_str != NULL) || (l_after_hash_str != NULL);
            if (l_after_hash_str && (l_from_hash_str || l_has_dates)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                    "Invalid flags combination: -after_hash cannot be mixed with -from_hash/-to_hash/-from_date/-to_date");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            if (l_has_dates && l_has_hashes) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                    "Invalid flags combination: cannot mix {-from_date/-to_date} with {-from_hash/-to_hash}");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }

            if (l_signed_flag && l_first_signed_flag) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Choose only one option from 'singed' and 'first_signed'");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            if ((l_signed_flag || l_first_signed_flag) && !l_cert_name && !l_pkey_hash_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Option from '%s' requires parameter '-cert' or 'pkey_hash'",
                                                                l_first_signed_flag ? "first_signed" : "signed");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            // Serialized-reply cache. Listings without hash/date bounds are anchored to
            // the chain tip ('tip|' - invalidated on every accepted block); bounded
            // pages are immutable history ('hist|' - kept until TTL/purge).
            char l_bl_cache_key[768] = {0};
            {
                bool l_tip = !l_has_hashes && !l_has_dates;
                snprintf(l_bl_cache_key, sizeof(l_bl_cache_key),
                         "%s|%s|%s|%s|%s|%s|%s|%s|%d|%zu|%zu|%d|%d|%d|%s|%s|%d",
                         l_tip ? "tip" : "hist", l_net->pub.name, l_chain->name,
                         l_from_hash_str ? l_from_hash_str : "-", l_to_hash_str ? l_to_hash_str : "-",
                         l_after_hash_str ? l_after_hash_str : "-",
                         l_from_date_str ? l_from_date_str : "-", l_to_date_str ? l_to_date_str : "-",
                         l_head ? 1 : 0, l_limit, l_offset,
                         l_unspent_flag ? 1 : 0, l_first_signed_flag ? 1 : 0, l_signed_flag ? 1 : 0,
                         l_cert_name ? l_cert_name : "-", l_pkey_hash_str ? l_pkey_hash_str : "-",
                         a_version);
            }
            {
                char *l_bl_hit = dap_rpc_cache_get(dap_rpc_cache_class_get("block_list"), l_bl_cache_key, NULL);
                if (l_bl_hit) {
                    dap_cli_cmd_reply_set_raw_json(l_bl_hit);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_OK;
                }
            }
            if (l_cert_name) {
                dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_name);
                if (!l_cert) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR, "Can't find \"%s\" certificate", l_cert_name);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR;
                }
                l_pub_key = dap_pkey_from_enc_key(l_cert->enc_key);
                if (!l_pub_key) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PUB_KEY_ERR, "Corrupted certificate \"%s\" have no public key data", l_cert_name);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PUB_KEY_ERR;
                }
            } else if (l_pkey_hash_str) {
                if (dap_chain_hash_fast_from_str(l_pkey_hash_str, &l_pkey_hash)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to hash", l_pkey_hash_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
            }
            if (l_unspent_flag && l_signed_flag && !l_pkey_hash_str)
                dap_hash_fast(l_pub_key->pkey, l_pub_key->header.size, &l_pkey_hash);
            if ((l_cert_name || l_pkey_hash_str) && !l_signed_flag && !l_first_signed_flag)
                l_first_signed_flag = true;

            if (l_from_hash_str) {
                if (dap_chain_hash_fast_from_str(l_from_hash_str, &l_from_hash)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to hash", l_from_hash_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
            }
            if (l_after_hash_str) {
                if (dap_chain_hash_fast_from_str(l_after_hash_str, &l_after_hash)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to hash", l_after_hash_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
            }
            if (l_to_hash_str) {
                if (dap_chain_hash_fast_from_str(l_to_hash_str, &l_to_hash)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to hash", l_to_hash_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
            }

            if (l_from_date_str) {
                l_from_time = dap_time_from_str_simplified(l_from_date_str);
                if (!l_from_time) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to date", l_from_date_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
            }
            if (l_to_date_str) {
                l_to_time = dap_time_from_str_simplified(l_to_date_str);
                if (!l_to_time) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR, "Can't convert \"%s\" to date", l_to_date_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CONVERT_ERR;
                }
                // Align behavior with DAG: if only to_date is set, make it inclusive by adding one day.
                // If both dates are set and from_date > to_date, make from_date inclusive (+1 day) and set head traversal.
                if (!l_from_date_str) {
                    struct tm *l_localtime = localtime((time_t *)&l_to_time);
                    l_localtime->tm_mday += 1; // inclusive end
                    l_to_time = mktime(l_localtime);
                } else {
                    if (l_from_time > l_to_time) {
                        struct tm *l_localtime = localtime((time_t *)&l_from_time);
                        l_localtime->tm_mday += 1; // inclusive start when dates swapped
                        l_from_time = mktime(l_localtime);
                        l_head = true; // traverse from head (oldest first)
                    } else {
                        struct tm *l_localtime = localtime((time_t *)&l_to_time);
                        l_localtime->tm_mday += 1; // inclusive end
                        l_to_time = mktime(l_localtime);
                    }
                }
            }

            // If both hashes provided, align traversal direction with chronological order as in DAG
            if (l_from_hash_str && l_to_hash_str) {
                dap_chain_block_cache_t *l_from_cache = dap_chain_block_cache_get_by_hash(l_blocks, &l_from_hash);
                dap_chain_block_cache_t *l_to_cache = dap_chain_block_cache_get_by_hash(l_blocks, &l_to_hash);
                if (l_from_cache && l_to_cache) {
                    if (l_from_cache->block->hdr.ts_created < l_to_cache->block->hdr.ts_created)
                        l_head = true; // oldest -> newest to span [to_hash..from_hash]
                }
            }

            // Row by row serialization from here on (see dap_cli_cmd_reply_add):
            // the listing is one element of the reply array, so the rows go into
            // a nested array that keeps the reply shape [ [rows...], <count> ].
            // Cursor seek: a hash-bounded listing starts at the boundary block itself (an O(1)
            // hash lookup) instead of walking the chain past every entry before the window -
            // deep -offset pages and cursor pagination become O(limit). -after_hash starts one
            // entry beyond the boundary (strictly-after cursor). Not combinable with date
            // filters, whose early-break semantics depend on scanning from an end.
            dap_chain_block_cache_t *l_seek_cache = NULL;
            bool l_seek_after = false;
            if (l_after_hash_str) {
                l_seek_after = true;
                l_seek_cache = dap_chain_block_cache_get_by_hash(l_blocks, &l_after_hash);
            } else if (l_from_hash_str) {
                l_seek_cache = dap_chain_block_cache_get_by_hash(l_blocks, &l_from_hash);
            }

            dap_cli_cmd_reply_stream_begin_nested();
            s_blocks_rdlock(PVT(l_blocks));
            json_object* json_arr_bl_cache_out = json_object_new_array();
            size_t l_start_arr = 0;
            size_t l_arr_end = 0;
            dap_chain_set_offset_limit_json(json_arr_bl_cache_out, &l_start_arr, &l_arr_end, l_limit, l_offset, PVT(l_blocks)->blocks_count, false);
            // The {limit/offset} descriptor is a regular entry of the listing
            // (first for an ascending traversal, last for a descending one).
            // Keep a reference of its own so the temporary array can be freed.
            json_object *l_lim_obj = json_object_get(json_object_array_get_idx(json_arr_bl_cache_out, 0));
            json_object_put(json_arr_bl_cache_out);
            json_arr_bl_cache_out = NULL;
            size_t l_row_count = 0;
            size_t l_row_cap = (l_arr_end > l_start_arr ? l_arr_end - l_start_arr : 0);
            if (l_row_cap > 4096)
                l_row_cap = 4096;
            s_block_list_row_t *l_rows = l_row_cap ? DAP_NEW_Z_COUNT(s_block_list_row_t, l_row_cap) : NULL;
            size_t l_row_max = (l_arr_end > l_start_arr ? l_arr_end - l_start_arr : 0);
            bool l_oom = false;
            if (l_row_max && !l_rows) {
                s_blocks_unlock(PVT(l_blocks));
                json_object_put(l_lim_obj);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR, "%s", c_error_memory_alloc);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR;
            }

            size_t i_tmp = 0;
            dap_chain_block_cache_t *l_block_cache = PVT(l_blocks)->blocks;
            if (!l_head)
                l_block_cache = HASH_LAST(l_block_cache);
            if (l_seek_cache) {
                // Start at the boundary; the from_hash filter below matches it immediately.
                l_hash_flag = true;
                l_block_cache = l_seek_after ? (l_head ? l_seek_cache->hh.next : l_seek_cache->hh.prev)
                                             : l_seek_cache;
            } else if (!l_signed_flag && !l_first_signed_flag && !l_has_dates && !l_has_hashes) {
                // Plain offset/limit listing (the common crawler case): block numbers are
                // contiguous along the accepted chain (each block is prev+1, forks replace the
                // whole range), so the window start is a direct O(1) number lookup instead of
                // walking -offset entries. A number without a block (fork gap) yields an empty
                // listing, same as an offset beyond the chain end.
                dap_chain_block_cache_t *l_first = PVT(l_blocks)->blocks, *l_last = NULL;
                if (l_first)
                    l_last = HASH_LAST(l_first);
                if (l_first && l_last) {
                    uint64_t l_min_num = l_first->block_number, l_max_num = l_last->block_number;
                    // The blocks hash is insertion-ordered, and a fork re-inserts its whole
                    // range (HASH_DEL + HASH_ADD at the tail): normally insertion order equals
                    // number order. If it ever does not (defensive: exotic fork shapes), the
                    // min/max math below would be wrong - fall back to the plain walk then.
                    if (l_min_num > l_max_num)
                        l_min_num = l_max_num = 0;   /* disables the seek: l_span stays 0 */
                    uint64_t l_span = l_max_num - l_min_num + 1;
                    uint64_t l_seek_num = 0;
                    if (!l_head && l_offset < l_span)
                        l_seek_num = l_max_num - l_offset;
                    else if (l_head && l_offset < l_span)
                        l_seek_num = l_min_num + l_offset;
                    else
                        l_block_cache = NULL;   // offset beyond the chain: empty page
                    if (l_seek_num || (!l_seek_num && !l_offset)) {
                        dap_chain_block_cache_t *l_sc = NULL;
                        HASH_FIND_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, &l_seek_num,
                                              sizeof(l_seek_num), l_seek_num, l_sc);
                        if (l_sc)
                            l_block_cache = l_sc;
                        else if (l_seek_num >= l_min_num && l_seek_num <= l_max_num) {
                            // A gap inside the range (should not happen with contiguous
                            // numbering): fall back to the plain walk.
                            l_block_cache = l_head ? PVT(l_blocks)->blocks : HASH_LAST(PVT(l_blocks)->blocks);
                        } else
                            l_block_cache = NULL;
                    }
                    if (l_block_cache)
                        i_tmp = l_offset;
                }
            }
            for ( uint64_t l_scan_idx = 0; l_block_cache; l_block_cache = l_head ? l_block_cache->hh.next : l_block_cache->hh.prev) {
                // Cooperative cancellation: "block list" without -limit walks
                // the whole chain under PVT(l_blocks)->rwlock. A disconnected
                // crawler shouldn't keep this thread (and the lock) busy for
                // the full traversal — checked every 4096 blocks, not every
                // one, to keep the liveness-check mutex off the hot path.
                if (!(++l_scan_idx & 0xFFF) && !dap_cli_server_client_is_alive())
                    break;
                // Index-restored entries are thin: read and parse the body before
                // touching the header, signatures or datums below.
                if (!l_block_cache->parsed && dap_chain_block_cache_ensure(l_block_cache))
                    continue;
                dap_time_t l_ts = l_block_cache->block->hdr.ts_created;
                if (l_head) {
                    if (l_to_time && l_ts < l_to_time)
                        continue;
                    if (l_from_time && l_ts > l_from_time)
                        break;
                } else {
                    if (l_to_time && l_ts > l_to_time)
                        continue;
                    if (l_from_time && l_ts < l_from_time)
                        break;
                }
                // Hash range start boundary depends on traversal direction (align with DAG)
                if (!l_hash_flag) {                    
                    if (l_from_hash_str) {
                        if (!dap_hash_fast_compare(&l_from_hash, &l_block_cache->block_hash))
                            continue;
                        l_hash_flag = true;
                    }                    
                }
                if (l_first_signed_flag) {
                    dap_sign_t *l_sign = dap_chain_block_sign_get(l_block_cache->block, l_block_cache->block_size, 0);
                    if (!l_pub_key) {
                        dap_hash_fast_t l_sign_pkey_hash;
                        if (!l_sign || !dap_sign_get_pkey_hash(l_sign, &l_sign_pkey_hash) ||
                                !dap_hash_fast_compare(&l_pkey_hash, &l_sign_pkey_hash))
                            continue;
                    } else if (!dap_pkey_compare_with_sign(l_pub_key, l_sign))
                        continue;
                    if (l_unspent_flag) {
                        bool l_found = false;
                        for (size_t i = 0; i < l_block_cache->datum_count; i++) {
                            if (l_block_cache->datum[i]->header.type_id != DAP_CHAIN_DATUM_TX)
                                continue;
                            dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *)l_block_cache->datum[i]->data;
                            int l_out_idx_tmp = 0;
                            if (NULL == dap_chain_datum_tx_out_cond_get(l_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_FEE, &l_out_idx_tmp))
                                continue;
                            if (!dap_ledger_tx_hash_is_used_out_item(l_net->pub.ledger, l_block_cache->datum_hash + i, l_out_idx_tmp, NULL)) {
                                l_found = true;
                                break;
                            }
                        }
                        if(!l_found)
                            continue;
                    }
                } else if (l_signed_flag) {
                    if (l_unspent_flag && l_ts < DAP_REWARD_INIT_TIMESTAMP)
                        continue;
                    if (!l_pub_key) {
                        bool l_found = false;
                        // Signers' pkey hashes are computed once per block and
                        // cached (was: a fresh keccak per signature per block
                        // per request, under the blocks rwlock). If the cache
                        // can't be built (OOM) or a signature is unreadable,
                        // fall back to the direct comparison so a listing is
                        // never silently missing blocks.
                        dap_hash_fast_t *l_sign_hashes = dap_chain_block_cache_sign_pkey_hashes(l_block_cache);
                        if (l_sign_hashes) {
                            for (size_t i = 0; i < l_block_cache->sign_count; i++) {
                                if (dap_hash_fast_compare(&l_pkey_hash, l_sign_hashes + i)) {
                                    l_found = true;
                                    break;
                                }
                            }
                        } else {
                            for (size_t i = 0; i < l_block_cache->sign_count; i++) {
                                dap_sign_t *l_sign = dap_chain_block_sign_get(l_block_cache->block, l_block_cache->block_size, i);
                                dap_hash_fast_t l_sign_pkey_hash;
                                if (l_sign && dap_sign_get_pkey_hash(l_sign, &l_sign_pkey_hash) &&
                                    dap_hash_fast_compare(&l_pkey_hash, &l_sign_pkey_hash)) {
                                    l_found = true;
                                    break;
                                }
                            }
                        }
                        if (!l_found)
                            continue;
                    } else if (!dap_chain_block_sign_match_pkey(l_block_cache->block, l_block_cache->block_size, l_pub_key))
                        continue;
                    if (l_unspent_flag) {
                        if (dap_ledger_is_used_reward(l_net->pub.ledger, &l_block_cache->block_hash, &l_pkey_hash))
                            continue;
                    }
                }
                if (i_tmp >= l_arr_end)
                    break;
                if (i_tmp < l_start_arr) {
                    i_tmp++;
                    continue;
                }
                i_tmp++;
                if (l_row_count == l_row_cap) {
                    size_t l_new_cap = l_row_cap ? l_row_cap * 2 : 1024;
                    if (l_new_cap > l_row_max)
                        l_new_cap = l_row_max;
                    s_block_list_row_t *l_new_rows = l_new_cap > l_row_cap
                            ? DAP_REALLOC_COUNT(l_rows, l_new_cap) : NULL;
                    if (!l_new_rows) {
                        l_oom = true;
                        break;
                    }
                    l_rows = l_new_rows;
                    l_row_cap = l_new_cap;
                }
                s_block_list_row_t *l_row = &l_rows[l_row_count++];
                l_row->ts = l_ts;
                l_row->block_number = l_block_cache->block_number;
                dap_strncpy(l_row->block_hash, l_block_cache->block_hash_str, sizeof(l_row->block_hash));
                // Hash range end boundary depends on traversal direction                
                if (l_to_hash_str && dap_hash_fast_compare(&l_to_hash, &l_block_cache->block_hash))
                    break;
            }
            s_blocks_unlock(PVT(l_blocks));
            if (l_oom) {
                DAP_DELETE(l_rows);
                json_object_put(l_lim_obj);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR, "%s", c_error_memory_alloc);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR;
            }
            //sort by time
            if (l_row_count > 1)
                qsort(l_rows, l_row_count, sizeof(*l_rows), l_head ? s_block_list_row_cmp_asc : s_block_list_row_cmp_desc);
            // Build the reply as a tree first so the exact bytes can be cached; the
            // streaming channel then receives the same elements one by one.
            json_object *l_out_arr = json_object_new_array();
            if (!l_out_arr) {
                DAP_DELETE(l_rows);
                json_object_put(l_lim_obj);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR, "%s", c_error_memory_alloc);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR;
            }
            if (l_head)
                json_object_array_add(l_out_arr, json_object_get(l_lim_obj));
            for (size_t i = 0; i < l_row_count; i++) {
                char l_buf[DAP_TIME_STR_SIZE];
                json_object* json_obj_bl_cache = json_object_new_object();
                if (!json_obj_bl_cache)
                    break;
                dap_time_to_str_rfc822(l_buf, DAP_TIME_STR_SIZE, l_rows[i].ts);
                json_object_object_add(json_obj_bl_cache, a_version == 1 ? "block number" : "block_num", json_object_new_uint64(l_rows[i].block_number));
                json_object_object_add(json_obj_bl_cache, a_version == 1 ? "hash" : "block_hash", json_object_new_string(l_rows[i].block_hash));
                json_object_object_add(json_obj_bl_cache, "ts_create", json_object_new_string(l_buf));
                json_object_array_add(l_out_arr, json_obj_bl_cache);
            }
            if (!l_head)
                json_object_array_add(l_out_arr, json_object_get(l_lim_obj));
            json_object_put(l_lim_obj);
            DAP_DELETE(l_rows);

            char *l_filtered_criteria = "none";
            json_object* json_obj_out = json_object_new_object();
            if (l_cert_name || l_pkey_hash_str || l_from_hash_str || l_to_hash_str || l_from_date_str || l_to_date_str)
                l_filtered_criteria = " filtered according to the specified criteria";
            char *l_key = dap_strdup_printf("%s.%s with filter - %s, have blocks",l_net->pub.name,l_chain->name,l_filtered_criteria);
            json_object_object_add(json_obj_out, l_key, json_object_new_uint64(i_tmp));
            DAP_DELETE(l_key);

            // Full reply shape: [ [rows...], count ] - serialized once for the cache.
            json_object *l_full_arr = json_object_new_array();
            if (l_full_arr) {
                json_object_array_add(l_full_arr, l_out_arr);      // takes the listing array
                json_object_array_add(l_full_arr, json_obj_out);   // takes the count object
                if (l_bl_cache_key[0] && dap_rpc_cache_is_enabled()) {
                    const char *l_bl_ser = json_object_to_json_string_ext(l_full_arr, JSON_C_TO_STRING_PLAIN);
                    if (l_bl_ser)
                        dap_rpc_cache_put(dap_rpc_cache_class_get("block_list"), l_bl_cache_key, l_bl_ser, 0);
                }
                // Stream: the same rows into the nested element, then the count.
                json_object *l_rows_arr = json_object_array_get_idx(l_full_arr, 0);
                size_t l_out_count = json_object_array_length(l_rows_arr);
                for (size_t k = 0; k < l_out_count; k++)
                    dap_cli_cmd_reply_add(a_json_arr_reply,
                            json_object_get(json_object_array_get_idx(l_rows_arr, k)));
                dap_cli_cmd_reply_stream_nested_end();
                dap_cli_cmd_reply_add(a_json_arr_reply, json_object_get(json_obj_out));
                json_object_put(l_full_arr);
            } else {
                json_object_put(l_out_arr);
                json_object_put(json_obj_out);
            }
        } break;
        case SUBCMD_LAST: {
            json_object* json_obj_out = json_object_new_object();
            dap_chain_block_cache_t *l_last_block = HASH_LAST(PVT(l_blocks)->blocks);
            char l_buf[DAP_TIME_STR_SIZE];
            if (l_last_block)
                dap_time_to_str_rfc822(l_buf, DAP_TIME_STR_SIZE, l_last_block->ts_created);
            json_object_object_add(json_obj_out, a_version == 1 ? "Last block num" : "last_block_num", json_object_new_uint64(l_last_block ? l_last_block->block_number : 0));
            json_object_object_add(json_obj_out, a_version == 1 ? "Last block hash" : "last_block_hash", json_object_new_string(l_last_block ? l_last_block->block_hash_str : "empty"));
            json_object_object_add(json_obj_out, "ts_created", json_object_new_string(l_last_block ? l_buf : "never"));

            char *l_key = dap_strdup_printf("%s.%s has blocks", l_net->pub.name, l_chain->name);
            json_object_object_add(json_obj_out, l_key, json_object_new_uint64(PVT(l_blocks)->blocks_count));
            DAP_DELETE(l_key);
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
        } break;
        case SUBCMD_FIND: {
            const char* l_datum_hash_str = NULL;
            json_object* json_obj_out = json_object_new_object();
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-datum", &l_datum_hash_str);
            if (!l_datum_hash_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'event find' requires parameter '-datum'");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            dap_hash_fast_t l_datum_hash = {};
            int ret_code = 0;
            int l_atoms_cnt = 0;
            dap_chain_hash_fast_from_str(l_datum_hash_str, &l_datum_hash);
            json_object* json_arr_bl_cache_out = json_object_new_array();
            // A datum lives in exactly one atom. Answer from the chain-state datum
            // index (the store a no-scan start restores) instead of walking every
            // block: thin index-restored entries hold no datum arrays. The walk
            // stays as a fallback for blocks the index does not cover (dropped
            // index, pre-index blocks).
            dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
            dap_chain_state_datum_t l_datum_rec = {};
            if (l_state && dap_chain_state_datum_find(l_state, &l_datum_hash, &l_datum_rec)) {
                json_object_array_add(json_arr_bl_cache_out,
                        json_object_new_string(dap_hash_fast_to_str_static(&l_datum_rec.block_hash)));
                l_atoms_cnt = 1;
            } else {
                pthread_rwlock_rdlock(&PVT(l_blocks)->datums_rwlock);
                dap_chain_block_cache_t *l_curr_block = PVT(l_blocks)->blocks;
                for (; l_curr_block; l_curr_block = l_curr_block->hh.next) {
                    // Thin index-restored entries carry no datum arrays: profile the
                    // block first, or the walk dereferences a NULL datum_hash.
                    if (!l_curr_block->parsed && dap_chain_block_cache_ensure(l_curr_block))
                        continue;
                    for (size_t i = 0; i < l_curr_block->datum_count; i++) {
                        if (dap_hash_fast_compare(&l_datum_hash, &l_curr_block->datum_hash[i])) {
                            json_object_array_add(json_arr_bl_cache_out, json_object_new_string(dap_hash_fast_to_str_static(&l_curr_block->block_hash)));
                            l_atoms_cnt++;
                            continue;
                        }
                    }
                }
                pthread_rwlock_unlock(&PVT(l_blocks)->datums_rwlock);
            }
            json_object_object_add(json_obj_out, a_version == 1 ? "Blocks" : "blocks", json_arr_bl_cache_out);
            json_object_object_add(json_obj_out, a_version == 1 ? "Total" : "total",json_object_new_int(l_atoms_cnt));
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
        } break;
        case SUBCMD_COUNT: {
            json_object* json_obj_out = json_object_new_object();
            char *l_key = dap_strdup_printf("%s.%s has blocks - ", l_net->pub.name,l_chain->name);
            json_object_object_add(json_obj_out, l_key, json_object_new_uint64(PVT(l_blocks)->blocks_count));
            DAP_DELETE(l_key);
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);

        } break;

        case SUBCMD_FEE:
        case SUBCMD_REWARD: {
            const char * l_fee_value_str = NULL;
            const char * l_cert_name = NULL;
            const char * l_addr_str = NULL;
            const char * l_hash_out_type = NULL;
            const char * l_hash_str = NULL;

            uint256_t               l_fee_value = {};
            size_t                  l_hashes_count = 0;
            dap_list_t              *l_block_list = NULL;
            dap_chain_addr_t        *l_addr = NULL;

            if (l_subcmd == SUBCMD_FEE) {
                if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "collect") == -1) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block fee' requires subcommand 'collect'");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                }
            } else { // l_sumcmd == SUBCMD_REWARD
                if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "set") >= 0) {
                    const char *l_value_str = NULL;
                    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-poa_cert", &l_cert_name);
                    if(!l_cert_name) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block reward set' requires parameter '-poa_cert'");
                        return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                    }
                    dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_name);
                    if (!l_cert) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR, "Can't find \"%s\" certificate", l_cert_name);
                        return DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR;
                    }
                    if (!l_cert->enc_key || !l_cert->enc_key->priv_key_data || !l_cert->enc_key->priv_key_data_size) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PVT_KEY_ERR, "Certificate \"%s\" doesn't contains private key", l_cert_name);
                        return DAP_CHAIN_NODE_CLI_COM_BLOCK_PVT_KEY_ERR;
                    }

                    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_str);
                    uint256_t l_value = dap_chain_balance_scan(l_value_str);
                    if (!l_value_str || IS_ZERO_256(l_value)) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block reward set' requires parameter '-value' to be valid 256-bit unsigned integer");
                        return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                    }
                    char *l_decree_hash_str = s_blocks_decree_set_reward(l_net, l_chain, l_value, l_cert);
                    if (l_decree_hash_str) {
                        //dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_OK, "Decree with hash %s created to set basic block sign reward", l_decree_hash_str);
                        json_object* json_obj_out = json_object_new_object();
                        char *l_val = dap_strdup_printf("Decree with hash %s created to set basic block sign reward", l_decree_hash_str);
                        DAP_DELETE(l_decree_hash_str);
                        json_object_object_add(json_obj_out, "status", json_object_new_string(l_val));
                        DAP_DELETE(l_val);
                        dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
                    } else {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_SIGN_ERR, "Basic block sign reward setting failed. Examine log file for details");
                        return DAP_CHAIN_NODE_CLI_COM_BLOCK_SIGN_ERR;
                    }
                    break;
                } else if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "show") >= 0) {
                    uint256_t l_cur_reward = dap_chain_net_get_reward(l_net, UINT64_MAX);
                    const char *l_reward_str; dap_uint256_to_char(l_cur_reward, &l_reward_str);
                    json_object* json_obj_out = json_object_new_object();
                    char *l_val = dap_strdup_printf("Current base block reward is %s\n", l_reward_str);
                    json_object_object_add(json_obj_out, "status", json_object_new_string(l_val));
                    DAP_DELETE(l_val);
                    dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
                    break;
                } else if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "collect") == -1) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block reward' requires subcommands 'set' or 'show' or 'collect'");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                }
            }

            // Fee or reward collect handler
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
            if(!l_hash_out_type)
                l_hash_out_type = "hex";
            if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "invalid parameter -H, valid values: -H <hex | base58>");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }

            // Private certificate
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_name);
            // The address of the wallet to which the commission is received
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hashes", &l_hash_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_fee_value_str);

            if (!l_addr_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block %s collect' requires parameter '-addr'", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            if(!l_cert_name) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block %s collect' requires parameter '-cert'", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_name);
            if (!l_cert) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR, "Can't find \"%s\" certificate", l_cert_name);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR;
            }
            if (!l_cert->enc_key || !l_cert->enc_key->priv_key_data || !l_cert->enc_key->priv_key_data_size) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR,
                                        "Certificate \"%s\" doesn't contains private key", l_cert_name);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR;
            }
            if (!l_fee_value_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block %s collect' requires parameter '-fee'", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            l_fee_value = dap_chain_balance_scan(l_fee_value_str);
            if (!l_fee_value_str || IS_ZERO_256(l_fee_value)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR, "Command 'block %s collect' requires parameter '-fee' to be valid uint256", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }

            if (!l_hash_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                       "Command 'block %s collect' requires parameter '-hashes'", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            l_addr = dap_chain_addr_from_str(l_addr_str);
            if (!l_addr || dap_chain_addr_is_blank(l_addr) || l_addr->net_id.uint64 != l_net->pub.id.uint64) {
                DAP_DELETE(l_addr);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                       "Collection requires a valid payout address on the selected network");
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
            }
            char *l_hashes = dap_strdup(l_hash_str);
            if (l_hashes)
                l_block_list = s_block_parse_str_list(l_hashes, &l_hashes_count, l_chain);
            DAP_DELETE(l_hashes);
            if (!l_block_list || !l_hashes_count) {
                DAP_DELETE(l_addr);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR,
                                       "Block %s collection requires at least one valid block hash", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR;
            }

            char *l_hash_tx = l_subcmd == SUBCMD_FEE
                ? dap_chain_mempool_tx_coll_fee_create(l_blocks, l_cert->enc_key, l_addr, l_block_list, l_fee_value, l_hash_out_type)
                : dap_chain_mempool_tx_reward_create(l_blocks, l_cert->enc_key, l_addr, l_block_list, l_fee_value, l_hash_out_type);
            dap_list_free_full(l_block_list, NULL);
            DAP_DELETE(l_addr);
            if (l_hash_tx) {
                json_object* json_obj_out = json_object_new_object();
                char *l_val = dap_strdup_printf("TX for %s collection created successfully, hash = %s\n", l_subcmd_str, l_hash_tx);
                DAP_DELETE(l_hash_tx);
                json_object_object_add(json_obj_out, "status", json_object_new_string(l_val ? l_val : "(null)"));
                DAP_DELETE(l_val);
                dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
            } else {
                const char *l_reason = dap_chain_mempool_collect_last_error();
                if (l_reason && *l_reason)
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR,
                                           "Can't create %s collect TX: %s", l_subcmd_str, l_reason);
                else
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR,
                                           "Can't create %s collect TX\n", l_subcmd_str);
                return DAP_CHAIN_NODE_CLI_COM_BLOCK_HASH_ERR;
            }
        }break;

        case SUBCMD_AUTOCOLLECT: {
            const char *l_cert_name = NULL, *l_addr_str = NULL;
            if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "renew") >= 0) {
                if (dap_strcmp(dap_chain_get_cs_type(l_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CHAIN_TYPE_ERR,
                                           "Autocollect renew requires an ESBOCS chain");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CHAIN_TYPE_ERR;
                }
                dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_name);
                if(!l_cert_name) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                            "Command 'block autocollect renew' requires parameter '-cert'", l_subcmd_str);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                }
                dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_name);
                if (!l_cert) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR,
                                            "Can't find \"%s\" certificate", l_cert_name);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_CERT_ERR;
                }
                if (!l_cert->enc_key || !l_cert->enc_key->priv_key_data || !l_cert->enc_key->priv_key_data_size) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PVT_KEY_ERR,
                                           "Certificate \"%s\" does not contain a private key", l_cert_name);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PVT_KEY_ERR;
                }
                dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_str);
                if (!l_addr_str) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                           "Command 'block autocollect renew' requires parameter '-addr'");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                }
                dap_chain_addr_t *l_addr = dap_chain_addr_from_str(l_addr_str);
                if (!l_addr || dap_chain_addr_is_blank(l_addr) || l_addr->net_id.uint64 != l_net->pub.id.uint64) {
                    DAP_DELETE(l_addr);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_NET_ERR,
                                           "Renew requires a valid payout address on the selected network");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_NET_ERR;
                }
                dap_pkey_t *l_pub_key = dap_pkey_from_enc_key(l_cert->enc_key);
                if (!l_pub_key) {
                    DAP_DELETE(l_addr);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PUB_KEY_ERR,
                                           "Certificate \"%s\" has no usable public key", l_cert_name);
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PUB_KEY_ERR;
                }
                dap_chain_esbocs_block_collect_t l_block_collect_params = (dap_chain_esbocs_block_collect_t){
                        // Explicit renew: withdraw everything that can cover the
                        // fee instead of waiting for the automatic thresholds
                        // (10 blocks / collecting_level, default 10 native).
                        .collecting_level = uint256_0,
                        .min_blocks = 1,
                        .minimum_fee = dap_chain_esbocs_get_fee(l_chain->net_id),
                        .chain = l_chain,
                        .blocks_sign_key = l_cert->enc_key,
                        .block_sign_pkey = l_pub_key,
                        .collecting_addr = l_addr
                };
                // Rebuild the candidate tables from scratch: old or corrupted
                // rows (invalid lengths, stale/fork hashes, a poisoned table)
                // would otherwise survive "renew" and keep poisoning collection.
                char *l_group_fee = dap_chain_cs_blocks_get_fee_group(l_net->pub.name);
                if (l_group_fee) {
                    dap_global_db_erase_table_sync(l_group_fee);
                    DAP_DELETE(l_group_fee);
                }
                char *l_group_reward = dap_chain_cs_blocks_get_reward_group(l_net->pub.name);
                if (l_group_reward) {
                    dap_global_db_erase_table_sync(l_group_reward);
                    DAP_DELETE(l_group_reward);
                }
                // Snapshot only the canonical hashes; don't hold the block lock across
                // ledger reads, local database writes, or transaction construction.
                s_blocks_rdlock(PVT(l_blocks));
                size_t l_count = HASH_COUNT(PVT(l_blocks)->blocks), l_pos = 0;
                dap_hash_fast_t *l_hashes = l_count ? DAP_NEW_Z_COUNT(dap_hash_fast_t, l_count) : NULL;
                if (l_hashes)
                    for (dap_chain_block_cache_t *it = PVT(l_blocks)->blocks; it; it = it->hh.next)
                        l_hashes[l_pos++] = it->block_hash;
                s_blocks_unlock(PVT(l_blocks));
                if (l_count && !l_hashes) {
                    DAP_DEL_MULTY(l_pub_key, l_addr);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR,
                                           "Can't allocate block hashes for collection renew");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_MEMORY_ERR;
                }

                json_object *l_rows = json_object_new_array();
                size_t l_stored = 0, l_failed = 0;
                for (size_t i = 0; i < l_pos; i++) {
                    dap_chain_block_cache_t *l_block = dap_chain_block_cache_get_by_hash(l_blocks, l_hashes + i);
                    int l_types = dap_chain_esbocs_add_block_collect(l_block, &l_block_collect_params, DAP_CHAIN_BLOCK_COLLECT_BOTH);
                    if (l_types < 0) {
                        l_failed++;
                        continue;
                    }
                    if (!l_types)
                        continue;
                    char l_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(l_hashes + i, l_hash_str, sizeof(l_hash_str));
                    for (int l_type = DAP_CHAIN_BLOCK_COLLECT_FEES; l_type <= DAP_CHAIN_BLOCK_COLLECT_REWARDS; l_type++) {
                        if (!(l_types & l_type))
                            continue;
                        json_object *l_row = json_object_new_object();
                        char *l_value = dap_strdup_printf("%s - \t%s", l_type == DAP_CHAIN_BLOCK_COLLECT_FEES ? "fee" : "rewards", l_hash_str);
                        json_object_object_add(l_row, "block", json_object_new_string(l_value));
                        DAP_DELETE(l_value);
                        json_object_array_add(l_rows, l_row);
                        l_stored++;
                    }
                }
                bool l_collected = dap_chain_esbocs_run_block_collect(&l_block_collect_params);
                const char *l_collect_reason = dap_chain_mempool_collect_last_error();
                DAP_DEL_MULTY(l_hashes, l_pub_key, l_addr);
                dap_cli_cmd_reply_add(a_json_arr_reply, l_rows);
                json_object *l_reply = json_object_new_object();
                char *l_status = l_collected
                    ? dap_strdup_printf("%s.%s: Stored %zu fee/reward candidates; collect transaction submitted to mempool; %zu blocks could not be fully renewed",
                                        l_net->pub.name, l_chain->name, l_stored, l_failed)
                    : dap_strdup_printf("%s.%s: Stored %zu fee/reward candidates; no collect transaction%s%s; %zu blocks could not be fully renewed",
                                        l_net->pub.name, l_chain->name, l_stored,
                                        (l_collect_reason && *l_collect_reason) ? ": " : "",
                                        (l_collect_reason && *l_collect_reason) ? l_collect_reason : " (nothing collectible)",
                                        l_failed);
                json_object_object_add(l_reply, "status", json_object_new_string(l_status));
                DAP_DELETE(l_status);
                dap_cli_cmd_reply_add(a_json_arr_reply, l_reply);
                if (l_failed)
                    ret = DAP_CHAIN_NODE_CLI_COM_BLOCK_VERIF_ERR;
            } else {
                if (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "status") == -1) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR,
                                            "Command 'block autocollect' requires subcommand 'status'");
                    return DAP_CHAIN_NODE_CLI_COM_BLOCK_PARAM_ERR;
                }
                json_object* json_obj_out = json_object_new_object();
                dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
                bool l_status = dap_chain_esbocs_get_autocollect_status(l_net->pub.id);
                char *l_val = dap_strdup_printf("for network %s is %s\n", l_net->pub.name,
                                                l_status ? "active" : "inactive cause of the network config or consensus starting problems");
                json_object_object_add(json_obj_out, a_version == 1 ? "Autocollect status" : "autocollect_status", json_object_new_string(l_val));
                DAP_DELETE(l_val);
                if (!l_status)
                    break;
                s_print_autocollect_table(l_net, json_obj_out, a_version == 1 ? "Fees" : "fees", a_version);
                s_print_autocollect_table(l_net, json_obj_out, a_version == 1 ? "Rewards" : "rewards", a_version);
            }            
        } break;

        case SUBCMD_UNDEFINED:
        default: {
            json_object* json_obj_out = json_object_new_object();
            char *l_val = dap_strdup_printf("Undefined block subcommand \"%s\" ", l_subcmd_str);
            json_object_object_add(json_obj_out, "status", json_object_new_string(l_val));
            DAP_DELETE(l_val);
            dap_cli_cmd_reply_add(a_json_arr_reply, json_obj_out);
            ret = DAP_CHAIN_NODE_CLI_COM_BLOCK_UNKNOWN;

        } break;
    }
    return ret;
}

static dap_list_t *s_block_parse_str_list(char *a_hash_str, size_t *a_hash_size, dap_chain_t *a_chain)
{
    dap_list_t *l_block_list = NULL;
    dap_chain_hash_fast_t l_hash_block;
    char *l_hashes_tmp_ptrs = NULL;
    // Accept the common list separators: comma, space, newline, semicolon.
    char *l_hashes_str = strtok_r(a_hash_str, ",; \t\r\n", &l_hashes_tmp_ptrs);
    size_t l_hashes_pos = 0;
    while (l_hashes_str) {
        l_hashes_str = dap_strstrip(l_hashes_str);
        if (!l_hashes_str || dap_chain_hash_fast_from_str(l_hashes_str, &l_hash_block)) {
            log_it(L_WARNING, "Can't convert string %s to hash - skipped", l_hashes_str ? l_hashes_str : "(null)");
            l_hashes_str = strtok_r(NULL, ",; \t\r\n", &l_hashes_tmp_ptrs);
            continue;
        }
        dap_chain_block_t *l_block = (dap_chain_block_t *)dap_chain_get_atom_by_hash(a_chain, &l_hash_block, NULL);
        if (!l_block) {
            log_it(L_WARNING, "There is no block pointed by hash %s - skipped", l_hashes_str);
            l_hashes_str = strtok_r(NULL, ",; \t\r\n", &l_hashes_tmp_ptrs);
            continue;
        }
        dap_hash_fast_t *l_block_hash_new = DAP_DUP(&l_hash_block);
        if (!l_block_hash_new) {
            log_it(L_CRITICAL, "Memory allocaton error");
            break;
        }
        l_block_list = dap_list_append(l_block_list, l_block_hash_new);
        l_hashes_str = strtok_r(NULL, ",; \t\r\n", &l_hashes_tmp_ptrs);
        l_hashes_pos++;
    }
    if (a_hash_size)
        *a_hash_size = l_hashes_pos;
    if (!l_hashes_pos && l_block_list) {
        dap_list_free_full(l_block_list, NULL);
        l_block_list = NULL;
    }
    return l_block_list;
}

/**
 * @brief s_callback_delete
 * @details Destructor for blocks consensus chain
 * @param a_chain
 */
static void s_callback_delete(dap_chain_t * a_chain)
{
    s_callback_cs_blocks_purge(a_chain);
    dap_chain_cs_blocks_t * l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    s_blocks_wrlock(PVT(l_blocks));
    if(l_blocks->callback_delete )
        l_blocks->callback_delete(l_blocks);
    s_blocks_unlock(PVT(l_blocks));
    pthread_rwlock_destroy(&PVT(l_blocks)->rwlock);
    pthread_rwlock_destroy(&PVT(l_blocks)->datums_rwlock);
    pthread_rwlock_destroy(&PVT(l_blocks)->forked_branches_rwlock);
    DAP_DEL_Z(l_blocks->_inheritor);
    DAP_DEL_Z(l_blocks->_pvt);
    log_it(L_INFO, "Block destructed");
}

static void s_callback_cs_blocks_purge(dap_chain_t *a_chain)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);

    pthread_rwlock_wrlock(&PVT(l_blocks)->forked_branches_rwlock);
    for (size_t i = 0; i < PVT(l_blocks)->forked_br_cnt; i++){
        dap_chain_block_forked_branch_atoms_table_t *l_atom_tmp, *l_atom;
        HASH_ITER(hh, PVT(l_blocks)->forked_branches[i]->forked_branch_atoms, l_atom, l_atom_tmp) {
            HASH_DEL(PVT(l_blocks)->forked_branches[i]->forked_branch_atoms, l_atom);
            if (l_atom->block_cache)
                dap_chain_block_cache_delete(l_atom->block_cache);
            DAP_DELETE(l_atom);
            l_atom = NULL;
        }
        DAP_DEL_Z(PVT(l_blocks)->forked_branches[i]);
    }
    DAP_DEL_Z(PVT(l_blocks)->forked_branches);
    pthread_rwlock_unlock(&PVT(l_blocks)->forked_branches_rwlock);

    s_blocks_wrlock(PVT(l_blocks));
    dap_chain_block_cache_t *l_block = NULL, *l_block_tmp = NULL;
    HASH_ITER(hh, PVT(l_blocks)->blocks, l_block, l_block_tmp) {
        HASH_DEL(PVT(l_blocks)->blocks, l_block);
        // Body ownership (copied or mmap-backed) is tracked per cache entry.
        dap_chain_block_cache_delete(l_block);
    }
    // Close the sidecar with the in-memory cache, preserving it for restart.
    // Explicit cell replacement/compaction uses the separate state-drop path.
    s_blocks_discard_staged(l_blocks);
    dap_chain_state_destroy(PVT(l_blocks)->state);
    PVT(l_blocks)->state = NULL;
    PVT(l_blocks)->state_loaded = false;
    PVT(l_blocks)->index_restored = false;
    PVT(l_blocks)->sidecar_scan = (dap_chain_state_scan_t){};
    // Every block-derived reply is stale now; drop the classes once instead of
    // re-clearing them per removed block.
    dap_rpc_cache_invalidate_name("block_dump");
    dap_rpc_cache_invalidate_name("block_list");
    dap_rpc_cache_invalidate_name("tx_history");
    PVT(l_blocks)->blocks_count = 0;
    HASH_CLEAR(hh2, PVT(l_blocks)->blocks_num);
    s_blocks_unlock(PVT(l_blocks));
    dap_chain_cell_delete_all(a_chain);
}

static int s_add_atom_datums(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache);

// Block-number order for batch datum application. Every replay path that walks
// a HASH table of cached blocks must sort by this before applying datums: the
// ledger is written in block order, and a spender verified before its parent's
// block accepts an output of a "future" block (see the fork-switch comment).
static int s_block_cache_num_cmp(const void *a_a, const void *a_b)
{
    const dap_chain_block_cache_t *l_a = *(dap_chain_block_cache_t * const *)a_a;
    const dap_chain_block_cache_t *l_b = *(dap_chain_block_cache_t * const *)a_b;
    return l_a->block_number < l_b->block_number ? -1
            : (l_a->block_number > l_b->block_number ? 1 : 0);
}

/* Snapshot chain-scan skip: with the feature compiled in, the load path accepts
 * blocks at or below the ledger snapshot position WITHOUT re-running their
 * verification (see s_snapshot_zone_at); their datums still flow into the
 * ledger through this entry point. Without the feature - and for every block
 * outside the zone - the full processing runs. */
#ifdef DAP_LEDGER_SNAPSHOT_SKIP_EXPERIMENTAL
/* Snapshot zone: give the restored items their datum bodies, apply nothing.
 * See the call site for why the datums of a covered block must not run their
 * checks a second time. */
static void s_attach_zone_datums(dap_chain_cs_blocks_t *a_blocks,
                                 dap_chain_block_cache_t *a_block_cache, dap_ledger_t *a_ledger)
{
    if (!a_block_cache->parsed && dap_chain_block_cache_ensure(a_block_cache))
        return;                     // no body to attach; the lazy atom link covers it
    for (size_t i = 0; i < a_block_cache->datum_count; ++i) {
        dap_chain_datum_t *l_datum = a_block_cache->datum[i];
        if (!l_datum || l_datum->header.type_id != DAP_CHAIN_DATUM_TX)
            continue;               // non-TX state lives in the snapshot's own sections
        dap_hash_fast_t *l_datum_hash = a_block_cache->datum_hash + i;
        if (dap_hash_fast_is_blank(l_datum_hash))
            continue;
        dap_ledger_tx_attach_restored(a_ledger, (dap_chain_datum_tx_t *)l_datum->data, l_datum_hash);
    }
}

static int s_add_atom_datums_maybe_skip(dap_chain_cs_blocks_t *a_blocks,
                                        dap_chain_block_cache_t *a_block_cache,
                                        const dap_chain_hash_fast_t *a_prev_hash)
{
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_blocks->chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    uint64_t l_skip_num = 0;
    dap_chain_hash_fast_t l_skip_hash = {};
    if (!l_ledger || !dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash))
        return s_add_atom_datums(a_blocks, a_block_cache);
    if (a_block_cache->block_number <= l_skip_num) {
        static _Atomic(uint64_t) s_skipped = 0;
        static _Atomic(uint64_t) s_last_log = 0;
        uint64_t l_cnt = atomic_fetch_add(&s_skipped, 1) + 1;
        uint64_t l_now = (uint64_t)time(NULL);
        uint64_t l_prev = atomic_load(&s_last_log);
        if (l_prev == 0 || l_now - l_prev >= 10) {
            uint64_t l_exp = l_prev;
            if (atomic_compare_exchange_strong(&s_last_log, &l_exp, l_now))
                log_it(L_NOTICE, "SNAPSHOT SKIP: block %"DAP_UINT64_FORMAT_U" (%"DAP_UINT64_FORMAT_U
                       " blocks in the snapshot zone so far, target %"DAP_UINT64_FORMAT_U")",
                       a_block_cache->block_number, l_cnt, l_skip_num);
        }
        // A complete snapshot restored the whole ledger state, including the
        // service registries (stake, voting, decree): every datum of the covered
        // blocks already has its verdict in the ledger, and re-applying it can only
        // reproduce the decision taken when the snapshot was written - one measured
        // start re-derived 750k rejections in ~140 s of the walk, all of them the
        // same verdicts, none of them changing the state. What the scan still owes
        // the restored items is their datum body, so attach it and leave the policy
        // checks to the blocks above the anchor.
        // Without a complete snapshot the datums must be applied: that is the only
        // way the service state of the covered blocks gets built.
        if (dap_ledger_snapshot_full_apply_enabled(l_ledger)) {
            s_attach_zone_datums(a_blocks, a_block_cache, l_ledger);
            return 0;
        }
        return s_add_atom_datums(a_blocks, a_block_cache);
    }
    // dap_hash_fast_compare() is TRUE when the hashes are equal. The check below
    // used to be inverted (`!dap_hash_fast_compare`), so EVERY continuous
    // hand-off took the purge path: the whole snapshot-restored ledger was
    // dropped on the first block past the anchor and rebuilt from the block
    // cache - that is what stopped the cell loader past block 13577 on a
    // Backbone replica. A NULL a_prev_hash (fork-merge call site) means "not
    // checked here" and must keep the ledger.
    bool l_forked = a_prev_hash && !dap_hash_fast_compare(a_prev_hash, &l_skip_hash);
    dap_ledger_snapshot_skip_consume(l_ledger);
    if (l_forked) {
        log_it(L_CRITICAL, "SNAPSHOT SKIP: continuity check FAILED at block %"DAP_UINT64_FORMAT_U
               " - snapshot is from another branch, rebuilding the ledger from the in-memory block cache",
               a_block_cache->block_number);
        dap_ledger_purge(l_ledger, false);
        dap_chain_block_cache_t *l_bitem = NULL, *l_btmp = NULL;
        // Block order, not hash order: the rebuilt ledger must carry the same
        // verdicts a block-ordered replay produces (see s_block_cache_num_cmp).
        size_t l_rebuild_n = HASH_COUNT(PVT(a_blocks)->blocks), l_rebuild_ok = 0;
        dap_chain_block_cache_t **l_rebuild_atoms = l_rebuild_n
                ? DAP_NEW_Z_COUNT(dap_chain_block_cache_t *, l_rebuild_n) : NULL;
        if (l_rebuild_atoms) {
            HASH_ITER(hh, PVT(a_blocks)->blocks, l_bitem, l_btmp) {
                if (l_rebuild_ok == l_rebuild_n)
                    break;
                l_rebuild_atoms[l_rebuild_ok++] = l_bitem;
            }
            qsort(l_rebuild_atoms, l_rebuild_ok, sizeof(*l_rebuild_atoms), s_block_cache_num_cmp);
            for (size_t i = 0; i < l_rebuild_ok; ++i)
                s_add_atom_datums(a_blocks, l_rebuild_atoms[i]);
        } else {
            log_it(L_CRITICAL, "Snapshot skip: no memory for the block-order array (%zu atoms)"
                   " - rebuilding in hash order, ledger verdicts may drift", l_rebuild_n);
            HASH_ITER(hh, PVT(a_blocks)->blocks, l_bitem, l_btmp) {
                s_add_atom_datums(a_blocks, l_bitem);
            }
        }
        DAP_DEL_Z(l_rebuild_atoms);
        return 0;
    }
    log_it(L_NOTICE, "SNAPSHOT SKIP: continuity OK at block %"DAP_UINT64_FORMAT_U
           ", switching to full transaction processing", a_block_cache->block_number);
    return s_add_atom_datums(a_blocks, a_block_cache);
}
#endif

/* Single entry point for the load path (s_callback_atom_add and the fork-merge
 * branch): the skip when compiled in, the full processing otherwise. */
static int s_add_atom_datums_load(dap_chain_cs_blocks_t *a_blocks,
                                  dap_chain_block_cache_t *a_block_cache,
                                  const dap_chain_hash_fast_t *a_prev_hash)
{
#ifdef DAP_LEDGER_SNAPSHOT_SKIP_EXPERIMENTAL
    return s_add_atom_datums_maybe_skip(a_blocks, a_block_cache, a_prev_hash);
#else
    (void)a_prev_hash;
    return s_add_atom_datums(a_blocks, a_block_cache);
#endif
}

#ifdef DAP_LEDGER_SNAPSHOT_SKIP_EXPERIMENTAL
/* True while the cell loader walks the snapshot-covered zone (blocks below the
 * snapshot tip). Those blocks were fully verified when they were accepted the
 * first time, and their datums are already in the ledger via the snapshot;
 * re-verifying them on every restart is ~70% of a full scan's time. The
 * verification CANNOT be run anyway while anything is skipped: it looks up the
 * PoA/PoS signers through the stake registry that only the (applied) datums
 * maintain - a replay with skipped datums rejects historical blocks whose
 * signers are not in the restored stake cache and the loader stops feeding the
 * block cache past such a block (how the 5.7-63 build with the old skip left a
 * production node stuck at block 13577). Structural continuity is still
 * enforced: a block is accepted only as a continuation of the last one, the
 * skip's continuity test pins the snapshot tip to this chain, and any fork
 * switches the loader back to full verification. */
static bool s_snapshot_zone_at(dap_chain_cs_blocks_t *a_blocks)
{
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_blocks->chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    uint64_t l_skip_num = 0;
    dap_chain_hash_fast_t l_skip_hash = {};
    // Load mode only: the zone exists for the local cell-file walk, and blocks
    // arriving over the network must never fall into it - a node whose local
    // files end below the snapshot anchor would otherwise accept unverified
    // blocks from peers until blocks_count reaches the anchor. The anchor is
    // consumed at the end of the load (dap_ledger_load_end), so the zone
    // closes with the cell scan in every case.
    return l_ledger && l_net && dap_chain_net_get_load_mode(l_net)
            && dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash)
            && !PVT(a_blocks)->forked_br_cnt && PVT(a_blocks)->blocks_count < l_skip_num;
}
#endif

/**
 * @brief s_add_atom_to_ledger
 * @param a_blocks
 * @param a_block_cache
 * @return
 */
static int s_add_atom_datums(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache)
{
    // Loader context for the whole pass - the merged-order drain at the top and the
    // datum loop below. Everything applied here came out of an accepted block, which
    // is what trusted replay keys its check bypasses on (dap_chain_net_replay_in_loader).
    dap_chain_net_replay_loader_push();
    // `chain cache rebuild` walks the live cache, which after a no-scan start
    // consists of thin index-restored entries (no body, no datums).
    if (!a_block_cache->parsed && dap_chain_block_cache_ensure(a_block_cache)) {
        dap_chain_net_replay_loader_pop();
        return 1;
    }
    if (! a_block_cache->datum_count){
        log_it(L_DEBUG,"Block %s has no datums at all, nothing to add to ledger", a_block_cache->block_hash_str);
        dap_chain_net_replay_loader_pop();
        return 1; // No errors just empty block
    }
    int l_ret = 0;

    size_t l_block_offset = 0;
    size_t l_datum_size = 0;
    // Evaluated once per block: this used to take the wallet-cache lock for
    // every datum of every block during a full chain scan.
    dap_chain_net_t *l_notify_net = dap_chain_net_by_id(a_blocks->chain->net_id);
    dap_ledger_t *l_notify_ledger = l_notify_net ? l_notify_net->pub.ledger : NULL;
    // The restored wallet index covers the blocks up to the snapshot anchor;
    // blocks above it (the resumed tail) are new to it and must be notified.
    uint64_t l_skip_num = 0;
    dap_chain_hash_fast_t l_skip_hash = {};
    bool l_beyond_anchor = l_notify_ledger && dap_ledger_snapshot_skip_get(l_notify_ledger, &l_skip_num, &l_skip_hash)
            && a_block_cache->block_number > l_skip_num;
    bool l_notify = l_beyond_anchor || !(l_notify_net && dap_chain_net_get_load_mode(l_notify_net)
            && dap_chain_wallet_cache_index_restored(a_blocks->chain->net_id));
    // Replay order merge: release the deferred zerochain token/emission datums whose
    // time has come with this block, so the datums below see the token permissions of
    // their own era instead of the present ones. No-op unless [ledger] replay_merged_order.
    {
        dap_chain_net_t *l_drain_net = dap_chain_net_by_id(a_blocks->chain->net_id);
        if (l_drain_net)
            dap_chain_net_replay_drain_until(l_drain_net, a_block_cache->block->hdr.ts_created);
    }
    // Replay diagnostics: every rejection the ledger reports while these datums are
    // applied is attributed to this block. Without it the replay tally can only say
    // "N transactions of code 24 failed", never where the cascade starts.
    dap_chain_net_replay_note_block(a_block_cache->block_number);
    for(size_t i=0; i<a_block_cache->datum_count && l_block_offset +sizeof(a_block_cache->block->hdr) < a_block_cache->block_size ;
        i++, l_block_offset += l_datum_size ){
        dap_chain_datum_t *l_datum = a_block_cache->datum[i];
        size_t l_datum_data_size = l_datum->header.data_size;
        l_datum_size = l_datum_data_size + sizeof(l_datum->header);
        if(l_datum_size>a_block_cache->block_size- l_block_offset ){
            log_it(L_WARNING, "Corrupted block %s has strange datum on offset %zd with size %zd out of block size",
                   a_block_cache->block_hash_str, l_block_offset,l_datum_size );
            break;
        }
        dap_hash_fast_t *l_datum_hash = a_block_cache->datum_hash + i;
        if (dap_hash_fast_is_blank(l_datum_hash))
            continue;
        dap_ledger_datum_iter_data_t l_datum_index_data = { .token_ticker = "0", .action = DAP_CHAIN_TX_TAG_ACTION_UNKNOWN , .uid.uint64 = 0, .atom_hash = a_block_cache->block_hash };

        int l_res = dap_chain_datum_add(a_blocks->chain, l_datum, l_datum_size, l_datum_hash, &l_datum_index_data);

        // Targeted replay trace (DAP_APPLY_TRACE_HASH=<hex>[,<hex>…], hash
        // prefixes without 0x): names the block whose atom carried the datum
        // and the ledger's answer. Without it "the walk applied it out of
        // order" is a guess - the block number is the evidence.
        {
            static const char *s_trace_env = NULL;
            static bool s_trace_init = false;
            if (!s_trace_init) {
                s_trace_env = getenv("DAP_APPLY_TRACE_HASH");
                s_trace_init = true;
            }
            if (s_trace_env && *s_trace_env) {
                const char *l_hs = dap_hash_fast_to_str_static(l_datum_hash);
                const char *l_hex = l_hs + (l_hs[0] == '0' && l_hs[1] == 'x' ? 2 : 0);
                const char *l_p = s_trace_env;
                while (*l_p) {
                    const char *l_comma = strchr(l_p, ',');
                    size_t l_len = l_comma ? (size_t)(l_comma - l_p) : strlen(l_p);
                    if (l_len && !strncasecmp(l_hex, l_p, l_len)) {
                        log_it(L_CRITICAL, "APPLY TRACE: datum %s from block %" DAP_UINT64_FORMAT_U
                               " (replay pos %" DAP_UINT64_FORMAT_U ") via %s -> %d",
                               l_hs, a_block_cache->block_number,
                               dap_chain_net_replay_block_num(),
                               s_apply_src ? s_apply_src : "?", l_res);
                        break;
                    }
                    if (!l_comma)
                        break;
                    l_p = l_comma + 1;
                }
            }
        }

        bool l_tx_already_cached = l_datum->header.type_id == DAP_CHAIN_DATUM_TX
                && l_res == DAP_LEDGER_CHECK_ALREADY_CACHED;
        if (!l_tx_already_cached)
            l_ret++;
        // A transaction that did not apply means the ledger will not carry it:
        // the snapshot must not claim coverage past this block, or the rejected
        // tx - and everything spending its outputs - would be lost again on
        // every restart with a growing cascade. Only transactions trigger the
        // anchor holdback: duplicate decrees legitimately report codes of their
        // own on replay (-123), their state is carried by the dedicated sections,
        // and a re-applied ban decree would masquerade as a fresh failure.
        // The classified variant decides whether this rejection is a local loss or
        // a verdict the whole network shares (a parent absent from the chain, a
        // double-spend loser): only a local loss may hold the anchor back.
        if (l_datum->header.type_id == DAP_CHAIN_DATUM_TX && l_res != 0
                && l_res != DAP_LEDGER_CHECK_ALREADY_CACHED && l_notify_ledger)
            dap_ledger_replay_datum_failed_ex(l_notify_ledger, a_block_cache->block_number, l_res,
                                              l_datum, a_blocks->chain);
        // Index every datum - transactions restored from the ledger cache included.
        // Skipping cached ones used to leave them invisible to find-by-hash
        // consumers (wallet cache inputs, tx lookups): with a cache-fed ledger the
        // chain's own history became unsearchable (747k "Can't find previous
        // transaction by hash" lines on a single full Backbone replay).
        {
            // Save datum hash -> block link in the chain-state index
            dap_chain_state_t *l_state = s_chain_state_get(a_blocks);
            dap_chain_state_datum_t l_datum_rec = {
                .datum_hash = *l_datum_hash,
                .block_hash = a_block_cache->block_hash,
                .block_ref = a_block_cache,
                .ts_added = time(NULL),
                .ret_code = l_res,
                .datum_index = i,
                .action = l_datum_index_data.action,
                .service_uid = l_datum_index_data.uid
            };
            dap_strncpy(l_datum_rec.token_ticker, l_datum_index_data.token_ticker, DAP_CHAIN_TICKER_SIZE_MAX);
            if (l_state)
                dap_chain_state_datum_add(l_state, &l_datum_rec);
            dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_blocks->chain, a_blocks->chain->active_cell_id);
            // A load pass over a snapshot-restored wallet index already holds every
            // output: replaying one notification per datum only builds the pending
            // queue that keeps the node "warming up" for a long time after a restart.
            if (l_notify && !s_no_datum_notify)
                dap_chain_datum_notify(l_cell, l_datum_hash, &a_block_cache->block_hash,
                                   (byte_t *) a_block_cache->block, a_block_cache->block_size,
                                   (byte_t *) l_datum, l_datum_size, l_res, l_datum_index_data.action, l_datum_index_data.uid);
        }
    }
    dap_chain_net_replay_note_block(0);
    dap_chain_net_replay_loader_pop();
    debug_if(s_debug_more, L_DEBUG, "Block %s checked, %s", a_block_cache->block_hash_str,
             l_ret == (int)a_block_cache->datum_count ? "all correct" : "there are rejected datums");
    return l_ret;
}


static int s_delete_atom_datums(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache)
{
    // A fork reorg may revert blocks restored as thin entries; their datum_count
    // is known from the index while the datum arrays are not built yet.
    if (!a_block_cache->parsed && dap_chain_block_cache_ensure(a_block_cache))
        return 1;
    if (! a_block_cache->datum_count){
        log_it(L_WARNING,"Block %s has no datums at all, can't remove anything from ledger", a_block_cache->block_hash_str);
        return 1; // No errors just empty block
    }
    int l_ret = 0;

    size_t l_block_offset = 0;
    size_t l_datum_size = 0;
    for(size_t i=0; i<a_block_cache->datum_count && l_block_offset +sizeof(a_block_cache->block->hdr) < a_block_cache->block_size;
            i++, l_block_offset += l_datum_size){
        dap_hash_fast_t *l_datum_hash = a_block_cache->datum_hash + i;
        dap_chain_datum_t *l_datum = a_block_cache->datum[i];
        size_t l_datum_data_size = l_datum->header.data_size;
        l_datum_size = l_datum_data_size + sizeof(l_datum->header);
        dap_chain_state_t *l_state = s_chain_state_get(a_blocks);
        dap_chain_state_datum_t l_datum_rec = {};
        bool l_found = l_state && dap_chain_state_datum_find(l_state, l_datum_hash, &l_datum_rec);
        if (l_found){
            if (l_datum_rec.ret_code >= 0)
                dap_chain_datum_remove(a_blocks->chain, l_datum, l_datum_size, l_datum_hash);
            l_ret++;
            dap_chain_state_datum_remove(l_state, l_datum_hash);
            // notify datum removed
            dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_blocks->chain, a_blocks->chain->active_cell_id);
            dap_chain_datum_removed_notify(l_cell, l_datum_hash, l_datum);
        }
    }
    debug_if(s_debug_more, L_DEBUG, "Block %s checked, %s", a_block_cache->block_hash_str,
             l_ret == (int)a_block_cache->datum_count ? "all correct" : "there are rejected datums");
    return l_ret;
}

/**
 * @brief s_add_atom_to_blocks
 * @param a_blocks
 * @param a_block_cache
 * @return
 */
static void s_fork_resolved_notify(dap_chain_t *a_chain, dap_hash_fast_t a_block_before_fork_hash,
                                   dap_list_t *a_reverted_blocks, uint64_t a_reverted_blocks_cnt, uint64_t a_main_blocks_cnt)
{
    for (dap_list_t *l_temp = s_fork_resolved_notificators; l_temp; l_temp = l_temp->next) {
        dap_chain_block_fork_resolved_notificator_t *l_notificator = (dap_chain_block_fork_resolved_notificator_t *) l_temp->data;
        l_notificator->callback(a_chain, a_block_before_fork_hash, a_reverted_blocks, a_reverted_blocks_cnt, a_main_blocks_cnt, l_notificator->arg);
    }
}

static void s_add_atom_to_blocks(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache)
{

    return;
}


static bool s_select_longest_branch(dap_chain_cs_blocks_t * a_blocks, dap_chain_block_cache_t * a_bcache, uint64_t a_main_branch_length, dap_chain_cell_t *a_cell, s_fork_switch_notify_t *a_notify)
{
    dap_chain_cs_blocks_t * l_blocks = a_blocks;
    dap_return_val_if_fail(a_notify, false);
    a_notify->pending = false;
    if (!a_blocks){
        log_it(L_ERROR,"a_blocks is NULL");
        return false;
    }

    if (!a_bcache){
        log_it(L_ERROR,"a_bcache is NULL");
        return false;
    }

    if (!a_bcache->forked_branches){
        log_it(L_ERROR,"This block is not a forked.");
        return false;
    }

    // Find longest forked branch 
    dap_list_t *l_branch = a_bcache->forked_branches;
    dap_chain_block_forked_branch_t *l_longest_branch_cache_ptr = l_branch ? (dap_chain_block_forked_branch_t*)l_branch->data : NULL;
    uint64_t l_longest_branch_length = a_main_branch_length;
    while (l_branch){
        uint64_t l_branch_length = (((dap_chain_block_forked_branch_t*)l_branch->data)->forked_branch_atoms)->hh.tbl->num_items;
        if (l_branch_length > l_longest_branch_length){
            l_longest_branch_length = l_branch_length;
            l_longest_branch_cache_ptr = (dap_chain_block_forked_branch_t*)l_branch->data;
        }
        l_branch = l_branch->next;
    }

    if (a_main_branch_length < l_longest_branch_length){
        dap_list_t *l_reverted_blocks_list= NULL;
        uint64_t l_reverted_blocks_cnt = 0;
        uint64_t l_main_blocks_cnt = 0;

        log_it(L_INFO,"Found new longest branch. Start switching.");
        // Switch branches
        dap_chain_block_forked_branch_atoms_table_t *l_new_forked_branch = NULL;
        // First we must save all atoms from main branch into new forked branch
        unsigned l_curr_index;
        dap_chain_block_cache_t *l_atom = NULL;
        for (l_atom = a_bcache->hh.next, l_curr_index = 0; 
            a_main_branch_length > l_curr_index && l_atom; l_curr_index++){
                dap_chain_block_forked_branch_atoms_table_t *l_new_item = DAP_NEW_Z(dap_chain_block_forked_branch_atoms_table_t);
                l_new_item->block_cache = l_atom;
                l_new_item->block_hash = l_atom->block_hash;
                HASH_ADD(hh, l_new_forked_branch, block_hash, sizeof(dap_hash_fast_t), l_new_item);
                l_reverted_blocks_cnt++;
                dap_hash_fast_t *l_reverted_block_hash = DAP_DUP_SIZE(&l_atom->block_hash, sizeof(l_atom->block_hash));
                l_reverted_blocks_list = dap_list_prepend(l_reverted_blocks_list, l_reverted_block_hash);
                l_atom = l_atom->hh.next;
        }
        // Next we must to remove all blocks from main branch and delete all datums in this atoms from storages
        unsigned l_new_forked_branch_len = HASH_COUNT(l_new_forked_branch);
        for (l_curr_index = 0; l_curr_index < l_new_forked_branch_len; ++l_curr_index) {
            dap_chain_block_cache_t *l_curr_atom = HASH_LAST(PVT(l_blocks)->blocks);
            if (!l_curr_atom)
                break;
            s_delete_atom_datums(l_blocks, l_curr_atom);
            --PVT(l_blocks)->blocks_count;
            HASH_DEL(PVT(l_blocks)->blocks, l_curr_atom);
            HASH_DELETE(hh2, PVT(l_blocks)->blocks_num, l_curr_atom);
            // Deep reorg: the reverted range may reach index-restored thin blocks.
            if (!l_curr_atom->parsed && dap_chain_block_cache_ensure(l_curr_atom))
                continue;
            dap_chain_block_cache_t *l_prev_atom = (dap_chain_block_cache_t *)l_curr_atom->hh.prev;
            if (l_prev_atom && !l_prev_atom->parsed)
                dap_chain_block_cache_ensure(l_prev_atom);
            dap_time_t l_prev_block_timestamp = (l_prev_atom && l_prev_atom->block)
                    ? l_prev_atom->block->hdr.ts_created : 0;
            dap_chain_atom_remove_notify(a_blocks->chain, l_curr_atom->block->hdr.cell_id, l_prev_block_timestamp);
        }
        // Next we add all atoms from new main branch into blockchain 
        // and their datums into storages and remove old HT with former forked atoms.
        // The branch table is keyed by block hash, so a plain hash walk applies
        // the datums in hash order, not in block order. A spender could then be
        // verified before its parent's block and accept an output of a "future"
        // block; that acceptance marks the out spent and locks the legitimate
        // spender out. Backbone blocks 576376/576433 did exactly that: the
        // collector in 576376 spends reward cond outputs created in 576433, and
        // every collector after it failed with "double spend attempt" (44k
        // rejections, balances drifted from the network). Apply strictly by
        // block number - the order the ledger is written in.
        dap_chain_block_forked_branch_atoms_table_t *new_main_branch = l_longest_branch_cache_ptr->forked_branch_atoms,
                                                    *l_temp = NULL, *l_item = NULL;
        size_t l_branch_n = HASH_COUNT(new_main_branch);
        dap_chain_block_cache_t **l_branch_atoms = l_branch_n
                ? DAP_NEW_Z_COUNT(dap_chain_block_cache_t *, l_branch_n) : NULL;
        size_t l_branch_ok = 0;
        if (l_branch_atoms) {
            HASH_ITER(hh, new_main_branch, l_item, l_temp) {
                if (l_branch_ok == l_branch_n)
                    break;
                l_branch_atoms[l_branch_ok++] = l_item->block_cache;
            }
            qsort(l_branch_atoms, l_branch_ok, sizeof(*l_branch_atoms), s_block_cache_num_cmp);
            for (size_t i = 0; i < l_branch_ok; ++i) {
                dap_chain_block_cache_t *l_curr_atom = l_branch_atoms[i];
                ++PVT(l_blocks)->blocks_count;
                HASH_ADD(hh, PVT(l_blocks)->blocks, block_hash, sizeof(l_curr_atom->block_hash), l_curr_atom);
                HASH_ADD_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, block_number, sizeof(l_curr_atom->block_number), l_curr_atom->block_number, l_curr_atom);
                debug_if(s_debug_more, L_DEBUG, "Verified atom %p: ACCEPTED", l_curr_atom);
                s_apply_src = "fork-switch";
                s_add_atom_datums_load(l_blocks, l_curr_atom, NULL);
                dap_chain_atom_notify(a_cell, &l_curr_atom->block_hash, (byte_t*)l_curr_atom->block, l_curr_atom->block_size, l_curr_atom->block->hdr.ts_created);
                ++l_main_blocks_cnt;
            }
            HASH_ITER(hh, new_main_branch, l_item, l_temp) {
                HASH_DEL(new_main_branch, l_item);
                DAP_DELETE(l_item);
            }
        } else {
            // No memory for the ordering array: keep the hash order rather than
            // dropping the branch, and say so loudly - verdicts may drift.
            log_it(L_CRITICAL, "Fork switch: no memory for the block-order array (%zu atoms)"
                   " - applying the branch in hash order, ledger verdicts may drift",
                   l_branch_n);
            HASH_ITER(hh, new_main_branch, l_item, l_temp){
                dap_chain_block_cache_t *l_curr_atom = l_item->block_cache;
                ++PVT(l_blocks)->blocks_count;
                HASH_ADD(hh, PVT(l_blocks)->blocks, block_hash, sizeof(l_curr_atom->block_hash), l_curr_atom);
                HASH_ADD_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, block_number, sizeof(l_curr_atom->block_number), l_curr_atom->block_number, l_curr_atom);
                debug_if(s_debug_more, L_DEBUG, "Verified atom %p: ACCEPTED", l_curr_atom);
                s_apply_src = "fork-switch";
                s_add_atom_datums_load(l_blocks, l_curr_atom, NULL);
                dap_chain_atom_notify(a_cell, &l_curr_atom->block_hash, (byte_t*)l_curr_atom->block, l_curr_atom->block_size, l_curr_atom->block->hdr.ts_created);
                HASH_DEL(new_main_branch, l_item);
                DAP_DELETE(l_item);
                l_main_blocks_cnt++;
            }
        }
        DAP_DEL_Z(l_branch_atoms);
        a_notify->pending = true;
        a_notify->block_before_fork_hash = a_bcache->block_hash;
        a_notify->reverted_blocks_list = l_reverted_blocks_list;
        a_notify->reverted_blocks_cnt = l_reverted_blocks_cnt;
        a_notify->main_blocks_cnt = l_main_blocks_cnt;
        // Next we save pointer to new forked branch (former main branch) instead of it
        l_longest_branch_cache_ptr->forked_branch_atoms = l_new_forked_branch;
        return true;
    }
    return false;
}

// ---- Chain-state sidecar ---------------------------------------------------
// The cell remains canonical. The derived index is validated once per startup,
// either while staging a snapshot restore or before replaying the cell.
static dap_chain_state_t *s_chain_state_get(dap_chain_cs_blocks_t *a_blocks)
{
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(a_blocks);
    if (!l_pvt->state)
        l_pvt->state = dap_chain_state_create(a_blocks->chain, a_blocks->chain->active_cell_id);
    return l_pvt->state;
}

// A fork whose prefix cannot be kept invalidates the writer. An explicit CLI
// drop may remove the file even when automatic recovery had to leave it alone.
static void s_chain_state_reset(dap_chain_cs_blocks_t *a_blocks, bool a_force)
{
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(a_blocks);
    if (l_pvt->state)
        dap_chain_state_drop(l_pvt->state, a_force);
    l_pvt->state_loaded = true;
    l_pvt->sidecar_result = DAP_CHAIN_STATE_ABSENT;
    l_pvt->sidecar_scan = (dap_chain_state_scan_t){};
}

// Absolute file offset of the BODY of an atom the caller holds a pointer to.
// Used for both indexing a block and giving a thin cache entry its read position.
// On a mapped chain the pointer is inside the loader's current volume (the
// consensus layer is called with it), so the per-volume base has to be added;
// the non-mapped loader publishes the offset of the atom it is feeding.
// Ownership diagnostics: every block cache entry either stays THIN (a file
// position is known, the body is served on demand) or owns a heap copy. A sync
// that reports copy growth means the position resolution failed for those atoms
// and the whole chain is being pulled into the heap - log the ratio so the cause
// is visible without a debug build (the packaged binary is stripped).
static void s_cache_note_ownership(bool a_thin, const dap_chain_t *a_chain, uint64_t a_offset,
                                   const dap_chain_cell_t *a_cell);

static uint64_t s_chain_state_block_offset(dap_chain_cs_blocks_t *a_blocks, const void *a_atom,
                                          dap_chain_cell_t *a_cell)
{
    // The loader publishes the absolute position of the atom it is feeding right
    // now (both loaders, mapped or not). That is the fallback whenever the atom
    // pointer itself cannot be resolved against a mapped volume - a live atom
    // from a peer during the chain catch-up is such a case - so the cache entry
    // can still be THIN instead of owning a heap copy of the body.
    uint64_t l_loader_offset = dap_chain_cell_load_offset();
    if (!a_blocks->chain->is_mapped)
        return l_loader_offset;
    if (!a_atom || !a_cell || !a_cell->map)
        return l_loader_offset;
    byte_t *l_map = (byte_t *)a_cell->map;
    byte_t *l_map_end = (byte_t *)a_cell->map_end;
    byte_t *l_atom_ptr = (byte_t *)a_atom;
    // Absolute file position: the mmap window starts at cur_vol_start, so the
    // pointer delta alone is window-relative.
    return (l_atom_ptr >= l_map && l_atom_ptr < l_map_end)
            ? (uint64_t)a_cell->cur_vol_start + (uint64_t)(l_atom_ptr - l_map) : l_loader_offset;
}

static uint64_t s_chain_state_block_offset_cached(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache)
{
    dap_chain_cell_t *l_cell = a_block_cache->cell
            ? a_block_cache->cell
            : dap_chain_cell_find_by_id(a_blocks->chain, a_blocks->chain->active_cell_id);
    return s_chain_state_block_offset(a_blocks, a_block_cache->block, l_cell);
}

// Called for every accepted block. Main-branch blocks are appended to the linear
// index; a fork block only updates the tip (one linear chain).
static void s_chain_state_note_block(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_cache_t *a_block_cache,
                                     bool a_index_record)
{
    dap_chain_state_t *l_state = s_chain_state_get(a_blocks);
    if (!l_state)
        return;
    dap_chain_state_note_block(l_state, a_block_cache->block_number,
            atomic_load(&PVT(a_blocks)->blocks_count), (time_t)a_block_cache->ts_created,
            a_block_cache->block_size,
            // A thin scan-created entry already knows where its body is; a body
            // pointer is resolved against the loader's current volume.
            a_index_record ? (a_block_cache->cell && a_block_cache->file_offset)
                    ? a_block_cache->file_offset
                    : s_chain_state_block_offset_cached(a_blocks, a_block_cache) : 0,
            &a_block_cache->block_hash, &a_block_cache->prev_hash, a_index_record,
            a_block_cache->datum_count);
}

// The state management API is entered from the generic CLI: a dag/none chain has
// a different private object, so the atom callback must be ours before any
// DAP_CHAIN_CS_BLOCKS()/PVT() access. The consensus name is not a discriminator:
// e.g. Backbone is configured as 'esbocs' but still uses this blocks layer.
static bool s_is_blocks_chain(dap_chain_t *a_chain)
{
    return a_chain && a_chain->callback_atom_add == s_callback_atom_add;
}

static char *s_chain_cell_path(dap_chain_t *a_chain)
{
    const char *l_dir = dap_chain_get_path(a_chain);
    if (!l_dir || !*l_dir)
        return NULL;
    return dap_strdup_printf("%s/%0" DAP_UINT64_FORMAT_x ".dchaincell",
                             l_dir, a_chain->active_cell_id.uint64);
}

typedef struct s_blocks_restore_ctx {
    dap_chain_block_cache_t *blocks, *blocks_num;
    dap_chain_cell_t *cell;
    dap_chain_state_scan_t scan;
    dap_chain_state_rec_t previous;
    uint64_t anchor_num, file_size, resume_offset;
    dap_chain_state_result_t result;
} s_blocks_restore_ctx_t;

static bool s_blocks_quarantine_sidecar(dap_chain_t *a_chain, const char *a_path, const char *a_reason);

static void s_blocks_restore_ctx_clear(s_blocks_restore_ctx_t *a_ctx)
{
    HASH_CLEAR(hh2, a_ctx->blocks_num);
    dap_chain_block_cache_t *l_bc, *l_tmp;
    HASH_ITER(hh, a_ctx->blocks, l_bc, l_tmp) {
        HASH_DEL(a_ctx->blocks, l_bc);
        dap_chain_block_cache_delete(l_bc);
    }
}

static void s_blocks_discard_staged(dap_chain_cs_blocks_t *a_blocks)
{
    s_blocks_restore_ctx_t *l_ctx = PVT(a_blocks)->staged_sidecar;
    if (l_ctx) {
        s_blocks_restore_ctx_clear(l_ctx);
        DAP_DEL_Z(PVT(a_blocks)->staged_sidecar);
    }
}

static bool s_blocks_restore_rec_cb(void *a_arg, const dap_chain_state_rec_t *a_rec)
{
    s_blocks_restore_ctx_t *l_ctx = a_arg;
    if (a_rec->offset < dap_chain_cell_first_atom_offset() || a_rec->offset > l_ctx->file_size
            || (!l_ctx->previous.num && a_rec->offset != dap_chain_cell_first_atom_offset())
            || a_rec->size > l_ctx->file_size - a_rec->offset || a_rec->size > DAP_CHAIN_ATOM_MAX_SIZE
            || (l_ctx->previous.num && (a_rec->offset - sizeof(uint64_t)
                    < l_ctx->previous.offset + l_ctx->previous.size
                || !dap_hash_fast_compare(&a_rec->prev_hash, &l_ctx->previous.hash)))) {
        l_ctx->result = DAP_CHAIN_STATE_INCOMPATIBLE;
        return false;
    }
    l_ctx->previous = *a_rec;
    if (a_rec->num > l_ctx->anchor_num)
        return true;
    // Resume at the anchor body end, not at the first indexed tail record:
    // intervening atoms (including fork atoms) still need normal replay.
    if (a_rec->num == l_ctx->anchor_num)
        l_ctx->resume_offset = a_rec->offset + a_rec->size;
    dap_chain_block_cache_t *l_bc = NULL;
    HASH_FIND(hh, l_ctx->blocks, &a_rec->hash, sizeof(a_rec->hash), l_bc);
    if (l_bc) {
        l_ctx->result = DAP_CHAIN_STATE_INCOMPATIBLE;
        return false;
    }
    if (!(l_bc = DAP_NEW_Z(dap_chain_block_cache_t))) {
        l_ctx->result = DAP_CHAIN_STATE_RESOURCE;
        return false;
    }
    l_bc->block_hash = a_rec->hash;
    dap_chain_hash_fast_to_str(&a_rec->hash, l_bc->block_hash_str, sizeof(l_bc->block_hash_str));
    l_bc->block_size = a_rec->size;
    l_bc->block_number = a_rec->num;
    l_bc->ts_created = (time_t)a_rec->ts;
    l_bc->prev_hash = a_rec->prev_hash;
    l_bc->file_offset = a_rec->offset;
    l_bc->cell = l_ctx->cell;
    l_bc->datum_count = a_rec->datum_count;
    HASH_ADD(hh, l_ctx->blocks, block_hash, sizeof(l_bc->block_hash), l_bc);
    HASH_ADD_BYHASHVALUE(hh2, l_ctx->blocks_num, block_number,
                         sizeof(l_bc->block_number), l_bc->block_number, l_bc);
    return true;
}

// Builds the block cache from the chain-state index without reading the cell
// body. The caller must have validated the index against the ledger anchor and
// the cell file size. Returns the number of restored blocks, or <0.
// Rebuilds the datum index from the ledger snapshot's atom links after a no-scan
// start: block_ref is resolved from the (thin) block cache when present, so the
// datum iterator works without reading the block bodies.
int dap_chain_cs_blocks_index_restored_datum(dap_chain_t *a_chain, const dap_hash_fast_t *a_datum_hash,
                                             const dap_hash_fast_t *a_atom_hash, uint32_t a_datum_idx)
{
    if (!a_chain || !a_datum_hash || !a_atom_hash || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    if (!l_state)
        return -2;
    dap_chain_state_datum_t l_rec = {
        .datum_hash = *a_datum_hash,
        .block_hash = *a_atom_hash,
        .ts_added = time(NULL),
        .ret_code = DAP_LEDGER_CHECK_ALREADY_CACHED,
        .datum_index = a_datum_idx,
        .action = DAP_CHAIN_TX_TAG_ACTION_UNKNOWN
    };
    dap_strncpy(l_rec.token_ticker, "0", DAP_CHAIN_TICKER_SIZE_MAX);
    dap_chain_block_cache_t *l_bc = NULL;
    s_blocks_rdlock(PVT(l_blocks));
    HASH_FIND(hh, PVT(l_blocks)->blocks, a_atom_hash, sizeof(*a_atom_hash), l_bc);
    l_rec.block_ref = l_bc;
    dap_chain_state_datum_add(l_state, &l_rec);
    s_blocks_unlock(PVT(l_blocks));
    return 0;
}

size_t dap_chain_cs_blocks_datum_index_count(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return 0;
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    return l_state ? dap_chain_state_datum_count(l_state) : 0;
}

bool dap_chain_cs_blocks_index_was_restored(dap_chain_t *a_chain)
{
    return a_chain && s_is_blocks_chain(a_chain) && PVT(DAP_CHAIN_CS_BLOCKS(a_chain))->index_restored;
}

void dap_chain_cs_blocks_tx_count_set(dap_chain_t *a_chain, uint64_t a_count)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return;
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    if (l_state)
        dap_chain_state_tx_count_set(l_state, a_count);
}

static bool s_blocks_cell_size(dap_chain_cell_t *a_cell, uint64_t *a_size)
{
    struct stat l_stat;
    if (!a_cell || !a_cell->file_storage || fstat(fileno(a_cell->file_storage), &l_stat)
            || !S_ISREG(l_stat.st_mode) || l_stat.st_size < (off_t)dap_chain_cell_file_header_size())
        return false;
    *a_size = (uint64_t)l_stat.st_size;
    return true;
}

static dap_chain_state_result_t s_blocks_anchor_matches(const s_blocks_restore_ctx_t *a_ctx)
{
    const dap_chain_state_rec_t *l_anchor = &a_ctx->scan.anchor;
    int l_rc = dap_chain_cell_check_atom(a_ctx->cell, l_anchor->offset, l_anchor->size, &l_anchor->hash);
    return l_rc < 0 ? DAP_CHAIN_STATE_IO : l_rc ? DAP_CHAIN_STATE_INCOMPATIBLE : DAP_CHAIN_STATE_OK;
}

static dap_chain_state_result_t s_blocks_scan_sidecar(dap_chain_cs_blocks_t *a_blocks,
        s_blocks_restore_ctx_t *a_ctx, const dap_chain_hash_fast_t *a_anchor_hash,
        char *a_reason, size_t a_reason_size)
{
    dap_chain_state_t *l_state = s_chain_state_get(a_blocks);
    dap_chain_state_result_t l_result = dap_chain_state_scan(l_state, a_ctx->anchor_num,
            a_ctx->anchor_num ? s_blocks_restore_rec_cb : NULL, a_ctx, &a_ctx->scan,
            a_reason, a_reason_size);
    if (!l_result && a_ctx->anchor_num) {
        const char *l_why = NULL;
        if (a_ctx->result) {
            l_result = a_ctx->result;
            l_why = l_result == DAP_CHAIN_STATE_RESOURCE ? "cannot stage block cache"
                    : "record offsets, tail boundary or block links disagree with the cell";
        } else if (a_ctx->scan.first.num != 1 || !a_ctx->scan.anchor_count
                || !dap_hash_fast_compare(&a_ctx->scan.anchor.hash, a_anchor_hash)) {
            l_result = DAP_CHAIN_STATE_INCOMPATIBLE;
            l_why = "sidecar does not reach the snapshot anchor on the same chain";
        } else if ((l_result = s_blocks_anchor_matches(a_ctx))) {
            l_why = l_result == DAP_CHAIN_STATE_INCOMPATIBLE ? "anchor body disagrees with sidecar"
                    : "cannot read anchor body in the canonical cell";
        }
        if (l_why && a_reason && a_reason_size)
            snprintf(a_reason, a_reason_size, "%s", l_why);
    }
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(a_blocks);
    l_pvt->sidecar_result = l_result;
    if (l_result == DAP_CHAIN_STATE_INVALID
            || (l_result == DAP_CHAIN_STATE_INCOMPATIBLE && !a_ctx->scan.header.records_count)) {
        // The file itself was rejected, including a foreign net/cell. A valid
        // prefix that merely disagrees with the ledger anchor is not corrupt.
        char *l_path = dap_chain_state_path(l_state);
        if (l_path && s_blocks_quarantine_sidecar(a_blocks->chain, l_path, a_reason))
            l_pvt->sidecar_result = DAP_CHAIN_STATE_ABSENT;
        else {
            l_pvt->sidecar_result = DAP_CHAIN_STATE_IO;
            dap_chain_state_disable_writes(l_state);
        }
        DAP_DELETE(l_path);
    } else if (l_result == DAP_CHAIN_STATE_IO || l_result == DAP_CHAIN_STATE_RESOURCE)
        dap_chain_state_disable_writes(l_state);
    if (a_ctx->scan.header.records_count)
        l_pvt->sidecar_scan = a_ctx->scan;
    l_pvt->state_loaded = true;
    return l_result;
}

int dap_chain_cs_blocks_stage_sidecar(dap_chain_t *a_chain, uint64_t a_anchor,
        const dap_chain_hash_fast_t *a_anchor_hash, char *a_reason, size_t a_reason_size)
{
    if (!s_is_blocks_chain(a_chain) || !a_anchor || !a_anchor_hash)
        return DAP_CHAIN_STATE_RESOURCE;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(l_blocks);
    if (l_pvt->state_loaded) {
        s_blocks_restore_ctx_t *l_staged = l_pvt->staged_sidecar;
        if (l_staged && l_staged->anchor_num == a_anchor
                && dap_hash_fast_compare(&l_staged->scan.anchor.hash, a_anchor_hash))
            return 0;
        if (a_reason && a_reason_size)
            snprintf(a_reason, a_reason_size, "sidecar was already rejected or does not match this anchor");
        return l_pvt->sidecar_result ? l_pvt->sidecar_result : DAP_CHAIN_STATE_INCOMPATIBLE;
    }
    s_blocks_restore_ctx_t *l_ctx = DAP_NEW_Z(s_blocks_restore_ctx_t);
    if (!l_ctx)
        return DAP_CHAIN_STATE_RESOURCE;
    l_ctx->cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    l_ctx->anchor_num = a_anchor;
    if (!s_blocks_cell_size(l_ctx->cell, &l_ctx->file_size)) {
        if (a_reason && a_reason_size)
            snprintf(a_reason, a_reason_size, "canonical cell is unavailable");
        DAP_DELETE(l_ctx);
        return DAP_CHAIN_STATE_IO;
    }
    dap_chain_state_result_t l_result = s_blocks_scan_sidecar(l_blocks, l_ctx, a_anchor_hash, a_reason, a_reason_size);
    if (l_result) {
        s_blocks_restore_ctx_clear(l_ctx);
        DAP_DELETE(l_ctx);
    } else
        l_pvt->staged_sidecar = l_ctx;
    return l_result;
}

static int64_t s_blocks_publish_restore(dap_chain_t *a_chain, s_blocks_restore_ctx_t *a_ctx,
        uint64_t *a_resume_offset)
{
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(DAP_CHAIN_CS_BLOCKS(a_chain));
    if (!a_ctx->blocks || !a_ctx->resume_offset)
        return DAP_CHAIN_STATE_RESOURCE;
    s_blocks_wrlock(l_pvt);
    if (l_pvt->blocks) {
        s_blocks_unlock(l_pvt);
        return DAP_CHAIN_STATE_INCOMPATIBLE;
    }
    l_pvt->blocks = a_ctx->blocks;
    l_pvt->blocks_num = a_ctx->blocks_num;
    a_ctx->blocks = a_ctx->blocks_num = NULL;
    atomic_store(&l_pvt->blocks_count, a_ctx->anchor_num);
    a_chain->atom_num_last = a_ctx->anchor_num;
    l_pvt->index_restored = true;
    *a_resume_offset = a_ctx->resume_offset;
    s_blocks_unlock(l_pvt);
    return (int64_t)a_ctx->anchor_num;
}

// The records the ledger snapshot's blocks_index section carried are taken from
// the ledger (dap_ledger_snapshot_blocks_index_take) inside the dispatcher
// below: the section's load callback runs while the snapshot payload is parsed -
// before the chains start - so the buffer is ready when the cell loader asks for
// the no-scan resume point (the same lifecycle the datum_links section has).

static int s_blocks_index_rec_cmp(const void *a_a, const void *a_b)
{
    const dap_chain_cs_blocks_index_rec_t *l_a = a_a, *l_b = a_b;
    return l_a->num < l_b->num ? -1 : (l_a->num > l_b->num ? 1 : 0);
}

int dap_chain_cs_blocks_index_dump_records(dap_chain_t *a_chain,
        dap_chain_cs_blocks_index_dump_cb_t a_cb, void *a_arg)
{
    if (!a_chain || !a_cb || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_block_cache_t *l_bc = NULL, *l_tmp = NULL;
    int l_ret = 0;
    s_blocks_rdlock(PVT(l_blocks));
    HASH_ITER (hh, PVT(l_blocks)->blocks, l_bc, l_tmp) {
        // A body nobody can locate on demand is dead weight in the section: the
        // restored cache would carry an entry it cannot serve. Blocks accepted
        // from the network before the loader published their offset are such a
        // case; the tail above the anchor is re-indexed on the next save anyway.
        if (!l_bc->file_offset || !l_bc->cell)
            continue;
        dap_chain_cs_blocks_index_rec_t l_rec = {
            .num = l_bc->block_number,
            .ts = (uint64_t)l_bc->ts_created,
            .offset = l_bc->file_offset,
            .size = (uint32_t)l_bc->block_size,
            .datum_count = (uint16_t)l_bc->datum_count,
        };
        memcpy(l_rec.hash, &l_bc->block_hash, sizeof(l_rec.hash));
        memcpy(l_rec.prev_hash, &l_bc->prev_hash, sizeof(l_rec.prev_hash));
        if (!a_cb(&l_rec, a_arg)) {
            l_ret = -2;
            break;
        }
    }
    s_blocks_unlock(PVT(l_blocks));
    return l_ret;
}

// Second source for the no-scan start: the ledger snapshot's own block index.
// Validates the records against the snapshot anchor and the cell file, rebuilds
// the thin block cache, marks the index restored (the datum index is then
// rebuilt from the snapshot's atom links by the regular post-load path) and
// self-heals a missing sidecar by re-indexing the restored records into it.
int64_t dap_chain_cs_blocks_restore_index_from_records(dap_chain_t *a_chain,
        dap_chain_cs_blocks_index_rec_t *a_records, size_t a_count,
        uint64_t *a_resume_offset)
{
    if (!a_chain || !a_resume_offset || !s_is_blocks_chain(a_chain))
        return -1;
    if (!a_records || !a_count)
        return -21;   // this snapshot carries no blocks_index section
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    if (!l_ledger || !dap_ledger_snapshot_full_apply_enabled(l_ledger))
        return -22;
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    if (!l_cell || !l_cell->file_storage)
        return -23;
    uint64_t l_anchor_num = 0;
    dap_chain_hash_fast_t l_anchor_hash = {};
    if (!dap_ledger_snapshot_skip_get(l_ledger, &l_anchor_num, &l_anchor_hash) || !l_anchor_num)
        return -24;   // the ledger snapshot carries no anchor to restore up to

    s_blocks_restore_ctx_t l_ctx = { .cell = l_cell, .anchor_num = l_anchor_num };
    if (a_count != l_anchor_num || !s_blocks_cell_size(l_cell, &l_ctx.file_size))
        return -25;
    dap_chain_cs_blocks_index_rec_t *l_records = a_records;
    qsort(l_records, a_count, sizeof(*l_records), s_blocks_index_rec_cmp);
    for (size_t i = 0; i < a_count; ++i) {
        const dap_chain_cs_blocks_index_rec_t *l_rec = &l_records[i];
        dap_chain_state_rec_t l_item = { .num = l_rec->num, .ts = l_rec->ts,
            .size = l_rec->size, .offset = l_rec->offset, .datum_count = l_rec->datum_count };
        memcpy(&l_item.hash, l_rec->hash, sizeof(l_item.hash));
        memcpy(&l_item.prev_hash, l_rec->prev_hash, sizeof(l_item.prev_hash));
        if (l_item.num != i + 1 || !l_item.size || dap_hash_fast_is_blank(&l_item.hash)
                || !s_blocks_restore_rec_cb(&l_ctx, &l_item)) {
            s_blocks_restore_ctx_clear(&l_ctx);
            return l_ctx.result ? l_ctx.result : DAP_CHAIN_STATE_INCOMPATIBLE;
        }
        l_ctx.scan.anchor = l_item;
    }
    int64_t l_rc = DAP_CHAIN_STATE_INCOMPATIBLE;
    if (dap_hash_fast_compare(&l_ctx.scan.anchor.hash, &l_anchor_hash)
            && !(l_rc = s_blocks_anchor_matches(&l_ctx)))
        l_rc = s_blocks_publish_restore(a_chain, &l_ctx, a_resume_offset);
    s_blocks_restore_ctx_clear(&l_ctx);
    if (l_rc < 0)
        return l_rc;
    if (*a_resume_offset == l_ctx.file_size)
        dap_ledger_snapshot_skip_consume(l_ledger);

    // Rebuild only an absent/rejected index, never one whose I/O failed.
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(l_blocks);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    if (l_state && (l_pvt->sidecar_result == DAP_CHAIN_STATE_ABSENT
            || l_pvt->sidecar_result == DAP_CHAIN_STATE_INCOMPATIBLE)) {
        if (l_pvt->sidecar_result == DAP_CHAIN_STATE_INCOMPATIBLE)
            dap_chain_state_prepare_rebuild(l_state, &l_pvt->sidecar_scan);
        for (size_t i = 0; i < a_count; ++i) {
            const dap_chain_cs_blocks_index_rec_t *l_rec = &l_records[i];
            dap_chain_hash_fast_t l_hash = {}, l_prev = {};
            memcpy(&l_hash, l_rec->hash, sizeof(l_hash));
            memcpy(&l_prev, l_rec->prev_hash, sizeof(l_prev));
            dap_chain_state_note_block(l_state, l_rec->num, l_anchor_num,
                    (time_t)l_rec->ts, l_rec->size, l_rec->offset,
                    &l_hash, &l_prev, true, l_rec->datum_count);
        }
        if (!dap_chain_state_flush(l_state, true))
            log_it(L_NOTICE, "Chain state: re-indexed %zu restored records into the sidecar "
                   "from the ledger snapshot's block index", a_count);
    }
    return (int64_t)a_count;
}

int64_t dap_chain_cs_blocks_restore_index(dap_chain_t *a_chain, uint64_t *a_resume_offset)
{
    if (!a_resume_offset || !s_is_blocks_chain(a_chain))
        return DAP_CHAIN_STATE_RESOURCE;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(l_blocks);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    uint64_t l_anchor = 0;
    dap_chain_hash_fast_t l_hash = {};
    char l_reason[160] = {};
    bool l_have_anchor = dap_ledger_snapshot_skip_get(l_ledger, &l_anchor, &l_hash);
    if (!dap_ledger_snapshot_full_apply_enabled(l_ledger) || !l_have_anchor) {
        s_blocks_discard_staged(l_blocks);
        if (!l_pvt->state_loaded) {
            s_blocks_restore_ctx_t l_ctx = {};
            s_blocks_scan_sidecar(l_blocks, &l_ctx, NULL, l_reason, sizeof(l_reason));
        }
        if (l_pvt->sidecar_scan.header.records_count && l_pvt->sidecar_result != DAP_CHAIN_STATE_IO
                && l_pvt->sidecar_result != DAP_CHAIN_STATE_RESOURCE)
            dap_chain_state_prepare_rebuild(l_state, &l_pvt->sidecar_scan);
        if (l_pvt->sidecar_result == DAP_CHAIN_STATE_IO)
            log_it(L_WARNING, "Chain %s: sidecar left untouched after I/O failure%s%s",
                   a_chain->name, *l_reason ? ": " : "", l_reason);
        // With legacy GlobalDB ledger caching, retain verification skip, but
        // only if the legacy ledger is present and the cell agrees with its index.
        if (l_ledger && dap_ledger_cache_enabled(l_ledger) && !dap_ledger_snapshot_mode(l_ledger)
                && !l_pvt->sidecar_result && l_pvt->sidecar_scan.first.num == 1) {
            s_blocks_restore_ctx_t l_ctx = { .cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id) };
            l_ctx.scan.anchor = l_pvt->sidecar_scan.last;
            const dap_chain_state_rec_t *l_tip = &l_ctx.scan.anchor;
            if (s_blocks_cell_size(l_ctx.cell, &l_ctx.file_size)
                    && l_tip->offset >= dap_chain_cell_first_atom_offset() && l_tip->offset <= l_ctx.file_size
                    && l_tip->size <= l_ctx.file_size - l_tip->offset && !s_blocks_anchor_matches(&l_ctx))
                dap_ledger_snapshot_skip_set(l_ledger, l_tip->num, &l_tip->hash);
        }
        if (l_have_anchor)
            dap_ledger_snapshot_skip_consume(l_ledger);
        return -9;   // no complete anchored snapshot; replay canonical cells
    }

    int64_t l_rc = dap_chain_cs_blocks_stage_sidecar(a_chain, l_anchor, &l_hash, l_reason, sizeof(l_reason));
    dap_chain_cs_blocks_index_rec_t *l_records = NULL;
    size_t l_count = dap_ledger_snapshot_blocks_index_take(l_ledger, &l_records);
    s_blocks_restore_ctx_t *l_ctx = l_pvt->staged_sidecar;
    if (!l_rc && l_ctx) {
        l_rc = s_blocks_publish_restore(a_chain, l_ctx, a_resume_offset);
        if (l_rc >= 0) {
            dap_chain_state_tx_count_set(l_state, l_ctx->scan.header.tx_count);
            if (dap_chain_state_adopt_file(l_state, &l_ctx->scan))
                log_it(L_WARNING, "Chain %s: validated sidecar is not writable; keeping it untouched", a_chain->name);
            if (*a_resume_offset == l_ctx->file_size)
                dap_ledger_snapshot_skip_consume(l_ledger);
        }
    }
    s_blocks_discard_staged(l_blocks);
    if (l_rc < 0) {
        int64_t l_rc_snap = dap_chain_cs_blocks_restore_index_from_records(a_chain,
                l_records, l_count, a_resume_offset);
        if (l_rc_snap >= 0)
            l_rc = l_rc_snap;
        else {
            log_it(L_ERROR, "Chain %s: loaded snapshot has no usable block index (sidecar %lld, embedded %lld): %s",
                   a_chain->name, (long long)l_rc, (long long)l_rc_snap, l_reason);
            l_rc = DAP_CHAIN_RESTORE_INDEX_FAILED;
        }
    }
    DAP_DELETE(l_records);
    return l_rc;
}

uint64_t dap_chain_cs_blocks_number_by_hash(dap_chain_t *a_chain, const dap_hash_fast_t *a_block_hash)
{
    if (!a_chain || !a_block_hash || !s_is_blocks_chain(a_chain))
        return 0;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_block_cache_t *l_bc = NULL;
    dap_hash_fast_t l_hash = *a_block_hash;
    s_blocks_hash_find_locked(l_blocks, &l_hash, &l_bc);
    return l_bc ? l_bc->block_number : 0;
}

bool dap_chain_cs_blocks_hash_by_num(dap_chain_t *a_chain, uint64_t a_block_num,
                                     dap_chain_hash_fast_t *a_block_hash)
{
    if (!a_chain || !a_block_hash || !s_is_blocks_chain(a_chain))
        return false;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    // No by-number index over the cache; the walk runs only when the ledger
    // snapshot has to anchor below the tip (a datum failed to apply), which is
    // rare and happens on a save timer, not on a hot path.
    bool l_found = false;
    s_blocks_rdlock(PVT(l_blocks));
    dap_chain_block_cache_t *l_bc = NULL, *l_tmp = NULL;
    HASH_ITER(hh, PVT(l_blocks)->blocks, l_bc, l_tmp) {
        if (l_bc->block_number == a_block_num) {
            *a_block_hash = l_bc->block_hash;
            l_found = true;
            break;
        }
    }
    s_blocks_unlock(PVT(l_blocks));
    return l_found;
}

int dap_chain_cs_blocks_datum_at(dap_chain_t *a_chain, const dap_chain_hash_fast_t *a_atom_hash,
                                 uint32_t a_datum_idx, dap_chain_datum_t **a_datum, size_t *a_size)
{
    if (!a_chain || !a_atom_hash || !a_datum || !a_size || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_block_cache_t *l_bc = NULL;
    s_blocks_rdlock(PVT(l_blocks));
    HASH_FIND(hh, PVT(l_blocks)->blocks, a_atom_hash, sizeof(*a_atom_hash), l_bc);
    if (l_bc && !l_bc->parsed) {
        // Thin entry: parse on demand under the write lock (ensure mutates it).
        s_blocks_unlock(PVT(l_blocks));
        dap_chain_block_cache_ensure(l_bc);
        s_blocks_rdlock(PVT(l_blocks));
        l_bc = NULL;
        HASH_FIND(hh, PVT(l_blocks)->blocks, a_atom_hash, sizeof(*a_atom_hash), l_bc);
    }
    if (l_bc && l_bc->datum && a_datum_idx < l_bc->datum_count && l_bc->datum[a_datum_idx]) {
        *a_datum = l_bc->datum[a_datum_idx];
        *a_size = dap_chain_datum_size(*a_datum);
        s_blocks_unlock(PVT(l_blocks));
        return 0;
    }
    s_blocks_unlock(PVT(l_blocks));
    // Thin block-cache entry (no scan): the caller can read the cell file by the
    // chain-state offset, or wait for the tail/catch-up to attach it.
    return -2;
}


int dap_chain_cs_blocks_datum_location(dap_chain_t *a_chain, const dap_hash_fast_t *a_hash,
                                       dap_chain_hash_fast_t *a_atom_hash, uint32_t *a_datum_idx)
{
    if (!a_chain || !a_hash || !a_atom_hash || !a_datum_idx || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    dap_chain_state_datum_t l_rec = {};
    if (!l_state || !dap_chain_state_datum_find(l_state, a_hash, &l_rec))
        return -2;
    *a_atom_hash = l_rec.block_hash;
    *a_datum_idx = l_rec.datum_index;
    return 0;
}

// ---------------------------------------------------------------------------
// Deferred replay of the datums the legacy fleet applied and this replay did
// not. The chain file keeps atoms in ARRIVAL order, so a transaction whose
// parent sits in an earlier block can be replayed before that parent - the walk
// then answers "previous not found" (code 24) and the datum, and everything
// spending its outputs, is lost even though the rest of the network applied it
// long ago (the legacy nodes process live arrival, where the parent was there).
//
// [ledger] replay_retry_list names the datums the legacy ledgers carry. Once
// the whole file is in the ledger their parents are present, so each is applied
// again: a parent that was replayed later is found, a parent that was itself
// deferred is applied first in an earlier round. Rounds repeat until a pass
// makes no progress; whatever still fails is named and left rejected.
// ---------------------------------------------------------------------------
typedef struct s_replay_retry_key {
    uint64_t num;
    size_t idx;
} dap_chain_cs_blocks_retry_key_t;

static int s_replay_retry_key_cmp(const void *a_a, const void *a_b)
{
    const dap_chain_cs_blocks_retry_key_t *l_a = a_a, *l_b = a_b;
    return l_a->num < l_b->num ? -1 : (l_a->num > l_b->num ? 1 : 0);
}


// ---------------------------------------------------------------------------
// Fork compaction. The cell file keeps every atom ever accepted, including the
// branches consensus abandoned: two repair nodes carry ~6-7 GB of them, more
// than a clean fleet node's whole chain. `block compact` leaves a request next
// to the chain data; the next start rewrites the file keeping
//   * the main branch (walked from the sidecar's tip through prev_hash) and
//   * every atom carrying a datum named in the union lists - those live on
//     abandoned branches on purpose (the walk met them before their parent),
//     and the deferred replay cannot find them anywhere else: dropping them
//     would silently undo the union.
// Everything else goes. The sidecar and the ledger snapshot are dropped with
// it, so the very same start rebuilds both from the compacted file.
// ---------------------------------------------------------------------------
typedef struct s_compact_atom {
    dap_chain_hash_fast_t hash;
    dap_chain_hash_fast_t prev;
    uint64_t atom_offset;      // payload position inside the cell file
    uint64_t atom_size;
    uint32_t height;           // 0 = not resolved, else 1 + height(prev)
    UT_hash_handle hh;
} s_compact_atom_t;

static void s_compact_atoms_free(s_compact_atom_t **a_map)
{
    s_compact_atom_t *l_it, *l_tmp;
    HASH_ITER(hh, *a_map, l_it, l_tmp) {
        HASH_DEL(*a_map, l_it);
        DAP_DELETE(l_it);
    }
    *a_map = NULL;
}

// Datum hashes named by the chain's union lists, so the atoms that carry them
// survive the rewrite.
static size_t s_compact_list_hashes(dap_chain_t *a_chain, s_compact_atom_t **a_set)
{
    const char *l_keys[] = { "accept_double_spend_list", "replay_retry_list", "hard_accept_list" };
    size_t l_added = 0;
    for (size_t k = 0; k < sizeof(l_keys) / sizeof(*l_keys); ++k) {
        uint16_t l_n = 0;
        const char **l_arr = dap_config_get_array_str(a_chain->config, "ledger", l_keys[k], &l_n);
        for (uint16_t i = 0; l_arr && i < l_n; ++i) {
            dap_chain_hash_fast_t l_hash = {};
            if (dap_chain_hash_fast_from_str(l_arr[i], &l_hash))
                continue;                       // 0 = parsed
            s_compact_atom_t *l_it = NULL;
            HASH_FIND(hh, *a_set, &l_hash, sizeof(l_hash), l_it);
            if (l_it)
                continue;
            l_it = DAP_NEW_Z(s_compact_atom_t);
            if (!l_it)
                break;
            l_it->hash = l_hash;
            HASH_ADD(hh, *a_set, hash, sizeof(l_hash), l_it);
            ++l_added;
        }
    }
    return l_added;
}

int dap_chain_cs_blocks_compact_forks(dap_chain_t *a_chain, char *a_out, size_t a_out_size)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    if (!l_cell || !*l_cell->file_storage_path)
        return -2;
    const char *l_path = l_cell->file_storage_path;
    FILE *l_src = fopen(l_path, "rb");
    if (!l_src) {
        log_it(L_ERROR, "Chain %s: can't open %s for compaction", a_chain->name, l_path);
        return -4;
    }
    // The atom stream starts right after the file header: each atom is a length
    // prefix followed by its body. dap_chain_cell_first_atom_offset() points one
    // atom deeper - at the first atom's BODY - and using it here made pass 1
    // read the first atom's body bytes as a length (a 7.9 GB "atom" and a
    // desynced walk that bailed without its summary).
    size_t l_hdr_size = dap_chain_cell_file_header_size();
    uint8_t *l_hdr = DAP_NEW_Z_SIZE(uint8_t, l_hdr_size);
    if (!l_hdr || fread(l_hdr, 1, l_hdr_size, l_src) != l_hdr_size) {
        DAP_DELETE(l_hdr);
        fclose(l_src);
        log_it(L_ERROR, "Chain %s: can't read the cell header, compaction skipped", a_chain->name);
        return -5;
    }
    // Pass 1: index every atom (hash -> prev, offset, size).
    s_compact_atom_t *l_atoms = NULL;
    uint64_t l_pos = l_hdr_size, l_total = 0, l_bytes = 0;
    for (;;) {
        uint64_t l_len = 0;
        if (fread(&l_len, 1, sizeof(l_len), l_src) != sizeof(l_len) || !l_len)
            break;
        dap_chain_block_t *l_block = DAP_NEW_SIZE(dap_chain_block_t, l_len);
        if (!l_block) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            break;
        }
        if (fread(l_block, 1, l_len, l_src) != l_len) {
            DAP_DELETE(l_block);
            break;
        }
        s_compact_atom_t *l_atom = DAP_NEW_Z(s_compact_atom_t);
        if (!l_atom) {
            DAP_DELETE(l_block);
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            break;
        }
        dap_hash_fast(l_block, l_len, &l_atom->hash);
        dap_hash_fast_t l_prev = {};
        if (!dap_chain_block_meta_extract(l_block, l_len, &l_prev, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL))
            l_atom->prev = l_prev;
        l_atom->atom_offset = l_pos + sizeof(l_len);
        l_atom->atom_size = l_len;
        HASH_ADD(hh, l_atoms, hash, sizeof(dap_chain_hash_fast_t), l_atom);
        DAP_DELETE(l_block);
        l_pos += sizeof(l_len) + l_len;
        ++l_total;
        l_bytes += l_len;
    }
    // Height of every atom: 1 + height(prev), genesis = 1. The sidecar cannot be
    // trusted here - the very load that calls this rewrites it and it can be
    // partial - so the graph is derived from the atoms themselves. A few
    // forward passes are enough: the file is in arrival order, so a parent is
    // normally indexed before its child; stragglers resolve on the next pass.
    // The tip is the highest atom and its ancestry is the main branch.
    for (int l_round = 0; l_round < 8; ++l_round) {
        bool l_changed = false;
        s_compact_atom_t *l_it2 = NULL, *l_tmp2 = NULL;
        HASH_ITER(hh, l_atoms, l_it2, l_tmp2) {
            if (l_it2->height)
                continue;
            if (dap_hash_fast_is_blank(&l_it2->prev)) {
                l_it2->height = 1;
                l_changed = true;
                continue;
            }
            s_compact_atom_t *l_parent = NULL;
            HASH_FIND(hh, l_atoms, &l_it2->prev, sizeof(dap_chain_hash_fast_t), l_parent);
            if (l_parent && l_parent->height) {
                l_it2->height = l_parent->height + 1;
                l_changed = true;
            }
        }
        if (!l_changed)
            break;
    }
    s_compact_atom_t *l_tip_atom = NULL, *l_it3 = NULL, *l_tmp3 = NULL;
    HASH_ITER(hh, l_atoms, l_it3, l_tmp3)
        if (!l_tip_atom || l_it3->height > l_tip_atom->height)
            l_tip_atom = l_it3;
    if (!l_tip_atom) {
        log_it(L_WARNING, "Chain %s: no atoms to compact", a_chain->name);
        DAP_DELETE(l_hdr);
        fclose(l_src);
        return -3;
    }
    // Main branch: walk prev_hash from the tip down to the genesis atom. One
    // marker entry per atom - rewriting the key of an entry already in the hash
    // corrupts the table.
    s_compact_atom_t *l_main = NULL, *l_cur = l_tip_atom;
    size_t l_main_n = 0;
    while (l_cur) {
        s_compact_atom_t *l_mark = DAP_NEW_Z(s_compact_atom_t);
        if (!l_mark)
            break;
        l_mark->hash = l_cur->hash;
        HASH_ADD(hh, l_main, hash, sizeof(dap_chain_hash_fast_t), l_mark);
        ++l_main_n;
        if (dap_hash_fast_is_blank(&l_cur->prev))
            break;
        s_compact_atom_t *l_next = NULL;
        HASH_FIND(hh, l_atoms, &l_cur->prev, sizeof(dap_chain_hash_fast_t), l_next);
        l_cur = l_next;
    }
    s_compact_atom_t *l_keep_datums = NULL;
    size_t l_keep_hashes = s_compact_list_hashes(a_chain, &l_keep_datums);
    // Pass 2: write the kept atoms, header first.
    char *l_tmp_path = dap_strdup_printf("%s.compact.tmp", l_path);
    FILE *l_dst = l_tmp_path ? fopen(l_tmp_path, "wb") : NULL;
    if (!l_dst) {
        log_it(L_ERROR, "Chain %s: can't create %s", a_chain->name, l_tmp_path ? l_tmp_path : "-");
        DAP_DELETE(l_tmp_path);
        s_compact_atoms_free(&l_atoms);
        s_compact_atoms_free(&l_main);
        s_compact_atoms_free(&l_keep_datums);
        DAP_DELETE(l_hdr);
        fclose(l_src);
        return -6;
    }
    fwrite(l_hdr, 1, l_hdr_size, l_dst);
    fseek(l_src, (long)l_hdr_size, SEEK_SET);
    uint64_t l_kept = 0, l_kept_bytes = 0, l_dropped = 0, l_drop_bytes = 0;
    s_compact_atom_t *l_it = NULL;
    dap_chain_block_t *l_block = NULL;
    uint64_t l_block_cap = 0;                       // l_block's allocation, grown on demand
    for (;;) {
        uint64_t l_len = 0;
        if (fread(&l_len, 1, sizeof(l_len), l_src) != sizeof(l_len) || !l_len)
            break;
        if (l_len > l_block_cap) {
            dap_chain_block_t *l_grown = l_block
                    ? DAP_REALLOC_COUNT(l_block, l_len)
                    : DAP_NEW_SIZE(dap_chain_block_t, l_len);
            if (!l_grown) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                break;
            }
            l_block = l_grown;
            l_block_cap = l_len;
        }
        bool l_keep = false;
        if (l_block && fread(l_block, 1, l_len, l_src) == l_len) {
            dap_chain_hash_fast_t l_hash = {};
            dap_hash_fast(l_block, l_len, &l_hash);
            HASH_FIND(hh, l_main, &l_hash, sizeof(l_hash), l_it);
            l_keep = l_it != NULL;
            if (!l_keep && l_keep_hashes) {
                size_t l_n = 0;
                dap_chain_datum_t **l_datums = dap_chain_block_get_datums(l_block, l_len, &l_n);
                for (size_t i = 0; l_datums && i < l_n && !l_keep; ++i) {
                    dap_chain_hash_fast_t l_dh = {};
                    dap_chain_datum_calc_hash(l_datums[i], &l_dh);
                    s_compact_atom_t *l_hit = NULL;
                    HASH_FIND(hh, l_keep_datums, &l_dh, sizeof(l_dh), l_hit);
                    l_keep = l_hit != NULL;
                }
                DAP_DELETE(l_datums);
            }
        } else {
            log_it(L_ERROR, "Chain %s: unreadable atom body at source offset %" DAP_UINT64_FORMAT_U
                   " (len %" DAP_UINT64_FORMAT_U "), compaction aborted, the original file is untouched",
                   a_chain->name, (uint64_t)ftell(l_src) - l_len, l_len);
            fclose(l_dst);
            fclose(l_src);
            DAP_DELETE(l_tmp_path);
            DAP_DELETE(l_block);
            s_compact_atoms_free(&l_atoms);
            s_compact_atoms_free(&l_main);
            s_compact_atoms_free(&l_keep_datums);
            DAP_DELETE(l_hdr);
            return -7;
        }
        if (l_keep) {
            fwrite(&l_len, 1, sizeof(l_len), l_dst);
            fwrite(l_block, 1, l_len, l_dst);
            ++l_kept;
            l_kept_bytes += l_len;
        } else {
            ++l_dropped;
            l_drop_bytes += l_len;
        }
    }
    fflush(l_dst);
    fsync(fileno(l_dst));
    fclose(l_dst);
    fclose(l_src);
    DAP_DELETE(l_block);
    s_compact_atoms_free(&l_atoms);
    s_compact_atoms_free(&l_main);
    s_compact_atoms_free(&l_keep_datums);
    if (l_dropped) {
        // Keep the original until the operator confirms: renaming is atomic,
        // and the next start rebuilds the index and the ledger from the new file.
        char *l_bak = dap_strdup_printf("%s.precompact", l_path);
        if (l_bak && rename(l_path, l_bak) == 0 && rename(l_tmp_path, l_path) == 0) {
            log_it(L_NOTICE, "Chain %s: fork compaction kept %" DAP_UINT64_FORMAT_U " of %" DAP_UINT64_FORMAT_U
                   " atoms (%" DAP_UINT64_FORMAT_U " of %" DAP_UINT64_FORMAT_U " bytes; %" DAP_UINT64_FORMAT_U
                   " atoms / %" DAP_UINT64_FORMAT_U " bytes dropped, main branch %zu), original kept as %s",
                   a_chain->name, l_kept, l_total, l_kept_bytes, l_bytes, l_dropped, l_drop_bytes, l_main_n, l_bak);
            if (a_out && a_out_size)
                snprintf(a_out, a_out_size, "kept %" DAP_UINT64_FORMAT_U "/%" DAP_UINT64_FORMAT_U
                         " atoms, dropped %" DAP_UINT64_FORMAT_U " atoms / %" DAP_UINT64_FORMAT_U " bytes",
                         l_kept, l_total, l_dropped, l_drop_bytes);
        } else {
            log_it(L_ERROR, "Chain %s: can't replace the cell file with the compacted one", a_chain->name);
        }
        DAP_DELETE(l_bak);
    } else {
        unlink(l_tmp_path);
        log_it(L_NOTICE, "Chain %s: nothing to compact (no atoms outside the main branch)", a_chain->name);
        if (a_out && a_out_size)
            snprintf(a_out, a_out_size, "nothing to compact");
    }
    DAP_DELETE(l_tmp_path);
    DAP_DELETE(l_hdr);
    return (int)l_dropped;
}

// Called only after the shared reader conclusively rejects the derived file.
static bool s_blocks_quarantine_sidecar(dap_chain_t *a_chain, const char *a_path, const char *a_reason)
{
    const char *l_base = strrchr(a_path, '/');
    if (!l_base)
        return false;
    size_t l_len = (size_t)(l_base++ - a_path);
    char *l_dir = dap_strdup_printf("%.*s", (int)l_len, a_path);
    char *l_q = dap_strdup_printf("%s.quarantined-%" DAP_UINT64_FORMAT_U, a_path, (uint64_t)dap_nanotime_now());
    const char *l_reason = a_reason && *a_reason ? a_reason : "invalid index";
    if (!l_dir || !l_q || rename(a_path, l_q)) {
        log_it(L_ERROR, "Chain %s: block index %s is unusable (%s) and can't be set aside: %s",
               a_chain->name, a_path, l_reason, dap_strerror(errno));
        DAP_DELETE(l_dir);
        DAP_DELETE(l_q);
        return false;
    }
    log_it(L_WARNING, "Chain %s: block index %s is unusable (%s) - set aside as %s",
           a_chain->name, a_path, l_reason, l_q);
    // Keep the three newest quarantined files, drop older ones.
    {
        typedef struct { char *path; uint64_t ts; } q_rec_t;
        q_rec_t l_qs[64];
        size_t l_qn = 0, l_base_len = strlen(l_base);
        const char l_suffix[] = ".quarantined-";
        DIR *l_d = opendir(l_dir[0] ? l_dir : "/");
        struct dirent *l_e = NULL;
        while (l_d && (l_e = readdir(l_d)) && l_qn < 64) {
            if (strncmp(l_e->d_name, l_base, l_base_len)
                    || strncmp(l_e->d_name + l_base_len, l_suffix, sizeof(l_suffix) - 1))
                continue;
            const char *l_ts = l_e->d_name + l_base_len + sizeof(l_suffix) - 1;
            char *l_end;
            l_qs[l_qn].ts = strtoull(l_ts, &l_end, 10);
            if (l_end == l_ts || *l_end)
                continue;
            l_qs[l_qn].path = dap_strdup_printf("%s/%s", l_dir, l_e->d_name);
            if (l_qs[l_qn].path)
                ++l_qn;
        }
        if (l_d)
            closedir(l_d);
        // Newest first.
        for (size_t i = 0; i < l_qn; ++i)
            for (size_t j = i + 1; j < l_qn; ++j)
                if (l_qs[j].ts > l_qs[i].ts) {
                    q_rec_t l_t = l_qs[i]; l_qs[i] = l_qs[j]; l_qs[j] = l_t;
                }
        for (size_t i = 3; i < l_qn; ++i) {
            unlink(l_qs[i].path);
            log_it(L_NOTICE, "Chain %s: dropped an old quarantined block index %s", a_chain->name, l_qs[i].path);
        }
        for (size_t i = 0; i < l_qn; ++i)
            DAP_DELETE(l_qs[i].path);
    }
    DAP_DELETE(l_q);
    DAP_DELETE(l_dir);
    return true;
}

void dap_chain_cs_blocks_compact_on_request(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return;
    // Compaction runs after ledger snapshot init. Do not rewrite the cell
    // underneath an already accepted no-scan restore; the request stays queued.
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    uint64_t l_anchor;
    dap_chain_hash_fast_t l_hash;
    const char *l_storage = DAP_CHAIN_PVT(a_chain)->file_storage_dir;
    if (!l_storage || !*l_storage)
        return;
    char l_dir[MAX_PATH + 1] = {};
    dap_strncpy(l_dir, l_storage, sizeof(l_dir));
    size_t l_len = strlen(l_dir);
    while (l_len && l_dir[l_len - 1] == '/')
        l_dir[--l_len] = '\0';
    char *l_req = dap_strdup_printf("%s/compact.request", l_dir);
    if (!l_req || access(l_req, F_OK)) {
        DAP_DELETE(l_req);
        return;
    }
    if (l_net && dap_ledger_snapshot_skip_get(l_net->pub.ledger, &l_anchor, &l_hash)) {
        log_it(L_NOTICE, "Chain %s: compaction deferred; restart without snapshot cache to apply the request",
               a_chain->name);
        DAP_DELETE(l_req);
        return;
    }
    log_it(L_NOTICE, "Chain %s: fork compaction requested, rewriting the cell file", a_chain->name);
    dap_chain_cs_blocks_compact_forks(a_chain, NULL, 0);
    // The index and the ledger snapshot describe the old file: drop them so this
    // very start rebuilds both from the compacted one.
    dap_chain_cs_blocks_state_drop(a_chain);
    char *l_snap = dap_strdup_printf("%s/ledger-snapshot.bin", l_dir);
    if (l_snap) {
        if (!unlink(l_snap))
            log_it(L_NOTICE, "Chain %s: ledger snapshot dropped (%s), the next start rebuilds it", a_chain->name, l_snap);
        DAP_DELETE(l_snap);
    }
    unlink(l_req);
    DAP_DELETE(l_req);
}

int dap_chain_cs_blocks_replay_retry(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return 0;
    uint16_t l_n = 0;
    const char **l_list = dap_config_get_array_str(a_chain->config, "ledger", "replay_retry_list", &l_n);
    if (!l_list || !l_n)
        return 0;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    dap_hash_fast_t *l_hashes = DAP_NEW_Z_COUNT(dap_hash_fast_t, l_n);
    dap_hash_fast_t *l_atoms = DAP_NEW_Z_COUNT(dap_hash_fast_t, l_n);
    uint32_t *l_idxs = DAP_NEW_Z_COUNT(uint32_t, l_n);
    uint8_t *l_state = DAP_NEW_Z_COUNT(uint8_t, l_n);      // 0 todo, 1 applied, 2 hopeless
    if (!l_hashes || !l_atoms || !l_idxs || !l_state) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        DAP_DELETE(l_hashes); DAP_DELETE(l_atoms); DAP_DELETE(l_idxs); DAP_DELETE(l_state);
        return -1;
    }
    size_t l_parsed = 0;
    for (uint16_t i = 0; i < l_n; ++i) {
        if (dap_chain_hash_fast_from_str(l_list[i], &l_hashes[l_parsed]))
            continue;                          // 0 = parsed, non-zero = rejected string
        if (dap_chain_cs_blocks_datum_location(a_chain, &l_hashes[l_parsed], &l_atoms[l_parsed], &l_idxs[l_parsed]))
            l_state[l_parsed] = 2;             // no index record: nothing to locate it by
        ++l_parsed;
    }
    size_t l_applied = 0, l_pending = l_parsed;
    for (size_t i = 0; i < l_parsed; ++i)
        if (l_state[i] == 2) --l_pending;
    // Apply in block order: a parent lives in an earlier block than the child
    // that spends it, so this is the dependency order the walk failed to see.
    // A file whose numbers were reordered too still converges, one parent level
    // per extra round.
    dap_chain_cs_blocks_retry_key_t *l_keys = DAP_NEW_Z_COUNT(dap_chain_cs_blocks_retry_key_t, l_parsed);
    if (l_keys) {
        for (size_t i = 0; i < l_parsed; ++i) {
            l_keys[i].idx = i;
            l_keys[i].num = l_state[i] ? UINT64_MAX : dap_chain_cs_blocks_number_by_hash(a_chain, &l_atoms[i]);
        }
        qsort(l_keys, l_parsed, sizeof(*l_keys), s_replay_retry_key_cmp);
    }
    int l_rounds = 0;
    while (l_pending && l_rounds < 64) {
        size_t l_progress = 0;
        ++l_rounds;
        for (size_t k = 0; k < l_parsed; ++k) {
            size_t i = l_keys ? l_keys[k].idx : k;
            if (l_state[i]) continue;
            dap_chain_datum_t *l_datum = NULL;
            size_t l_datum_size = 0;
            if (dap_chain_cs_blocks_datum_at(a_chain, &l_atoms[i], l_idxs[i], &l_datum, &l_datum_size)) {
                l_state[i] = 2;
                --l_pending;
                continue;
            }
            dap_ledger_datum_iter_data_t l_index_data = {
                .token_ticker = "0", .action = DAP_CHAIN_TX_TAG_ACTION_UNKNOWN,
                .uid.uint64 = 0, .atom_hash = l_atoms[i] };
            // Same context as the walk: trusted replay keys its bypasses on it.
            dap_chain_net_replay_loader_push();
            dap_chain_net_replay_note_block(dap_chain_cs_blocks_number_by_hash(a_chain, &l_atoms[i]));
            int l_res = dap_chain_datum_add(a_chain, l_datum, l_datum_size, &l_hashes[i], &l_index_data);
            dap_chain_net_replay_loader_pop();
            if (!l_res || l_res == DAP_LEDGER_CHECK_ALREADY_CACHED) {
                l_state[i] = 1;
                ++l_applied;
                ++l_progress;
                --l_pending;
                // Only a datum this walk rejected is in the replay tally: an
                // already-cached one was never counted, and dropping a failure
                // for it would hide another datum's loss.
                if (l_ledger && l_res != DAP_LEDGER_CHECK_ALREADY_CACHED)
                    dap_ledger_replay_datum_recovered(l_ledger, &l_hashes[i]);
            } else if (l_res != DAP_CHAIN_CS_VERIFY_CODE_TX_NO_PREVIOUS) {
                // A different verdict now: the list is stale for this datum.
                l_state[i] = 2;
                --l_pending;
                if (l_applied + 8 < l_parsed)
                    log_it(L_WARNING, "Replay retry: datum %s still rejected, code %d",
                           dap_hash_fast_to_str_static(&l_hashes[i]), l_res);
            }
        }
        if (!l_progress)
            break;
    }
    size_t l_still = 0, l_named = 0;
    for (size_t i = 0; i < l_parsed; ++i)
        if (l_state[i] != 1) {
            ++l_still;
            if (l_named++ < 8)
                log_it(L_WARNING, "Replay retry: datum %s from block %s not applied (code 24 persists)",
                       dap_hash_fast_to_str_static(&l_hashes[i]),
                       dap_hash_fast_to_str_static(&l_atoms[i]));
        }
    log_it(l_still ? L_WARNING : L_NOTICE,
           "Replay retry [%s.%s]: %zu of %zu listed datums applied after the walk in %d round(s), %zu left rejected",
           a_chain->net_name, a_chain->name, l_applied, l_parsed, l_rounds, l_still);
    DAP_DELETE(l_hashes);
    DAP_DELETE(l_atoms);
    DAP_DELETE(l_idxs);
    DAP_DELETE(l_state);
    DAP_DELETE(l_keys);
    return (int)l_applied;
}

int dap_chain_cs_blocks_state_info(dap_chain_t *a_chain, char *a_buf, size_t a_buf_size)
{
    if (!a_chain)
        return -1;
    if (!a_buf || !a_buf_size)
        return -1;
    if (!s_is_blocks_chain(a_chain)) {
        snprintf(a_buf, a_buf_size, "chain %s does not use the blocks layer", a_chain->name);
        return -1;
    }
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    if (!l_blocks) {
        snprintf(a_buf, a_buf_size, "chain %s is not a blocks chain", a_chain->name);
        return -1;
    }
    s_blocks_rdlock(PVT(l_blocks));
    uint64_t l_count = PVT(l_blocks)->blocks_count;
    size_t l_forks = PVT(l_blocks)->forked_br_cnt;
    s_blocks_unlock(PVT(l_blocks));
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    size_t l_datum_count = l_state ? dap_chain_state_datum_count(l_state) : 0;
    int l_off = snprintf(a_buf, a_buf_size,
            "chain %s/%s: blocks %" DAP_UINT64_FORMAT_U ", tx %" DAP_UINT64_FORMAT_U
            ", datum_index %zu, forks %zu\n",
            a_chain->net_name, a_chain->name, l_count,
            l_state ? dap_chain_state_tx_count_get(l_state) : 0, l_datum_count, l_forks);
    if (l_off < 0)
        l_off = 0;
    // Body accounting: how many block bodies were parsed. They are served from a
    // read-only mapping of the cell file (dap_chain_cell_body_view), not from
    // heap copies - the mapping's pages are reclaimable by the kernel, so this
    // number no longer translates into RSS growth.
    if ((size_t)l_off < a_buf_size) {
        size_t l_parsed = 0, l_views = 0, l_window = 0;
        dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
        if (l_cell)
            dap_chain_cell_read_window_stats(l_cell, &l_window, &l_views);
        s_blocks_rdlock(PVT(l_blocks));
        for (dap_chain_block_cache_t *l_b = PVT(l_blocks)->blocks; l_b; l_b = l_b->hh.next)
            if (l_b->parsed)
                ++l_parsed;
        s_blocks_unlock(PVT(l_blocks));
        int l_wr = snprintf(a_buf + l_off, a_buf_size - l_off,
                "block bodies: parsed %zu (served from the cell mapping in place), "
                "read window %zu MB in %zu window(s)\n",
                l_parsed, l_window >> 20, l_views);
        if (l_wr > 0)
            l_off += l_wr;
    }
    if ((size_t)l_off < a_buf_size) {
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
        if (l_ledger && dap_ledger_snapshot_mode(l_ledger)) {
            int l_wr = snprintf(a_buf + l_off, a_buf_size - l_off,
                    "ledger_snapshot: complete %s, full_apply %s\n",
                    dap_ledger_snapshot_is_full(l_ledger) ? "yes" : "no",
                    dap_ledger_snapshot_full_apply_enabled(l_ledger) ? "on" : "off");
            if (l_wr > 0)
                l_off += l_wr;
        }
    }
    if ((size_t)l_off < a_buf_size && l_state)
        dap_chain_state_info(l_state, a_buf + l_off, a_buf_size - l_off);
    return 0;
}

int dap_chain_cs_blocks_state_verify(dap_chain_t *a_chain, char *a_buf, size_t a_buf_size)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    if (!a_chain || !a_buf || !a_buf_size)
        return -1;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = l_blocks ? s_chain_state_get(l_blocks) : NULL;
    dap_chain_state_scan_t l_scan;
    char l_reason[96] = {};
    int l_rc = dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason));
    if (l_rc) {
        char *l_path = l_state ? dap_chain_state_path(l_state) : NULL;
        snprintf(a_buf, a_buf_size, "sidecar %s: %s (code %d)", l_path ? l_path : "-", l_reason, l_rc);
        DAP_DELETE(l_path);
        return l_rc;
    }
    const dap_chain_state_hdr_t l_hdr = l_scan.header;
    uint64_t l_tip = 0;
    dap_hash_fast_t l_tip_hash = {};
    bool l_has_tip = dap_chain_cs_blocks_get_tip(a_chain, &l_tip, &l_tip_hash);
    // A sidecar BEHIND the in-memory tip is normal: records are appended as the
    // scan advances and the header/index is flushed periodically. Only an index
    // ahead of the chain, or a different hash at the same height, is a mismatch.
    if (l_has_tip && (l_hdr.last_block_num > l_tip
            || (l_hdr.last_block_num == l_tip
                && !dap_hash_fast_compare(&l_tip_hash, &l_hdr.last_block_hash)))) {
        snprintf(a_buf, a_buf_size,
                 "mismatch: sidecar tip %" DAP_UINT64_FORMAT_U " != in-memory tip %" DAP_UINT64_FORMAT_U,
                 l_hdr.last_block_num, l_tip);
        return -3;
    }
    char *l_cell_path = s_chain_cell_path(a_chain);
    FILE *l_cell = l_cell_path ? fopen(l_cell_path, "rb") : NULL;
    off_t l_cell_size = -1;
    if (l_cell) {
        if (fseeko(l_cell, 0, SEEK_END) == 0)
            l_cell_size = ftello(l_cell);
        fclose(l_cell);
    }
    DAP_DELETE(l_cell_path);
    if (l_cell_size < 0) {
        snprintf(a_buf, a_buf_size, "sidecar valid, but the cell file is missing");
        return -4;
    }
    // The last indexed record must point inside the cell file: this catches a
    // sidecar left over from another/rebuilt chain of the same id.
    dap_chain_state_rec_t l_last = l_scan.last;
    if (l_last.offset < dap_chain_cell_first_atom_offset() || l_last.offset > (uint64_t)l_cell_size
            || l_last.size > (uint64_t)l_cell_size - l_last.offset) {
        snprintf(a_buf, a_buf_size,
                 "mismatch: last record (block %" DAP_UINT64_FORMAT_U ", offset %" DAP_UINT64_FORMAT_U
                 ", size %" DAP_UINT64_FORMAT_U ") is past the cell file (%" DAP_UINT64_FORMAT_U " bytes)",
                 l_last.num, l_last.offset, l_last.size, (uint64_t)l_cell_size);
        return -5;
    }
    char *l_path = dap_chain_state_path(l_state);
    if (l_has_tip && l_tip > l_hdr.last_block_num) {
        snprintf(a_buf, a_buf_size,
                 "ok: sidecar %s, records %" DAP_UINT64_FORMAT_U ", tip %" DAP_UINT64_FORMAT_U
                 ", cell file %" DAP_UINT64_FORMAT_U " bytes, behind the tip by %" DAP_UINT64_FORMAT_U,
                 l_path ? l_path : "-", l_hdr.records_count, l_hdr.last_block_num,
                 (uint64_t)l_cell_size, l_tip - l_hdr.last_block_num);
    } else {
        snprintf(a_buf, a_buf_size,
                 "ok: sidecar %s, records %" DAP_UINT64_FORMAT_U ", tip %" DAP_UINT64_FORMAT_U
                 ", cell file %" DAP_UINT64_FORMAT_U " bytes",
                 l_path ? l_path : "-", l_hdr.records_count, l_hdr.last_block_num, (uint64_t)l_cell_size);
    }
    DAP_DELETE(l_path);
    return 0;
}

int dap_chain_cs_blocks_state_flush(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = a_chain ? DAP_CHAIN_CS_BLOCKS(a_chain) : NULL;
    dap_chain_state_t *l_state = l_blocks ? s_chain_state_get(l_blocks) : NULL;
    return l_state ? dap_chain_state_flush(l_state, true) : -1;
}

int dap_chain_cs_blocks_state_drop(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = a_chain ? DAP_CHAIN_CS_BLOCKS(a_chain) : NULL;
    if (!l_blocks)
        return -1;
    s_blocks_discard_staged(l_blocks);
    s_chain_state_get(l_blocks);
    s_chain_state_reset(l_blocks, true);
    return 0;
}

int dap_chain_cs_blocks_state_drop_datums(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = a_chain ? DAP_CHAIN_CS_BLOCKS(a_chain) : NULL;
    if (!l_blocks)
        return -1;
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    if (l_state)
        dap_chain_state_datums_clear(l_state);
    return 0;
}

int dap_chain_cs_blocks_state_rebuild(dap_chain_t *a_chain)
{
    if (!a_chain || !s_is_blocks_chain(a_chain))
        return -1;
    dap_chain_cs_blocks_t *l_blocks = a_chain ? DAP_CHAIN_CS_BLOCKS(a_chain) : NULL;
    if (!l_blocks)
        return -1;
    if (dap_chain_cs_blocks_state_drop_datums(a_chain))
        return -1;
    // Snapshot the block list under the lock, then re-apply datums without
    // holding it (each datum takes ledger locks and may notify the wallet cache).
    size_t l_count = 0, l_cap = atomic_load(&PVT(l_blocks)->blocks_count);
    if (!l_cap)
        return 0;
    dap_chain_block_cache_t **l_blocks_arr = DAP_NEW_Z_COUNT(dap_chain_block_cache_t *, l_cap);
    if (!l_blocks_arr)
        return -2;
    s_blocks_rdlock(PVT(l_blocks));
    dap_chain_block_cache_t *l_bc = NULL, *l_bc_tmp = NULL;
    HASH_ITER(hh, PVT(l_blocks)->blocks, l_bc, l_bc_tmp) {
        if (l_count == l_cap)
            break;
        l_blocks_arr[l_count++] = l_bc;
    }
    s_blocks_unlock(PVT(l_blocks));
    // Block order, not the hash-table order the collection above walked: the
    // rebuilt index and the re-applied verdicts must match a block-ordered
    // replay (see s_block_cache_num_cmp).
    if (l_count > 1)
        qsort(l_blocks_arr, l_count, sizeof(*l_blocks_arr), s_block_cache_num_cmp);
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
    dap_ledger_rebuild_begin(l_ledger);
    uint64_t l_tx_count = 0;
    s_no_datum_notify = true;
    for (size_t i = 0; i < l_count; i++) {
        s_add_atom_datums(l_blocks, l_blocks_arr[i]);
        for (size_t d = 0; d < l_blocks_arr[i]->datum_count; d++) {
            if (l_blocks_arr[i]->datum[d]
                    && l_blocks_arr[i]->datum[d]->header.type_id == DAP_CHAIN_DATUM_TX)
                ++l_tx_count;
        }
    }
    s_no_datum_notify = false;
    dap_ledger_rebuild_end(l_ledger);
    DAP_DELETE(l_blocks_arr);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    if (l_state)
        dap_chain_state_tx_count_set(l_state, l_tx_count);
    log_it(L_NOTICE, "Chain state: datum index rebuilt from %zu blocks (%" DAP_UINT64_FORMAT_U " tx)",
           l_count, l_tx_count);
    return 0;
}

/**
 * @brief s_callback_atom_add
 * @details Accept new atom in blockchain
 * @param a_chain
 * @param a_atom
 * @param a_atom_size
 * @return
 */
static dap_chain_atom_verify_res_t s_callback_atom_add(dap_chain_t * a_chain, dap_chain_atom_ptr_t a_atom , size_t a_atom_size, dap_hash_fast_t *a_atom_hash, bool a_atom_new)
{
    dap_chain_cs_blocks_t * l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_block_t * l_block = (dap_chain_block_t *) a_atom;

    dap_chain_hash_fast_t l_block_hash = *a_atom_hash;

    dap_chain_block_cache_t * l_block_cache = NULL;

    // Already accepted: the loader resumes a few blocks below the index tip (the
    // index is flushed periodically), so a restart re-reads atoms the ledger has
    // already applied. Re-running consensus on them fails by construction (their
    // outputs are spent) and used to log "rejected by block verificator" for
    // perfectly good blocks. Accept idempotently; nothing to add.
    s_blocks_hash_find_locked(l_blocks, &l_block_hash, &l_block_cache);
    if (l_block_cache)
        return ATOM_PASS;

    dap_chain_atom_verify_res_t ret;
#ifdef DAP_LEDGER_SNAPSHOT_SKIP_EXPERIMENTAL
    if (s_snapshot_zone_at(l_blocks))
        ret = ATOM_ACCEPT;
    else
        ret = s_callback_atom_verify(a_chain, a_atom, a_atom_size, &l_block_hash);
#else
    ret = s_callback_atom_verify(a_chain, a_atom, a_atom_size, &l_block_hash);
#endif
    dap_hash_t *l_prev_hash_meta_data = (dap_hash_t *)dap_chain_block_meta_get(l_block, a_atom_size, DAP_CHAIN_BLOCK_META_PREV);
    dap_hash_t l_block_prev_hash = l_prev_hash_meta_data ? *l_prev_hash_meta_data : (dap_hash_t){};

    // The block cache entry this atom gets is THIN: addressable by hash/number
    // with its file position, but without a body pointer or a heap copy. On a
    // mapped chain a scan-created entry used to point INTO the loader's volume,
    // which kept every page of every volume resident for the rest of the run
    // (measured on cf-mm-0: 8.68 GB); on a non-mapped chain it owned a heap copy
    // of the body - a second complete copy of the chain in the process. The body
    // is only needed on demand: ensure() serves it from the loader's hint (the
    // bytes are already read during a scan) or from the cell's read-only view.
    dap_chain_cell_t *l_atom_cell = dap_chain_cell_find_by_id(a_chain, l_block->hdr.cell_id);
    uint64_t l_atom_offset = s_chain_state_block_offset(l_blocks, l_block, l_atom_cell);

    switch (ret) {
    case ATOM_ACCEPT:{
        dap_chain_cell_t *l_cell = l_atom_cell;
#ifndef DAP_CHAIN_BLOCKS_TEST
        if ( !dap_chain_net_get_load_mode( dap_chain_net_by_id(a_chain->net_id)) ) {
            ssize_t l_err = dap_chain_atom_save(l_cell, a_atom, a_atom_size, a_atom_new ? &l_block_hash : NULL);
            if (l_err < 0) {
                log_it(L_ERROR, "Can't save atom to file, code %zd", l_err);
                return ATOM_REJECT;
            } else if (a_chain->is_mapped) {
                // Just appended: the thin entry must point at the body's new
                // position, past the 8-byte length prefix. The position comes
                // from the append path - on a fresh cell the cursor starts at
                // the header, and stepping map_pos by hand landed inside it.
                const uint8_t *l_body = dap_chain_cell_last_atom_view(l_cell, a_atom_size);
                if (l_body) {
                    l_block = (dap_chain_block_t *)l_body;
                    l_atom_offset = l_cell->last_atom_body_offset;
                }
            }
            ret = ATOM_ACCEPT;
        }
#endif
        // Thin entries are used for mapped chains only, and only when the atom's
        // position in the cell file is known (the load/scan path). There the body
        // pointer ends up inside the loader's volume, which is never unmapped
        // while the cell lives. Every other case - a non-mapped chain, or a live
        // atom arriving from a peer, whose bytes belong to the network receive
        // buffer - must own a copy: that buffer is freed as soon as the callback
        // returns, while the entry outlives it (reward lookups by hash, block
        // listings), and a dangling body pointer there is a use-after-free.
        s_cache_note_ownership(a_chain->is_mapped && l_atom_offset && l_atom_cell,
                               a_chain, l_atom_offset, l_atom_cell);
        l_block_cache = (a_chain->is_mapped && l_atom_offset && l_atom_cell)
                ? dap_chain_block_cache_new_indexed(&l_block_hash, a_atom_size,
                        PVT(l_blocks)->blocks_count + 1, l_block->hdr.ts_created, &l_block_prev_hash,
                        l_atom_offset, l_atom_cell, l_block->hdr.datum_count)
                : dap_chain_block_cache_new(&l_block_hash, l_block, a_atom_size,
                        PVT(l_blocks)->blocks_count + 1, true);
        if (!l_block_cache) {
            log_it(L_DEBUG, "%s", "... corrupted block");
            return ATOM_REJECT;
        }
        debug_if(s_debug_more, L_DEBUG, "... new block %s", l_block_cache->block_hash_str);

        s_blocks_wrlock(PVT(l_blocks));
        if (PVT(l_blocks)->blocks){
            dap_chain_block_cache_t *l_last_block = HASH_LAST(PVT(l_blocks)->blocks);
            if (l_last_block && dap_hash_fast_compare(&l_last_block->block_hash, &l_block_prev_hash)){
                ++PVT(l_blocks)->blocks_count;
                HASH_ADD(hh, PVT(l_blocks)->blocks, block_hash, sizeof(l_block_cache->block_hash), l_block_cache);
                HASH_ADD_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, block_number, sizeof(l_block_cache->block_number), l_block_cache->block_number, l_block_cache);
                s_chain_state_note_block(l_blocks, l_block_cache, true);
                // A new block changes chain-derived RPC replies. The ledger hook
                // invalidates the per-address wallet/tx entries when the block's
                // transactions are applied, so only the chain-wide listings are
                // dropped here.
                dap_rpc_cache_invalidate_prefix_name("tx_history", "all-tip|");
                dap_rpc_cache_invalidate_prefix_name("block_list", "tip|");
                debug_if(s_debug_more, L_DEBUG, "Verified atom %p: ACCEPTED", a_atom);
                s_apply_src = "walk";
                s_add_atom_datums_load(l_blocks, l_block_cache, &l_block_prev_hash);
                dap_chain_atom_notify(l_cell, &l_block_cache->block_hash, (byte_t*)l_block, a_atom_size, l_block->hdr.ts_created);
                dap_chain_atom_add_from_threshold(a_chain);
                s_blocks_unlock(PVT(l_blocks));

                dap_chain_block_cache_t *l_bcache_last = HASH_LAST(PVT(l_blocks)->blocks);
                // Send it to notificator listeners
#ifndef DAP_CHAIN_BLOCKS_TEST
                if (!dap_chain_net_get_load_mode( dap_chain_net_by_id(a_chain->net_id))){
#endif
                    dap_list_t *l_iter;
                    DL_FOREACH(a_chain->atom_confirmed_notifiers, l_iter) {
                        dap_chain_atom_confirmed_notifier_t *l_notifier = (dap_chain_atom_confirmed_notifier_t*)l_iter->data;
                        dap_chain_block_cache_t *l_tmp = l_bcache_last;
                        int l_checked_atoms_cnt = l_notifier->block_notify_cnt != 0 ? l_notifier->block_notify_cnt : PVT(l_blocks)->block_confirm_cnt;
                        for (; l_tmp && l_checked_atoms_cnt; l_tmp = l_tmp->hh.prev, l_checked_atoms_cnt--);
                        // Index-restored entries are thin: parse the body before a
                        // notifier reads block->hdr (NULL block was a live SEGV).
                        if (l_checked_atoms_cnt == 0 && l_tmp && !l_tmp->block)
                            dap_chain_block_cache_ensure(l_tmp);
                        if (l_checked_atoms_cnt == 0 && l_tmp && l_tmp->block)
                            l_notifier->callback(l_notifier->arg, a_chain, a_chain->active_cell_id, &l_tmp->block_hash, (void*)l_tmp->block, l_tmp->block_size, l_tmp->block->hdr.ts_created);
                    }    
#ifndef DAP_CHAIN_BLOCKS_TEST
                }
#endif
                return ATOM_ACCEPT;
            }


            for (size_t i = 0; i < PVT(l_blocks)->forked_br_cnt; i++){
                dap_chain_block_forked_branch_t *l_cur_branch = PVT(l_blocks)->forked_branches[i];
                dap_chain_block_forked_branch_atoms_table_t *l_last = HASH_LAST(l_cur_branch->forked_branch_atoms);
                if(!l_last){
                    continue;
                }

                if (dap_hash_fast_compare(&l_last->block_hash, &l_block_prev_hash)){
                    dap_chain_block_forked_branch_atoms_table_t *l_new_item = DAP_NEW_Z(dap_chain_block_forked_branch_atoms_table_t);
                    l_new_item->block_cache = l_block_cache;
                    l_new_item->block_hash = l_block_cache->block_hash;
                    l_block_cache->block_number = l_last->block_cache->block_number + 1;
                    HASH_ADD(hh, l_cur_branch->forked_branch_atoms, block_hash, sizeof(dap_hash_fast_t), l_new_item);
                    uint64_t l_main_branch_length = PVT(l_blocks)->blocks_count - l_cur_branch->connected_block->block_number;
                    s_fork_switch_notify_t l_fork_notify = { .pending = false };
                    if (s_select_longest_branch(l_blocks, l_cur_branch->connected_block, l_main_branch_length, l_cell, &l_fork_notify)){
                        dap_chain_block_cache_t *l_bcache_last = HASH_LAST(PVT(l_blocks)->blocks);
                        // Send it to notificator listeners
#ifndef DAP_CHAIN_BLOCKS_TEST
                        if (!dap_chain_net_get_load_mode( dap_chain_net_by_id(a_chain->net_id))){
#endif
                            dap_list_t *l_iter;
                            DL_FOREACH(a_chain->atom_confirmed_notifiers, l_iter) {
                                dap_chain_atom_confirmed_notifier_t *l_notifier = (dap_chain_atom_confirmed_notifier_t*)l_iter->data;
                                dap_chain_block_cache_t *l_tmp = l_bcache_last;
                                int l_checked_atoms_cnt = l_notifier->block_notify_cnt != 0 ? l_notifier->block_notify_cnt : PVT(l_blocks)->block_confirm_cnt;
                                for (; l_tmp && l_checked_atoms_cnt; l_tmp = l_tmp->hh.prev, l_checked_atoms_cnt--);
                                if (l_checked_atoms_cnt == 0 && l_tmp) {
                                    if (!l_tmp->parsed && dap_chain_block_cache_ensure(l_tmp))
                                        continue;
                                    l_notifier->callback(l_notifier->arg, a_chain, a_chain->active_cell_id, &l_tmp->block_hash, (void*)l_tmp->block, l_tmp->block_size, l_tmp->block->hdr.ts_created);
                                }
                            }    
#ifndef DAP_CHAIN_BLOCKS_TEST
                        }
#endif
                    }
                    s_blocks_unlock(PVT(l_blocks));
                    if (l_fork_notify.pending) {
                        // A fork reverts a branch above the fork point: keep the
                        // index prefix below it (the walk re-appends the main
                        // branch above as it goes) instead of dropping the whole
                        // sidecar. A dropped sidecar forced a full cell scan on
                        // every start of every non-compacted chain - the fleet's
                        // "state index refused (code -1)" on each boot.
                        dap_chain_cs_blocks_pvt_t *l_fork_pvt = PVT(l_blocks);
                        bool l_state_kept = false;
                        if (l_fork_pvt->state) {
                            dap_chain_block_cache_t *l_ancestor = dap_chain_block_cache_get_by_hash(l_blocks,
                                    &l_fork_notify.block_before_fork_hash);
                            if (l_ancestor && l_ancestor->block_number)
                                l_state_kept = dap_chain_state_truncate(l_fork_pvt->state,
                                        l_ancestor->block_number) == 0;
                        }
                        if (!l_state_kept)
                            s_chain_state_reset(l_blocks, false);
                        s_fork_resolved_notify(l_blocks->chain, l_fork_notify.block_before_fork_hash,
                                               l_fork_notify.reverted_blocks_list, l_fork_notify.reverted_blocks_cnt,
                                               l_fork_notify.main_blocks_cnt);
                        dap_list_free_full(l_fork_notify.reverted_blocks_list, NULL);
                    }
                    debug_if(s_debug_more, L_DEBUG, "Verified atom %p: ACCEPTED to a forked branch.", a_atom);
                    // Diagnose a chain file whose blocks stop extending the main
                    // branch: without this the loader silently builds forks and the
                    // block index stops growing.
                    dap_chain_net_t *l_diag_net = dap_chain_net_by_id(a_chain->net_id);
                    static _Atomic uint32_t s_load_forks_logged;
                    if (l_diag_net && dap_chain_net_get_load_mode(l_diag_net)
                            && atomic_fetch_add(&s_load_forks_logged, 1) < 5) {
                        dap_chain_block_cache_t *l_last = HASH_LAST(PVT(l_blocks)->blocks);
                        char l_prev_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = "-";
                        const dap_hash_t *l_prev_meta = (const dap_hash_t *)dap_chain_block_meta_get(
                                (dap_chain_block_t *)a_atom, a_atom_size, DAP_CHAIN_BLOCK_META_PREV);
                        if (l_prev_meta)
                            dap_hash_fast_to_str((dap_hash_fast_t *)l_prev_meta, l_prev_str, sizeof(l_prev_str));
                        log_it(L_WARNING, "Load: block %s does not extend the main chain (prev %s, last %s "
                               "(#%" DAP_UINT64_FORMAT_U "), forks %zu) - accepted to a fork",
                               dap_hash_fast_to_str_static(a_atom_hash), l_prev_str,
                               l_last ? l_last->block_hash_str : "-", l_last ? l_last->block_number : 0,
                               PVT(l_blocks)->forked_br_cnt);
                    }
                    s_chain_state_note_block(l_blocks, l_block_cache, false);
                    return ATOM_FORK;
                }
            }

        } else {            
            HASH_ADD(hh, PVT(l_blocks)->blocks, block_hash, sizeof(l_block_cache->block_hash), l_block_cache);
            HASH_ADD_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, block_number, sizeof(l_block_cache->block_number), l_block_cache->block_number, l_block_cache);
            ++PVT(l_blocks)->blocks_count;
            s_chain_state_note_block(l_blocks, l_block_cache, true);
            debug_if(s_debug_more, L_DEBUG, "Verified atom %p: ACCEPTED", a_atom);
            s_apply_src = "live";
            s_add_atom_datums_load(l_blocks, l_block_cache, NULL);
            dap_chain_atom_notify(l_cell, &l_block_cache->block_hash, (byte_t*)l_block, a_atom_size, l_block->hdr.ts_created);
            dap_chain_atom_add_from_threshold(a_chain);
            s_blocks_unlock(PVT(l_blocks));
            return ret;
        }

        DAP_DELETE(l_block_cache);
        s_blocks_unlock(PVT(l_blocks));
        debug_if(s_debug_more, L_DEBUG, "Verified atom %p: REJECTED", a_atom);
        return ATOM_REJECT;
    }
    case ATOM_MOVE_TO_THRESHOLD:
        // TODO: reimplement and enable threshold for blocks
/*      {
            debug_if(s_debug_more, L_DEBUG, "Verified atom %p: THRESHOLDED", a_atom);
            break;
        }
*/
        ret = ATOM_REJECT;
    case ATOM_REJECT:
        debug_if(s_debug_more, L_DEBUG, "Verified atom %p with hash %s: REJECTED", a_atom, dap_chain_hash_fast_to_str_static(&l_block_hash));
        break;
    case ATOM_FORK:{
        dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, l_block->hdr.cell_id);
#ifndef DAP_CHAIN_BLOCKS_TEST
        if ( !dap_chain_net_get_load_mode( dap_chain_net_by_id(a_chain->net_id)) ) {
            if ( (ret = dap_chain_atom_save(l_cell, a_atom, a_atom_size, a_atom_new ? &l_block_hash : NULL)) < 0 ) {
                log_it(L_ERROR, "Can't save atom to file, code %d", ret);
                return ATOM_REJECT;
            } else if (a_chain->is_mapped) {
                // Same rule as the linear path: the append path owns the body
                // position; stepping map_pos by hand bound the wrong bytes on a
                // fresh cell and could cross a volume boundary unnoticed.
                const uint8_t *l_body = dap_chain_cell_last_atom_view(l_cell, a_atom_size);
                if (l_body) {
                    l_block = (dap_chain_block_t *)l_body;
                    l_atom_offset = l_cell->last_atom_body_offset;
                    l_atom_cell = l_cell;
                }
            }
            ret = ATOM_FORK;
        }
#endif
        // Same ownership rule as the linear path above (see the comment there):
        // only an atom whose file position is known may stay thin, everything
        // else - including a live fork block from a peer - keeps an owned copy.
        s_cache_note_ownership(a_chain->is_mapped && l_atom_offset && l_atom_cell,
                               a_chain, l_atom_offset, l_atom_cell);
        l_block_cache = (a_chain->is_mapped && l_atom_offset && l_atom_cell)
                ? dap_chain_block_cache_new_indexed(&l_block_hash, a_atom_size,
                        PVT(l_blocks)->blocks_count + 1, l_block->hdr.ts_created, &l_block_prev_hash,
                        l_atom_offset, l_atom_cell, l_block->hdr.datum_count)
                : dap_chain_block_cache_new(&l_block_hash, l_block, a_atom_size,
                        PVT(l_blocks)->blocks_count + 1, true);
        if (!l_block_cache) {
            log_it(L_DEBUG, "%s", "... corrupted block");
            return ATOM_REJECT;
        }
        debug_if(s_debug_more, L_DEBUG, "... new block %s", l_block_cache->block_hash_str);
        dap_chain_block_cache_t *l_prev_bcache = NULL, *l_tmp = NULL;
        s_blocks_wrlock(PVT(l_blocks));        log_it(L_INFO, "New fork. Previous block hash %s, current block hash %s", dap_chain_hash_fast_to_str_static(&l_block_prev_hash), 
                                                                                    l_block_cache->block_hash_str);
        HASH_FIND(hh, PVT(l_blocks)->blocks, &l_block_prev_hash, sizeof(dap_hash_fast_t), l_prev_bcache);
        if (l_prev_bcache){
            dap_chain_block_forked_branch_atoms_table_t *l_new_item = DAP_NEW_Z(dap_chain_block_forked_branch_atoms_table_t);
            l_new_item->block_cache = l_block_cache;
            l_new_item->block_hash = l_block_cache->block_hash;
            l_block_cache->block_number = l_prev_bcache->block_number + 1;

            dap_chain_block_forked_branch_t *forked_branch = DAP_NEW_Z(dap_chain_block_forked_branch_t);
            forked_branch->connected_block = l_prev_bcache;
            HASH_ADD(hh, forked_branch->forked_branch_atoms, block_hash, sizeof(dap_hash_fast_t), l_new_item);
            
            PVT(l_blocks)->forked_br_cnt++;
            PVT(l_blocks)->forked_branches = DAP_REALLOC_COUNT(PVT(l_blocks)->forked_branches, PVT(l_blocks)->forked_br_cnt);
            PVT(l_blocks)->forked_branches[PVT(l_blocks)->forked_br_cnt-1] = forked_branch;

            l_prev_bcache->forked_branches = dap_list_append(l_prev_bcache->forked_branches, PVT(l_blocks)->forked_branches[PVT(l_blocks)->forked_br_cnt-1]);
            s_blocks_unlock(PVT(l_blocks));
            debug_if(s_debug_more, L_DEBUG, "Fork is made successfuly.");
            return ATOM_FORK;
        }

        DAP_DELETE(l_block_cache);
        s_blocks_unlock(PVT(l_blocks));
        return ATOM_REJECT;
    }
    case ATOM_PASS:
        debug_if(s_debug_more, L_DEBUG, "... %s is already present", dap_chain_hash_fast_to_str_static(&l_block_hash));
        break;
    default:
        debug_if(s_debug_more, L_DEBUG, "Unknown verification ret code %d", ret);
        break;
    }
    return ret;
}

/**
 * @brief s_callback_atom_verify
 * @param a_chain
 * @param a_atom
 * @param a_atom_size
 * @return
 */
static dap_chain_atom_verify_res_t s_callback_atom_verify(dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom, size_t a_atom_size, dap_chain_hash_fast_t *a_atom_hash)
{
    dap_return_val_if_fail(a_chain && a_atom && a_atom_size && a_atom_hash, ATOM_REJECT);
    dap_chain_cs_blocks_t * l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    assert(l_blocks);
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = PVT(l_blocks);
    assert(l_blocks_pvt);
    dap_chain_block_t * l_block = (dap_chain_block_t *)a_atom;
    dap_chain_hash_fast_t l_block_hash = *a_atom_hash;
    // Height of the block being verified, taken from the predecessor it is about to
    // follow: 1 for genesis, else the accepted block's number + 1. Passed to the
    // consensus callback, whose rules may change at a chain position.
    uint64_t l_verify_block_num = 0;

    if (sizeof(l_block->hdr) >= a_atom_size) {
        log_it(L_WARNING, "Size of block %s is %zd that is equal or less then block's header size %zd",
                                dap_hash_fast_to_str_static(a_atom_hash), a_atom_size, sizeof(l_block->hdr));
        return ATOM_REJECT;
    }
    size_t l_offset = dap_chain_block_get_sign_offset(l_block, a_atom_size);
    if (!l_offset) {
        log_it(L_WARNING, "Block %s with size %zu parsing error", dap_hash_fast_to_str_static(a_atom_hash), a_atom_size);
        return ATOM_REJECT;
    }
    if ((l_block->hdr.version >= 2 || /* Old bug, crutch for it */ l_block->hdr.meta_n_datum_n_signs_size != l_offset) &&
            l_block->hdr.meta_n_datum_n_signs_size + sizeof(l_block->hdr) != a_atom_size) {
        // Hard accept list
        struct cs_blocks_hal_item *l_hash_found = NULL;
        HASH_FIND(hh, l_blocks_pvt->hal, &l_block_hash, sizeof(l_block_hash), l_hash_found);
        if (!l_hash_found) {
            log_it(L_WARNING, "Incorrect size %zu of block %s, expected %zu", l_block->hdr.meta_n_datum_n_signs_size + sizeof(l_block->hdr),
                                                                    dap_hash_fast_to_str_static(a_atom_hash), a_atom_size);
            return ATOM_REJECT;
        }
    }
    while (sizeof(l_block->hdr) + l_offset + sizeof(dap_sign_t) < a_atom_size) {
        dap_sign_t *l_sign = (dap_sign_t *)((byte_t *)a_atom + sizeof(l_block->hdr) + l_offset);
        size_t l_sign_size = dap_sign_get_size(l_sign);
        if (l_offset + l_sign_size <= l_offset)
            break;
        l_offset += l_sign_size;
    }
    if (l_offset + sizeof(l_block->hdr) != a_atom_size) {
        // Hard accept list
        struct cs_blocks_hal_item *l_hash_found = NULL;
        HASH_FIND(hh, l_blocks_pvt->hal, &l_block_hash, sizeof(l_block_hash), l_hash_found);
        if (!l_hash_found) {
            log_it(L_WARNING, "Incorrect size %zu of block %s, expected %zu", l_offset + sizeof(l_block->hdr),
                                                                    dap_hash_fast_to_str_static(a_atom_hash), a_atom_size);
            return ATOM_REJECT;
        }
    }

    if (!l_block->hdr.ts_created || l_block->hdr.ts_created > dap_time_now() + 600) {
        log_it(L_WARNING, "Incorrect block %s timestamp", dap_hash_fast_to_str_static(a_atom_hash));
        return ATOM_REJECT;
    }

    int ret = ATOM_MOVE_TO_THRESHOLD;
// Parse metadata
    bool l_is_genesis = dap_chain_block_meta_get(l_block, a_atom_size, DAP_CHAIN_BLOCK_META_GENESIS);
    // genesis or seed mode
    if (l_is_genesis) {
        if (PVT(l_blocks)->blocks) {
            log_it(L_WARNING, "Can't accept genesis block %s: already present data in blockchain", dap_hash_fast_to_str_static(a_atom_hash));
            return ATOM_REJECT;
        }
#ifndef DAP_CHAIN_BLOCKS_TEST
        if (s_seed_mode)
            log_it(L_NOTICE, "Accepting new genesis block %s", dap_hash_fast_to_str_static(a_atom_hash));
        else if(dap_hash_fast_compare(&l_block_hash, &PVT(l_blocks)->static_genesis_block_hash)
                && !dap_hash_fast_is_blank(&l_block_hash))
            log_it(L_NOTICE, "Accepting static genesis block %s", dap_hash_fast_to_str_static(a_atom_hash));
        else {
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_hash_fast_to_str(&PVT(l_blocks)->static_genesis_block_hash, l_hash_str, sizeof(l_hash_str));
            log_it(L_WARNING, "Can't accept genesis block %s: seed mode not enabled or hash mismatch with static genesis block %s in configuration",
                                dap_hash_fast_to_str_static(a_atom_hash), l_hash_str);
            return ATOM_REJECT;
        }
#else
        PVT(l_blocks)->genesis_block_hash = *a_atom_hash;
#endif
        l_verify_block_num = 1;
        ret = ATOM_ACCEPT;
    } else {
        dap_hash_t *l_prev_hash_meta_data = (dap_hash_t *)dap_chain_block_meta_get(l_block, a_atom_size, DAP_CHAIN_BLOCK_META_PREV);
        if (!l_prev_hash_meta_data) {
            log_it(L_WARNING, "Block %s isn't a genesis one but not contains previous block hash in metadata", dap_hash_fast_to_str_static(a_atom_hash));
            return ATOM_REJECT;
        }
        dap_hash_t l_block_prev_hash = *l_prev_hash_meta_data;
        if (s_debug_more) {
            char l_prev_block_hash_str[DAP_HASH_FAST_STR_SIZE];
            dap_hash_fast_to_str(&l_block_prev_hash, l_prev_block_hash_str, DAP_HASH_FAST_STR_SIZE);
            log_it(L_DEBUG, "Verify new block with hash %s. Previous block hash is %s", dap_hash_fast_to_str_static(a_atom_hash), l_prev_block_hash_str);
        }
        dap_chain_block_cache_t *l_bcache_last = HASH_LAST(PVT(l_blocks)->blocks);
        if (l_bcache_last && dap_hash_fast_compare(&l_bcache_last->block_hash, &l_block_prev_hash)) {
            l_verify_block_num = l_bcache_last->block_number + 1;
            ret = ATOM_ACCEPT;
        }
        else { // search block and previous block in forked branch
            s_blocks_rdlock(PVT(l_blocks));
            for (size_t i = 0; i < PVT(l_blocks)->forked_br_cnt; i++){
                dap_chain_block_forked_branch_t *l_cur_branch = PVT(l_blocks)->forked_branches[i];
                dap_chain_block_forked_branch_atoms_table_t *l_item = NULL;
                // Check block already present in forked branch
                HASH_FIND(hh, l_cur_branch->forked_branch_atoms, &l_block_hash, sizeof(dap_hash_fast_t), l_item);
                if (l_item) {
                    debug_if(s_debug_more,L_DEBUG,"%s","Block already exist in forked branch.");
                    ret = ATOM_PASS;
                    break;
                }
                l_item = NULL;
                // Find previous block is last block in current branch
                HASH_FIND(hh, l_cur_branch->forked_branch_atoms, &l_block_prev_hash, sizeof(dap_hash_fast_t), l_item);
                if (!l_item)
                    continue;
                if (l_item->hh.next) {
                    debug_if(s_debug_more,L_DEBUG,"%s","Found previous block in forked branch. Can't add block into branch because previous block is not last in the branch.");
                    ret = ATOM_PASS;
                    break;
                } else {
                    debug_if(s_debug_more,L_DEBUG,"%s","Accept block to a forked branch.");
                    l_verify_block_num = l_item->block_cache ? l_item->block_cache->block_number + 1 : 0;
                    ret = ATOM_ACCEPT;
                    break;
                }
            }
            if (ret == ATOM_MOVE_TO_THRESHOLD) {
                // search block and previous block in main branch
                unsigned l_checked_atoms_cnt = PVT(l_blocks)->block_confirm_cnt;
                for (dap_chain_block_cache_t *l_tmp = l_bcache_last; l_tmp && l_checked_atoms_cnt; l_tmp = l_tmp->hh.prev, l_checked_atoms_cnt--){
                    if(dap_hash_fast_compare(&l_tmp->block_hash, &l_block_hash)){
                        debug_if(s_debug_more,L_DEBUG,"%s","Block is already exist in main branch.");
                        ret = ATOM_PASS;
                        break;
                    }

                    if (dap_hash_fast_compare(&l_tmp->block_hash, &l_block_prev_hash)) {
                        if (l_tmp->hh.next) {
                            debug_if(s_debug_more,L_DEBUG,"%s","New fork!");
                            ret = ATOM_FORK;
                            break;
                        }
                        debug_if(s_debug_more,L_DEBUG,"%s","Accept block to a main branch.");
                        l_verify_block_num = l_tmp->block_number + 1;
                        ret = ATOM_ACCEPT;
                        break;
                    }
                }
            }
            s_blocks_unlock(PVT(l_blocks));
        }
    }

    if (ret == ATOM_FORK || ret == ATOM_ACCEPT) {
        // 2nd level consensus
        if (l_blocks->callback_block_verify && l_blocks->callback_block_verify(l_blocks, l_block, a_atom_hash, /* Old bug, crutch for it */ a_atom_size, l_verify_block_num)) {
            // Hard accept list
            struct cs_blocks_hal_item *l_hash_found = NULL;
            HASH_FIND(hh, l_blocks_pvt->hal, &l_block_hash, sizeof(l_block_hash), l_hash_found);
            if (!l_hash_found) {
                // Block headers carry no number: report the file position and the
                // header facts instead, so the block can be located in the cell.
                const dap_hash_t *l_prev_meta = (const dap_hash_t *)dap_chain_block_meta_get(
                        l_block, a_atom_size, DAP_CHAIN_BLOCK_META_PREV);
                dap_chain_cell_t *l_off_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
                uint64_t l_atom_off = 0;
                if (a_chain->is_mapped && l_off_cell && l_off_cell->map
                        && (const char *)a_atom >= (const char *)l_off_cell->map
                        && (const char *)a_atom < (const char *)l_off_cell->map_end)
                    l_atom_off = (uint64_t)l_off_cell->cur_vol_start
                            + (uint64_t)((const char *)a_atom - (const char *)l_off_cell->map);
                else
                    l_atom_off = dap_chain_cell_load_offset();
                log_it(L_WARNING, "Block %s (ts %" DAP_UINT64_FORMAT_U ", %u datum(s), prev %s, "
                       "cell offset %" DAP_UINT64_FORMAT_U ") rejected by block verificator - "
                       "not in the blocks hard_accept_list",
                       dap_hash_fast_to_str_static(a_atom_hash), (uint64_t)l_block->hdr.ts_created,
                       (unsigned)l_block->hdr.datum_count,
                       l_prev_meta ? dap_hash_fast_to_str_static((dap_hash_fast_t *)l_prev_meta) : "-",
                       l_atom_off);
                return ATOM_REJECT;
            }
        }
    } else if (ret == ATOM_MOVE_TO_THRESHOLD) {
        debug_if(s_debug_more,L_DEBUG,"%s","Can't find valid previous block in chain or forked branches.");
        // Diagnose a silent chain-file continuity break: the loader keeps reading
        // and rejecting, so without this the cause is invisible in production logs.
        dap_chain_net_t *l_diag_net = dap_chain_net_by_id(a_chain->net_id);
        static _Atomic uint32_t s_load_rejects_logged;
        if (l_diag_net && dap_chain_net_get_load_mode(l_diag_net)
                && atomic_fetch_add(&s_load_rejects_logged, 1) < 5) {
            dap_chain_block_cache_t *l_last = HASH_LAST(PVT(l_blocks)->blocks);
            char l_prev_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = "-";
            const dap_hash_t *l_prev_meta = (const dap_hash_t *)dap_chain_block_meta_get(
                    (dap_chain_block_t *)a_atom, a_atom_size, DAP_CHAIN_BLOCK_META_PREV);
            if (l_prev_meta)
                dap_hash_fast_to_str((dap_hash_fast_t *)l_prev_meta, l_prev_str, sizeof(l_prev_str));
            log_it(L_WARNING, "Load: block %s (cell 0x%016" DAP_UINT64_FORMAT_x ") has no valid previous: "
                   "prev %s, last cached %s (#%" DAP_UINT64_FORMAT_U "), cached blocks %u",
                   dap_hash_fast_to_str_static(a_atom_hash), ((dap_chain_block_t *)a_atom)->hdr.cell_id.uint64,
                   l_prev_str, l_last ? l_last->block_hash_str : "-",
                   l_last ? l_last->block_number : 0, (unsigned)HASH_COUNT(PVT(l_blocks)->blocks));
        }
        return ATOM_REJECT;
    }
    return ret;
}

/**
 * @brief s_callback_atom_get_static_hdr_size
 * @return
 */
static size_t s_callback_atom_get_static_hdr_size(void)
{
    return sizeof (dap_chain_block_hdr_t);
}

/**
 * @brief s_callback_atom_iter_find_by_hash
 * @param a_atom_iter
 * @param a_atom_hash
 * @param a_atom_size
 * @return
 */
static dap_chain_atom_ptr_t s_callback_atom_iter_find_by_hash(dap_chain_atom_iter_t * a_atom_iter, dap_chain_hash_fast_t *a_atom_hash,
                                                              size_t * a_atom_size)
{
    assert(a_atom_iter);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_atom_iter->chain);
    dap_chain_block_cache_t *l_block_cache = dap_chain_block_cache_get_by_hash(l_blocks, a_atom_hash);
    a_atom_iter->cur_item = l_block_cache;
    if (l_block_cache) {
        a_atom_iter->cur        = l_block_cache->block;
        a_atom_iter->cur_size   = l_block_cache->block_size;
        a_atom_iter->cur_hash   = &l_block_cache->block_hash;
        a_atom_iter->cur_num    = l_block_cache->block_number;
    } else
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    if (a_atom_size)
        *a_atom_size = a_atom_iter->cur_size;
    return a_atom_iter->cur;
}

static dap_chain_atom_ptr_t s_callback_atom_iter_get_by_num(dap_chain_atom_iter_t *a_atom_iter, uint64_t a_atom_num)
{
    assert(a_atom_iter);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_atom_iter->chain);
    dap_chain_block_cache_t *l_block_cache = NULL;
    s_blocks_rdlock(PVT(l_blocks));
    HASH_FIND_BYHASHVALUE(hh2, PVT(l_blocks)->blocks_num, &a_atom_num, sizeof(a_atom_num), a_atom_num, l_block_cache);
    // The lock covers the hash lookup only: parsing a thin entry reads the cell
    // file and must not run under the blocks rwlock. The single unlock here is
    // the only one - a leftover unconditional unlock used to decrement the
    // reader count twice per call, driving __readers negative and leaving the
    // rwlock stuck in the write phase, which hung every later atom_add.
    s_blocks_unlock(PVT(l_blocks));
    if (l_block_cache && !l_block_cache->parsed)
        dap_chain_block_cache_ensure(l_block_cache);   // thin index-restored entry
    a_atom_iter->cur_item = l_block_cache;
    if (l_block_cache && l_block_cache->parsed) {
        a_atom_iter->cur        = l_block_cache->block;
        a_atom_iter->cur_size   = l_block_cache->block_size;
        a_atom_iter->cur_hash   = &l_block_cache->block_hash;
        a_atom_iter->cur_num    = l_block_cache->block_number;
    } else
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    return a_atom_iter->cur;
}

/**
 * @brief s_callback_atom_iter_find_by_tx_hash
 * @param a_chain
 * @param a_atom_hash
 * @return
 */
static dap_chain_datum_t *s_callback_datum_find_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                        dap_chain_hash_fast_t *a_block_hash, int *a_ret_code)
{
    dap_chain_cs_blocks_t * l_cs_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_cs_blocks);
    dap_chain_state_datum_t l_rec = {};
    if (!l_state || !dap_chain_state_datum_find(l_state, a_datum_hash, &l_rec) || !l_rec.block_ref)
        return NULL;
    dap_chain_block_cache_t *l_block = (dap_chain_block_cache_t *)l_rec.block_ref;
    // Thin index-restored entry: datums are parsed on first use.
    if (!l_block->parsed && dap_chain_block_cache_ensure(l_block))
        return NULL;
    if (a_block_hash)
        *a_block_hash = l_block->block_hash;
    if (a_ret_code)
        *a_ret_code = l_rec.ret_code;
    if (!l_block->datum || l_rec.datum_index >= l_block->datum_count)
        return NULL;
    return l_block->datum[l_rec.datum_index];
}

// Bodyless existence check for bulk sweeps: the chain's restored datum index
// maps the hash to a thin block-cache entry, and the block metadata (datum_count
// restored from the chain-state index) bounds the datum index. Checking this
// without ensure()/peek() avoids parsing the whole chain just to confirm a hash
// exists; the snapshot-start phantom pass otherwise pinned every touched block
// body in heap (1-rpc: 23 GB anon RSS + swap -> OOM killer, 2026-12-12..16).
// For an already-parsed entry also require the parsed datum array to be sane.
static bool s_callback_datum_exists_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash)
{
    if (!a_chain || !a_datum_hash || !s_is_blocks_chain(a_chain))
        return false;
    dap_chain_cs_blocks_t *l_cs_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_cs_blocks);
    dap_chain_state_datum_t l_rec = {};
    if (!l_state || !dap_chain_state_datum_find(l_state, a_datum_hash, &l_rec) || !l_rec.block_ref)
        return false;
    dap_chain_block_cache_t *l_block = (dap_chain_block_cache_t *)l_rec.block_ref;
    if (l_block->parsed && !l_block->datum)
        return false;
    return l_rec.datum_index < l_block->datum_count;
}

// Borrowed-body lookup for bulk walks: a thin entry is served from a transient
// parse held in *a_handle (replaced on the next call, released with _peek_free)
// instead of being materialized into the cache entry. Without this the wallet
// bulk pass pinned every block body it touched - a 20 GB chain does not fit in
// the 8 GB box (live on 0-rpc: RSS grew until the OOM killer).
static dap_chain_datum_t *s_callback_datum_peek_by_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                        void *a_handle)
{
    dap_chain_cs_blocks_t *l_cs_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_cs_blocks);
    dap_chain_state_datum_t l_rec = {};
    if (!l_state || !dap_chain_state_datum_find(l_state, a_datum_hash, &l_rec) || !l_rec.block_ref)
        return NULL;
    dap_chain_block_cache_t *l_block = (dap_chain_block_cache_t *)l_rec.block_ref;
    dap_chain_block_cache_t *l_effective = l_block;
    // Replace the previous transient (its datum is dead the moment we return a
    // new one) and parse this block's body transiently when it is still thin.
    dap_chain_block_cache_transient_t **l_handle = (dap_chain_block_cache_transient_t **)a_handle;
    if (l_handle && *l_handle) {
        dap_chain_block_cache_transient_free(*l_handle);
        *l_handle = NULL;
    }
    if (!l_block->parsed && l_handle) {
        dap_chain_block_cache_transient_t *l_tr = dap_chain_block_cache_transient(l_block);
        if (l_tr) {
            *l_handle = l_tr;
            l_effective = &l_tr->cache;
        } else if (dap_chain_block_cache_ensure(l_block))
            return NULL;
    } else if (!l_block->parsed && dap_chain_block_cache_ensure(l_block))
        return NULL;
    if (!l_effective->datum || l_rec.datum_index >= l_effective->datum_count)
        return NULL;
    return l_effective->datum[l_rec.datum_index];
}

static void s_callback_datum_peek_free(dap_chain_t *a_chain, void *a_handle)
{
    (void)a_chain;
    dap_chain_block_cache_transient_t **l_handle = (dap_chain_block_cache_transient_t **)a_handle;
    if (l_handle && *l_handle) {
        dap_chain_block_cache_transient_free(*l_handle);
        *l_handle = NULL;
    }
}

/**
 * @brief s_callback_block_find_by_tx_hash
 * @param a_datums
 * @param a_tx_hash
 * @return atom_ptr
 */
static dap_chain_atom_ptr_t s_callback_block_find_by_tx_hash(dap_chain_t * a_chain, dap_chain_hash_fast_t * a_tx_hash, size_t *a_block_size)
{
    dap_chain_cs_blocks_t * l_cs_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_cs_blocks);
    dap_chain_state_datum_t l_rec = {};
    if (!l_state || !dap_chain_state_datum_find(l_state, a_tx_hash, &l_rec) || !l_rec.block_ref)
        return NULL;
    dap_chain_block_cache_t *l_block = (dap_chain_block_cache_t *)l_rec.block_ref;
    // A thin index-restored entry has no parsed body yet. The fee verificator
    // (and other callers) expect the block pointer; reading it without ensure
    // made a valid fee claim look like "block not found" on snapshot starts.
    if (!l_block->parsed && dap_chain_block_cache_ensure(l_block))
        return NULL;
    if (a_block_size)
        *a_block_size = l_block->block_size;
    return l_block->block;
}

static json_object *s_callback_atom_dump_json(json_object **a_arr_out, dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom_ptr, size_t a_atom_size, const char *a_hash_out_type, int a_version) {
   dap_chain_block_t *l_block = (dap_chain_block_t *) a_atom_ptr;
    json_object *l_obj_ret = json_object_new_object();
    char l_time_buf[DAP_TIME_STR_SIZE], l_hexbuf[32] = { '\0' };
    snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%04X", l_block->hdr.version);

    json_object_object_add(l_obj_ret, "version", json_object_new_string(l_hexbuf));
    snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%016"DAP_UINT64_FORMAT_X"", l_block->hdr.cell_id.uint64);
    json_object_object_add(l_obj_ret, "cell_id", json_object_new_string(l_hexbuf));
    snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%016"DAP_UINT64_FORMAT_X"", l_block->hdr.chain_id.uint64);
    json_object_object_add(l_obj_ret, "chain_id", json_object_new_string(l_hexbuf));
    dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_block->hdr.ts_created);
    json_object_object_add(l_obj_ret, "ts_created", json_object_new_string(l_time_buf));

    // Dump Metadata
    size_t l_offset = 0;
    json_object *l_jobj_metadata = json_object_new_array();
    for (uint32_t i = 0; i < l_block->hdr.meta_count; i++) {
        json_object *json_obj_meta = json_object_new_object();
        dap_chain_block_meta_t *l_meta = (dap_chain_block_meta_t *) (l_block->meta_n_datum_n_sign + l_offset);
        switch (l_meta->hdr.type) {
            case DAP_CHAIN_BLOCK_META_GENESIS:
                json_object_object_add(json_obj_meta, a_version == 1 ? "GENESIS" : "genesis", json_object_new_string("GENESIS"));
                break;
            case DAP_CHAIN_BLOCK_META_PREV:
                s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "PREV" : "prev", l_meta, a_hash_out_type);
                break;
            case DAP_CHAIN_BLOCK_META_ANCHOR:
                s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "ANCHOR" : "anchor", l_meta, a_hash_out_type);
                break;
            case DAP_CHAIN_BLOCK_META_LINK:
                s_cli_meta_hash_print(json_obj_meta, a_version == 1 ? "LINK" : "link", l_meta, a_hash_out_type);
                break;
            case DAP_CHAIN_BLOCK_META_NONCE:
                s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "NONCE" : "nonce", l_meta);
                break;
            case DAP_CHAIN_BLOCK_META_NONCE2:
                s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "NONCE2" : "nonce2", l_meta);
                break;
            case DAP_CHAIN_BLOCK_META_EVM_DATA:
                s_cli_meta_hex_print(json_obj_meta, a_version == 1 ? "EVM_DATA" : "evm_data", l_meta);
                break;
            default: {
                snprintf(l_hexbuf, sizeof(l_hexbuf), "0x%0X", i);
                json_object_object_add(json_obj_meta, a_version == 1 ? "# -" : "num", json_object_new_string(l_hexbuf));
                int l_len = l_meta->hdr.data_size * 2 + 5;
                char *l_data_hex = DAP_NEW_STACK_SIZE(char, l_len);
                snprintf(l_data_hex, 3, "%s", "0x");
                dap_bin2hex(l_data_hex + 2, l_meta->data, l_meta->hdr.data_size);
                json_object_object_add(json_obj_meta, a_version == 1 ? "Data hex - " : "data_hex", json_object_new_string(l_data_hex));
            }
        }
        json_object_array_add(l_jobj_metadata, json_obj_meta);
        l_offset += sizeof(l_meta->hdr) + l_meta->hdr.data_size;
    }
    json_object_object_add(l_obj_ret, "metadata", l_jobj_metadata);
    json_object *l_jobj_datums = json_object_new_array();
    for (uint16_t i = 0; i < l_block->hdr.datum_count; i++) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t*)(l_block->meta_n_datum_n_sign + l_offset);
        json_object *l_jobj_datum = json_object_new_object();
        size_t l_datum_size =  dap_chain_datum_size(l_datum);
        json_object_object_add(l_jobj_datum, a_version == 1 ? "datum size " : "datum_size",json_object_new_uint64(l_datum_size));
        if (l_datum_size < sizeof (l_datum->header) ){
            dap_json_rpc_error_add(*a_arr_out, DAP_CHAIN_NODE_CLI_COM_BLOCK_DATUM_SIZE_ERR, "ERROR: datum size %zu is smaller than header size %zu",l_datum_size,
                                    sizeof (l_datum->header));
            break;
        }
        // Nested datums
        snprintf(l_hexbuf, sizeof(l_hexbuf),"0x%02X",l_datum->header.version_id);
        json_object_object_add(l_jobj_datum, "version",json_object_new_string(l_hexbuf));
        const char * l_datum_type_str = "UNKNOWN";
        DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_datum_type_str);
        json_object_object_add(l_jobj_datum, "type_id",json_object_new_string(l_datum_type_str));
        dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_datum->header.ts_create);
        json_object_object_add(l_jobj_datum, "ts_create",json_object_new_string(l_time_buf));
        json_object_object_add(l_jobj_datum, "data_size",json_object_new_int(l_datum->header.data_size));
        dap_chain_datum_dump_json(*a_arr_out, l_jobj_datum,l_datum, a_hash_out_type, a_chain->net_id, true, a_version);
        json_object_array_add(l_jobj_datums, l_jobj_datum);
        l_offset += l_datum_size;
    }
    json_object_object_add(l_obj_ret, "datums", l_jobj_datums);
    json_object *l_jobj_signatures = json_object_new_array();
    size_t l_block_signs = dap_chain_block_get_signs_count(l_block, a_atom_size);
    for (uint32_t i = 0; i < l_block_signs; i++) {
        json_object* json_obj_sign = json_object_new_object();
        dap_sign_t * l_sign = dap_chain_block_sign_get(l_block, dap_chain_block_get_size(l_block), i);
        size_t l_sign_size = dap_sign_get_size(l_sign);
        dap_chain_hash_fast_t l_pkey_hash;
        dap_sign_get_pkey_hash(l_sign, &l_pkey_hash);
        json_object_object_add(json_obj_sign, a_version == 1 ? "type" : "sig_type",json_object_new_string(dap_sign_type_to_str( l_sign->header.type )));
        json_object_object_add(json_obj_sign, a_version == 1 ? "size" : "sig_size",json_object_new_uint64(l_sign_size));
        json_object_object_add(json_obj_sign, a_version == 1 ? "pkey_hash" : "sig_pkey_hash",json_object_new_string(!dap_strcmp(a_hash_out_type, "base58")
            ? dap_enc_base58_encode_hash_to_str_static(&l_pkey_hash)
            : dap_chain_hash_fast_to_str_static(&l_pkey_hash)));
        json_object_array_add(l_jobj_signatures, json_obj_sign);
    }
    json_object_object_add(l_obj_ret, "signatures", l_jobj_signatures);
    return l_obj_ret;
}

/**
 * @brief s_callback_atom_get_datum
 * @param a_event
 * @param a_atom_size
 * @return
 */
static dap_chain_datum_t** s_callback_atom_get_datums(dap_chain_atom_ptr_t a_atom, size_t a_atom_size, size_t * a_datums_count)
{
    assert(a_datums_count);
    dap_chain_datum_t ** l_ret = dap_chain_block_get_datums((dap_chain_block_t *)a_atom, a_atom_size,a_datums_count);
    return l_ret;
}

/**
 * @brief s_callback_atom_iter_create
 * @param a_chain
 * @return
 */
static dap_chain_atom_iter_t *s_callback_atom_iter_create(dap_chain_t *a_chain, dap_chain_cell_id_t a_cell_id, dap_hash_fast_t *a_hash_from)
{
    dap_chain_atom_iter_t * l_atom_iter = DAP_NEW_Z(dap_chain_atom_iter_t);
    if (!l_atom_iter) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    l_atom_iter->chain = a_chain;
    l_atom_iter->cell_id = a_cell_id;
    if (a_hash_from)
        s_callback_atom_iter_find_by_hash(l_atom_iter, a_hash_from, NULL);
    return l_atom_iter;
}

/**
 * @brief s_callback_atom_iter_get
 * @param a_atom_iter
 * @param a_operation
 * @param a_atom_size
 * @return
 */
static dap_chain_atom_ptr_t s_callback_atom_iter_get(dap_chain_atom_iter_t *a_atom_iter, dap_chain_iter_op_t a_operation, size_t *a_atom_size)
{
    dap_return_val_if_fail(a_atom_iter, NULL);
    dap_chain_cs_blocks_t * l_blocks = DAP_CHAIN_CS_BLOCKS(a_atom_iter->chain);
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = l_blocks ? PVT(l_blocks) : NULL;
    dap_chain_atom_ptr_t l_ret = NULL;
    if (!l_blocks_pvt) {
        log_it(L_ERROR, "l_blocks_pvt is NULL");
        return NULL;
    }
    s_blocks_rdlock(l_blocks_pvt);
    switch (a_operation) {
    case DAP_CHAIN_ITER_OP_FIRST:
        a_atom_iter->cur_item = l_blocks_pvt->blocks;
        break;
    case DAP_CHAIN_ITER_OP_LAST:
        a_atom_iter->cur_item = HASH_LAST(l_blocks_pvt->blocks);
        break;
    case DAP_CHAIN_ITER_OP_NEXT:
        if (a_atom_iter->cur_item)
            a_atom_iter->cur_item = ((dap_chain_block_cache_t *)a_atom_iter->cur_item)->hh.next;
        break;
    case DAP_CHAIN_ITER_OP_PREV:
        if (a_atom_iter->cur_item)
            a_atom_iter->cur_item = ((dap_chain_block_cache_t *)a_atom_iter->cur_item)->hh.prev;
        break;
    }
    if (a_atom_iter->cur_item) {
        dap_chain_block_cache_t *l_item = a_atom_iter->cur_item;
        // Thin index-restored entries have no body yet; the iterator feeds peer
        // sync and block dumps, so the body must be materialized here.
        if (!l_item->parsed)
            dap_chain_block_cache_ensure(l_item);
        if (!l_item->parsed)
            a_atom_iter->cur_item = NULL;   // unreadable body: treat as end of chain
        else {
            a_atom_iter->cur        = l_item->block;
            a_atom_iter->cur_size   = l_item->block_size;
            a_atom_iter->cur_hash   = &l_item->block_hash;
            a_atom_iter->cur_num    = l_item->block_number;
            a_atom_iter->cur_ts     = l_item->ts_created;
        }
    }
    if (!a_atom_iter->cur_item)
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    s_blocks_unlock(l_blocks_pvt);
    if (a_atom_size)
        *a_atom_size = a_atom_iter->cur_size;

    return a_atom_iter->cur;
}

/**
 * @brief s_callback_atom_iter_delete
 * @param a_atom_iter
 */
static void s_callback_atom_iter_delete(dap_chain_atom_iter_t * a_atom_iter)
{
    DAP_DELETE(a_atom_iter);
}

/**
 * @brief s_callback_atom_iter_get_links
 * @param a_atom_iter
 * @param a_links_size
 * @param a_links_size_ptr
 * @return
 */
static dap_chain_atom_ptr_t *s_callback_atom_iter_get_links(dap_chain_atom_iter_t *a_atom_iter , size_t *a_links_size, size_t **a_links_size_ptr)
{
    dap_return_val_if_fail(a_atom_iter, NULL);
    assert(a_links_size);
    assert(a_links_size_ptr);
    if (!a_atom_iter->cur_item) {
        return NULL;
    }
    dap_chain_block_cache_t * l_block_cache =(dap_chain_block_cache_t *) a_atom_iter->cur_item;
    if (!l_block_cache->links_hash_count) {
        return NULL;
    }
    *a_links_size_ptr = DAP_NEW_Z_COUNT_RET_VAL_IF_FAIL(size_t, l_block_cache->links_hash_count, NULL);
    *a_links_size = l_block_cache->links_hash_count;
    dap_chain_atom_ptr_t *l_ret = DAP_NEW_Z_SIZE(dap_chain_atom_ptr_t, l_block_cache->links_hash_count * sizeof(dap_chain_atom_ptr_t));
    for (size_t i = 0; i < l_block_cache->links_hash_count; ++i){
        dap_chain_cs_blocks_t *l_cs_blocks = DAP_CHAIN_CS_BLOCKS(a_atom_iter->chain);
        dap_chain_block_cache_t *l_link = dap_chain_block_cache_get_by_hash(l_cs_blocks, &l_block_cache->links_hash[i]);
        assert(l_link);
        if (!l_link) {
            DAP_DEL_Z(a_links_size_ptr);
            DAP_DEL_Z(l_ret);
            return NULL;
        }
        (*a_links_size_ptr)[i] = l_link->block_size;
        l_ret[i] = l_link->block;
    }
    return l_ret;
}

static dap_chain_datum_iter_t *s_chain_callback_datum_iter_create(dap_chain_t *a_chain)
{
    dap_chain_datum_iter_t *l_ret = DAP_NEW_Z(dap_chain_datum_iter_t);
    if (!l_ret) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    l_ret->chain = a_chain;
    return l_ret;
}

static void s_chain_callback_datum_iter_delete(dap_chain_datum_iter_t *a_datum_iter)
{
    if (a_datum_iter && a_datum_iter->transient)
        dap_chain_block_cache_transient_free(a_datum_iter->transient);
    DAP_DELETE(a_datum_iter);
}

// Thread-local ticker storage: dap_chain_datum_iter_t keeps a bare char* to the
// token ticker, and the record it came from is a stack copy now.
static _Thread_local char s_datum_iter_ticker[DAP_CHAIN_TICKER_SIZE_MAX];

static void s_datum_iter_fill(dap_chain_datum_iter_t *a_datum_iter, const dap_chain_state_datum_t *a_rec)
{
    // The snapshot the previous step produced is dead the moment the caller
    // steps past its datum - release it before building the next one, so a walk
    // over the whole chain never accumulates parsed blocks.
    if (a_datum_iter->transient) {
        dap_chain_block_cache_transient_free(a_datum_iter->transient);
        a_datum_iter->transient = NULL;
        a_datum_iter->transient_src = NULL;
    }
    // A walk over the whole chain (the wallet bulk pass reads every datum of a
    // 20 GB chain) touches every page of every loader volume it reads through.
    // Nothing would drop those pages, so the walk ended with the whole file
    // resident: 8.68 GB of cell mappings measured on cf-mm-0. Advise them away
    // periodically, keeping the volume the walk is currently in - the mappings
    // and the pointers into them stay valid, resident pages re-fault from the
    // kernel's page cache. Runs once per 4096 steps, not per datum.
    static _Thread_local uint32_t s_datum_iter_trim_step;
    if ((++s_datum_iter_trim_step & 0xFFF) == 0) {
        dap_chain_cell_t *l_cell = NULL;
        // The source entry knows its cell; the fallback covers entries whose
        // cell is not set (bodies copied into the heap on the non-mapped path).
        dap_chain_block_cache_t *l_src = a_rec ? (dap_chain_block_cache_t *)a_rec->block_ref : NULL;
        if (l_src && l_src->cell)
            l_cell = l_src->cell;
        else
            l_cell = dap_chain_cell_find_by_id(a_datum_iter->chain, a_datum_iter->chain->active_cell_id);
        if (l_cell && l_cell->chain && l_cell->chain->is_mapped)
            dap_chain_cell_volumes_trim(l_cell, l_src ? (const void *)l_src->block : NULL);
    }
    dap_chain_block_cache_t *l_source = a_rec ? (dap_chain_block_cache_t *)a_rec->block_ref : NULL;
    dap_chain_block_cache_t *l_block = l_source;
    if (l_block && !l_block->parsed) {
        // Thin index-restored entry: parse a detached snapshot instead of
        // pinning the body in the cache. The snapshot's body comes from the
        // cell's read-only view, so even a walk over the entire chain does not
        // fill the heap with block bytes.
        dap_chain_block_cache_transient_t *l_tr = dap_chain_block_cache_transient(l_block);
        if (l_tr) {
            a_datum_iter->transient = l_tr;
            a_datum_iter->transient_src = l_source;
            l_block = &l_tr->cache;
        } else if (!dap_chain_block_cache_ensure(l_source)) {
            // Fallback only when the snapshot cannot be built at all (unreadable
            // file): ensure() then serves the body from the same read-only view.
            l_block = l_source;
        }
    }
    if (l_block && l_block->datum) {
        a_datum_iter->cur = l_block->datum[a_rec->datum_index];
        a_datum_iter->cur_size = dap_chain_datum_size(a_datum_iter->cur);
        // The block's datum hash array is stable for the block's lifetime.
        a_datum_iter->cur_hash = &l_block->datum_hash[a_rec->datum_index];
        a_datum_iter->cur_atom_hash = &l_block->block_hash;
        a_datum_iter->ret_code = a_rec->ret_code;
        a_datum_iter->action = a_rec->action;
        a_datum_iter->uid = a_rec->service_uid;
        dap_strncpy(s_datum_iter_ticker, a_rec->token_ticker, DAP_CHAIN_TICKER_SIZE_MAX);
        a_datum_iter->token_ticker = dap_strcmp(s_datum_iter_ticker, "0") ? s_datum_iter_ticker : NULL;
        a_datum_iter->cur_item = l_block;
    } else {
        a_datum_iter->cur = NULL;
        a_datum_iter->cur_hash = NULL;
        a_datum_iter->cur_atom_hash = NULL;
        a_datum_iter->cur_size = 0;
        a_datum_iter->ret_code = 0;
        a_datum_iter->token_ticker = NULL;
        a_datum_iter->action = 0;
        a_datum_iter->uid.uint64 = 0;
        a_datum_iter->cur_item = NULL;
    }
}

static dap_chain_datum_t *s_chain_callback_datum_iter_get_first(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_datum_iter->chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    dap_chain_state_datum_t l_rec = {};
    s_datum_iter_fill(a_datum_iter, (l_state && dap_chain_state_datum_first(l_state, &l_rec)) ? &l_rec : NULL);
    return a_datum_iter->cur;
}

static dap_chain_datum_t *s_chain_callback_datum_iter_get_last(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_datum_iter->chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    dap_chain_state_datum_t l_rec = {};
    s_datum_iter_fill(a_datum_iter, (l_state && dap_chain_state_datum_last(l_state, &l_rec)) ? &l_rec : NULL);
    return a_datum_iter->cur;
}

static dap_chain_datum_t *s_chain_callback_datum_iter_get_next(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_datum_iter->chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    dap_chain_state_datum_t l_rec = {};
    bool l_ok = l_state && a_datum_iter->cur_hash
            && dap_chain_state_datum_next(l_state, a_datum_iter->cur_hash, &l_rec);
    s_datum_iter_fill(a_datum_iter, l_ok ? &l_rec : NULL);
    return a_datum_iter->cur;
}

static dap_chain_datum_t *s_chain_callback_datum_iter_get_prev(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_datum_iter->chain);
    dap_chain_state_t *l_state = s_chain_state_get(l_blocks);
    dap_chain_state_datum_t l_rec = {};
    bool l_ok = l_state && a_datum_iter->cur_hash
            && dap_chain_state_datum_prev(l_state, a_datum_iter->cur_hash, &l_rec);
    s_datum_iter_fill(a_datum_iter, l_ok ? &l_rec : NULL);
    return a_datum_iter->cur;
}


static dap_chain_block_t *s_new_block_move(dap_chain_cs_blocks_t *a_blocks, size_t *a_new_block_size)
{
    size_t l_ret_size = 0;
    dap_chain_block_t *l_ret = NULL;
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = PVT(a_blocks);
    s_blocks_wrlock(l_blocks_pvt);
    if ( a_blocks->block_new ) {
        l_ret = a_blocks->block_new;
        l_ret_size = a_blocks->block_new_size;
        a_blocks->block_new = NULL;
        a_blocks->block_new_size = 0;
    }
    s_blocks_unlock(l_blocks_pvt);
    if (a_new_block_size)
        *a_new_block_size = l_ret_size;
    return l_ret;
}

static dap_chain_block_t *s_block_create(dap_chain_cs_blocks_t *a_blocks, size_t *a_new_block_size)
{
    dap_return_val_if_pass(!a_blocks || !PVT(a_blocks) || !PVT(a_blocks)->blocks, NULL);
    size_t l_ret_size = 0;
    dap_chain_block_t *l_ret = NULL;
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = PVT(a_blocks);
    s_blocks_wrlock(l_blocks_pvt);
    dap_chain_block_cache_t *l_bcache_last = HASH_LAST(l_blocks_pvt->blocks);
    if (l_bcache_last) {
        l_ret = dap_chain_block_new(&l_bcache_last->block_hash, &l_ret_size);
        l_ret->hdr.cell_id.uint64 = a_blocks->chain->cells->id.uint64;
        l_ret->hdr.chain_id.uint64 = a_blocks->chain->id.uint64;
    } // genesis block can't be blank
    s_blocks_unlock(l_blocks_pvt);
    if (a_new_block_size)
        *a_new_block_size = l_ret_size;
    return l_ret;
}

/**
 * @brief s_callback_datums_pool_proc
 * @param a_chain
 * @param a_datums
 * @param a_datums_size
 * @return
 */
static size_t s_callback_add_datums(dap_chain_t *a_chain, dap_chain_datum_t **a_datums, size_t a_datums_count)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = PVT(l_blocks);
    // dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);

    size_t l_datum_processed = 0;
    s_blocks_wrlock(l_blocks_pvt);
#ifdef DAP_TPS_TEST
    log_it(L_TPS, "Start tps %zu datums add", a_datums_count);
#endif
    for (size_t i = 0; i < a_datums_count; ++i) {
        dap_chain_datum_t *l_datum = a_datums[i];
        size_t l_datum_size = dap_chain_datum_size(l_datum);
        if (!l_datum_size) {
            log_it(L_WARNING, "Empty datum"); /* How might it be? */
            continue;
        }
        if (l_blocks->block_new_size + l_datum_size > DAP_CHAIN_ATOM_MAX_SIZE) {
            log_it(L_WARNING, "Maximum size exeeded, %zu > %d", l_blocks->block_new_size + l_datum_size, DAP_CHAIN_ATOM_MAX_SIZE);
            break;
        }
        if (!l_blocks->block_new) {
            dap_chain_block_cache_t *l_bcache_last = l_blocks_pvt->blocks ? l_blocks_pvt->blocks->hh.tbl->tail->prev : NULL;
            l_bcache_last = l_bcache_last ? l_bcache_last->hh.next : l_blocks_pvt->blocks;
            l_blocks->block_new = dap_chain_block_new(l_bcache_last ? &l_bcache_last->block_hash : NULL, &l_blocks->block_new_size);
            if (!l_blocks->block_new) {
                log_it(L_ERROR, "Failed to create new block in s_callback_add_datums");
                break;
            }
            if (a_chain->cells) {
                l_blocks->block_new->hdr.cell_id.uint64 = a_chain->cells->id.uint64;
            } else {
                log_it(L_WARNING, "Chain cells is NULL, using zero cell_id for block");
                l_blocks->block_new->hdr.cell_id.uint64 = 0;
            }
            l_blocks->block_new->hdr.chain_id.uint64 = l_blocks->chain->id.uint64;
        }
        l_blocks->block_new_size = dap_chain_block_datum_add(&l_blocks->block_new, l_blocks->block_new_size, l_datum, l_datum_size);
        l_datum_processed++;
    }
#ifdef DAP_TPS_TEST
    log_it(L_TPS, "Finish tps %zu datums add", a_datums_count);
#endif
    s_blocks_unlock(l_blocks_pvt);
    return l_datum_processed;
}

/**
 * @brief s_callback_count_atom Gets the number of blocks
 * @param a_chain Chain object
 * @return size_t
 */
static uint64_t s_callback_count_atom(dap_chain_t *a_chain)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    assert(l_blocks && l_blocks->chain == a_chain);
    uint64_t l_ret = 0;
    l_ret = PVT(l_blocks)->blocks_count;
    return l_ret;
}

/**
 * @brief s_callback_get_atoms Gets the specified number of blocks with an offset
 * @param a_chain Chain object
 * @param a_count Number of blocks
 * @param a_page The page from which you need to pick up the set number of blocks
 * @param a_reverse Boolean value to specify the first page comes from the beginning or end of the list
 * @return List of blocks
 */
static dap_list_t *s_callback_get_atoms(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_cs_blocks_pvt_t *l_blocks_pvt = PVT(l_blocks);
    s_blocks_rdlock(PVT(l_blocks));
    if (!l_blocks_pvt->blocks) {
        s_blocks_unlock(PVT(l_blocks));
        return NULL;
    }
    size_t l_offset = a_count * (a_page - 1);
    size_t l_count = l_blocks_pvt->blocks_count;
    if (a_page < 2)
        l_offset = 0;
    if (l_offset > l_count){
        s_blocks_unlock(PVT(l_blocks));
        return NULL;
    }
    dap_list_t *l_list = NULL;
    size_t l_counter = 0;
    size_t l_end = l_offset + a_count;

    if (a_reverse) {
        dap_chain_block_cache_t *l_ptr = HASH_LAST(l_blocks_pvt->blocks);
        if (!l_ptr)
            l_ptr = l_blocks_pvt->blocks;
        else
            l_ptr = l_ptr->hh.next;
        for (dap_chain_block_cache_t *ptr = l_ptr; ptr != NULL && l_counter < l_end; ptr = ptr->hh.prev) {
            if (l_counter >= l_offset) {
                dap_chain_block_t *l_block = ptr->block;
                l_list = dap_list_append(l_list, l_block);
                l_list = dap_list_append(l_list, &ptr->block_size);
            }
            l_counter++;
        }
    } else {
        dap_chain_block_cache_t *l_ptr = l_blocks_pvt->blocks;
        if (!l_ptr)
            l_ptr = l_blocks_pvt->blocks;
        else
            l_ptr = l_ptr->hh.next;
        for (dap_chain_block_cache_t *ptr = l_ptr; ptr != NULL && l_counter < l_end; ptr = ptr->hh.next) {
            if (l_counter >= l_offset) {
                dap_chain_block_t *l_block = ptr->block;
                l_list = dap_list_append(l_list, l_block);
                l_list = dap_list_append(l_list, &ptr->block_size);
            }
            l_counter++;
        }
    }
    s_blocks_unlock(PVT(l_blocks));
    return l_list;
}

static const dap_time_t s_block_timediff_unit_size = 60;
// Cap on the time gap a single block is paid for: a prolonged network stall must not
// concentrate the whole idle-period emission into one recovery block (stall-harvest
// incentive). Excess idle time simply earns no reward.
#define DAP_REWARD_TIMEDIFF_CAP_UNITS 60
// ... but the cap is a rule introduced AFTER the September 2026 stall-harvest
// incident, and a rule must not judge the blocks that came before it. The reward a
// claim transaction expects is fixed in the chain: it was computed by the network
// without a cap, so capping a historical block makes the claim's own inputs fall
// short of its outputs and the ledger rejects it - together with everything spending
// its result. Measured on Backbone: one 2023 claim with two gaps above the cap was
// rejected as a sum mismatch, and its payment chain took 2676 balance keys down with
// it, including every holder of the CPUNK and QEVM tokens that exist in production.
// Blocks created before the fix keep the uncapped rule; everything from the fix
// onwards is capped, which is what the incident called for.
#define DAP_REWARD_TIMEDIFF_CAP_SINCE 1790241900   // 2026-09-24T09:25:00Z, the fix's release

static void s_blocks_hash_find_locked(dap_chain_cs_blocks_t *a_blocks, dap_hash_fast_t *a_block_hash, dap_chain_block_cache_t **a_block_cache)
{
    // s_blocks_rdlock() is a counted no-op for the thread already holding the lock
    s_blocks_rdlock(PVT(a_blocks));
    HASH_FIND(hh, PVT(a_blocks)->blocks, a_block_hash, sizeof(*a_block_hash), *a_block_cache);
    s_blocks_unlock(PVT(a_blocks));
}

// Ownership diagnostics: every block cache entry either stays THIN (a file
// position is known, the body is served on demand) or owns a heap copy. A sync
// that reports copy growth means the position resolution failed for those atoms
// and the whole chain is being pulled into the heap - log the ratio so the cause
// is visible without a debug build (the packaged binary is stripped).
static void s_cache_note_ownership(bool a_thin, const dap_chain_t *a_chain, uint64_t a_offset,
                                   const dap_chain_cell_t *a_cell)
{
    static _Atomic uint64_t s_thin_cnt, s_copy_cnt;
    if (a_thin)
        atomic_fetch_add(&s_thin_cnt, 1);
    else
        atomic_fetch_add(&s_copy_cnt, 1);
    uint64_t l_thin = atomic_load(&s_thin_cnt), l_copy = atomic_load(&s_copy_cnt);
    if (!((l_thin + l_copy) % 20000))
        log_it(L_NOTICE, "BLOCK CACHE ownership: thin=%" DAP_UINT64_FORMAT_U " copy=%" DAP_UINT64_FORMAT_U
               " (mapped=%d offset=%" DAP_UINT64_FORMAT_U " cell=%p)",
               l_thin, l_copy, a_chain && a_chain->is_mapped, a_offset, (const void *)a_cell);
}

static bool s_callback_calc_reward(dap_chain_t *a_chain, dap_hash_fast_t *a_block_hash,
                                   dap_pkey_t *a_block_sign_pkey, uint256_t *a_value_out)
{
    if (!a_value_out)
        return false;
    *a_value_out = uint256_0;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    // Single lookup path: the public getter takes the rwlock (the block hash
    // table is restructured under wrlock on fork reorg) and guarantees the body
    // of a thin index-restored entry, so this callback duplicates neither.
    dap_chain_block_cache_t *l_block_cache = dap_chain_block_cache_get_by_hash(l_blocks, a_block_hash);
    if (!l_block_cache)
        return false;   // value unavailable here, not zero
    const dap_chain_block_t *l_block = l_block_cache->block;
    size_t l_block_size = l_block_cache->block_size;
    if (!l_block || !dap_chain_block_sign_match_pkey(l_block, l_block_size, a_block_sign_pkey))
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    if (!l_net) {
        log_it(L_ERROR, "Invalid chain object");
        return false;
    }
    dap_time_t l_block_time = l_block->hdr.ts_created;
    const uint64_t l_claimed_num = l_block_cache->block_number;   // survives the prev-block lookup below
    if (l_block_time < DAP_REWARD_INIT_TIMESTAMP) {
        log_it(L_WARNING, "[%s] Reward is not set for this block", dap_chain_hash_fast_to_str_static(a_block_hash));
        return false;
    }
    size_t l_signs_count = l_block_cache->sign_count;
    if (!l_signs_count)
        return false;   // a block with no signer rows owes nothing computable
    uint256_t l_ret = dap_chain_net_get_reward(l_net, l_claimed_num);
    uint256_t l_reward_base = l_ret;      // schedule value before the time/signs scaling
    if (l_block_cache->is_genesis) {
        DIV_256(l_ret, GET_256_FROM_64(l_signs_count), &l_ret);
        *a_value_out = l_ret;
        return true;
    }
    dap_hash_fast_t l_prev_block_hash = l_block_cache->prev_hash;
    dap_chain_block_cache_t *l_prev_cache = NULL;
    s_blocks_hash_find_locked(l_blocks, &l_prev_block_hash, &l_prev_cache);
    if (!l_prev_cache) {
        // The parent's timestamp is an input of the formula. Without it the base
        // amount is NOT a valid answer: an IN_REWARD claim states the amount it
        // expects, so returning the base either rejects a legitimate claim or
        // credits a wrong sum.
        log_it(L_ERROR, "[%s] parent block %s is absent - reward value is unavailable",
               dap_chain_hash_fast_to_str_static(a_block_hash),
               dap_chain_hash_fast_to_str_static(&l_prev_block_hash));
        return false;
    }
    if (!l_prev_cache->parsed)
        dap_chain_block_cache_ensure(l_prev_cache);   // thin index-restored entry
    l_block = l_prev_cache->block;
    if (!l_block) {
        log_it(L_ERROR, "[%s] parent block body is unreadable - reward value is unavailable",
               dap_chain_hash_fast_to_str_static(a_block_hash));
        return false;
    }
    dap_time_t l_cur_time = dap_max(l_block->hdr.ts_created, DAP_REWARD_INIT_TIMESTAMP);
    if ( l_block_time > l_cur_time ) {
        dap_time_t l_time_diff = l_block_time - l_cur_time;
        // The cap is one of the new rules: it binds only once the net's consensus
        // era says so. Until then (and for every network that has not adopted a
        // version decree) the historical uncapped rule applies, which is what the
        // claims already in the chain expect. The release date stays as the fallback
        // boundary for nets that run the strict rules without a decree -- but not
        // on a net that runs the legacy era ([esbocs] legacy_5_7_mode): its 5.7
        // peers never cap, and their reward claims after 2026-09-24 were accepted
        // uncapped. Capping here makes this replay reject them (sum ins != outs)
        // and forks the ledger.
        bool l_cap = dap_chain_net_consensus_version(l_net) >= 2
                ? dap_chain_net_new_rules_in_force(l_net, l_claimed_num)
                : (l_block_time >= DAP_REWARD_TIMEDIFF_CAP_SINCE
                   && !dap_chain_net_legacy_5_7_mode(l_net));
        if (l_cap) {
            dap_time_t l_time_diff_cap = s_block_timediff_unit_size * DAP_REWARD_TIMEDIFF_CAP_UNITS;
            if ( l_time_diff > l_time_diff_cap )
                l_time_diff = l_time_diff_cap;
        }
        if (MULT_256_256(l_ret, GET_256_FROM_64(l_time_diff), &l_ret))
            return log_it(L_ERROR, "[%s] Integer overflow while multiplication execution to calculate final reward",
                          dap_chain_hash_fast_to_str_static(a_block_hash)), false;
    }
    DIV_256(l_ret, GET_256_FROM_64(s_block_timediff_unit_size * l_signs_count), &l_ret);
    // Targeted trace (DAP_REWARD_TRACE_BLOCKS=from-to): the reward an old claim
    // transaction expects is fixed in the block, so when this build computes a
    // different one the only way to find out which input of the formula is off is
    // to see the inputs. Prints the numbers that went into the result.
    {
        const char *l_trace_range = getenv("DAP_REWARD_TRACE_BLOCKS");
        if (l_trace_range && *l_trace_range) {
            unsigned long long l_from = 0, l_to = 0;
            if (sscanf(l_trace_range, "%llu-%llu", &l_from, &l_to) == 2
                    && l_claimed_num >= l_from && l_claimed_num <= l_to) {
                char *l_v = dap_chain_balance_to_coins(l_ret);
                char *l_b = dap_chain_balance_to_coins(l_reward_base);
                log_it(L_WARNING, "REWARD TRACE block %" DAP_UINT64_FORMAT_U " hash %s signs %zu ts %"
                       DAP_UINT64_FORMAT_U " prev_ts %" DAP_UINT64_FORMAT_U " unit %" DAP_UINT64_FORMAT_U
                       " base %s value %s",
                       l_claimed_num, dap_hash_fast_to_str_static(a_block_hash), l_signs_count,
                       (uint64_t)l_block_time, (uint64_t)l_cur_time,
                       (uint64_t)s_block_timediff_unit_size, l_b, l_v);
                DAP_DELETE(l_v);
                DAP_DELETE(l_b);
            }
        }
    }
    *a_value_out = l_ret;
    return true;
}

static uint64_t s_callback_count_txs(dap_chain_t *a_chain)
{
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    return l_state ? dap_chain_state_tx_count_get(l_state) : 0;
}

static uint64_t s_callback_count_tx_increase(dap_chain_t *a_chain)
{
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    return l_state ? dap_chain_state_tx_count_add(l_state, 1) : 0;
}

static uint64_t s_callback_count_tx_decrease(dap_chain_t *a_chain)
{
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    return l_state ? dap_chain_state_tx_count_add(l_state, -1) : 0;
}

static dap_list_t *s_callback_get_txs(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse)
{
    UNUSED(a_reverse); // TODO
    size_t l_count = s_callback_count_txs(a_chain);
    size_t l_offset = a_count * a_page;
    if (l_offset > l_count)
        return NULL;
    if (a_page < 2)
        l_offset = 0;
    dap_list_t *l_list = NULL;
    size_t l_counter = 0;
    size_t l_end = l_offset + a_count;
    dap_chain_state_t *l_state = s_chain_state_get(DAP_CHAIN_CS_BLOCKS(a_chain));
    if (!l_state)
        return NULL;
    dap_chain_state_datum_t l_rec = {};
    bool l_ok = dap_chain_state_datum_first(l_state, &l_rec);
    for (; l_ok && l_counter < l_end; ) {
        dap_chain_block_cache_t *l_block = (dap_chain_block_cache_t *)l_rec.block_ref;
        if (l_block && !l_block->parsed)
            dap_chain_block_cache_ensure(l_block);   // thin index-restored entry
        if (l_block && l_block->datum && l_rec.datum_index < l_block->datum_count) {
            dap_chain_datum_t *l_datum = l_block->datum[l_rec.datum_index];
            if (l_datum && l_datum->header.type_id == DAP_CHAIN_DATUM_TX && l_counter++ >= l_offset)
                l_list = dap_list_append(l_list, (dap_chain_datum_tx_t *)l_datum->data);
        }
        dap_chain_hash_fast_t l_hash = l_rec.datum_hash;
        l_ok = dap_chain_state_datum_next(l_state, &l_hash, &l_rec);
    }
    return l_list;
}

/**
 * @brief search pkey in block signs
 * @param a_chain chain to search
 * @param a_pkey_hash - pkey hash
 * @return pointer to dap_pkey_t if finded, other - NULL
 */
dap_pkey_t *dap_chain_cs_blocks_get_pkey_by_hash(dap_chain_net_t *a_net, dap_hash_fast_t *a_pkey_hash)
{
    dap_return_val_if_pass(!a_pkey_hash, NULL);
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_chain_type(a_net, CHAIN_TYPE_TX);
    if (!l_chain || !DAP_CHAIN_CS_BLOCKS(l_chain) || !PVT(DAP_CHAIN_CS_BLOCKS(l_chain)))
        return NULL;
    dap_pkey_t *l_ret = NULL;
    s_blocks_rdlock(PVT(DAP_CHAIN_CS_BLOCKS(l_chain)));
    for (dap_chain_block_cache_t *l_block_cache = PVT(DAP_CHAIN_CS_BLOCKS(l_chain))->blocks; l_block_cache; l_block_cache = l_block_cache->hh.next) {
        // Thin entries carry no parsed signatures; sign_count alone can't tell.
        if (!l_block_cache->parsed && dap_chain_block_cache_ensure(l_block_cache))
            continue;
        for (size_t i = 0; i < l_block_cache->sign_count; i++) {
            dap_sign_t *l_sign = dap_chain_block_sign_get(l_block_cache->block, l_block_cache->block_size, i);
            if (dap_sign_is_use_pkey_hash(l_sign))
                continue;
            dap_chain_hash_fast_t l_sign_hash = {};
            dap_sign_get_pkey_hash(l_sign, &l_sign_hash);
            if(!memcmp(&l_sign_hash, a_pkey_hash, sizeof(dap_chain_hash_fast_t))) {
                l_ret = dap_pkey_get_from_sign(l_sign);
                break;
            }
        }
    }
    s_blocks_unlock(PVT(DAP_CHAIN_CS_BLOCKS(l_chain)));
    return l_ret;
}

dap_list_t *dap_chain_cs_blocks_get_block_signers_rewards(dap_chain_t *a_chain, dap_hash_fast_t *a_block_hash)
{
    dap_list_t *l_ret = NULL;

    dap_chain_block_cache_t *l_block_cache = dap_chain_block_cache_get_by_hash(DAP_CHAIN_CS_BLOCKS(a_chain), a_block_hash);
    if (!l_block_cache) {
        log_it(L_ERROR, "Can't find block %s in cache.", dap_hash_fast_to_str_static(a_block_hash));
        return NULL;
    }

    size_t l_signs_count = dap_chain_block_get_signs_count(l_block_cache->block, l_block_cache->block_size);
    for (size_t i = 0; i < l_signs_count; i++) {
        dap_sign_t *l_sign = dap_chain_block_sign_get(l_block_cache->block, l_block_cache->block_size, i);

        dap_hash_fast_t l_pkey_hash = {};
        if (dap_sign_get_pkey_hash(l_sign, &l_pkey_hash) == false) {
            log_it(L_ERROR, "Can't get pkey hash from sign");
            continue;
        }
        dap_pkey_t *l_pkey = dap_pkey_get_from_sign(l_sign);
        if (!l_pkey) {
            log_it(L_ERROR, "Can't get pkey from sign");
            continue;
        }
        uint256_t l_value_reward = uint256_0;
        if (!s_callback_calc_reward(a_chain, a_block_hash, l_pkey, &l_value_reward)) {
            DAP_DELETE(l_pkey);
            continue;   // candidate cannot be valued right now
        }
        DAP_DELETE(l_pkey);
        dap_chain_cs_block_rewards_t *l_reward = DAP_NEW_Z(dap_chain_cs_block_rewards_t);
        l_reward->pkey_hash = l_pkey_hash;
        l_reward->reward = l_value_reward;
        l_ret = dap_list_append(l_ret, l_reward);
    }

    return l_ret;
}
bool dap_chain_cs_blocks_get_tip(dap_chain_t *a_chain, uint64_t *a_block_num, dap_chain_hash_fast_t *a_block_hash)
{
    if (!a_chain || !a_chain->_inheritor || !a_block_num || !a_block_hash)
        return false;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    if (!l_blocks)
        return false;
    dap_chain_cs_blocks_pvt_t *l_pvt = PVT(l_blocks);
    s_blocks_rdlock(l_pvt);
    dap_chain_block_cache_t *l_last = HASH_LAST(l_pvt->blocks);
    if (l_last) {
        *a_block_num = l_last->block_number;
        *a_block_hash = l_last->block_hash;
    }
    s_blocks_unlock(l_pvt);
    return l_last != NULL;
}
