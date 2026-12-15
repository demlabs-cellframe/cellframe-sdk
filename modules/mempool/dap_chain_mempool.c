/*
 * Authors:
 * Dmitriy A. Gearasimov <gerasimov.dmitriy@demlabs.net>
 * Alexander Lysikov <alexander.lysikov@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * Kelvin Project https://github.com/kelvinblockchain
 * Copyright  (c) 2017-2019
 * All rights reserved.

 This file is part of DAP (Distributed Applications Platform) the open source project

 DAP (Distributed Applications Platform) is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, either version 3 of the License, or
 (at your option) any later version.

 DAP is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 GNU General Public License for more details.

 You should have received a copy of the GNU General Public License
 along with any DAP based project.  If not, see <http://www.gnu.org/licenses/>.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <memory.h>
#include <stdatomic.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#include <io.h>
#include <time.h>
#include <pthread.h>
#endif

#include "dap_common.h"
#include "dap_hash.h"
#include "dap_http_client.h"
#include "dap_http_simple.h"
#include "dap_enc_base58.h"
#include "dap_enc_http.h"
#include "http_status_code.h"
#include "dap_chain_common.h"
#include "dap_chain_node.h"
#include "dap_global_db.h"
#include "dap_global_db_cluster.h"
#include "dap_enc.h"
#include <dap_enc_http.h>
#include <dap_enc_key.h>
#include <dap_enc_ks.h>
#include "dap_chain_mempool.h"

#include "dap_common.h"
#include "dap_list.h"
#include "dap_chain.h"
#include "dap_chain_net.h"
#include "dap_chain_net_tx.h"
#include "dap_sign.h"
#include "dap_chain_datum_tx.h"
#include "dap_chain_datum_tx_items.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_wallet_cache.h"
#include "dap_chain_ledger.h"
#include "dap_chain_net_srv.h"
#include "dap_config.h"

#define LOG_TAG "dap_chain_mempool"

extern int g_dap_global_db_debug_more;

/* ============================================================================
 * Mempool spent-outs index (B1)
 * ============================================================================
 * Turns dap_chain_mempool_out_is_used() from an O(mempool size) linear scan
 * (dap_global_db_get_all_sync + per-datum TX item walk, re-run for *every*
 * candidate UTXO during a compose: tx_create_json, tx_create, DEX purchase,
 * ...) into an O(1) hash lookup. See cellframe_node_rpc_overload_research_2026_09,
 * sec. 2/9.3/10.1 for the full production analysis and the gotchas this
 * design accounts for:
 *  (a) DEL notifications normally carry no datum, only the mempool GDB key
 *      -> removal must work from the key alone, hence the reverse index.
 *  (b) Notification delivery is asynchronous (runs on a proc thread) ->
 *      the forward path (dap_chain_mempool_datum_add) indexes synchronously
 *      too, so two mempool TXs submitted back-to-back can never race past
 *      each other; the async notify path is idempotent with it.
 *  (c) Notifications don't replay pre-existing records -> a one-time seed
 *      via dap_global_db_get_all_sync() is required at registration time.
 *  (d) The index only ever touches its own two hash tables under its own
 *      lock - it never calls into ledger/wallet-cache while holding it, so
 *      no cross-lock ordering hazard with those subsystems' locks.
 */

// Forward key: identifies one specific previous output.
typedef struct dap_mempool_spent_out_key {
    dap_chain_net_id_t net_id;
    dap_hash_fast_t prev_hash;
    uint32_t out_idx;
} DAP_ALIGN_PACKED dap_mempool_spent_out_key_t;

// Reverse key: identifies the mempool tx that spends some set of outputs.
typedef struct dap_mempool_spent_tx_key {
    dap_chain_net_id_t net_id;
    dap_hash_fast_t tx_hash;
} DAP_ALIGN_PACKED dap_mempool_spent_tx_key_t;

// One entry per spent output, shared by every mempool TX that spends it: two
// TXs spending the same output (a double-spend attempt, e.g. a resubmission
// with another fee) both keep it "used", and it stays used until the last
// of them leaves the mempool.
typedef struct dap_mempool_spent_out {
    dap_mempool_spent_out_key_t key;         // hash key in s_mempool_spent_by_out
    uint32_t spenders;                       // mempool TXs currently spending this output
    UT_hash_handle hh;
} dap_mempool_spent_out_t;

typedef struct dap_mempool_spent_tx {
    dap_mempool_spent_tx_key_t key;          // hash key in s_mempool_spent_by_tx
    size_t outs_count;
    dap_mempool_spent_out_t **outs;          // entries this tx holds one spender reference on
    UT_hash_handle hh;
} dap_mempool_spent_tx_t;

typedef struct dap_mempool_spent_notify_ctx {
    dap_chain_net_id_t net_id;
} dap_mempool_spent_notify_ctx_t;

static dap_mempool_spent_out_t *s_mempool_spent_by_out = NULL;
static dap_mempool_spent_tx_t *s_mempool_spent_by_tx = NULL;
static pthread_rwlock_t s_mempool_spent_lock = PTHREAD_RWLOCK_INITIALIZER;
// Fail-open: dap_chain_mempool_out_is_used() falls back to the historical
// full-scan implementation while this stays false, so any caller that never
// runs dap_chain_mempool_spent_index_init() (unit/integration tests under
// cellframe-sdk/tests, python-cellframe embedding today) keeps correct -
// just unoptimized - behavior instead of silently treating every UTXO as
// unspent.
static bool s_mempool_spent_index_ready = false;
static bool s_mempool_spent_index_failed = false;
// Bumped on every index mutation; RPC reply caches put it in the key of
// mempool-dependent replies so a hit is only valid while the mempool is.
static _Atomic uint64_t s_mempool_spent_version = 0;

uint64_t dap_chain_mempool_out_version(void)
{
    return s_mempool_spent_index_ready ? atomic_load(&s_mempool_spent_version) : 0;
}

// Indexes every IN/IN_COND item of a_tx as "spent by a_tx_hash". Idempotent:
// safe to call twice for the same tx (synchronous insert from
// dap_chain_mempool_datum_add racing with the async ADD notification for the
// same tx is the expected common case, not an error).
static void s_mempool_spent_index_add_tx(dap_chain_net_id_t a_net_id, dap_hash_fast_t *a_tx_hash, dap_chain_datum_tx_t *a_tx)
{
    if (!a_tx || !a_tx_hash)
        return;
    dap_mempool_spent_tx_key_t l_tx_key = { .net_id = a_net_id, .tx_hash = *a_tx_hash };
    pthread_rwlock_wrlock(&s_mempool_spent_lock);
    dap_mempool_spent_tx_t *l_existing = NULL;
    HASH_FIND(hh, s_mempool_spent_by_tx, &l_tx_key, sizeof(l_tx_key), l_existing);
    if (l_existing) {
        pthread_rwlock_unlock(&s_mempool_spent_lock);
        return;
    }
    dap_mempool_spent_tx_t *l_tx_entry = DAP_NEW_Z(dap_mempool_spent_tx_t);
    if (!l_tx_entry) {
        pthread_rwlock_unlock(&s_mempool_spent_lock);
        return;
    }
    l_tx_entry->key = l_tx_key;
    byte_t *l_item; size_t l_size; int l_idx;
    size_t l_ins_count = 0;
    TX_ITEM_ITER_TX_TYPE(l_item, TX_ITEM_TYPE_IN_ALL, l_size, l_idx, a_tx)
        if (*l_item == TX_ITEM_TYPE_IN || *l_item == TX_ITEM_TYPE_IN_COND)
            ++l_ins_count;
    if (l_ins_count && !(l_tx_entry->outs = DAP_NEW_Z_COUNT(dap_mempool_spent_out_t*, l_ins_count))) {
        pthread_rwlock_unlock(&s_mempool_spent_lock);
        DAP_DELETE(l_tx_entry);
        return;
    }
    TX_ITEM_ITER_TX_TYPE(l_item, TX_ITEM_TYPE_IN_ALL, l_size, l_idx, a_tx) {
        dap_hash_fast_t *l_prev_hash; uint32_t l_prev_idx;
        switch (*l_item) {
        case TX_ITEM_TYPE_IN: {
            dap_chain_tx_in_t *l_in = (dap_chain_tx_in_t *)l_item;
            l_prev_hash = &l_in->header.tx_prev_hash;
            l_prev_idx = l_in->header.tx_out_prev_idx;
        } break;
        case TX_ITEM_TYPE_IN_COND: {
            dap_chain_tx_in_cond_t *l_in_cond = (dap_chain_tx_in_cond_t *)l_item;
            l_prev_hash = &l_in_cond->header.tx_prev_hash;
            l_prev_idx = l_in_cond->header.tx_out_prev_idx;
        } break;
        default:
            continue;
        }
        if (l_tx_entry->outs_count == l_ins_count)
            break;
        dap_mempool_spent_out_key_t l_out_key = { .net_id = a_net_id, .prev_hash = *l_prev_hash, .out_idx = l_prev_idx };
        dap_mempool_spent_out_t *l_out_entry = NULL;
        HASH_FIND(hh, s_mempool_spent_by_out, &l_out_key, sizeof(l_out_key), l_out_entry);
        if (!l_out_entry) {
            if (!(l_out_entry = DAP_NEW_Z(dap_mempool_spent_out_t)))
                continue;
            l_out_entry->key = l_out_key;
            HASH_ADD(hh, s_mempool_spent_by_out, key, sizeof(l_out_entry->key), l_out_entry);
        }
        l_out_entry->spenders++;
        l_tx_entry->outs[l_tx_entry->outs_count++] = l_out_entry;
    }
    HASH_ADD(hh, s_mempool_spent_by_tx, key, sizeof(l_tx_entry->key), l_tx_entry);
    atomic_fetch_add(&s_mempool_spent_version, 1);
    pthread_rwlock_unlock(&s_mempool_spent_lock);
}

// Removes every entry indexed for a_tx_hash. Safe no-op if it was never
// indexed (e.g. non-TX datum, or index disabled).
static void s_mempool_spent_index_remove_tx(dap_chain_net_id_t a_net_id, dap_hash_fast_t *a_tx_hash)
{
    if (!a_tx_hash)
        return;
    dap_mempool_spent_tx_key_t l_tx_key = { .net_id = a_net_id, .tx_hash = *a_tx_hash };
    pthread_rwlock_wrlock(&s_mempool_spent_lock);
    dap_mempool_spent_tx_t *l_tx_entry = NULL;
    HASH_FIND(hh, s_mempool_spent_by_tx, &l_tx_key, sizeof(l_tx_key), l_tx_entry);
    if (!l_tx_entry) {
        pthread_rwlock_unlock(&s_mempool_spent_lock);
        return;
    }
    HASH_DEL(s_mempool_spent_by_tx, l_tx_entry);
    atomic_fetch_add(&s_mempool_spent_version, 1);
    for (size_t i = 0; i < l_tx_entry->outs_count; i++) {
        dap_mempool_spent_out_t *l_out = l_tx_entry->outs[i];
        if (--l_out->spenders)
            continue;
        HASH_DEL(s_mempool_spent_by_out, l_out);
        DAP_DELETE(l_out);
    }
    pthread_rwlock_unlock(&s_mempool_spent_lock);
    DAP_DEL_MULTY(l_tx_entry->outs, l_tx_entry);
}

// A deleted record stays in the driver as a hole until it is purged, so a
// plain existence check would still report it.
static bool s_mempool_record_is_live(const char *a_group, const char *a_key)
{
    dap_store_obj_t *l_obj = dap_global_db_driver_read(a_group, a_key, NULL, false);
    dap_store_obj_free_one(l_obj);
    return l_obj != NULL;
}

// Cluster notify callback (see dap_chain_add_mempool_notify_callback):
// keeps the index current for every route a TX can take into/out of mempool
// besides the synchronous dap_chain_mempool_datum_add() path (network sync,
// esbocs, wallet_shared writeoffs, TTL expiry, manual "mempool delete", ...).
static void s_mempool_spent_index_notify(dap_store_obj_t *a_obj, void *a_arg)
{
    dap_mempool_spent_notify_ctx_t *l_ctx = a_arg;
    if (!a_obj || !a_obj->key || !l_ctx)
        return;
    dap_hash_fast_t l_tx_hash;
    if (dap_chain_hash_fast_from_str(a_obj->key, &l_tx_hash))
        return; // defensive: mempool GDB keys are always hash strings
    if (dap_store_obj_get_type(a_obj) == DAP_GLOBAL_DB_OPTYPE_DEL) {
        s_mempool_spent_index_remove_tx(l_ctx->net_id, &l_tx_hash);
        return;
    }
    if (!a_obj->value || a_obj->value_len < sizeof(dap_chain_datum_t))
        return;
    dap_chain_datum_t *l_datum = (dap_chain_datum_t *)a_obj->value;
    if (l_datum->header.type_id != DAP_CHAIN_DATUM_TX)
        return;
    if (a_obj->value_len < sizeof(dap_chain_datum_t) + l_datum->header.data_size)
        return;
    // Notifications run on whichever proc thread is least loaded, so the DEL
    // for this record can be processed before its ADD (e.g. a TX that is
    // rejected or mined right after it arrives). Indexing a record that is
    // already gone would mark its inputs as spent until restart.
    if (a_obj->group && !s_mempool_record_is_live(a_obj->group, a_obj->key))
        return;
    s_mempool_spent_index_add_tx(l_ctx->net_id, &l_tx_hash, (dap_chain_datum_tx_t *)l_datum->data);
    // The record may have been deleted, and that DEL already processed, while
    // the entry above was being added: re-check and undo.
    if (a_obj->group && !s_mempool_record_is_live(a_obj->group, a_obj->key))
        s_mempool_spent_index_remove_tx(l_ctx->net_id, &l_tx_hash);
}

// One-time seed at registration time: notifications don't replay records
// that were already in mempool before the callback was registered.
static void s_mempool_spent_index_seed(dap_chain_t *a_chain)
{
    char *l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    if (!l_gdb_group)
        return;
    size_t l_objs_count = 0;
    dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_gdb_group, &l_objs_count);
    for (size_t i = 0; i < l_objs_count; i++) {
        if (!l_objs[i].value || l_objs[i].value_len < sizeof(dap_chain_datum_t))
            continue;
        dap_chain_datum_t *l_datum = (dap_chain_datum_t *)l_objs[i].value;
        if (l_datum->header.type_id != DAP_CHAIN_DATUM_TX)
            continue;
        if (l_objs[i].value_len < sizeof(dap_chain_datum_t) + l_datum->header.data_size)
            continue;
        dap_hash_fast_t l_tx_hash;
        if (dap_chain_hash_fast_from_str(l_objs[i].key, &l_tx_hash))
            continue;
        s_mempool_spent_index_add_tx(a_chain->net_id, &l_tx_hash, (dap_chain_datum_tx_t *)l_datum->data);
    }
    dap_global_db_objs_delete(l_objs, l_objs_count);
    DAP_DELETE(l_gdb_group);
}

// Registers the notify callback and seeds the index for every TX-carrying
// chain in every already-loaded network. Must run after dap_chain_net_init()
// has populated networks/chains; this function is deliberately NOT called from
// dap_datum_mempool_init() for that reason, see its own caller in
// sources/cellframe-node.c.
int dap_chain_mempool_spent_index_init(void)
{
    // TTL expiry must reach the index as a DEL notification, otherwise the
    // outputs of an expired TX stay "used" until restart. The GDB cleaner only
    // notifies through the per-cluster del_callback, and the call from
    // dap_datum_mempool_init() runs before any mempool cluster exists.
    dap_chain_mempool_delete_callback_init();
    int l_registered = 0;
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        dap_chain_t *l_chain;
        DL_FOREACH(l_net->pub.chains, l_chain) {
            bool l_has_tx = false;
            for (int i = 0; i < l_chain->datum_types_count; i++)
                if (l_chain->datum_types[i] == CHAIN_TYPE_TX) {
                    l_has_tx = true;
                    break;
                }
            if (!l_has_tx)
                continue;
            dap_mempool_spent_notify_ctx_t *l_ctx = DAP_NEW_Z(dap_mempool_spent_notify_ctx_t);
            if (!l_ctx)
                continue;
            l_ctx->net_id = l_net->pub.id;
            // Register first, so an ADD landing concurrently with the seed
            // scan below is indexed (idempotently) rather than silently
            // missed by it. A chain whose updates can't be followed must not
            // switch the lookup to the index.
            if (dap_global_db_cluster_add_notify_callback(dap_chain_net_get_mempool_cluster(l_chain),
                                                         s_mempool_spent_index_notify, l_ctx)) {
                log_it(L_ERROR, "Can't subscribe the spent-outs index to mempool of chain %s (network %s)",
                       l_chain->name, l_net->pub.name);
                DAP_DELETE(l_ctx);
                s_mempool_spent_index_failed = true;
                continue;
            }
            s_mempool_spent_index_seed(l_chain);
            ++l_registered;
            log_it(L_INFO, "Mempool spent-outs index initialized for chain %s (network %s)",
                   l_chain->name, l_net->pub.name);
        }
    }
    if (l_registered > 0 && !s_mempool_spent_index_failed) {
        s_mempool_spent_index_ready = true;
        log_it(L_NOTICE, "Mempool spent-outs index active for %d chain(s)", l_registered);
        return 0;
    }
    log_it(L_WARNING, "No mempool spent-outs index chains registered; "
                       "dap_chain_mempool_out_is_used() will fall back to full scans");
    return -1;
}

static bool s_tx_create_massive_gdb_save_callback(dap_global_db_instance_t *a_dbi,
                                                  int a_rc, const char *a_group,
                                                  const size_t a_values_total, const size_t a_values_count,
                                                  dap_global_db_obj_t *a_values, void *a_arg);

/**
 * @brief Callback function for handling mempool record deletion by TTL
 * 
 * @details This callback is triggered when a mempool record expires due to TTL.
 *          It notifies all cluster subscribers about the deletion and then removes the record.
 * 
 * CONTRACT (from dap_global_db.c):
 * - This callback is called INSTEAD OF dap_global_db_driver_delete(), not in addition to it
 * - The callback MUST call dap_global_db_driver_delete() if record should be removed
 * - No re-entrancy risk: calling driver_delete here won't trigger this callback again
 * - No double-delete risk: we are the only delete path when this callback is set
 * 
 * @param a_obj Store object being deleted (contains datum from mempool)
 * @param a_arg Custom argument (chain pointer)
 */
static void s_mempool_ttl_delete_callback(dap_store_obj_t *a_obj, void *a_arg)
{
    if (!a_obj) {
        log_it(L_WARNING, "Received NULL object in mempool TTL delete callback");
        return;
    }

    dap_chain_t *l_chain = (dap_chain_t *)a_arg;
    if (!l_chain) {
        log_it(L_WARNING, "Chain context is NULL in mempool TTL delete callback for group %s key %s", 
               a_obj->group, a_obj->key);
        dap_global_db_driver_delete(a_obj, 1);
        return;
    }

    // Get the mempool cluster to access notifiers
    dap_global_db_cluster_t *l_cluster = dap_chain_net_get_mempool_cluster(l_chain);
    if (!l_cluster) {
        log_it(L_WARNING, "Can't find mempool cluster for chain %s", l_chain->name);
        dap_global_db_driver_delete(a_obj, 1);
        return;
    }

    // Log the deletion event
    const char *l_datum_type_str = "unknown";
    if (a_obj->value && a_obj->value_len >= sizeof(dap_chain_datum_t)) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t *)a_obj->value;
        switch (l_datum->header.type_id) {
        case DAP_CHAIN_DATUM_TOKEN:
            l_datum_type_str = "token";
            break;
        case DAP_CHAIN_DATUM_TOKEN_EMISSION:
            l_datum_type_str = "emission";
            break;
        case DAP_CHAIN_DATUM_TX:
            l_datum_type_str = "transaction";
            break;
        default:
            DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_datum_type_str);
        }
    }

    log_it(L_NOTICE, "Mempool TTL cleanup: removing %s datum with key %s from chain %s mempool group %s", 
           l_datum_type_str, a_obj->key, l_chain->name, a_obj->group);

    // Mark object as being deleted by TTL (set DEL flag for notifiers to recognize)
    // This allows notifiers to distinguish between normal operations and TTL deletions
    a_obj->flags |= DAP_GLOBAL_DB_RECORD_DEL;

    // IMPORTANT: Notify all cluster subscribers BEFORE actual deletion
    // This allows them to react to the deletion event (e.g., update caches, logs, etc.)
    if (l_cluster->notifiers) {
        debug_if(g_dap_global_db_debug_more, L_DEBUG, 
                 "Notifying cluster subscribers about TTL deletion of %s:%s", 
                 a_obj->group, a_obj->key);
        dap_global_db_cluster_notify(l_cluster, a_obj);
    }

    // Actually delete the record from GlobalDB
    dap_global_db_driver_delete(a_obj, 1);
}

/**
 * @brief Initialize mempool TTL delete callbacks for all chains
 * 
 * @details Registers del_callback for each chain's mempool cluster to handle TTL-based deletions.
 * 
 * INITIALIZATION ORDER REQUIREMENT:
 * - Must be called AFTER dap_chain_net_load_all() completes
 * - Networks and chains must be fully initialized before this function
 * - Called from dap_datum_mempool_init() which is invoked during node startup
 * 
 * @return 0 if successful, negative error code otherwise
 */
int dap_chain_mempool_delete_callback_init()
{
    int l_registered_count = 0;
    
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        dap_chain_t *l_chain = NULL;
        
        // Iterate through all chains in the network
        DL_FOREACH(l_net->pub.chains, l_chain) {
            // Get the mempool cluster for this chain
            dap_global_db_cluster_t *l_cluster = dap_chain_net_get_mempool_cluster(l_chain);
            
            if (!l_cluster) {
                log_it(L_WARNING, "Can't find mempool cluster for chain %s in network %s", 
                       l_chain->name, l_net->pub.name);
                continue;
            }
            
            // Register the delete callback
            l_cluster->del_callback = s_mempool_ttl_delete_callback;
            l_cluster->del_arg = l_chain;
            
            log_it(L_INFO, "Registered mempool TTL delete callback for chain %s (network %s, group mask %s)", 
                   l_chain->name, l_net->pub.name, l_cluster->groups_mask);
            
            l_registered_count++;
        }
    }
    
    if (l_registered_count > 0) {
        log_it(L_NOTICE, "Mempool TTL delete callbacks initialized for %d chain(s)", l_registered_count);
        return 0;
    } else {
        log_it(L_WARNING, "No mempool TTL delete callbacks were registered");
        return -1;
    }
}

int dap_datum_mempool_init(void)
{
    dap_chain_mempool_delete_callback_init();
    return 0;
}

/**
 * @brief dap_chain_mempool_datum_add
 * @param a_datum
 * @return
 */
char *dap_chain_mempool_datum_add(const dap_chain_datum_t *a_datum, dap_chain_t *a_chain, const char *a_hash_out_type)
{
    dap_return_val_if_pass(!a_datum, NULL);

    dap_chain_hash_fast_t l_key_hash;
    dap_chain_datum_calc_hash(a_datum, &l_key_hash);
    char *l_key_str = dap_chain_hash_fast_to_str_new(&l_key_hash);

    const char *l_type_str;
    switch (a_datum->header.type_id) {
    case DAP_CHAIN_DATUM_TOKEN:
        l_type_str = "token";
        break;
    case DAP_CHAIN_DATUM_TOKEN_EMISSION: {
        size_t l_emission_size = a_datum->header.data_size;
        dap_chain_datum_token_emission_t *l_emission = dap_chain_datum_emission_read((byte_t*)a_datum->data, &l_emission_size);
        uint64_t l_net_id = l_emission ? l_emission->hdr.address.net_id.uint64 : 0;
        DAP_DELETE(l_emission);
        if (l_net_id != a_chain->net_id.uint64) {
            log_it(L_WARNING, "Datum emission with hash %s NOT placed in mempool: wallet addr net ID %" DAP_UINT64_FORMAT_U " != %" DAP_UINT64_FORMAT_U " chain net ID",
                dap_strcmp(a_hash_out_type, "hex") ? dap_enc_base58_encode_hash_to_str_static(&l_key_hash): l_key_str, l_net_id, a_chain->net_id.uint64);
            DAP_DELETE(l_key_str);
            return NULL;
        }
        l_type_str = "emission";
        break;
    }
    case DAP_CHAIN_DATUM_TX:
        l_type_str = "transaction";
        break;
    default:
        DAP_DATUM_TYPE_STR(a_datum->header.type_id, l_type_str);
    }

    char *l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    int l_res = dap_global_db_set_sync(l_gdb_group, l_key_str, a_datum, dap_chain_datum_size(a_datum), false);//, NULL, NULL);
    if (l_res == DAP_GLOBAL_DB_RC_SUCCESS) {
        log_it(L_NOTICE, "Datum %s with hash %s was placed in mempool group %s", l_type_str, dap_strcmp(a_hash_out_type, "hex")
            ? dap_enc_base58_encode_hash_to_str_static(&l_key_hash) : l_key_str, l_gdb_group);
        // Index synchronously here, don't wait for the async cluster
        // notification (which will also fire and idempotently re-index the
        // same tx) - two mempool TXs submitted back-to-back must never both
        // see the same not-yet-notified prior spend as available.
        if (a_datum->header.type_id == DAP_CHAIN_DATUM_TX)
            s_mempool_spent_index_add_tx(a_chain->net_id, &l_key_hash, (dap_chain_datum_tx_t *)a_datum->data);
    } else
        log_it(L_WARNING, "Can't place datum %s with hash %s in mempool group %s", l_type_str, dap_strcmp(a_hash_out_type, "hex")
        ? dap_enc_base58_encode_hash_to_str_static(&l_key_hash)
        : l_key_str, l_gdb_group);
    char *ret = (l_res == DAP_GLOBAL_DB_RC_SUCCESS) ? dap_strdup(dap_strcmp(a_hash_out_type, "hex")
        ? dap_enc_base58_encode_hash_to_str_static(&l_key_hash)
        : l_key_str) : NULL;
    DAP_DELETE(l_gdb_group);
    DAP_DELETE(l_key_str);
    return ret;
}

/**
 * Make transfer transaction & insert to cache
 *
 * return 0 Ok, -2 not enough funds to transfer, -1 other Error
 */
char *dap_chain_mempool_tx_create(dap_chain_t *a_chain, dap_enc_key_t *a_key_from,
                                  const dap_chain_addr_t *a_addr_from, const dap_chain_addr_t **a_addr_to,
                                  const char a_token_ticker[DAP_CHAIN_TICKER_SIZE_MAX], uint256_t *a_value,
                                  uint256_t a_value_fee, const char *a_hash_out_type,
                                  size_t a_tx_num, dap_time_t *a_time_unlock)
{
    // check valid param
    dap_return_val_if_pass(!a_chain | !a_key_from || !a_addr_from || !a_key_from->priv_key_data || !a_key_from->priv_key_data_size ||
            dap_chain_addr_check_sum(a_addr_from) || !a_tx_num || !a_value, NULL);
    for (size_t i = 0; i < a_tx_num; ++i) {
        dap_return_val_if_pass((a_addr_to && dap_chain_addr_check_sum(a_addr_to[i])) || IS_ZERO_256(a_value[i]), NULL);
    }

    const char *l_native_ticker = dap_chain_net_by_id(a_chain->net_id)->pub.native_ticker;
    bool l_single_channel = !dap_strcmp(a_token_ticker, l_native_ticker);
    // find the transactions from which to take away coins
    uint256_t l_value_transfer = {}; // how many coins to transfer
    uint256_t l_value_total = {}, l_net_fee = {}, l_total_fee = {}, l_fee_transfer = {};
    for (size_t i = 0; i < a_tx_num; ++i) {
        SUM_256_256(l_value_total, a_value[i], &l_value_total);
    }
    uint256_t l_value_need = l_value_total;
    dap_chain_addr_t l_addr_fee = {};
    dap_list_t *l_list_fee_out = NULL;
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_chain->net_id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_net_fee, a_value_fee, &l_total_fee);
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
    if (l_single_channel)
        SUM_256_256(l_value_need, l_total_fee, &l_value_need);
    else if (!IS_ZERO_256(l_total_fee)) {
        if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, l_native_ticker, a_addr_from, &l_list_fee_out, l_total_fee, &l_fee_transfer) == -101)
            l_list_fee_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker,
                                                                    a_addr_from, l_total_fee, &l_fee_transfer);
        if (!l_list_fee_out) {
            log_it(L_WARNING, "Not enough funds to pay fee");
            return NULL;
        }
    }
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, a_token_ticker, a_addr_from, &l_list_used_out, l_value_need, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_token_ticker,
                                            a_addr_from, l_value_need, &l_value_transfer);
    if (!l_list_used_out) {
        log_it(L_WARNING, "Not enough funds to transfer");
        return NULL;
    }
    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    // add 'in' items
    {
        uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
        assert(EQUAL_256(l_value_to_items, l_value_transfer));
        dap_list_free_full(l_list_used_out, NULL);
        if (l_list_fee_out) {
            uint256_t l_value_fee_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_fee_out);
            assert(EQUAL_256(l_value_fee_items, l_fee_transfer));
            dap_list_free_full(l_list_fee_out, NULL);
        }

    }
    if (a_tx_num > 1) {
        uint32_t l_tx_num = a_tx_num;
        dap_chain_tx_tsd_t *l_out_count = dap_chain_datum_tx_item_tsd_create(&l_tx_num, DAP_CHAIN_DATUM_TRANSFER_TSD_TYPE_OUT_COUNT, sizeof(uint32_t));
        dap_chain_datum_tx_add_item(&l_tx, l_out_count);
        DAP_DELETE(l_out_count);
    }

    uint256_t l_value_pack = {}; // how much datoshi add to 'out' items
    for (size_t i = 0; i < a_tx_num; ++i) {
        if (dap_chain_datum_tx_add_out_std_item(&l_tx, a_addr_to[i], a_value[i], a_token_ticker, a_time_unlock ? a_time_unlock[i] : 0) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        } else if (l_single_channel){
            SUM_256_256(l_value_pack, a_value[i], &l_value_pack);
        }
    }
    uint256_t l_value_back;
    //coin back for multi channel
    if (!l_single_channel) {
        SUBTRACT_256_256(l_value_transfer, l_value_total, &l_value_back);
        if(!IS_ZERO_256(l_value_back)) {
            if(dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_from, l_value_back, a_token_ticker) != 1) {
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
    }
    // Network fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, 
                                                l_single_channel ? a_token_ticker : l_native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
        else if (l_single_channel){
            SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
        }
    }
    // Validator's fee
    if (!IS_ZERO_256(a_value_fee)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }            
        else if (l_single_channel){
            SUM_256_256(l_value_pack, a_value_fee, &l_value_pack);            
        }
    }
    // coin back
    if (l_single_channel)
        SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
    else
        SUBTRACT_256_256(l_fee_transfer, l_total_fee, &l_value_back);

    if(!IS_ZERO_256(l_value_back)) {
        if(dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_from, l_value_back,
                                                l_single_channel ? a_token_ticker : l_native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    }    

    // add 'sign' items
    if(dap_chain_datum_tx_add_sign_item(&l_tx, a_key_from) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash;
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    DAP_DELETE(l_tx);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, a_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    return l_ret;
}

/**
 * Make transfer transaction to collect a commission & insert to cache
 *
 * return hash_tx Ok, NULL other Error
 */
static char *s_collect_tx_create(dap_chain_cs_blocks_t *a_blocks, dap_enc_key_t *a_key,
        const dap_chain_addr_t *a_addr_to, dap_list_t *a_block_list, uint256_t a_value_fee,
        const char *a_hash_out_type, bool a_fees, size_t a_min_blocks, uint256_t a_min_value,
        size_t a_max_blocks);

char *dap_chain_mempool_tx_coll_fee_create(dap_chain_cs_blocks_t *a_blocks, dap_enc_key_t *a_key_from,
                                           const dap_chain_addr_t *a_addr_to, dap_list_t *a_block_list,
                                           uint256_t a_value_fee, const char *a_hash_out_type)
{
    return s_collect_tx_create(a_blocks, a_key_from, a_addr_to, a_block_list, a_value_fee,
                               a_hash_out_type, true, 1, uint256_0, 0);
}

/**
 * @brief dap_chain_mempool_tx_create_extended
 * Extended version of dap_chain_mempool_tx_create with support for arbitrary TSD sections
 * 
 * @param a_chain Target chain
 * @param a_key_from Sender's private key
 * @param a_addr_from Sender's address
 * @param a_addr_to Recipient addresses (array)
 * @param a_token_ticker Token ticker
 * @param a_value Transfer values (array)
 * @param a_value_fee Fee value
 * @param a_hash_out_type Output hash type
 * @param a_tx_num Number of outputs
 * @param a_time_unlock Lock times (array, optional)
 * @param a_tsd_list List of TSD sections to add (optional, can be NULL)
 * @return Transaction hash string or NULL on error
 */
char *dap_chain_mempool_tx_create_extended(dap_chain_t *a_chain, dap_enc_key_t *a_key_from,
                                           const dap_chain_addr_t *a_addr_from, const dap_chain_addr_t **a_addr_to,
                                           const char a_token_ticker[DAP_CHAIN_TICKER_SIZE_MAX], uint256_t *a_value,
                                           uint256_t a_value_fee, const char *a_hash_out_type,
                                           size_t a_tx_num, dap_time_t *a_time_unlock, dap_list_t *a_tsd_list)
{
    // Check valid param
    dap_return_val_if_pass(!a_chain | !a_key_from || !a_addr_from || !a_key_from->priv_key_data || !a_key_from->priv_key_data_size ||
            dap_chain_addr_check_sum(a_addr_from) || !a_tx_num || !a_value, NULL);
    for (size_t i = 0; i < a_tx_num; ++i) {
        dap_return_val_if_pass((a_addr_to && dap_chain_addr_check_sum(a_addr_to[i])) || IS_ZERO_256(a_value[i]), NULL);
    }

    const char *l_native_ticker = dap_chain_net_by_id(a_chain->net_id)->pub.native_ticker;
    bool l_single_channel = !dap_strcmp(a_token_ticker, l_native_ticker);
    // Find the transactions from which to take away coins
    uint256_t l_value_transfer = {}; // how many coins to transfer
    uint256_t l_value_total = {}, l_net_fee = {}, l_total_fee = {}, l_fee_transfer = {};
    for (size_t i = 0; i < a_tx_num; ++i) {
        SUM_256_256(l_value_total, a_value[i], &l_value_total);
    }
    uint256_t l_value_need = l_value_total;
    dap_chain_addr_t l_addr_fee = {};
    dap_list_t *l_list_fee_out = NULL;
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_chain->net_id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_net_fee, a_value_fee, &l_total_fee);
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
    if (l_single_channel)
        SUM_256_256(l_value_need, l_total_fee, &l_value_need);
    else if (!IS_ZERO_256(l_total_fee)) {
        if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, l_native_ticker, a_addr_from, &l_list_fee_out, l_total_fee, &l_fee_transfer) == -101)
            l_list_fee_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker,
                                                                    a_addr_from, l_total_fee, &l_fee_transfer);
        if (!l_list_fee_out) {
            log_it(L_WARNING, "Not enough funds to pay fee");
            return NULL;
        }
    }
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, a_token_ticker, a_addr_from, &l_list_used_out, l_value_need, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_token_ticker,
                                            a_addr_from, l_value_need, &l_value_transfer);
    if (!l_list_used_out) {
        log_it(L_WARNING, "Not enough funds to transfer");
        return NULL;
    }
    // Create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    // Add 'in' items
    {
        uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
        assert(EQUAL_256(l_value_to_items, l_value_transfer));
        dap_list_free_full(l_list_used_out, NULL);
        if (l_list_fee_out) {
            uint256_t l_value_fee_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_fee_out);
            assert(EQUAL_256(l_value_fee_items, l_fee_transfer));
            dap_list_free_full(l_list_fee_out, NULL);
        }

    }
    if (a_tx_num > 1) {
        uint32_t l_tx_num = a_tx_num;
        dap_chain_tx_tsd_t *l_out_count = dap_chain_datum_tx_item_tsd_create(&l_tx_num, DAP_CHAIN_DATUM_TRANSFER_TSD_TYPE_OUT_COUNT, sizeof(uint32_t));
        dap_chain_datum_tx_add_item(&l_tx, l_out_count);
        DAP_DELETE(l_out_count);
    }

    // Add custom TSD sections if provided
    if (a_tsd_list) {
        for (dap_list_t *l_iter = a_tsd_list; l_iter; l_iter = l_iter->next) {
            dap_chain_tx_tsd_t *l_tsd = (dap_chain_tx_tsd_t *)l_iter->data;
            if (l_tsd) {
                if (dap_chain_datum_tx_add_item(&l_tx, l_tsd) != 1) {
                    log_it(L_WARNING, "Failed to add custom TSD item to transaction");
                    dap_chain_datum_tx_delete(l_tx);
                    return NULL;
                }
            }
        }
    }

    uint256_t l_value_pack = {}; // how much datoshi add to 'out' items
    for (size_t i = 0; i < a_tx_num; ++i) {
        if (dap_chain_datum_tx_add_out_std_item(&l_tx, a_addr_to[i], a_value[i], a_token_ticker, a_time_unlock ? a_time_unlock[i] : 0) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        } else if (l_single_channel){
            SUM_256_256(l_value_pack, a_value[i], &l_value_pack);
        }
    }

    // Network fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_WARNING, "Can't add fee output");
            return NULL;
        }
        if (l_single_channel)
            SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
    }
    // Validator fee
    if (!IS_ZERO_256(a_value_fee)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_WARNING, "Can't add fee output");
            return NULL;
        }
        if (l_single_channel)
            SUM_256_256(l_value_pack, a_value_fee, &l_value_pack);
    }
    // coin back
    uint256_t l_value_back = {};
    if (l_single_channel) {
        SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
    } else {
        SUBTRACT_256_256(l_value_transfer, l_value_total, &l_value_back);
        if (!IS_ZERO_256(l_total_fee)) {
            uint256_t l_fee_back = {};
            SUBTRACT_256_256(l_fee_transfer, l_total_fee, &l_fee_back);
            if (!IS_ZERO_256(l_fee_back)) {
                if (dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_from, l_fee_back, l_native_ticker) != 1) {
                    dap_chain_datum_tx_delete(l_tx);
                    log_it(L_WARNING, "Can't add fee back output");
                    return NULL;
                }
            }
        }
    }
    if (!IS_ZERO_256(l_value_back)) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_from, l_value_back, a_token_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_WARNING, "Can't add change output");
            return NULL;
        }
    }
    // add 'sign' item
    if(dap_chain_datum_tx_add_sign_item(&l_tx, a_key_from) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_WARNING, "Can't add sign output");
        return NULL;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    dap_chain_datum_tx_delete(l_tx);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, a_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    return l_ret;
}


/**
 * Make transfer transaction to collect block sign rewards and place it to the mempool
 *
 * return hash_tx Ok, NULL Error
 */
typedef struct s_collect_candidate {
    dap_hash_fast_t hash;
    bool pending;
} s_collect_candidate_t;

static int s_collect_candidate_cmp(const void *a_left, const void *a_right)
{
    return memcmp(&((const s_collect_candidate_t *)a_left)->hash,
                  &((const s_collect_candidate_t *)a_right)->hash, sizeof(dap_hash_fast_t));
}

// Read pending rewards from the existing mempool. A reward is identified by
// (block hash, first transaction signer's pkey hash), not by its destination.
static bool s_collect_mark_pending_rewards(dap_chain_t *a_chain, dap_ledger_t *a_ledger,
        const dap_hash_fast_t *a_signer, s_collect_candidate_t *a_candidates, size_t a_count)
{
    char *l_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    if (!l_group)
        return false;
    size_t l_count = 0;
    dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_group, &l_count);
    DAP_DELETE(l_group);
    if (!l_objs && l_count)
        return false;
    for (size_t i = 0; i < l_count; i++) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t *)l_objs[i].value;
        if (!l_datum || l_objs[i].value_len < sizeof(*l_datum) + sizeof(dap_chain_datum_tx_t) ||
            l_datum->header.type_id != DAP_CHAIN_DATUM_TX ||
            l_datum->header.data_size != l_objs[i].value_len - sizeof(*l_datum))
            continue;
        dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *)l_datum->data;
        if (l_tx->header.tx_items_size != l_datum->header.data_size - sizeof(*l_tx))
            continue;
        size_t l_remaining = l_tx->header.tx_items_size;
        bool l_matches = false, l_first_sign_seen = false;
        dap_hash_fast_t l_signer = {};
        for (byte_t *l_item = l_tx->tx_items; l_remaining; ) {
            // The generic receipt parser needs its fixed header before it can read the size.
            if ((*l_item == TX_ITEM_TYPE_RECEIPT && l_remaining < sizeof(dap_chain_datum_tx_receipt_t)) ||
                (*l_item == TX_ITEM_TYPE_RECEIPT_OLD && l_remaining < sizeof(dap_chain_datum_tx_receipt_old_t)))
                break;
            size_t l_size = dap_chain_datum_item_tx_get_size(l_item, l_remaining);
            if (!l_size)
                break;
            if (*l_item == TX_ITEM_TYPE_IN_REWARD) {
                s_collect_candidate_t l_key = { .hash = ((dap_chain_tx_in_reward_t *)l_item)->block_hash };
                if (bsearch(&l_key, a_candidates, a_count, sizeof(l_key), s_collect_candidate_cmp))
                    l_matches = true;
            } else if (*l_item == TX_ITEM_TYPE_SIG && !l_first_sign_seen) {
                l_first_sign_seen = true;
                dap_chain_tx_sig_t *l_sig_item = (dap_chain_tx_sig_t *)l_item;
                if (!dap_sign_get_pkey_hash_sized(dap_chain_datum_tx_item_sign_get_sig(l_sig_item),
                                                 &l_signer, l_sig_item->header.sig_size))
                    break;
            }
            l_remaining -= l_size;
            l_item += l_size;
        }
        if (l_remaining || !l_matches || !l_first_sign_seen ||
            !dap_hash_fast_compare(&l_signer, a_signer) || dap_chain_datum_tx_verify_sign(l_tx, 0))
            continue;
        // A stuck/invalid claim left by an older build (wrong reward amount,
        // stale fee, broken state at creation time) must not keep hiding the
        // blocks from a fresh, valid claim: only claims the current ledger
        // would actually accept count as pending.
        if (a_ledger) {
            size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
            dap_hash_fast_t l_tx_hash = {};
            if (!l_tx_size || l_tx_size != l_datum->header.data_size)
                continue;
            dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
            if (dap_ledger_tx_add_check(a_ledger, l_tx, l_tx_size, &l_tx_hash))
                continue;
        }
        TX_ITEM_ITER_TX_SCOPED(l_item, l_size, l_tx) {
            if (*l_item != TX_ITEM_TYPE_IN_REWARD)
                continue;
            s_collect_candidate_t l_key = { .hash = ((dap_chain_tx_in_reward_t *)l_item)->block_hash };
            s_collect_candidate_t *l_candidate = bsearch(&l_key, a_candidates, a_count, sizeof(l_key), s_collect_candidate_cmp);
            if (l_candidate)
                l_candidate->pending = true;
        }
    }
    dap_global_db_objs_delete(l_objs, l_count);
    return true;
}

static bool s_collect_fee_inputs(dap_chain_datum_tx_t **a_tx, dap_ledger_t *a_ledger,
        dap_chain_block_cache_t *a_block, dap_pkey_t *a_pkey, uint256_t *a_value)
{
    if (!a_block)
        return true;
    dap_sign_t *l_sign = dap_chain_block_sign_get(a_block->block, a_block->block_size, 0);
    if (!l_sign || !dap_pkey_compare_with_sign(a_pkey, l_sign))
        return true;
    uint256_t l_block_value = {};
    dap_list_t *l_outs = dap_chain_block_get_list_tx_cond_outs_with_val(a_ledger, a_block, &l_block_value);
    bool l_ok = true;
    for (dap_list_t *it = l_outs; it; it = it->next) {
        dap_chain_tx_used_out_item_t *l_out = it->data;
        if (dap_chain_mempool_out_is_used(a_ledger->net, &l_out->tx_hash_fast, l_out->num_idx_out))
            continue;
        if (dap_chain_datum_tx_add_in_cond_item(a_tx, &l_out->tx_hash_fast, l_out->num_idx_out, 0) != 1 ||
            SUM_256_256(*a_value, l_out->value, a_value)) {
            l_ok = false;
            break;
        }
    }
    dap_list_free_full(l_outs, NULL);
    return l_ok;
}

// One failure reason for the caller (CLI/RPC): collection fails for several
// very different reasons (fee larger than the reward, no block valued locally,
// a claim already pending in the mempool, a ledger refusal) and the bare
// "can't create TX" reply left users unable to act on it.
static _Thread_local char s_collect_last_error[256];

static void s_collect_error_set(const char *a_msg)
{
    dap_strncpy(s_collect_last_error, a_msg, sizeof(s_collect_last_error));
}

const char *dap_chain_mempool_collect_last_error(void)
{
    return s_collect_last_error;
}

static char *s_collect_tx_create(dap_chain_cs_blocks_t *a_blocks, dap_enc_key_t *a_key,
        const dap_chain_addr_t *a_addr_to, dap_list_t *a_block_list, uint256_t a_value_fee,
        const char *a_hash_out_type, bool a_fees, size_t a_min_blocks, uint256_t a_min_value,
        size_t a_max_blocks)
{
    // Serialize local manual/automatic collectors through the pending check and insertion.
    static pthread_mutex_t s_collect_lock = PTHREAD_MUTEX_INITIALIZER;
    const char *l_kind = a_fees ? "fee" : "reward";
    s_collect_last_error[0] = '\0';
    if (!a_blocks || !a_key || !a_addr_to || !a_block_list) {
        s_collect_error_set("invalid collection request parameters");
        return NULL;
    }
    dap_chain_t *l_chain = a_blocks->chain;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_chain->net_id);
    if (!l_net || !l_net->pub.ledger || (!a_fees && !l_chain->callback_calc_reward) ||
        a_addr_to->net_id.uint64 != l_chain->net_id.uint64 || dap_chain_addr_check_sum(a_addr_to) ||
        dap_chain_addr_is_blank(a_addr_to)) {
        s_collect_error_set("invalid payout address or chain state");
        return NULL;
    }
    size_t l_count = dap_list_length(a_block_list), l_unique = 0;
    s_collect_candidate_t *l_candidates = DAP_NEW_Z_COUNT(s_collect_candidate_t, l_count);
    if (!l_candidates) {
        s_collect_error_set("out of memory");
        return NULL;
    }
    for (dap_list_t *it = a_block_list; it; it = it->next)
        if (it->data)
            l_candidates[l_unique++].hash = *(dap_hash_fast_t *)it->data;
    qsort(l_candidates, l_unique, sizeof(*l_candidates), s_collect_candidate_cmp);
    l_count = 0;
    for (size_t i = 0; i < l_unique; i++)
        if (!l_count || s_collect_candidate_cmp(l_candidates + i, l_candidates + l_count - 1))
            l_candidates[l_count++] = l_candidates[i];
    dap_pkey_t *l_pkey = dap_pkey_from_enc_key(a_key);
    dap_hash_fast_t l_signer;
    dap_chain_datum_tx_t *l_tx = NULL;
    char *l_ret = NULL;
    if (!l_pkey || !dap_pkey_get_hash(l_pkey, &l_signer)) {
        s_collect_error_set("cannot derive the signing key hash");
        goto done;
    }
    if (l_count < a_min_blocks) {
        s_collect_error_set("not enough candidate blocks");
        goto done;
    }

    pthread_mutex_lock(&s_collect_lock);
    if (!a_fees && !s_collect_mark_pending_rewards(l_chain, l_net->pub.ledger, &l_signer, l_candidates, l_count)) {
        s_collect_error_set("cannot read pending mempool claims");
        goto unlock;
    }
    if (a_max_blocks && a_min_blocks > 1) {
        // Automatic collection (not an explicit "renew") submits one claim at
        // a time: while a claim from this signer waits in the mempool a second
        // one would duplicate its inputs and only waste fee or get rejected as
        // a double spend. Explicit renew skips pending candidates and keeps
        // collecting the rest.
        for (size_t i = 0; i < l_count; i++)
            if (l_candidates[i].pending) {
                s_collect_error_set("a collect transaction is already pending in mempool");
                goto unlock;
            }
    }
    if (!(l_tx = dap_chain_datum_tx_create())) {
        s_collect_error_set("out of memory");
        goto unlock;
    }
    dap_ledger_t *l_ledger = l_net->pub.ledger;
    const char *l_ticker = l_net->pub.native_ticker;
    uint256_t l_value_out = uint256_0;
    size_t l_blocks_used = 0;
    size_t l_skipped_pending = 0, l_skipped_used = 0, l_skipped_unvalued = 0, l_skipped_zero = 0;
    for (size_t i = 0; i < l_count; i++) {
        if (a_max_blocks && l_blocks_used >= a_max_blocks)
            break;
        dap_hash_fast_t *l_hash = &l_candidates[i].hash;
        uint256_t l_value = uint256_0;
        if (a_fees) {
            if (!s_collect_fee_inputs(&l_tx, l_ledger, dap_chain_block_cache_get_by_hash(a_blocks, l_hash), l_pkey, &l_value))
                goto unlock;
        } else {
            if (l_candidates[i].pending) {
                l_skipped_pending++;
                continue;
            }
            if (dap_ledger_is_used_reward(l_ledger, l_hash, &l_signer)) {
                l_skipped_used++;
                continue;
            }
            if (!l_chain->callback_calc_reward(l_chain, l_hash, l_pkey, &l_value)) {
                l_skipped_unvalued++;
                continue;   // value unavailable locally - never claim a guessed amount
            }
            if (IS_ZERO_256(l_value)) {
                l_skipped_zero++;
                continue;
            }
            if (dap_chain_datum_tx_add_in_reward_item(&l_tx, l_hash) != 1)
                goto unlock;
        }
        if (IS_ZERO_256(l_value))
            continue;
        l_blocks_used++;
        if (SUM_256_256(l_value_out, l_value, &l_value_out))
            goto unlock;
    }
    if (l_blocks_used < a_min_blocks || compare256(l_value_out, a_min_value) < 0) {
        char l_msg[260];
        const char *l_why = (l_count && l_skipped_pending == l_count)
                ? "all requested blocks already have a claim pending in mempool"
                : (l_blocks_used < a_min_blocks ? "not enough claimable blocks"
                                                : "value below the collection threshold");
        snprintf(l_msg, sizeof(l_msg),
                 "%s: claimable %zu block(s), %zu pending, %zu already collected, "
                 "%zu not valued locally, %zu zero (%s)",
                 l_kind, l_blocks_used, l_skipped_pending, l_skipped_used,
                 l_skipped_unvalued, l_skipped_zero, l_why);
        s_collect_error_set(l_msg);
        goto unlock;
    }

    uint256_t l_net_fee = uint256_0, l_total_fee = a_value_fee;
    dap_chain_addr_t l_addr_fee = c_dap_chain_addr_blank;
    if (dap_chain_net_tx_get_fee(l_chain->net_id, &l_net_fee, &l_addr_fee) &&
        (SUM_256_256(l_total_fee, l_net_fee, &l_total_fee) ||
         dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_ticker) != 1)) {
        s_collect_error_set("cannot add the network fee output to the collection transaction");
        goto unlock;
    }
    if (!IS_ZERO_256(a_value_fee) && dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee) != 1) {
        s_collect_error_set("cannot add the fee item to the collection transaction");
        goto unlock;
    }
    uint256_t l_value_before_fee = l_value_out;
    if ((a_fees && compare256(l_value_out, l_total_fee) <= 0) ||
        SUBTRACT_256_256(l_value_out, l_total_fee, &l_value_out)) {
        char l_msg[220];
        char *l_val_str = dap_chain_balance_to_coins(l_value_before_fee);
        char *l_fee_str = dap_chain_balance_to_coins(l_total_fee);
        snprintf(l_msg, sizeof(l_msg), "%s %s cannot cover the fee %s",
                 l_kind, l_val_str ? l_val_str : "0", l_fee_str ? l_fee_str : "0");
        s_collect_error_set(l_msg);
        DAP_DEL_Z(l_val_str);
        DAP_DEL_Z(l_fee_str);
        goto unlock;
    }

    uint256_t l_value_tax = uint256_0;
    dap_chain_net_srv_stake_item_t *l_key_item = dap_chain_net_srv_stake_check_pkey_hash(l_chain->net_id, &l_signer);
    if (l_key_item && !IS_ZERO_256(l_key_item->sovereign_tax) && !dap_chain_addr_is_blank(&l_key_item->sovereign_addr)) {
        MULT_256_COIN(l_value_out, l_key_item->sovereign_tax, &l_value_tax);
        if (compare256(l_value_tax, l_value_out) <= 0)
            SUBTRACT_256_256(l_value_out, l_value_tax, &l_value_out);
    }
    if ((!IS_ZERO_256(l_value_out) && dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_to, l_value_out, l_ticker) != 1) ||
        (!IS_ZERO_256(l_value_tax) && dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_key_item->sovereign_addr, l_value_tax, l_ticker) != 1) ||
        dap_chain_datum_tx_add_sign_item(&l_tx, a_key) != 1) {
        s_collect_error_set("cannot build the payout outputs or sign the collection transaction");
        goto unlock;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash;
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    int l_check = dap_ledger_tx_add_check(l_ledger, l_tx, l_tx_size, &l_tx_hash);
    if (l_check) {
        char l_msg[220];
        snprintf(l_msg, sizeof(l_msg), "%s collection rejected by ledger (%d: %s)",
                 l_kind, l_check, dap_ledger_check_error_str(l_check));
        s_collect_error_set(l_msg);
        goto unlock;
    }
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    if (l_datum) {
        l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
        DAP_DELETE(l_datum);
        if (!l_ret)
            s_collect_error_set("cannot place the collection transaction in mempool");
    } else {
        s_collect_error_set("out of memory");
    }
unlock:
    pthread_mutex_unlock(&s_collect_lock);
done:
    dap_chain_datum_tx_delete(l_tx);
    DAP_DEL_MULTY(l_pkey, l_candidates);
    return l_ret;
}

char *dap_chain_mempool_tx_reward_create(dap_chain_cs_blocks_t *a_blocks, dap_enc_key_t *a_sign_key,
        dap_chain_addr_t *a_addr_to, dap_list_t *a_block_list, uint256_t a_value_fee, const char *a_hash_out_type)
{
    return s_collect_tx_create(a_blocks, a_sign_key, a_addr_to, a_block_list, a_value_fee,
                               a_hash_out_type, false, 1, uint256_0, 0);
}

char *dap_chain_mempool_tx_collect_auto(dap_chain_cs_blocks_t *a_blocks, dap_enc_key_t *a_sign_key,
        const dap_chain_addr_t *a_addr_to, dap_list_t *a_block_list, uint256_t a_value_fee,
        bool a_fees, size_t a_min_blocks, uint256_t a_min_value, size_t a_max_blocks)
{
    return s_collect_tx_create(a_blocks, a_sign_key, a_addr_to, a_block_list, a_value_fee,
                               "hex", a_fees, a_min_blocks, a_min_value, a_max_blocks);
}

/**
 * Make transfer transaction & insert to cache
 *
 * return 0 Ok, -2 not enough funds to transfer, -1 other Error
 */
int dap_chain_mempool_tx_create_massive( dap_chain_t * a_chain, dap_enc_key_t *a_key_from,
        const dap_chain_addr_t* a_addr_from, const dap_chain_addr_t* a_addr_to,
        const char a_token_ticker[10], uint256_t a_value, uint256_t a_value_fee,
        size_t a_tx_num)
{
    // check valid param
    if(!a_chain | !a_key_from || !a_addr_from || !a_key_from->priv_key_data || !a_key_from->priv_key_data_size ||
            dap_chain_addr_check_sum(a_addr_from) || dap_chain_addr_check_sum(a_addr_to) ||
            IS_ZERO_256(a_value) || !a_tx_num){
        log_it(L_ERROR, "Wrong parameters in dap_chain_mempool_tx_create_massive() call");
        return -1;

    }
    const char *l_native_ticker = dap_chain_net_by_id(a_chain->net_id)->pub.native_ticker;
    if (dap_strcmp(a_token_ticker, l_native_ticker)) {
        log_it(L_WARNING, "dap_chain_mempool_tx_create_massive() should only be used with native token");
        return -2;
    }

    dap_global_db_obj_t * l_objs = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(dap_global_db_obj_t, a_tx_num * sizeof (dap_global_db_obj_t), -3);
    uint256_t l_net_fee = {}, l_total_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_chain->net_id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_net_fee, a_value_fee, &l_total_fee);
    // Search unused out:
    uint256_t l_single_val = {};
    SUM_256_256(a_value, l_total_fee, &l_single_val);
    uint256_t l_value_need = {};
    MULT_256_256(dap_chain_uint256_from(a_tx_num), l_single_val, &l_value_need);
    uint256_t l_value_transfer = {}; // how many coins to transfer
    const char *l_balance; dap_uint256_to_char(l_value_need, &l_balance);
    log_it(L_DEBUG, "Create %zu transactions, summary %s", a_tx_num, l_balance);
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, a_token_ticker, a_addr_from, &l_list_used_out, l_value_need, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_token_ticker,
                                                                a_addr_from, l_value_need, &l_value_transfer);
    if (!l_list_used_out) {
        log_it(L_WARNING,"Not enough funds to transfer");
        DAP_DELETE(l_objs);
        return -2;
    }
    
    dap_chain_hash_fast_t l_tx_new_hash = {0};
    for (size_t i=0; i < a_tx_num; ++i){
        log_it(L_DEBUG, "Prepare tx %zu", i);
        // find the transactions from which to take away coins

        // create empty transaction
        dap_chain_datum_tx_t *l_tx_new = dap_chain_datum_tx_create();
        uint256_t l_value_back = {};
        // add 'in' items
        uint256_t l_value_to_items = {}; // how many coins to transfer

        dap_list_t *l_used_out, *l_tmp;
        DL_FOREACH_SAFE(l_list_used_out, l_used_out, l_tmp) {
            dap_chain_tx_used_out_item_t *l_item = l_used_out->data;
            char l_in_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(&l_item->tx_hash_fast, l_in_hash_str, sizeof(l_in_hash_str));

            l_balance = dap_uint256_to_char(l_item->value, NULL);
            if (1 == dap_chain_datum_tx_add_in_item(&l_tx_new, &l_item->tx_hash_fast, l_item->num_idx_out)) {
                SUM_256_256(l_value_to_items, l_item->value, &l_value_to_items);
                log_it(L_DEBUG, "Added input %s with %s datoshi", l_in_hash_str, l_balance);
            } else {
                log_it(L_WARNING, "Can't add input from %s with %s datoshi", l_in_hash_str, l_balance);
            }
            DL_DELETE(l_list_used_out, l_used_out);
            DAP_DELETE(l_item);
            if (compare256(l_value_to_items, l_value_transfer) != -1)
                break;
        }
        if (compare256(l_value_to_items, l_single_val) == -1) {
            log_it(L_ERROR, "Not enough values on output to produce enough inputs: %s when need %s", l_balance, dap_uint256_to_char(l_single_val, NULL));
            dap_list_free_full(l_list_used_out, NULL);
            DAP_DELETE(l_objs);
            return -5;
        }

        // add 'out' items
        uint256_t l_value_pack = {}; // how much coin add to 'out' items
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx_new, a_addr_to, a_value, a_token_ticker) == 1)
            SUM_256_256(l_value_pack, a_value, &l_value_pack);
        else {
            dap_chain_datum_tx_delete(l_tx_new);
            dap_list_free_full(l_list_used_out, NULL);
            DAP_DELETE(l_objs);
            return -3;
        }
        // Network fee
        if (l_net_fee_used) {
            if (dap_chain_datum_tx_add_out_ext_item(&l_tx_new, &l_addr_fee, l_net_fee, a_token_ticker) == 1)
                SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
            else {
                dap_chain_datum_tx_delete(l_tx_new);
                dap_list_free_full(l_list_used_out, NULL);
                DAP_DELETE(l_objs);
                return -3;
            }
        }
        // Validator's fee
        if (!IS_ZERO_256(a_value_fee)) {
            if (dap_chain_datum_tx_add_fee_item(&l_tx_new, a_value_fee) == 1)
                SUM_256_256(l_value_pack, a_value_fee, &l_value_pack);
            else {
                dap_chain_datum_tx_delete(l_tx_new);
                dap_list_free_full(l_list_used_out, NULL);
                DAP_DELETE(l_objs);
                return -3;
            }
        }
        // coin back
        SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
        if (!IS_ZERO_256(l_value_back)) {
            if(dap_chain_datum_tx_add_out_ext_item(&l_tx_new, a_addr_from, l_value_back, a_token_ticker) != 1) {
                dap_chain_datum_tx_delete(l_tx_new);
                dap_list_free_full(l_list_used_out, NULL);
                DAP_DELETE(l_objs);
                return -3;
            }
        }

        // add 'sign' items
        if(dap_chain_datum_tx_add_sign_item(&l_tx_new, a_key_from) != 1) {
            dap_chain_datum_tx_delete(l_tx_new);
            dap_list_free_full(l_list_used_out, NULL);
            DAP_DELETE(l_objs);
            return -4;
        }
        // now tx is formed - calc size and hash
        size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx_new);
        dap_hash_fast(l_tx_new, l_tx_size, &l_tx_new_hash);
        // If we have value back - update balance cache
        if (!IS_ZERO_256(l_value_back)) {
            //log_it(L_DEBUG,"We have value back %"DAP_UINT64_FORMAT_U" now lets see how many outputs we have", l_value_back);
            int l_out_idx = 0;
            byte_t *l_item; size_t l_size;
            TX_ITEM_ITER_TX(l_item, l_size, l_tx_new) {
                switch (*l_item) {
                case TX_ITEM_TYPE_OUT_COND:
                    ++l_out_idx;
                    continue;
                case TX_ITEM_TYPE_OUT: case TX_ITEM_TYPE_OUT_EXT: case TX_ITEM_TYPE_OUT_STD:
                    if (*l_item != TX_ITEM_TYPE_OUT_STD) {
                        if ( dap_chain_addr_compare(a_addr_from, &((dap_chain_tx_out_t*)l_item)->addr) ) {
                            ++l_out_idx;
                            continue;
                        }
                    } else if ( dap_chain_addr_compare(a_addr_from, &((dap_chain_tx_out_std_t *)l_item)->addr) ) {
                        ++l_out_idx;
                        continue;
                    }

                    dap_chain_tx_used_out_item_t *l_item_back = DAP_NEW_Z(dap_chain_tx_used_out_item_t);
                    *l_item_back = (dap_chain_tx_used_out_item_t) {
                        .tx_hash_fast   = l_tx_new_hash,
                        .num_idx_out    = l_out_idx,
                        .value          = l_value_back
                    };
                    l_list_used_out = dap_list_prepend(l_list_used_out, l_item_back);
                    log_it(L_DEBUG,"Found change back output, stored back in UTXO table");
                    break;
                default:
                    continue;
                }
                break; // Chargeback out found, exit iteration
            }
        }
        SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_transfer);

        // Now produce datum
        dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx_new, l_tx_size);
        //dap_global_db_set_sync(l_gdb_group, l_key_str, a_datum, dap_chain_datum_size(l_datum), false);
        l_objs[i].key = dap_chain_hash_fast_to_str_new(&l_tx_new_hash);
        l_objs[i].value = (uint8_t *)l_datum;
        l_objs[i].value_len = dap_chain_datum_size(l_datum);
        l_objs[i].timestamp = dap_nanotime_now();
        log_it(L_DEBUG, "Prepared obj with key %s (value_len = %zu)",
               l_objs[i].key ? l_objs[i].key :"NULL" , l_objs[i].value_len );
        dap_chain_datum_tx_delete(l_tx_new);

    }
    dap_list_free_full(l_list_used_out, NULL);
    char *l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    dap_global_db_set_multiple_zc(l_gdb_group, l_objs, a_tx_num, s_tx_create_massive_gdb_save_callback, NULL);
    DAP_DEL_Z(l_gdb_group);
    return 0;
}

/**
 * @brief s_tx_create_massive_gdb_save_callback
 * @param a_global_db_context
 * @param a_rc
 * @param a_group
 * @param a_key
 * @param a_values_total
 * @param a_values_shift
 * @param a_values_count
 * @param a_values
 * @param a_arg
 */
static bool s_tx_create_massive_gdb_save_callback(dap_global_db_instance_t *a_dbi,
                                                  int a_rc, const char *a_group,
                                                  const size_t a_values_total, const size_t a_values_count,
                                                  dap_global_db_obj_t *a_values, void *a_arg)
{
    if(!a_rc) {
        log_it(L_NOTICE, "%zu transaction are placed in mempool", a_values_total);
        return true;
    } else {
        log_it(L_ERROR, "Can't place %zu transactions  in mempool", a_values_total);
        return false;
    }
}


/**
 * Make transfer transaction & insert to cache
 *
 * return 0 Ok, -2 not enough funds to transfer, -1 other Error
 */
char* dap_chain_mempool_tx_create_cond_input(dap_chain_net_t *a_net, dap_chain_hash_fast_t *a_tx_prev_hash,
                                                          const dap_chain_addr_t *a_addr_to, dap_enc_key_t *a_key_tx_sign,
                                                          dap_chain_datum_tx_receipt_t *a_receipt, const char *a_hash_out_type, int *a_ret_status)
{
    dap_ledger_t * l_ledger = a_net ? dap_ledger_by_net_name( a_net->pub.name ) : NULL;
    if ( ! a_net || ! l_ledger || ! a_addr_to ){
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOL_RET_STATUS_BAD_ARGUMENTS;
        return NULL;
    }

    if (dap_chain_addr_check_sum (a_addr_to)) {
        log_it(L_ERROR, "Wrong address_to checksum");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_WRONG_ADDR;
        return NULL;
    }
    dap_chain_hash_fast_t l_tx_final_hash = dap_ledger_get_final_chain_tx_hash(l_ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, a_tx_prev_hash, true);
    if ( dap_hash_fast_is_blank(&l_tx_final_hash) ) {
        log_it(L_WARNING, "Requested conditional transaction is already used out");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_FIND_FINAL_TX_HASH;
        return NULL;
    }
    if (dap_strcmp(a_net->pub.native_ticker, dap_ledger_tx_get_token_ticker_by_hash(l_ledger, &l_tx_final_hash))) {
        log_it(L_WARNING, "Pay for service should be only in native token ticker");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_NOT_NATIVE_TOKEN;
        return NULL;
    }
    if (!dap_hash_fast_compare(&l_tx_final_hash, &a_receipt->receipt_info.prev_tx_cond_hash)){
        log_it(L_WARNING, "Tx hash in receipt doesn't match with hash of last tx cond.");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_NOT_NATIVE_TOKEN;
        return NULL;
    }

    dap_chain_datum_tx_t *l_tx_cond = dap_ledger_tx_find_by_hash(l_ledger, &l_tx_final_hash);
    int l_out_cond_idx = 0;
    dap_chain_tx_out_cond_t *l_out_cond = dap_chain_datum_tx_out_cond_get(l_tx_cond, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_out_cond_idx);
    if (!l_out_cond) {
        log_it(L_WARNING, "Requested conditioned transaction have no conditioned output");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_NO_COND_OUT;
        return NULL;
    }

    dap_chain_tx_out_cond_t *l_out_fee = dap_chain_datum_tx_out_cond_get(l_tx_cond, DAP_CHAIN_TX_OUT_COND_SUBTYPE_FEE, NULL);
    uint256_t l_fee = l_out_fee ? l_out_fee->header.value : uint256_0;
    uint256_t l_value_send = a_receipt->receipt_info.value_datoshi;
    uint256_t l_net_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_value_send, l_net_fee, &l_value_send);
    SUM_256_256(l_value_send, l_fee, &l_value_send);
    if (compare256(l_out_cond->header.value, l_value_send) < 0) {
        log_it(L_WARNING, "Requested conditioned transaction have no enough funds");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_NOT_ENOUGH;
        return NULL;
    }

    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    dap_chain_datum_tx_add_item(&l_tx, (byte_t*)a_receipt);
    // add 'in_cond' items
    if (1 != dap_chain_datum_tx_add_in_cond_item(&l_tx, &l_tx_final_hash, l_out_cond_idx, 0)) {
        dap_chain_datum_tx_delete(l_tx);
        log_it( L_ERROR, "Can`t add tx cond input");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_ADD_TX_OUT;
        return NULL;
    }
    // add 'out' item
    if (dap_chain_datum_tx_add_out_ext_item(&l_tx, a_addr_to, a_receipt->receipt_info.value_datoshi, a_net->pub.native_ticker) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it( L_ERROR, "Can`t add tx output");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_ADD_TX_OUT;
        return NULL;
    }
    // add network fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, a_net->pub.native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it( L_ERROR, "Can`t add tx output");
            if (a_ret_status)
                *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_ADD_TX_OUT;
            return NULL;
        }
    }
    // add validator's fee
    if (!IS_ZERO_256(l_fee)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, l_fee) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it( L_ERROR, "Can`t add tx output");
            if (a_ret_status)
                *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_ADD_TX_OUT;
            return NULL;
        }
    }
    //add 'out_cond' item
    uint256_t l_new_val = {};
    uint256_t l_value_cond = l_out_cond->header.value;
    SUBTRACT_256_256(l_value_cond, l_value_send, &l_new_val);
    if (!IS_ZERO_256(l_new_val)){
        dap_chain_tx_out_cond_t *l_new_out_cond = DAP_DUP_SIZE(l_out_cond, sizeof(dap_chain_tx_out_cond_t) + l_out_cond->tsd_size);
        l_new_out_cond->header.value = l_new_val;
        dap_chain_datum_tx_add_item(&l_tx, (const uint8_t *)l_new_out_cond);
        DAP_DELETE(l_new_out_cond);
    }
    // add 'sign' item
    if(dap_chain_datum_tx_add_sign_item(&l_tx, a_key_tx_sign) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it( L_ERROR, "Can't add sign output");
        if (a_ret_status)
            *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_CANT_ADD_SIGN;
        return NULL;
    }
    size_t l_tx_size = dap_chain_datum_tx_get_size( l_tx );
    dap_chain_datum_t *l_datum = dap_chain_datum_create( DAP_CHAIN_DATUM_TX, l_tx, l_tx_size );
    dap_chain_datum_tx_delete(l_tx);
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    if (a_ret_status)
        *a_ret_status = DAP_CHAIN_MEMPOOl_RET_STATUS_SUCCESS;
    return l_ret;
}

/**
 * Make transfer transaction
 *
 * return dap_chain_datum_t, NULL if Error
 */
char *dap_chain_mempool_tx_create_cond(dap_chain_net_t *a_net,
        dap_enc_key_t *a_key_from, dap_hash_fast_t *a_pkey_cond_hash,
        const char a_token_ticker[DAP_CHAIN_TICKER_SIZE_MAX],
        uint256_t a_value, uint256_t a_value_per_unit_max,
        dap_chain_net_srv_price_unit_uid_t a_unit, dap_chain_net_srv_uid_t a_srv_uid,
        uint256_t a_value_fee, const void *a_cond,
        size_t a_cond_size, const char *a_hash_out_type)
{
    dap_ledger_t * l_ledger = a_net ? dap_ledger_by_net_name( a_net->pub.name ) : NULL;
    // check valid param
    if (!a_net || !l_ledger || !a_key_from || !a_pkey_cond_hash ||
            !a_key_from->priv_key_data || !a_key_from->priv_key_data_size || IS_ZERO_256(a_value))
        return NULL;

    if (dap_strcmp(a_net->pub.native_ticker, a_token_ticker)) {
        log_it(L_WARNING, "Pay for service should be only in native token ticker");
        return NULL;
    }

    uint256_t l_net_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    // find the transactions from which to take away coins
    uint256_t l_value_transfer = {}; // how many coins to transfer
    uint256_t l_value_need = {};
    SUM_256_256(a_value, a_value_fee, &l_value_need);
    if (l_net_fee_used) {
        SUM_256_256(l_value_need, l_net_fee, &l_value_need);
    }
    // where to take coins for service
    dap_chain_addr_t l_addr_from;
    dap_chain_addr_fill_from_key(&l_addr_from, a_key_from, a_net->pub.id);
    // list of transaction with 'out' items
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, a_token_ticker, &l_addr_from, &l_list_used_out, l_value_need, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_token_ticker,
                                            &l_addr_from, l_value_need, &l_value_transfer);
    if(!l_list_used_out) {
        log_it( L_ERROR, "Nothing to transfer (not enough funds)");
        return NULL;
    }

    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    // add 'in' items
    {
        uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
        assert(EQUAL_256(l_value_to_items, l_value_transfer));
        dap_list_free_full(l_list_used_out, NULL);
    }
    // add 'out_cond' and 'out' items
    {
        uint256_t l_value_pack = {}; // how much coin add to 'out' items
        if(dap_chain_datum_tx_add_out_cond_item(&l_tx, a_pkey_cond_hash, a_srv_uid, a_value, a_value_per_unit_max, a_unit, a_cond,
                a_cond_size) == 1) {
            SUM_256_256(l_value_pack, a_value, &l_value_pack);
        } else {
            dap_chain_datum_tx_delete(l_tx);
            log_it( L_ERROR, "Cant add conditional output");
            return NULL;
        }
        // Network fee
        if (l_net_fee_used) {
            if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, a_net->pub.native_ticker) == 1)
                SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
            else {
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        // Validator's fee
        if (!IS_ZERO_256(a_value_fee)) {
            if (dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee) == 1)
                SUM_256_256(l_value_pack, a_value_fee, &l_value_pack);
            else {
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        // coin back
        uint256_t l_value_back = {};
        SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
        if (!IS_ZERO_256(l_value_back)) {
            if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_from, l_value_back, a_net->pub.native_ticker) != 1) {
                dap_chain_datum_tx_delete(l_tx);
                log_it( L_ERROR, "Cant add coin back output");
                return NULL;
            }
        }
    }

    // add 'sign' items
    if(dap_chain_datum_tx_add_sign_item(&l_tx, a_key_from) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it( L_ERROR, "Can't add sign output");
        return NULL;
    }
    size_t l_tx_size = dap_chain_datum_tx_get_size( l_tx );
    dap_chain_datum_t *l_datum = dap_chain_datum_create( DAP_CHAIN_DATUM_TX, l_tx, l_tx_size );
    dap_chain_datum_tx_delete(l_tx);
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    return l_ret;
}

char *dap_chain_mempool_tx_cond_refill(dap_chain_net_t *a_net, dap_enc_key_t *a_key_from,
        dap_hash_fast_t *a_tx_cond_hash, uint256_t a_value, uint256_t a_value_fee, const char *a_hash_out_type)
{
    dap_ledger_t *l_ledger = a_net ? dap_ledger_by_net_name(a_net->pub.name) : NULL;
    if (!a_net || !l_ledger || !a_key_from || !a_tx_cond_hash || IS_ZERO_256(a_value))
        return NULL;

    // Find the final TX in chain
    dap_hash_fast_t l_final_tx_hash = dap_ledger_get_final_chain_tx_hash(
        l_ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, a_tx_cond_hash, false);
    if (dap_hash_fast_is_blank(&l_final_tx_hash)) {
        log_it(L_WARNING, "Can't find conditional TX to refill");
        return NULL;
    }

    // Get token ticker from TX
    const char *l_tx_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_ledger, &l_final_tx_hash);
    if (!l_tx_ticker) {
        log_it(L_ERROR, "Can't get token ticker from TX");
        return NULL;
    }

    // Get previous TX and OUT_COND
    dap_chain_datum_tx_t *l_tx_prev = dap_ledger_tx_find_by_hash(l_ledger, &l_final_tx_hash);
    if (!l_tx_prev) {
        log_it(L_ERROR, "Can't find TX in ledger");
        return NULL;
    }

    int l_prev_cond_idx = 0;
    dap_chain_tx_out_cond_t *l_cond_prev = dap_chain_datum_tx_out_cond_get(
        l_tx_prev, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_prev_cond_idx);
    if (!l_cond_prev) {
        log_it(L_ERROR, "TX doesn't have SRV_PAY conditional output");
        return NULL;
    }

    // Check if TX is already used
    if (dap_ledger_tx_hash_is_used_out_item(l_ledger, &l_final_tx_hash, l_prev_cond_idx, NULL)) {
        log_it(L_WARNING, "Conditional TX is already used out");
        return NULL;
    }

    // Calculate fees
    uint256_t l_net_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    uint256_t l_fee_total = a_value_fee;
    if (l_net_fee_used && SUM_256_256(l_fee_total, l_net_fee, &l_fee_total))
    {
        log_it(L_ERROR, "Integer overflow in fee calculation");
        return NULL;
    }

    // Check if refill in native token
    bool l_refill_native = !dap_strcmp(a_net->pub.native_ticker, l_tx_ticker);
    uint256_t l_value_need = a_value;
    if (l_refill_native && SUM_256_256(l_value_need, l_fee_total, &l_value_need))
    {
        log_it(L_ERROR, "Integer overflow in value calculation");
        return NULL;
    }

    // Get owner address from key
    dap_chain_addr_t l_addr_from = {};
    dap_chain_addr_fill_from_key(&l_addr_from, a_key_from, a_net->pub.id);

    // Find UTXO to pay for refill
    uint256_t l_value_transfer = {};
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, l_tx_ticker, &l_addr_from, &l_list_used_out, l_value_need, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_tx_ticker, &l_addr_from, l_value_need, &l_value_transfer);
    if (!l_list_used_out) {
        log_it(L_ERROR, "Not enough funds for refill");
        return NULL;
    }

    // Find UTXO for fee if not native
    uint256_t l_fee_transfer = {};
    dap_list_t *l_list_fee_out = NULL;
    if (!l_refill_native) {
        if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, a_net->pub.native_ticker, &l_addr_from, &l_list_fee_out, l_fee_total, &l_fee_transfer) == -101)
            l_list_fee_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_net->pub.native_ticker, &l_addr_from, l_fee_total, &l_fee_transfer);
        if (!l_list_fee_out) {
            dap_list_free_full(l_list_used_out, NULL);
            log_it(L_ERROR, "Not enough funds for fee");
            return NULL;
        }
    }

    // Create transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();

    // Add 'in' items for refill value
    uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
    dap_list_free_full(l_list_used_out, NULL);
    if (!EQUAL_256(l_value_to_items, l_value_transfer)) {
        dap_chain_datum_tx_delete(l_tx);
        if (l_list_fee_out) dap_list_free_full(l_list_fee_out, NULL);
        log_it(L_ERROR, "Can't compose transaction input");
        return NULL;
    }

    // Add 'in' items for fee if not native
    if (!l_refill_native && l_list_fee_out) {
        uint256_t l_fee_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_fee_out);
        dap_list_free_full(l_list_fee_out, NULL);
        if (!EQUAL_256(l_fee_to_items, l_fee_transfer)) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_ERROR, "Can't compose fee transaction input");
            return NULL;
        }
    }

    // Add 'in_cond' item (owner operation - no receipt required)
    if (dap_chain_datum_tx_add_in_cond_item(&l_tx, &l_final_tx_hash, l_prev_cond_idx, DAP_CHAIN_TX_IN_COND_NO_RECEIPT) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Can't add conditional input");
        return NULL;
    }

    // Calculate new value
    uint256_t l_new_value = {};
    if (SUM_256_256(l_cond_prev->header.value, a_value, &l_new_value))
    {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Integer overflow in new conditional value calculation");
        return NULL;
    }

    // Create new OUT_COND with increased value (copy structure)
    size_t l_cond_size = sizeof(dap_chain_tx_out_cond_t) + l_cond_prev->tsd_size;
    dap_chain_tx_out_cond_t *l_out_cond = DAP_DUP_SIZE(l_cond_prev, l_cond_size);
    if (!l_out_cond) {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Memory allocation error");
        return NULL;
    }
    l_out_cond->header.value = l_new_value;

    if (dap_chain_datum_tx_add_item(&l_tx, (const uint8_t *)l_out_cond) < 0) {
        DAP_DELETE(l_out_cond);
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Can't add conditional output");
        return NULL;
    }
    DAP_DELETE(l_out_cond);

    // Add TSD refill marker
    dap_chain_tx_tsd_t *l_refill_tsd = dap_chain_datum_tx_item_tsd_create(&a_value, DAP_CHAIN_SRV_PAY_TSD_REFILL, sizeof(uint256_t));
    if (!l_refill_tsd || dap_chain_datum_tx_add_item(&l_tx, (const uint8_t *)l_refill_tsd) != 1)
    {
        DAP_DEL_Z(l_refill_tsd);
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Can't add TSD refill marker");
        return NULL;
    }
    DAP_DELETE(l_refill_tsd);

    // Add coin back
    uint256_t l_value_back = {};
    SUBTRACT_256_256(l_value_transfer, l_value_need, &l_value_back);
    if (!IS_ZERO_256(l_value_back)) {
        const char *l_back_ticker = l_refill_native ? a_net->pub.native_ticker : l_tx_ticker;
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_from, l_value_back, l_back_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_ERROR, "Can't add coin back output");
            return NULL;
        }
    }

    // Add net fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, a_net->pub.native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            log_it(L_ERROR, "Can't add net fee output");
            return NULL;
        }
    }

    // Add validator fee
    if (!IS_ZERO_256(a_value_fee) && dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Can't add validator fee output");
        return NULL;
    }

    // Add fee coin back if not native
    if (!l_refill_native) {
        uint256_t l_fee_back = {};
        SUBTRACT_256_256(l_fee_transfer, l_fee_total, &l_fee_back);
        if (!IS_ZERO_256(l_fee_back)) {
            if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_from, l_fee_back, a_net->pub.native_ticker) != 1) {
                dap_chain_datum_tx_delete(l_tx);
                log_it(L_ERROR, "Can't add fee back output");
                return NULL;
            }
        }
    }

    // Add sign
    if (dap_chain_datum_tx_add_sign_item(&l_tx, a_key_from) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        log_it(L_ERROR, "Can't add sign output");
        return NULL;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    dap_chain_datum_tx_delete(l_tx);
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    return l_ret;
}

char *dap_chain_mempool_base_tx_create(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_emission_hash,
                                       dap_chain_id_t a_emission_chain_id, uint256_t a_emission_value, const char *a_ticker,
                                       dap_chain_addr_t *a_addr_to, dap_enc_key_t *a_private_key,
                                       const char *a_hash_out_type, uint256_t a_value_fee)
{
    dap_return_val_if_fail(a_chain && a_emission_hash && a_private_key, NULL);
    uint256_t l_net_fee = {};
    uint256_t l_total_fee = a_value_fee;
    uint256_t l_value_transfer = {};
    dap_chain_addr_t l_addr_to_fee = {};
    dap_chain_addr_t l_addr_from_fee = {};

    dap_chain_addr_t *l_addr_to = a_addr_to;
    uint256_t l_emission_value = a_emission_value;
    const char *l_emission_ticker = a_ticker;

    if (!a_addr_to) {
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        dap_chain_datum_token_emission_t *l_emission = dap_ledger_token_emission_find(l_net->pub.ledger, a_emission_hash);
        if (!l_emission) {
            log_it(L_WARNING, "Specified emission not found");
            return NULL;
        }
        // TODO add check for used emission
        l_emission_ticker = l_emission->hdr.ticker;
        l_emission_value = l_emission->hdr.value;
        l_addr_to = &l_emission->hdr.address;
    }

    const char *l_native_ticker = dap_chain_net_by_id(a_chain->net_id)->pub.native_ticker;
    bool not_native = dap_strcmp(l_emission_ticker, l_native_ticker);
    bool l_net_fee_used = IS_ZERO_256(a_value_fee) ? false :
                                                     dap_chain_net_tx_get_fee(a_chain->net_id, &l_net_fee, &l_addr_to_fee);
    if (l_net_fee_used)
        SUM_256_256(l_total_fee, l_net_fee, &l_total_fee);

    dap_chain_datum_tx_t *l_tx = DAP_NEW_Z_SIZE(dap_chain_datum_tx_t, sizeof(dap_chain_datum_tx_t));
    l_tx->header.ts_created = time(NULL);
    //in_ems
    dap_chain_tx_in_ems_t *l_in_ems = dap_chain_datum_tx_item_in_ems_create(a_emission_chain_id, a_emission_hash, l_emission_ticker);
    if (l_in_ems) {
        dap_chain_datum_tx_add_item(&l_tx, (const uint8_t*)l_in_ems);
        DAP_DELETE(l_in_ems);
    } else {
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }
    if (not_native && !IS_ZERO_256(l_total_fee))
    {
        if (dap_chain_addr_fill_from_key(&l_addr_from_fee, a_private_key, a_chain->net_id) != 0 ) {
            log_it(L_WARNING,"Can't fill address from transfer");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
        dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
        // list of transaction with 'out' items
        dap_list_t *l_list_used_out = NULL;
        if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, l_native_ticker, &l_addr_from_fee, &l_list_used_out, l_total_fee, &l_value_transfer) == -101)
            l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker,
                                                                     &l_addr_from_fee, l_total_fee, &l_value_transfer);
        if (!l_list_used_out) {
            log_it(L_WARNING,"Not enough funds to transfer");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
        //add in
        {
            uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
            assert(EQUAL_256(l_value_to_items, l_value_transfer));
            dap_list_free_full(l_list_used_out, NULL);
        }
         //add out
        uint256_t l_value_back = l_value_transfer; // how much datoshi add to 'out' items
        // Network fee
        if (l_net_fee_used) {
            SUBTRACT_256_256(l_value_back, l_net_fee, &l_value_back);
            if (!dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_to_fee, l_net_fee, l_native_ticker)){
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        if (!IS_ZERO_256(a_value_fee)) {
            SUBTRACT_256_256(l_value_back, a_value_fee, &l_value_back);
            if (!dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee)){
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        // coin back
        if (!dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_from_fee, l_value_back, l_native_ticker)) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
        if (!dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_to, l_emission_value, l_emission_ticker)) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    } else { //native ticker
        //this brunch not only for native ticker
        // it performs when we use service base tx with zero fee for non-native
        // have to use emission ticker for tx
        if (!IS_ZERO_256(a_value_fee)) {
            SUBTRACT_256_256(l_emission_value, a_value_fee, &l_emission_value);
            if (!dap_chain_datum_tx_add_fee_item(&l_tx, a_value_fee)){
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        if (l_net_fee_used) {
            SUBTRACT_256_256(l_emission_value, l_net_fee, &l_emission_value);
            if (!dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_to_fee, l_net_fee, l_native_ticker)) {
                dap_chain_datum_tx_delete(l_tx);
                return NULL;
            }
        }
        if (!dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_to, l_emission_value, l_emission_ticker)) {
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }        
    }
    //sign item
    if(dap_chain_datum_tx_add_sign_item(&l_tx, a_private_key) < 0) {
        log_it(L_WARNING, "No private key for sign");
        return NULL;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);

    // Pack transaction into the datum
    dap_chain_datum_t * l_datum_tx = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    dap_chain_datum_tx_delete(l_tx);
    char *l_ret = dap_chain_mempool_datum_add(l_datum_tx, a_chain, a_hash_out_type);
    DAP_DELETE(l_datum_tx);
    return l_ret;
}

dap_chain_datum_token_emission_t *dap_chain_mempool_emission_get(dap_chain_t *a_chain, const char *a_emission_hash_str)
{
    dap_chain_datum_t *l_emission = dap_chain_mempool_datum_get(a_chain, a_emission_hash_str);
    if (!l_emission || l_emission->header.type_id != DAP_CHAIN_DATUM_TOKEN_EMISSION)
        return NULL;
    size_t l_emission_size = l_emission->header.data_size;
    dap_chain_datum_token_emission_t *l_ret = dap_chain_datum_emission_read(l_emission->data, &l_emission_size);
    DAP_DELETE(l_emission);
    return l_ret;
}

dap_chain_datum_t *dap_chain_mempool_datum_get(dap_chain_t *a_chain, const char *a_datum_hash_str)
{
    size_t l_datum_size;
    char *l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    dap_chain_datum_t *l_datum = (dap_chain_datum_t *)dap_global_db_get_sync(l_gdb_group,
                                                    a_datum_hash_str, &l_datum_size, NULL, NULL );
    if (!l_datum) {
        char *l_datum_hash_str_base58 = dap_enc_base58_to_hex_str_from_str(a_datum_hash_str);
        l_datum = (dap_chain_datum_t *)dap_global_db_get_sync(l_gdb_group,
                                    l_datum_hash_str_base58, &l_datum_size, NULL, NULL );
        DAP_DELETE(l_datum_hash_str_base58);
    }
    DAP_DELETE(l_gdb_group);
    
    if (l_datum_size >= sizeof(dap_chain_datum_t) && l_datum_size == dap_chain_datum_size(l_datum))
        return l_datum;
    DAP_DEL_Z(l_datum);
    return NULL;
}

dap_chain_datum_token_emission_t *dap_chain_mempool_datum_emission_extract(dap_chain_t *a_chain, byte_t *a_data, size_t a_size)
{
    if (!a_chain || !a_data || a_size < sizeof(dap_chain_datum_t))
        return NULL;
    dap_chain_datum_t *l_datum = (dap_chain_datum_t *)a_data;
    if ((l_datum->header.version_id != DAP_CHAIN_DATUM_VERSION) || (l_datum->header.type_id != DAP_CHAIN_DATUM_TOKEN_EMISSION) ||
            ((l_datum->header.data_size + sizeof(l_datum->header)) != a_size))
        return NULL;
    dap_chain_datum_token_emission_t *l_emission = (dap_chain_datum_token_emission_t *)l_datum->data;
    if (l_emission->hdr.type != DAP_CHAIN_DATUM_TOKEN_EMISSION_TYPE_AUTH)
        return NULL;
    if (!l_emission->data.type_auth.signs_count)
        return NULL;
    char *l_ticker = l_emission->hdr.ticker;
    if (l_ticker[DAP_CHAIN_TICKER_SIZE_MAX - 1])
        return NULL;
    dap_chain_net_t *l_net = dap_chain_net_by_name(a_chain->net_name);
    if (!l_net)
        return NULL;
    dap_chain_datum_token_t *l_token = dap_ledger_token_ticker_check(l_net->pub.ledger, l_ticker);
    if (!l_token)
        return NULL;
    if (l_token->subtype != DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE && l_token->type == DAP_CHAIN_DATUM_TOKEN_TYPE_DECL)
        return NULL;
    /*int l_signs_valid = 0;
    dap_sign_t *l_ems_sign = (dap_sign_t *)(l_emission->tsd_n_signs + l_emission->data.type_auth.tsd_total_size);
    for (int i = 0; i < l_emission->data.type_auth.signs_count; i++) {
        uint32_t l_ems_pkey_size = l_ems_sign->header.sign_pkey_size;
        dap_sign_t *l_token_sign = (dap_sign_t *)(l_token->tsd_n_signs + l_token->header_native_decl.tsd_total_size);
        for (int j = 0; j < l_token->signs_total; j++) {
            if (l_ems_pkey_size == l_ems_sign->header.sign_pkey_size &&
                    !memcmp(l_token_sign->pkey_n_sign, l_ems_sign->pkey_n_sign, l_ems_pkey_size)) {
                l_signs_valid++;
                break;
            }
            l_token_sign = (dap_sign_t *)((byte_t *)l_token_sign + dap_sign_get_size(l_token_sign));
        }
        l_ems_sign = (dap_sign_t *)((byte_t *)l_ems_sign + dap_sign_get_size(l_ems_sign));
    }
    if (l_signs_valid != l_emission->data.type_auth.signs_count)
        return NULL;*/
    return DAP_DUP_SIZE(l_emission, l_datum->header.data_size);
}

uint8_t* dap_datum_mempool_serialize(dap_datum_mempool_t *datum_mempool, size_t *size)
{
    size_t a_request_size = 2 * sizeof(uint16_t), shift_size = 0;
    for(int i = 0; i < datum_mempool->datum_count; i++) {
        a_request_size += dap_chain_datum_size(datum_mempool->data[i]) + sizeof(uint16_t);
    }
    uint8_t *l_ret = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(uint8_t, a_request_size, NULL);
    uint8_t *l_pos = dap_mempcpy(l_ret, &datum_mempool->version, sizeof(uint16_t));
    l_pos = dap_mempcpy(l_pos, &datum_mempool->datum_count, sizeof(uint16_t));
    for(int i = 0; i < datum_mempool->datum_count; i++) {
        size_t size_one = dap_chain_datum_size(datum_mempool->data[i]);
        l_pos = dap_mempcpy( dap_mempcpy(l_pos, &size_one, sizeof(uint16_t)), datum_mempool->data[i], size_one );
    }
    assert((size_t)(l_pos - l_ret) == a_request_size);
    if(size)
        *size = a_request_size;
    return l_ret;
}

dap_datum_mempool_t * dap_datum_mempool_deserialize(uint8_t *a_datum_mempool_ser, size_t a_datum_mempool_ser_size)
{
    size_t shift_size = 0;
    //uint8_t *a_datum_mempool_ser = DAP_NEW_Z_SIZE(uint8_t, datum_mempool_size / 2 + 1);
    //datum_mempool_size = hex2bin(a_datum_mempool_ser, datum_mempool_str_in, datum_mempool_size) / 2;
    dap_datum_mempool_t *datum_mempool = DAP_NEW_Z(dap_datum_mempool_t);
    if (!datum_mempool) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    datum_mempool->version = *(uint16_t*)(a_datum_mempool_ser + shift_size);
    shift_size += sizeof(uint16_t);
    datum_mempool->datum_count = *(uint16_t*)(a_datum_mempool_ser + shift_size);
    shift_size += sizeof(uint16_t);
    datum_mempool->data = DAP_NEW_Z_SIZE(dap_chain_datum_t*, datum_mempool->datum_count * sizeof(dap_chain_datum_t*));
    for(int i = 0; i < datum_mempool->datum_count; i++) {
        uint16_t size_one = *(uint16_t*)(a_datum_mempool_ser + shift_size);
        shift_size += sizeof(uint16_t);
        datum_mempool->data[i] = DAP_DUP((dap_chain_datum_t*)(a_datum_mempool_ser + shift_size));
        shift_size += size_one;
    }
    assert(shift_size == a_datum_mempool_ser_size);
    return datum_mempool;
}

void dap_datum_mempool_clean(dap_datum_mempool_t *datum)
{
    if(!datum)
        return;
    for(int i = 0; i < datum->datum_count; i++) {
        DAP_DELETE(datum->data[i]);
    }
    DAP_DELETE(datum->data);
    datum->data = NULL;
}

void dap_datum_mempool_free(dap_datum_mempool_t *datum)
{
    dap_datum_mempool_clean(datum);
    DAP_DELETE(datum);
}

/**
 *
 */
static char* s_calc_datum_hash(const void *a_datum_str, size_t datum_size)
{
    dap_chain_hash_fast_t a_hash;
    dap_hash_fast( a_datum_str, datum_size, &a_hash);
    size_t a_str_max = (sizeof(a_hash.raw) + 1) * 2 + 2; /* heading 0x */
    char *a_str = DAP_NEW_Z_SIZE(char, a_str_max);

//    size_t hash_len = dap_chain_hash_fast_to_str(&a_hash, a_str, a_str_max);
    dap_chain_hash_fast_to_str(&a_hash, a_str, a_str_max);

//    if(!hash_len) {
//        DAP_DELETE(a_str);
//        return NULL;
//    }

    return a_str;
}

static void enc_http_reply_encode_new(struct dap_http_simple *a_http_simple, dap_enc_key_t * key,
        enc_http_delegate_t * a_http_delegate)
{
    //dap_enc_key_t * key = dap_enc_ks_find_http(a_http_simple->http);
    if(key == NULL) {
        log_it(L_ERROR, "Can't find http key.");
        return;
    }
    if(a_http_delegate->response) {

        if(a_http_simple->reply)
            DAP_DELETE(a_http_simple->reply);

        size_t l_reply_size_max = dap_enc_code_out_size(a_http_delegate->key,
                a_http_delegate->response_size,
                DAP_ENC_DATA_TYPE_RAW);

        a_http_simple->reply = DAP_NEW_SIZE(void, l_reply_size_max);
        a_http_simple->reply_size = dap_enc_code(a_http_delegate->key,
                a_http_delegate->response, a_http_delegate->response_size,
                a_http_simple->reply, l_reply_size_max,
                DAP_ENC_DATA_TYPE_RAW);

        /*/ decode test
         size_t l_response_dec_size_max = a_http_simple->reply_size ? a_http_simple->reply_size * 2 + 16 : 0;
         char * l_response_dec = a_http_simple->reply_size ? DAP_NEW_Z_SIZE(char, l_response_dec_size_max) : NULL;
         size_t l_response_dec_size = 0;
         if(a_http_simple->reply_size)
         l_response_dec_size = dap_enc_decode(a_http_delegate->key,
         a_http_simple->reply, a_http_simple->reply_size,
         l_response_dec, l_response_dec_size_max,
         DAP_ENC_DATA_TYPE_RAW);
         l_response_dec_size_max = 0;*/
    }

}

/**
 * @brief
 * @param cl_st HTTP server instance
 * @param arg for return code
 */
void chain_mempool_proc(struct dap_http_simple *cl_st, void * arg)
{
    http_status_code_t * return_code = (http_status_code_t*) arg;
    // read header
    dap_http_header_t *hdr_session_close_id =
            (cl_st->http_client) ? dap_http_header_find(cl_st->http_client->in_headers, "SessionCloseAfterRequest") : NULL;
    dap_http_header_t *hdr_key_id =
            (hdr_session_close_id && cl_st->http_client) ? dap_http_header_find(cl_st->http_client->in_headers, "KeyID") : NULL;

    enc_http_delegate_t *l_enc_delegate = enc_http_request_decode(cl_st);
    if(l_enc_delegate) {
        char *suburl = l_enc_delegate->url_path;
        byte_t *l_request_data = l_enc_delegate->request_bytes;
        size_t l_request_size = l_enc_delegate->request_size;
        const char * l_gdb_datum_pool = dap_config_get_item_str_default(g_config, "mempool", "gdb_group", "datum-pool");
        //printf("!!***!!! chain_mempool_proc arg=%d suburl=%s str=%s len=%d\n", arg, suburl, request_str, request_size);
        if(l_request_data && l_request_size > 1) {
            //  find what to do
            uint8_t action = DAP_DATUM_MEMPOOL_NONE; //*(uint8_t*) request_str;
            if(l_enc_delegate->url_path_size > 0) {
                if(!strcmp(suburl, "add"))
                    action = DAP_DATUM_MEMPOOL_ADD;
                else if(!strcmp(suburl, "check"))
                    action = DAP_DATUM_MEMPOOL_CHECK;
                else if(!strcmp(suburl, "del"))
                    action = DAP_DATUM_MEMPOOL_DEL;
            }
            dap_datum_mempool_t *datum_mempool =
                    (action != DAP_DATUM_MEMPOOL_NONE) ?
                            dap_datum_mempool_deserialize((uint8_t*) l_request_data, (size_t) l_request_size) : NULL;
            if(datum_mempool){
                dap_datum_mempool_free(datum_mempool);
                char *a_key = s_calc_datum_hash(l_request_data, (size_t) l_request_size);
                switch (action)
                {
                case DAP_DATUM_MEMPOOL_ADD: // add datum in base
                    //a_value = DAP_NEW_Z_SIZE(char, request_size * 2);
                    //bin2hex((char*) a_value, (const unsigned char*) request_str, request_size);
                    if ( dap_global_db_set_sync(l_gdb_datum_pool, a_key, l_request_data, l_request_size, false) == 0 ) {
                        *return_code = Http_Status_OK;
                    }
                    log_it(L_INFO, "Insert hash: key=%s result:%s", a_key,
                            (*return_code == Http_Status_OK) ? "OK" : "False!");
                    break;

                case DAP_DATUM_MEMPOOL_CHECK: // check datum in base

                    strcpy(cl_st->reply_mime, "text/text");
                    size_t l_datum_size = 0;
                    byte_t *l_datum = dap_global_db_get_sync( l_gdb_datum_pool, a_key,&l_datum_size,NULL,NULL );
                    if(l_datum) {
                        l_enc_delegate->response = strdup("1");
                        DAP_DEL_Z(l_datum);
                        log_it(L_INFO, "Check hash: key=%s result: Present", a_key);
                    }
                    else {
                        l_enc_delegate->response = strdup("0");
                        log_it(L_INFO, "Check hash: key=%s result: Absent", a_key);
                    }
                    l_enc_delegate->response_size = strlen(l_enc_delegate->response);
                    *return_code = Http_Status_OK;
                    enc_http_reply_encode_new(cl_st, l_enc_delegate->key, l_enc_delegate);
                    break;

                case DAP_DATUM_MEMPOOL_DEL: // delete datum in base
                    strcpy(cl_st->reply_mime, "text/text");
                    if (dap_global_db_del_sync(l_gdb_datum_pool, a_key) == 0){
                        l_enc_delegate->response = dap_strdup("1");
                        log_it(L_INFO, "Delete hash: key=%s result: Ok", a_key);
                    } else {
                        l_enc_delegate->response = dap_strdup("0");
                        log_it(L_INFO, "Delete hash: key=%s result: False!", a_key);
                    }
                    l_enc_delegate->response_size = l_enc_delegate->response ? strlen(l_enc_delegate->response) : 0;
                    // TODO rework to async processing and return result of delete action
                    *return_code = Http_Status_OK;
                    enc_http_reply_encode_new(cl_st, l_enc_delegate->key, l_enc_delegate);
                    break;

                default: // unsupported command
                    log_it(L_INFO, "Unknown request=%s! key=%s", (suburl) ? suburl : "-", a_key);
                    enc_http_delegate_delete(l_enc_delegate);
                    if (hdr_key_id)
                        dap_enc_ks_delete(hdr_key_id->value);
                    *return_code = Http_Status_BadRequest;
                    return;
                }
                DAP_DEL_Z(a_key);
            } else
                *return_code = Http_Status_BadRequest;
        } else
            *return_code = Http_Status_BadRequest;

        enc_http_delegate_delete(l_enc_delegate);
    } else
        *return_code = Http_Status_Unauthorized;

    if (hdr_session_close_id && !strcmp(hdr_session_close_id->value, "yes") && hdr_key_id)
        // close session
        dap_enc_ks_delete(hdr_key_id->value);
}

/**
 * @brief chain_mempool_add_proc
 * @param sh HTTP server instance
 * @param url URL string
 */
void dap_chain_mempool_add_proc(dap_http_server_t * a_http_server, const char * a_url)
{
    dap_http_simple_proc_add(a_http_server, a_url, 4096, chain_mempool_proc);
}

/**
 * @breif dap_chain_mempool_filter
 * @param a_chain chain whose mempool will be filtered.
 * @param a_removed Pointer to a variable of type int which will store how many remote datums.
 */
void dap_chain_mempool_filter(dap_chain_t *a_chain, int *a_removed){
    if (!a_chain) {
        if (a_removed)
            *a_removed = 0;
        return;
    }
    int l_removed = 0;
    char * l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    size_t l_objs_size = 0;
    dap_time_t l_cut_off_time = dap_time_now() - 3 * 24 * 3600; // 3 days
    char l_cut_off_time_str[DAP_TIME_STR_SIZE] = {'\0'};
    dap_time_to_str_rfc822(l_cut_off_time_str, DAP_TIME_STR_SIZE, l_cut_off_time);
    dap_global_db_obj_t * l_objs = dap_global_db_get_all_sync(l_gdb_group, &l_objs_size);
    for (size_t i = 0; i < l_objs_size; i++) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t*)l_objs[i].value;
        if (!l_datum) {
            l_removed++;
            log_it(L_NOTICE, "Removed datum from mempool with \"%s\" key group %s: empty (possibly trash) value", l_objs[i].key, l_gdb_group);
            dap_global_db_del_sync(l_gdb_group, l_objs[i].key);
            continue;
        }
        size_t l_datum_size = dap_chain_datum_size(l_datum);
        //Filter data size
        if (l_datum_size != l_objs[i].value_len) {
            l_removed++;
            log_it(L_NOTICE, "Removed datum from mempool with \"%s\" key group %s. The size of the datum defined by the "
                             "function and the size specified in the record do not match.", l_objs[i].key, l_gdb_group);
            dap_global_db_del_sync(l_gdb_group, l_objs[i].key);
            continue;
        }
        //Filter hash
        if (dap_strcmp(dap_get_data_hash_str(l_datum->data, l_datum->header.data_size).s, l_objs[i].key) != 0) {
            l_removed++;
            log_it(L_NOTICE, "Removed datum from mempool with \"%s\" key group %s. The hash of the contents of the "
                             "datum does not match the key.", l_objs[i].key, l_gdb_group);
            dap_global_db_del_sync(l_gdb_group, l_objs[i].key);
            continue;
        }
        //Filter time
        if (l_datum->header.ts_create < l_cut_off_time) {
            l_removed++;
            log_it(L_NOTICE, "Removed datum from mempool with \"%s\" key group %s. The datum in the mempool was "
                             "created after the %s.", l_objs[i].key, l_gdb_group, l_cut_off_time_str);
            dap_global_db_del_sync(l_gdb_group, l_objs[i].key);
        }
        //Filter size decree
        if (l_datum->header.type_id == DAP_CHAIN_DATUM_DECREE) {
            size_t l_decree_size = dap_chain_datum_decree_get_size((dap_chain_datum_decree_t*)l_datum->data);
            if (l_datum->header.data_size != l_decree_size) {
                l_removed++;
                log_it(L_NOTICE, "Removed datum from mempool with \"%s\" key group %s. Decree datums do not have a "
                                 "valid size.", l_objs[i].key, l_gdb_group);
                dap_global_db_del_sync(l_gdb_group, l_objs[i].key);
            }
        }
    }
    dap_global_db_objs_delete(l_objs, l_objs_size);
    log_it(L_NOTICE, "Filter removed: %i records.", l_removed);
    DAP_DELETE(l_gdb_group);
}

// Janitorial mempool filter moved off the RPC read path: 'mempool list' used
// to run the full validation pass (full GDB group read, keccak per datum,
// synchronous deletes) on every listing, per chain. It runs from a background
// timer instead; the listing command reports the last pass's removal count.
typedef struct dap_chain_mempool_filter_stat {
    dap_chain_t *chain;
    int removed;
    UT_hash_handle hh;
} dap_chain_mempool_filter_stat_t;
static dap_chain_mempool_filter_stat_t *s_filter_stats = NULL;
static pthread_mutex_t s_filter_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static dap_interval_timer_t s_filter_timer = NULL;
// Each timer tick runs on a fresh thread, so a pass can overlap the next tick
// or node shutdown: s_filter_pass_lock serializes passes and lets the stop
// wait for the one in flight; s_filter_stopped makes later ticks no-ops.
static pthread_mutex_t s_filter_pass_lock = PTHREAD_MUTEX_INITIALIZER;
static bool s_filter_stopped = false;

static void s_filter_timer_cb(void UNUSED_ARG *a_arg) {
    if (pthread_mutex_trylock(&s_filter_pass_lock))
        return;     // previous pass still running, or the filter is being stopped
    for (dap_chain_net_t *l_net = s_filter_stopped ? NULL : dap_chain_net_iter_start(); l_net;
                l_net = s_filter_stopped ? NULL : dap_chain_net_iter_next(l_net)) {
        dap_chain_t *l_chain;
        DL_FOREACH(l_net->pub.chains, l_chain) {
            int l_removed = 0;
            dap_chain_mempool_filter(l_chain, &l_removed);
            pthread_mutex_lock(&s_filter_stats_lock);
            dap_chain_mempool_filter_stat_t *l_st = NULL;
            HASH_FIND_PTR(s_filter_stats, &l_chain, l_st);
            if (!l_st) {
                l_st = DAP_NEW_Z(dap_chain_mempool_filter_stat_t);
                if (!l_st) {
                    pthread_mutex_unlock(&s_filter_stats_lock);
                    continue;
                }
                l_st->chain = l_chain;
                HASH_ADD_PTR(s_filter_stats, chain, l_st);
            }
            l_st->removed = l_removed;
            pthread_mutex_unlock(&s_filter_stats_lock);
        }
    }
    pthread_mutex_unlock(&s_filter_pass_lock);
}

void dap_chain_mempool_filter_timer_start(void) {
    if (s_filter_timer)
        return;
    s_filter_stopped = false;
    s_filter_timer = dap_interval_timer_create(10 * 60 * 1000, s_filter_timer_cb, NULL);
    log_it(L_NOTICE, "Mempool janitorial filter scheduled to run every 10 minutes");
}

void dap_chain_mempool_filter_timer_stop(void) {
    if (!s_filter_timer)
        return;
    dap_interval_timer_delete(s_filter_timer);
    s_filter_timer = NULL;
    // Waits for a pass already in progress: nets and chains it walks are
    // freed right after this during shutdown.
    pthread_mutex_lock(&s_filter_pass_lock);
    s_filter_stopped = true;
    pthread_mutex_unlock(&s_filter_pass_lock);
    pthread_mutex_lock(&s_filter_stats_lock);
    dap_chain_mempool_filter_stat_t *l_st, *l_tmp;
    HASH_ITER(hh, s_filter_stats, l_st, l_tmp) {
        HASH_DEL(s_filter_stats, l_st);
        DAP_DELETE(l_st);
    }
    pthread_mutex_unlock(&s_filter_stats_lock);
}

int dap_chain_mempool_filter_last_removed(dap_chain_t *a_chain) {
    if (!a_chain)
        return 0;
    int l_removed = 0;
    pthread_mutex_lock(&s_filter_stats_lock);
    dap_chain_mempool_filter_stat_t *l_st = NULL;
    HASH_FIND_PTR(s_filter_stats, &a_chain, l_st);
    if (l_st)
        l_removed = l_st->removed;
    pthread_mutex_unlock(&s_filter_stats_lock);
    return l_removed;
}

// Historical implementation: full linear scan of the mempool GDB group,
// re-parsing every TX datum's inputs. O(mempool size) per call, called once
// per candidate UTXO by callers such as dap_ledger_get_list_tx_outs_unspent_by_addr
// - see cellframe_node_rpc_overload_research_2026_09 sec. 2. Kept as the
// fallback for when the spent-outs index (see above) isn't active, e.g.
// tests/tools that never call dap_chain_mempool_spent_index_init().
static bool s_mempool_out_is_used_scan(dap_chain_net_t *a_net, dap_hash_fast_t *a_out_hash, uint32_t a_out_idx)
{
    char *l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_by_chain_type(a_net, CHAIN_TYPE_TX);
    if(!l_gdb_group_mempool){
        log_it(L_ERROR, "%s: mempool group not found\n", a_net->pub.name);
        return false;
    }
    size_t l_objs_count = 0;
    dap_global_db_obj_t * l_objs = dap_global_db_get_all_sync(l_gdb_group_mempool, &l_objs_count);
    for (size_t i = 0; i < l_objs_count; i++) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t*)l_objs[i].value;
        if (!l_datum || l_datum->header.type_id != DAP_CHAIN_DATUM_TX) {
            continue;
        }
        dap_chain_datum_tx_t *l_datum_tx = (dap_chain_datum_tx_t*)l_datum->data;
        byte_t *l_item; size_t l_size; int index, l_out_idx = 0;
        TX_ITEM_ITER_TX_TYPE(l_item, TX_ITEM_TYPE_IN_ALL, l_size, index, l_datum_tx) {
            if (*l_item != TX_ITEM_TYPE_IN && *l_item != TX_ITEM_TYPE_IN_COND) {
                continue;
            }
            dap_chain_tx_in_t *l_tx_in = (dap_chain_tx_in_t*)l_item;
            if (l_tx_in->header.tx_out_prev_idx == a_out_idx && dap_hash_fast_compare(&l_tx_in->header.tx_prev_hash, a_out_hash)) {
                dap_global_db_objs_delete(l_objs, l_objs_count);
                DAP_DELETE(l_gdb_group_mempool);
                return true;
            }
        }
    }
    dap_global_db_objs_delete(l_objs, l_objs_count);
    DAP_DELETE(l_gdb_group_mempool);
    return false;
}

bool dap_chain_mempool_out_is_used(dap_chain_net_t *a_net, dap_hash_fast_t *a_out_hash, uint32_t a_out_idx)
{
    if (!a_net || !a_out_hash)
        return false;
    if (!s_mempool_spent_index_ready)
        return s_mempool_out_is_used_scan(a_net, a_out_hash, a_out_idx);
    dap_mempool_spent_out_key_t l_key = { .net_id = a_net->pub.id, .prev_hash = *a_out_hash, .out_idx = a_out_idx };
    pthread_rwlock_rdlock(&s_mempool_spent_lock);
    dap_mempool_spent_out_t *l_found = NULL;
    HASH_FIND(hh, s_mempool_spent_by_out, &l_key, sizeof(l_key), l_found);
    pthread_rwlock_unlock(&s_mempool_spent_lock);
    return l_found != NULL;
}

/**
  * @brief Compose a transaction with event item for ledger event system
  * @param[in] a_chain Chain to create transaction for
  * @param[in] a_key_from Private key for signing
  * @param[in] a_service_key Service key for signing
  * @param[in] a_group_name Event group name
  * @param[in] a_event_type Event type
  * @param[in] a_event_data Event data
  * @param[in] a_event_data_size Size of event data
  * @param[in] a_fee_value Fee value
  * @param[in] a_hash_out_type Hash output format
  * @return Transaction hash string on success, NULL on error
  */
 char *dap_chain_mempool_tx_create_event(dap_chain_t *a_chain,
                               dap_enc_key_t *a_key_from,
                               dap_enc_key_t *a_service_key,
                               dap_chain_net_srv_uid_t a_srv_uid,
                               const char *a_group_name,
                               uint16_t a_event_type,
                               const void *a_event_data,
                               size_t a_event_data_size,
                               uint256_t a_fee_value,
                               const char *a_hash_out_type)
 {
    // Validate input parameters using standard cellframe pattern
    dap_return_val_if_fail(a_chain && a_key_from && a_service_key && a_hash_out_type, NULL);
    dap_return_val_if_fail(a_group_name && strlen(a_group_name), NULL);
    dap_return_val_if_fail((a_event_data != NULL) == (a_event_data_size > 0), NULL);
    dap_return_val_if_fail(a_key_from->priv_key_data && a_key_from->priv_key_data_size, NULL);
    dap_return_val_if_fail(a_service_key->priv_key_data && a_service_key->priv_key_data_size, NULL);

    const char *l_native_ticker = dap_chain_net_by_id(a_chain->net_id)->pub.native_ticker;

    // Calculate total fees needed
    uint256_t l_net_fee = {}, l_total_fee = a_fee_value, l_fee_transfer = {};
    dap_chain_addr_t l_addr_fee = {};
    dap_list_t *l_list_fee_out = NULL;

    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_chain->net_id, &l_net_fee, &l_addr_fee);
    if (l_net_fee_used)
        SUM_256_256(l_total_fee, l_net_fee, &l_total_fee);
    if (IS_ZERO_256(l_total_fee)) {
        log_it(L_ERROR, "Total fee is zero");
        return NULL;
    }
     
    // Get ledger for wallet operations
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;

    dap_chain_addr_t l_addr_from = {};
    dap_chain_addr_fill_from_key(&l_addr_from, a_key_from, a_chain->net_id);

    // Find outputs to cover fees (following mempool style)

    if (dap_chain_wallet_cache_tx_find_outs_with_val(l_ledger->net, l_native_ticker, 
                                                    &l_addr_from, &l_list_fee_out, 
                                                    l_total_fee, &l_fee_transfer) == -101) {
        l_list_fee_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker,
                                                            &l_addr_from, l_total_fee, 
                                                            &l_fee_transfer);
    }
    if (!l_list_fee_out) {
        log_it(L_WARNING, "Not enough funds to pay fee");
        return NULL;
    }
 
    // Create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    if (!l_tx) {
        log_it(L_ERROR, "Failed to create transaction");
        dap_list_free_full(l_list_fee_out, NULL);
        return NULL;
    }

    // Add 'in' items
    uint256_t l_value_fee_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_fee_out);
    assert(EQUAL_256(l_value_fee_items, l_fee_transfer));
    dap_list_free_full(l_list_fee_out, NULL);

    // Create and add event item using standard cellframe function
    dap_chain_tx_item_event_t *l_event_item = dap_chain_datum_tx_event_create(a_srv_uid, a_group_name, a_event_type);
    if (!l_event_item) {
        log_it(L_ERROR, "Failed to create event item");
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }
    if (dap_chain_datum_tx_add_item(&l_tx, l_event_item) != 1) {
        log_it(L_ERROR, "Failed to add event item to transaction");
        DAP_DELETE(l_event_item);
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }
    DAP_DELETE(l_event_item);  // add_item copies data, free original

    // Add TSD section with event data if provided
    if (a_event_data && a_event_data_size > 0) {
        // Create TSD section with event data using standard cellframe function
        dap_chain_tx_tsd_t *l_tsd_item = dap_chain_datum_tx_item_tsd_create(
            (void *)a_event_data, DAP_CHAIN_TX_TSD_TYPE_EVENT_DATA, a_event_data_size);
        
        if (!l_tsd_item) {
            log_it(L_ERROR, "Failed to create TSD item with event data");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
        
        int l_result = dap_chain_datum_tx_add_item(&l_tx, (const void *)l_tsd_item);
        DAP_DELETE(l_tsd_item);
        
        if (l_result != 1) {
            log_it(L_ERROR, "Failed to add TSD item to transaction: %d", l_result);
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    }

    // Add network fee output if used
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_native_ticker) != 1) {
            log_it(L_ERROR, "Failed to add network fee output");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    }

    // Add validator's fee
    if (!IS_ZERO_256(a_fee_value)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, a_fee_value) != 1) {
            log_it(L_ERROR, "Failed to add validator fee");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    }

    // Calculate and add change output
    uint256_t l_value_back = {};   
    SUBTRACT_256_256(l_fee_transfer, l_total_fee, &l_value_back);

    // Add change output if needed
    if (!IS_ZERO_256(l_value_back)) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_from, l_value_back, l_native_ticker) != 1) {
            log_it(L_ERROR, "Failed to add change output");
            dap_chain_datum_tx_delete(l_tx);
            return NULL;
        }
    }

    // Add signature
    if (dap_chain_datum_tx_add_sign_item(&l_tx, a_key_from) != 1) {
        log_it(L_ERROR, "Failed to sign transaction");
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }

    // Add second signature from service key
    if (dap_chain_datum_tx_add_sign_item(&l_tx, a_service_key) != 1) {
        log_it(L_ERROR, "Failed to add service signature to transaction");
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }

    // Pre-validate transaction against ledger rules (e.g., duplicate AUCTION_STARTED)
    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash = {};
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    int l_check_rc = dap_ledger_tx_add_check(l_ledger, l_tx, l_tx_size, &l_tx_hash);
    if (l_check_rc) {
        log_it(L_WARNING, "Reject event tx before mempool: ledger check failed (%d)", l_check_rc);
        dap_chain_datum_tx_delete(l_tx);
        return NULL;
    }

    // Create datum and add to mempool (following mempool pattern)
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    dap_chain_datum_tx_delete(l_tx);
    
    if (!l_datum) {
        log_it(L_ERROR, "Failed to create transaction datum");
        return NULL;
    }

    // Add to mempool
    char *l_ret = dap_chain_mempool_datum_add(l_datum, a_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    
    if (!l_ret) {
        log_it(L_ERROR, "Failed to add event transaction to mempool");
        return NULL;
    }
    
    log_it(L_INFO, "Successfully composed and added event transaction to mempool: %s", l_ret);
    return l_ret;
 }
 
/**
* @brief Compose a transaction with event item for ledger event system
* @param[in] a_chain Chain to create transaction for
* @param[in] a_key_from Private key for signing
* @param[in] a_service_key Service key for signing
* @param[in] a_group_name Event group name
* @param[in] a_event_type Event type
* @param[in] a_event_data Event data
* @param[in] a_event_data_size Size of event data
* @param[in] a_fee_value Fee value
* @param[in] a_hash_out_type Hash output format
* @return Transaction hash string on success, NULL on error
*/
char *dap_chain_mempool_tx_create_service_decree(dap_chain_t *a_chain, dap_enc_key_t *a_key_from,
                                                 dap_enc_key_t *a_service_key, dap_chain_net_srv_uid_t a_srv_uid,
                                                 const void *a_service_decree_data,
                                                 size_t a_service_decree_data_size,
                                                 uint256_t a_fee_value,
                                                 const char *a_hash_out_type)
{
    return dap_chain_mempool_tx_create_event(a_chain, a_key_from, a_service_key, a_srv_uid, "SERVICE_DECREE", DAP_CHAIN_TX_EVENT_TYPE_SERVICE_DECREE,
                                             a_service_decree_data, a_service_decree_data_size, a_fee_value, a_hash_out_type);
}

