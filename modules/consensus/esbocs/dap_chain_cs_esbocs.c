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
#include "dap_common.h"
#include "dap_context.h"
#include "utlist.h"
#include "dap_timerfd.h"
#include "rand/dap_rand.h"
#include "dap_stream_ch_proc.h"
#include "dap_chain_net.h"
#include "dap_chain_net_srv_order.h"
#include "dap_chain_common.h"
#include "dap_chain_mempool.h"
#include "dap_chain_cell.h"
#include "dap_chain_cs.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_ledger.h"
#include "dap_chain_ledger_snapshot.h"   // dap_ledger_add_snapshot_section (esbocs_state)
#include "dap_chain_node_cli_cmd.h"
#include "dap_sign.h"

#define LOG_TAG "dap_chain_cs_esbocs"

enum s_esbocs_session_state {
    DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START,
    DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC,
    DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_SIGNS,
    DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_FINISH,
    DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_VOTING,
    DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS     // fictive sate to change back
};

#define ESBOCS_PENALTY_TTL ( 72 * 3600 ) // 3 days
#define ESBOCS_PENALTY_HASH_VERSION 1
#define ESBOCS_FAST_PATH_GRACE_SEC 3
#define ESBOCS_NEAR_QUORUM_EXTENSION_SEC 10
#define ESBOCS_SESSION_DRAIN_WAIT_US 1000U
#define ESBOCS_SESSION_DRAIN_WAIT_ATTEMPTS 30000U
#define ESBOCS_ROUND_SKIP_TIMEOUT_CAP_DEFAULT 30U
#define ESBOCS_STATE_TICK_MS 1000U
#define ESBOCS_TIMER_DELIVERY_RETRIES 3U

static atomic_uint_fast64_t s_timer_generation;

// Bumped by the ESBOCS penalty-group GlobalDB notifier. The callback only
// touches this process-wide counter and carries no session pointer, so a queued
// notification cannot dereference a session that was stopped/reloaded; each
// session compares the generation and recalculates its penalty hash lazily.
static atomic_uint_fast64_t s_penalty_db_generation;

static dap_list_t *s_validator_check(dap_chain_addr_t *a_addr, dap_list_t *a_validators);
static void s_session_proc_state(void *a_arg);
static void s_session_state_change(dap_chain_esbocs_session_t *a_session, enum s_esbocs_session_state a_new_state, dap_time_t a_time);
static bool s_stream_ch_packet_in(dap_stream_ch_t *a_ch, void *a_arg);
static void s_session_packet_in(dap_chain_esbocs_session_t *a_session, dap_chain_node_addr_t *a_sender_node_addr, uint8_t *a_data, size_t a_data_size);
static void s_session_round_clear(dap_chain_esbocs_session_t *a_session);
static void s_session_send_startsync(void *a_arg);
static void s_session_check_sync_complete(dap_chain_esbocs_session_t *a_session);
static uint64_t s_session_calc_current_round_id(dap_chain_esbocs_session_t *a_session);
static int s_session_timer_start(dap_chain_esbocs_session_t *a_session);
static void s_session_round_new(dap_chain_esbocs_session_t *a_session);
static bool s_session_candidate_to_chain(
            dap_chain_esbocs_session_t *a_session, dap_chain_hash_fast_t *a_candidate_hash,
                            dap_chain_block_t *a_candidate, size_t a_candidate_size);
static void s_session_candidate_submit(dap_chain_esbocs_session_t *a_session);
static void s_session_candidate_verify(dap_chain_esbocs_session_t *a_session, dap_chain_block_t *a_candidate,
                                       size_t a_candidate_size, dap_hash_fast_t *a_candidate_hash);
static void s_session_candidate_precommit(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_message_t *a_message);
static void s_session_round_finish(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_store_t *l_store);
static void s_session_mempool_cleanup_by_block(dap_chain_esbocs_session_t *a_session, dap_chain_block_t *a_block, size_t a_block_size);
static void s_mempool_notifier(dap_store_obj_t *a_obj, void *a_arg);
static bool s_session_mempool_wakeup_queued(void *a_arg);

static void s_message_send(dap_chain_esbocs_session_t *a_session, uint8_t a_message_type, dap_hash_fast_t *a_block_hash,
                                    const void *a_data, size_t a_data_size, dap_list_t *a_validators,
                                    uint16_t a_unknown_peer_version);
static void s_message_send_single(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_validator_t *a_validator,
                                  uint8_t a_message_type, uint16_t a_protocol_version, dap_hash_fast_t *a_block_hash,
                                  const void *a_data, size_t a_data_size);
static void s_message_chain_add(dap_chain_esbocs_session_t * a_session,
                                dap_chain_esbocs_message_t * a_message,
                                size_t a_message_size,
                                dap_chain_hash_fast_t *a_message_hash,
                                dap_chain_addr_t *a_signing_addr);

static int s_callback_new(dap_chain_t *a_chain, dap_config_t *a_chain_cfg);
static void s_callback_delete(dap_chain_cs_blocks_t *a_blocks);
static int s_callback_created(dap_chain_t *a_chain, dap_config_t *a_chain_net_cfg);
static size_t s_callback_block_sign(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_t **a_block_ptr, size_t a_block_size);
static int s_callback_block_verify(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_t *a_block, dap_hash_fast_t *a_block_hash, size_t a_block_size, uint64_t a_block_num);
static void s_db_change_notifier(dap_store_obj_t *a_obj, void * a_arg);
static bool s_esbocs_auto_lift_enabled(dap_chain_t *a_chain);
static dap_list_t *s_check_emergency_rights(dap_chain_esbocs_t *a_esbocs, dap_chain_addr_t *a_signing_addr);
static int s_cli_esbocs(int a_argc, char **a_argv, void **a_str_reply, int a_version);

DAP_STATIC_INLINE const char *s_voting_msg_type_to_str(uint8_t a_type)
{
    switch (a_type) {
    case DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC: return "START_SYNC";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_SUBMIT: return "SUBMIT";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE: return "APPROVE";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT: return "REJECT";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_COMMIT_SIGN: return "COMMIT_SIGN";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_PRE_COMMIT: return "PRE_COMMIT";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_DIRECTIVE: return "DIRECTIVE";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR: return "VOTE_FOR";
    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST: return "VOTE_AGAINST";
    default: return "UNKNOWN";
    }
}

DAP_STATIC_INLINE uint32_t s_directive_calc_size(uint8_t a_type)
{
    uint32_t l_ret = sizeof(dap_chain_esbocs_directive_t);
    switch (a_type) {
    case DAP_CHAIN_ESBOCS_DIRECTIVE_KICK:
    case DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT:
        l_ret += sizeof(dap_tsd_t) + sizeof(dap_chain_addr_t);
    default:;
    }
    return l_ret;
}

DAP_STATIC_INLINE char *s_get_penalty_group(dap_chain_net_id_t a_net_id)
{
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_net_id);
    return dap_strdup_printf(DAP_CHAIN_ESBOCS_GDB_GROUPS_PREFIX".%s.penalty", l_net->pub.gdb_groups_prefix);
}

DAP_STATIC_INLINE size_t s_get_esbocs_message_size(dap_chain_esbocs_message_t *a_message)
{
    if (!a_message)
        return 0;
    uint64_t l_sign_size = 0, l_message_size = 0;
    memcpy(&l_sign_size, (const byte_t *)&a_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size), sizeof(l_sign_size));
    memcpy(&l_message_size, (const byte_t *)&a_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, message_size), sizeof(l_message_size));
    uint64_t l_size = 0;
    if (__builtin_add_overflow((uint64_t)sizeof(*a_message), l_sign_size, &l_size) ||
            __builtin_add_overflow(l_size, l_message_size, &l_size))
        return 0; // wrapped: treat as invalid
    return (size_t)l_size;
}

typedef struct s_esbocs_message_hdr_view {
    uint16_t version;
    uint8_t type;
    uint8_t attempt_num;
    uint64_t round_id;
    uint64_t sign_size;
    uint64_t message_size;
    uint64_t net_id_uint64;
    uint64_t chain_id_uint64;
    uint64_t recv_addr_uint64;
    dap_chain_hash_fast_t candidate_hash;
} s_esbocs_message_hdr_view_t;

DAP_STATIC_INLINE s_esbocs_message_hdr_view_t s_esbocs_message_hdr_view_get(const dap_chain_esbocs_message_t *a_message)
{
    s_esbocs_message_hdr_view_t l_view = {0};
    if (!a_message)
        return l_view;
    const byte_t *l_hdr = (const byte_t *)&a_message->hdr;
    memcpy(&l_view.version, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, version), sizeof(l_view.version));
    memcpy(&l_view.type, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, type), sizeof(l_view.type));
    memcpy(&l_view.attempt_num, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, attempt_num), sizeof(l_view.attempt_num));
    memcpy(&l_view.round_id, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, round_id), sizeof(l_view.round_id));
    memcpy(&l_view.sign_size, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size), sizeof(l_view.sign_size));
    memcpy(&l_view.message_size, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, message_size), sizeof(l_view.message_size));
    memcpy(&l_view.net_id_uint64, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, net_id), sizeof(l_view.net_id_uint64));
    memcpy(&l_view.chain_id_uint64, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, chain_id), sizeof(l_view.chain_id_uint64));
    memcpy(&l_view.recv_addr_uint64, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, recv_addr), sizeof(l_view.recv_addr_uint64));
    memcpy(&l_view.candidate_hash, l_hdr + offsetof(dap_chain_esbocs_message_hdr_t, candidate_hash), sizeof(l_view.candidate_hash));
    return l_view;
}

DAP_STATIC_INLINE uint64_t s_sync_params_attempt_get(const void *a_sync_params_data)
{
    uint64_t l_attempt = 0;
    if (a_sync_params_data)
        memcpy(&l_attempt, a_sync_params_data, sizeof(l_attempt));
    return l_attempt;
}

DAP_STATIC_INLINE dap_global_db_driver_hash_t s_sync_params_db_hash_get(const void *a_sync_params_data)
{
    dap_global_db_driver_hash_t l_hash = c_dap_global_db_driver_hash_blank;
    if (a_sync_params_data)
        memcpy(&l_hash, (const byte_t *)a_sync_params_data + sizeof(uint64_t), sizeof(l_hash));
    return l_hash;
}

DAP_STATIC_INLINE bool s_message_type_in_list(uint8_t a_type, const uint8_t *a_types, size_t a_types_count)
{
    for (size_t i = 0; i < a_types_count; i++)
        if (a_types[i] == a_type)
            return true;
    return false;
}

static void s_session_process_unprocessed_messages(dap_chain_esbocs_session_t *a_session, dap_hash_fast_t *a_candidate_hash,
                                                   const uint8_t *a_types, size_t a_types_count)
{
    dap_return_if_pass(!a_session || !a_candidate_hash || !a_types || !a_types_count);
    dap_list_t *l_unprocessed_messages = NULL;
    uint8_t l_attempt_num = a_session->cur_round.attempt_num;
    for (dap_chain_esbocs_message_item_t *l_item = a_session->cur_round.message_items; l_item; l_item = l_item->hh.next) {
        if (!l_item->unprocessed || l_item->message->hdr.attempt_num != l_attempt_num
                || !dap_hash_fast_compare(&l_item->message->hdr.candidate_hash, a_candidate_hash)
                || !s_message_type_in_list(l_item->message->hdr.type, a_types, a_types_count))
            continue;
        size_t l_message_size = s_get_esbocs_message_size(l_item->message);
        dap_chain_esbocs_message_t *l_message_copy = DAP_DUP_SIZE(l_item->message, l_message_size);
        if (!l_message_copy) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            continue;
        }
        void *l_tail = dap_list_last(l_unprocessed_messages);
        l_unprocessed_messages = dap_list_append(l_unprocessed_messages, l_message_copy);
        if (dap_list_last(l_unprocessed_messages) == l_tail) {
            DAP_DELETE(l_message_copy);
            continue;
        }
        l_item->unprocessed = false;
    }
    uint64_t l_round_id = a_session->cur_round.id;
    for (dap_list_t *it = l_unprocessed_messages; it; it = it->next) {
        dap_chain_esbocs_message_t *l_message = it->data;
        if (a_session->cur_round.id == l_round_id)
            s_session_packet_in(a_session, NULL, (uint8_t *)l_message, s_get_esbocs_message_size(l_message));
        DAP_DELETE(l_message);
    }
    dap_list_free(l_unprocessed_messages);
}

static int s_penalty_key_compare(const void *a_key1, const void *a_key2)
{
    return strcmp(*(const char *const *)a_key1, *(const char *const *)a_key2);
}

static dap_global_db_driver_hash_t s_sync_hash_from_fast(const dap_hash_fast_t *a_fast_hash)
{
    dap_global_db_driver_hash_t l_hash = c_dap_global_db_driver_hash_blank;
    byte_t *l_hash_bytes = (byte_t *)&l_hash;
    const byte_t *l_fast_bytes = (const byte_t *)a_fast_hash;
    for (size_t i = 0; i < sizeof(l_hash); i++)
        l_hash_bytes[i] = l_fast_bytes[i] ^ l_fast_bytes[i + sizeof(l_hash)];
    return l_hash;
}

static bool s_protocol_version_is_supported(uint16_t a_version)
{
    return a_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY ||
            a_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT;
}

static uint16_t s_session_peer_version_get(dap_chain_esbocs_session_t *a_session, dap_chain_addr_t *a_signing_addr)
{
    dap_chain_esbocs_peer_version_item_t *l_item = NULL;
    HASH_FIND(hh, a_session->peer_version_items, a_signing_addr, sizeof(*a_signing_addr), l_item);
    return l_item ? l_item->version : 0;
}

static void s_session_peer_version_set(dap_chain_esbocs_session_t *a_session, dap_chain_addr_t *a_signing_addr, uint16_t a_version)
{
    if (!s_protocol_version_is_supported(a_version))
        return;
    if (dap_chain_addr_compare(a_signing_addr, &a_session->my_signing_addr))
        a_version = DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT;
    dap_chain_esbocs_peer_version_item_t *l_item = NULL;
    HASH_FIND(hh, a_session->peer_version_items, a_signing_addr, sizeof(*a_signing_addr), l_item);
    if (l_item && l_item->version >= a_version)
        return;
    if (!l_item) {
        l_item = DAP_NEW_Z_RET_IF_FAIL(dap_chain_esbocs_peer_version_item_t);
        l_item->signing_addr = *a_signing_addr;
        HASH_ADD(hh, a_session->peer_version_items, signing_addr, sizeof(*a_signing_addr), l_item);
    }
    l_item->version = a_version;
}

static uint16_t s_session_peer_version_resolve(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_validator_t *a_validator,
                                               uint16_t a_unknown_peer_version)
{
    if (dap_chain_addr_compare(&a_validator->signing_addr, &a_session->my_signing_addr))
        return DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT;
    uint16_t l_version = s_session_peer_version_get(a_session, &a_validator->signing_addr);
    if (s_protocol_version_is_supported(l_version))
        return l_version;
    return s_protocol_version_is_supported(a_unknown_peer_version) ?
            a_unknown_peer_version : DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT;
}

static size_t s_session_peer_versions_count(dap_chain_esbocs_session_t *a_session)
{
    size_t l_count = 0;
    for (dap_chain_esbocs_peer_version_item_t *l_item = a_session->peer_version_items; l_item; l_item = l_item->hh.next)
        l_count++;
    return l_count;
}

static void s_session_peer_versions_collect_stats(dap_chain_esbocs_session_t *a_session, dap_list_t *a_validators,
                                                  size_t *a_total_count, size_t *a_v8_count,
                                                  size_t *a_v9_count, size_t *a_unknown_count)
{
    size_t l_total_count = 0, l_v8_count = 0, l_v9_count = 0, l_unknown_count = 0;
    for (dap_list_t *it = a_validators; it; it = it->next) {
        dap_chain_esbocs_validator_t *l_validator = it->data;
        uint16_t l_version = s_session_peer_version_get(a_session, &l_validator->signing_addr);
        l_total_count++;
        if (l_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY)
            l_v8_count++;
        else if (l_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT)
            l_v9_count++;
        else
            l_unknown_count++;
    }
    if (a_total_count)
        *a_total_count = l_total_count;
    if (a_v8_count)
        *a_v8_count = l_v8_count;
    if (a_v9_count)
        *a_v9_count = l_v9_count;
    if (a_unknown_count)
        *a_unknown_count = l_unknown_count;
}

static void s_session_peer_versions_cleanup(dap_chain_esbocs_session_t *a_session, dap_list_t *a_validators)
{
    dap_chain_esbocs_peer_version_item_t *l_item = NULL, *l_tmp = NULL;
    HASH_ITER(hh, a_session->peer_version_items, l_item, l_tmp) {
        if (a_validators && s_validator_check(&l_item->signing_addr, a_validators))
            continue;
        HASH_DEL(a_session->peer_version_items, l_item);
        DAP_DELETE(l_item);
    }
}

static dap_pkey_t *s_get_pkey(dap_sign_t *a_sign, dap_chain_net_id_t a_net_id)
{
    if (dap_sign_is_use_pkey_hash(a_sign)) {
        dap_hash_fast_t l_pkey_hash = {};
        dap_sign_get_pkey_hash(a_sign, &l_pkey_hash);
        return dap_chain_net_srv_stake_get_pkey_by_hash(a_net_id, &l_pkey_hash);
    }
    return NULL;
}

static dap_chain_esbocs_session_t *s_session_items;
static pthread_rwlock_t s_session_items_lock = PTHREAD_RWLOCK_INITIALIZER;

typedef struct s_esbocs_atom_notifier_ctx {
    atomic_uintptr_t session_ptr;
} s_esbocs_atom_notifier_ctx_t;

typedef struct s_esbocs_mempool_notifier_ctx {
    atomic_uintptr_t session_ptr;
} s_esbocs_mempool_notifier_ctx_t;

static bool s_atom_notifier_ctx_delete_queued(void *a_arg)
{
    DAP_DELETE(a_arg);
    return false;
}

static bool s_mempool_notifier_ctx_delete_queued(void *a_arg)
{
    DAP_DELETE(a_arg);
    return false;
}

DAP_STATIC_INLINE dap_chain_esbocs_session_t *s_atom_notifier_session_get(s_esbocs_atom_notifier_ctx_t *a_ctx)
{
    return a_ctx ? (dap_chain_esbocs_session_t *)(uintptr_t)atomic_load_explicit(&a_ctx->session_ptr, memory_order_acquire) : NULL;
}

DAP_STATIC_INLINE void s_atom_notifier_session_set(s_esbocs_atom_notifier_ctx_t *a_ctx, dap_chain_esbocs_session_t *a_session)
{
    if (a_ctx)
        atomic_store_explicit(&a_ctx->session_ptr, (uintptr_t)a_session, memory_order_release);
}

DAP_STATIC_INLINE dap_chain_esbocs_session_t *s_mempool_notifier_session_get(s_esbocs_mempool_notifier_ctx_t *a_ctx)
{
    return a_ctx ? (dap_chain_esbocs_session_t *)(uintptr_t)atomic_load_explicit(&a_ctx->session_ptr, memory_order_acquire) : NULL;
}

DAP_STATIC_INLINE void s_mempool_notifier_session_set(s_esbocs_mempool_notifier_ctx_t *a_ctx, dap_chain_esbocs_session_t *a_session)
{
    if (a_ctx)
        atomic_store_explicit(&a_ctx->session_ptr, (uintptr_t)a_session, memory_order_release);
}

DAP_STATIC_INLINE dap_chain_esbocs_session_t *s_session_items_find_by_net_id_unsafe(dap_chain_net_id_t a_net_id)
{
    dap_chain_esbocs_session_t *l_session = NULL;
    DL_FOREACH(s_session_items, l_session)
        if (l_session->chain->net_id.uint64 == a_net_id.uint64)
            return l_session;
    return NULL;
}

DAP_STATIC_INLINE dap_chain_esbocs_session_t *s_session_items_find_by_chain_name_unsafe(const char *a_chain_name)
{
    dap_chain_esbocs_session_t *l_session = NULL;
    DL_FOREACH(s_session_items, l_session)
        if (!dap_strcmp(a_chain_name, l_session->chain->name))
            return l_session;
    return NULL;
}

DAP_STATIC_INLINE bool s_session_try_acquire_for_callback(dap_chain_esbocs_session_t *a_session)
{
    if (!a_session || atomic_load_explicit(&a_session->stopping, memory_order_acquire))
        return false;
    atomic_fetch_add_explicit(&a_session->inflight_callbacks, 1, memory_order_acq_rel);
    if (!atomic_load_explicit(&a_session->stopping, memory_order_acquire))
        return true;
    atomic_fetch_sub_explicit(&a_session->inflight_callbacks, 1, memory_order_acq_rel);
    return false;
}

DAP_STATIC_INLINE void s_session_release_after_callback(dap_chain_esbocs_session_t *a_session)
{
    if (a_session)
        atomic_fetch_sub_explicit(&a_session->inflight_callbacks, 1, memory_order_acq_rel);
}

DAP_STATIC_INLINE bool s_session_is_proc_thread(dap_chain_esbocs_session_t *a_session)
{
    return a_session && a_session->proc_thread && a_session->proc_thread->context &&
           pthread_equal(pthread_self(), a_session->proc_thread->context->thread_id);
}

DAP_STATIC_INLINE void s_session_pending_mempool_dec(dap_chain_esbocs_session_t *a_session, uint_fast32_t a_count)
{
    if (!a_session || !a_count)
        return;
    uint_fast32_t l_cur = atomic_load_explicit(&a_session->pending_mempool_count, memory_order_acquire);
    while (l_cur) {
        uint_fast32_t l_next = l_cur > a_count ? l_cur - a_count : 0;
        if (atomic_compare_exchange_weak_explicit(&a_session->pending_mempool_count, &l_cur, l_next,
                                                  memory_order_acq_rel, memory_order_acquire))
            return;
    }
}

struct precached_key {
    uint64_t frequency;
    dap_hash_fast_t pkey_hash;
    size_t pkey_size;
    byte_t sign_pkey[];
};

// One era of the decree-controlled min_validators_count: the value and the moment
// it took effect (the anchor that made the decree binding). Entries are appended in
// chain order; the history is bounded because a consensus parameter changes rarely
// and the section must stay small.
#define DAP_CHAIN_ESBOCS_MINVAL_ERA_MAX 32
typedef struct s_esbocs_minval_era {
    uint64_t ts_effective;
    uint16_t value;
} DAP_ALIGN_PACKED s_esbocs_minval_era_t;

// One transition of the consensus rules, as the decrees declared it. The scalar
// fields below stay the live/latest value (CLI, one-boundary verdicts); this list
// is what lets an anchor reorg REMOVE a transition instead of leaving the version
// a one-way door, and it is the input for a per-height version resolver. Bounded:
// rule changes are rare.
#define DAP_CHAIN_ESBOCS_VERSION_ERA_MAX 16
typedef dap_chain_protocol_version_era_t s_esbocs_version_era_t;

typedef struct dap_chain_esbocs_pvt {
    // Base params
    dap_enc_key_t *blocks_sign_key;
    dap_hash_fast_t candidate_hash;
    // Validators section
    bool poa_mode;
    uint16_t start_validators_min;
    // Debug flag
    bool debug;
    bool debug_more;
    // Emergancy mode with signing by current online validators only
    bool emergency_mode;
    dap_list_t *emergency_validator_addrs;
    // Round params
    uint16_t new_round_delay;
    uint16_t round_start_sync_timeout;
    uint16_t round_attempts_max;
    uint16_t round_attempt_timeout;
    uint16_t empty_round_count;
    atomic_uint_fast16_t empty_block_every_times;
    // PoA section
    dap_list_t *poa_validators;
    // Fee & autocollect params
    dap_chain_addr_t *collecting_addr;
    uint256_t minimum_fee;
    uint256_t collecting_level;
    dap_pkey_t *block_sign_pkey;
    // Decree controoled params
    uint16_t min_validators_count;
    bool check_signs_structure;
    // Blocks created at/after this unix time must carry committee metadata
    // (SYNC_ATTEMPT); 0 = enforcement off (rollout is operator-gated)
    uint64_t require_signs_meta_since;
    // Consensus version set by decree (CONSENSUS_VERSION decree). Versioned
    // protocol rules (dap_chain_protocol.h) bind once this version and the
    // boundary below are reached: strict signer/metadata checks and the fixed
    // ledger/voting/HAL/reward rules. Survives restarts because the decree is
    // re-applied on chain load.
    uint64_t consensus_version;
    // Boundary for the versioned rules: the ts_created of the decree datum
    // itself. Blocks older than the boundary keep the pre-decree semantics on
    // replay; blocks at/after it use the rule versions in force there.
    uint64_t consensus_version_since;
    // Block-height boundary, preferred over the timestamp whenever a decree
    // carries one. A rule change must bind at a chain position every node
    // reaches simultaneously; the decree's own creation time judges blocks that
    // were produced before it was even anchored. 0 = no height boundary.
    uint64_t consensus_version_height;
    s_esbocs_version_era_t version_era[DAP_CHAIN_ESBOCS_VERSION_ERA_MAX];
    size_t version_era_cnt;
    // Guards the decree-controlled parameters above and the emergency list:
    // the snapshot's state section reads them from the snapshot-save thread
    // while a decree may be applying in the sync thread.
    pthread_rwlock_t state_lock;
    // Era history of min_validators_count: every decree that changed it, with the
    // time it took effect (the anchor's timestamp). The scalar above is the LATEST
    // value (live path, CLI, state dump); block verification asks for the value in
    // force at the block's own time. Without the history a replay applies the
    // final value to the whole chain and rejects every historical block whose
    // committee was smaller than today's - measured on Backbone block 144150
    // (2024-09-13): three signatures on chain, min_validators 5 in the ledger.
    s_esbocs_minval_era_t minval_era[DAP_CHAIN_ESBOCS_MINVAL_ERA_MAX];
    size_t minval_era_cnt;
    // Internal cache
    dap_list_t *precached_keys;
} dap_chain_esbocs_pvt_t;

#define PVT(a) ((dap_chain_esbocs_pvt_t *)a->_pvt)

// Era history of the decree-controlled min_validators_count (defined next to the
// setter; the state section and the verifier both use them, so they are declared
// here).
static uint16_t s_esbocs_minval_at_locked(const dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_ts);
static void s_esbocs_minval_era_note_locked(dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_ts, uint16_t a_value);
static void s_esbocs_version_era_note_locked(dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_version,
                                             uint64_t a_height, uint64_t a_since);
static void s_esbocs_version_recompute_locked(dap_chain_esbocs_pvt_t *a_pvt);

struct sync_params {
    uint64_t attempt;
    dap_global_db_driver_hash_t db_hash;
} DAP_ALIGN_PACKED;

DAP_STATIC_INLINE uint16_t s_get_round_skip_timeout(dap_chain_esbocs_session_t *a_session)
{
    return PVT(a_session->esbocs)->round_attempt_timeout * 6 * PVT(a_session->esbocs)->round_attempts_max;
}

DAP_STATIC_INLINE uint16_t s_get_round_skip_timeout_capped(dap_chain_esbocs_session_t *a_session)
{
    uint16_t l_timeout = s_get_round_skip_timeout(a_session);
    return l_timeout > ESBOCS_ROUND_SKIP_TIMEOUT_CAP_DEFAULT ? ESBOCS_ROUND_SKIP_TIMEOUT_CAP_DEFAULT : l_timeout;
}

DAP_STATIC_INLINE uint16_t s_session_sync_backoff_delay(dap_chain_esbocs_session_t *a_session)
{
    dap_return_val_if_pass(!a_session, 0);
    uint8_t l_level = a_session->sync_backoff_level;
    if (!l_level)
        return 0;
    uint32_t l_delay = PVT(a_session->esbocs)->round_attempt_timeout;
    if (!l_delay)
        l_delay = 1;
    uint32_t l_cap = s_get_round_skip_timeout_capped(a_session);
    for (uint8_t i = 1; i < l_level && l_delay < l_cap; i++) {
        if (l_delay > UINT32_MAX / 2) {
            l_delay = l_cap;
            break;
        }
        l_delay *= 2;
    }
    if (l_delay > l_cap)
        l_delay = l_cap;
    return (uint16_t)l_delay;
}

DAP_STATIC_INLINE void s_session_sync_backoff_increase(dap_chain_esbocs_session_t *a_session, const char *a_reason)
{
    dap_return_if_pass(!a_session);
    dap_time_t l_last_block_ts = a_session->esbocs->last_accepted_block_timestamp;
    if (l_last_block_ts) {
        dap_time_t l_elapsed = dap_time_now() - l_last_block_ts;
        if (l_elapsed < PVT(a_session->esbocs)->new_round_delay) {
            debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s skip sync backoff increase (block accepted %"DAP_UINT64_FORMAT_U"s ago), reason: %s",
                     a_session->chain->net_name, a_session->chain->name, l_elapsed,
                     a_reason ? a_reason : "unspecified");
            return;
        }
    }
    if (a_session->sync_backoff_level < UINT8_MAX)
        a_session->sync_backoff_level++;
    debug_if(PVT(a_session->esbocs)->debug, L_MSG,
             "net:%s, chain:%s increase sync backoff to level %u (delay %u sec), reason: %s",
             a_session->chain->net_name, a_session->chain->name, a_session->sync_backoff_level,
             s_session_sync_backoff_delay(a_session), a_reason ? a_reason : "unspecified");
}

DAP_STATIC_INLINE void s_session_sync_backoff_decrease(dap_chain_esbocs_session_t *a_session, const char *a_reason)
{
    dap_return_if_pass(!a_session);
    if (!a_session->sync_backoff_level)
        return;
    a_session->sync_backoff_level--;
    debug_if(PVT(a_session->esbocs)->debug, L_MSG,
             "net:%s, chain:%s decrease sync backoff to level %u (delay %u sec), reason: %s",
             a_session->chain->net_name, a_session->chain->name, a_session->sync_backoff_level,
             s_session_sync_backoff_delay(a_session), a_reason ? a_reason : "unspecified");
}

DAP_STATIC_INLINE void s_session_sync_backoff_reset(dap_chain_esbocs_session_t *a_session, const char *a_reason)
{
    dap_return_if_pass(!a_session);
    if (!a_session->sync_backoff_level)
        return;
    debug_if(PVT(a_session->esbocs)->debug, L_MSG,
             "net:%s, chain:%s reset sync backoff level %u -> 0, reason: %s",
             a_session->chain->net_name, a_session->chain->name, a_session->sync_backoff_level,
             a_reason ? a_reason : "unspecified");
    a_session->sync_backoff_level = 0;
}

DAP_STATIC_INLINE void s_session_try_round_new(dap_chain_esbocs_session_t *a_session)
{
    if (a_session)
        s_session_round_new(a_session);
}

int dap_chain_cs_esbocs_init()
{
    dap_chain_cs_add(DAP_CHAIN_ESBOCS_CS_TYPE_STR, s_callback_new);
    dap_stream_ch_proc_add(DAP_STREAM_CH_ESBOCS_ID,
                           NULL,
                           NULL,
                           s_stream_ch_packet_in,
                           NULL);
    dap_cli_server_cmd_add (DAP_CHAIN_ESBOCS_CS_TYPE_STR, s_cli_esbocs, NULL, "ESBOCS commands",
        "esbocs min_validators_count set -net <net_name> [-chain <chain_name>] -cert <poa_cert_name> -val_count <value>\n"
            "\tSets minimum validators count for ESBOCS consensus\n"
        "esbocs min_validators_count show -net <net_name> [-chain <chain_name>]\n"
            "\tShow minimum validators count for ESBOCS consensus\n"
        "esbocs check_signs_structure {enable|disable} -net <net_name> [-chain <chain_name>] -cert <poa_cert_name>\n"
    "esbocs consensus_version -value <version> (-activate_in <interval> | -activate_block <height>) -net <net_name> [-chain <chain_name>] -cert <poa_cert_name>\n"
            "\tIssue the consensus-version decree: version >= 2 forbids blocks without committee metadata\n"
            "\tand enforces active-stake signers network-wide from the decree timestamp onwards\n"
        "esbocs consensus_version show -net <net_name> [-chain <chain_name>]\n"
            "\tShow current consensus version and the strict-era state\n"
        "esbocs check_signs_structure show -net <net_name> [-chain <chain_name>]\n"
            "\tShow status of checks for blocks signs structure validity\n"
        "esbocs emergency_validators {add|remove} -net <net_name> [-chain <chain_name>] -cert <poa_cert_name> -pkey_hash <validator_pkey_hash>\n"
            "\tAdd or remove validator by its signature public key hash to list of validators allowed to work in emergency mode\n"
        "esbocs emergency_validators show -net <net_name> [-chain <chain_name>]\n"
            "\tShow list of validators public key hashes allowed to work in emergency mode\n"
        "esbocs status -net <net_name> [-chain <chain_name>]\n"
            "\tShow current esbocs consensus status\n"
        "esbocs empty_block_every_times set -net <net_name> [-chain <chain_name>] -round_count <uint16_t value>\n"
            "\tSets empty block generation every times\n"
        "esbocs empty_block_every_times show -net <net_name> [-chain <chain_name>]\n"
            "\tShow empty block generation every times\n");
    return 0;
}

void dap_chain_cs_esbocs_deinit(void)
{
}

void dap_chain_esbocs_change_debug_mode(dap_chain_t *a_chain, bool a_enable){
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    if (!l_blocks || !l_blocks->_inheritor)
        return;
    dap_chain_esbocs_t *l_esbocs = l_blocks->_inheritor;
    dap_chain_esbocs_pvt_t * l_esbocs_pvt = PVT(l_esbocs);    
    l_esbocs_pvt->debug = a_enable;
}

/**
 * @brief Set custom metadata callback for ESBOCS consensus
 * @details This function sets a callback that will be called to get custom metadata
 *          for each block before SUBMIT message is sent
 * @param a_net_id Network ID
 * @param a_callback Callback function pointer or NULL to disable
 * @return 0 on success, negative error code on failure
 */
int dap_chain_esbocs_set_custom_metadata_callback(dap_chain_net_id_t a_net_id, 
                                                  dap_chain_esbocs_callback_set_custom_metadata_t a_callback)
{
    dap_chain_esbocs_t *l_esbocs = NULL;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session)
        l_esbocs = l_session->esbocs;
    if (!l_esbocs) {
        pthread_rwlock_unlock(&s_session_items_lock);
         log_it(L_ERROR, "ESBOCS consensus not initialized for net 0x%016" DAP_UINT64_FORMAT_x, a_net_id.uint64);
        return -1;
    }
    l_esbocs->callback_set_custom_metadata = a_callback;  
    log_it(L_INFO, "Custom metadata callback %s for network %s", 
           a_callback ? "set" : "removed", l_esbocs->chain->net_name);
    pthread_rwlock_unlock(&s_session_items_lock);
    return 0;
}

/**
 * @brief Set presign callback for ESBOCS consensus
 * @details This function sets a callback that will be called to validate custom metadata
 *          in blocks during verification process
 * @param a_net_id Network ID
 * @param a_callback Callback function pointer or NULL to disable
 * @return 0 on success, negative error code on failure
 */
int dap_chain_esbocs_set_presign_callback(dap_chain_net_id_t a_net_id,
                                          dap_chain_esbocs_callback_presign_t a_callback)
{
    dap_chain_esbocs_t *l_esbocs = NULL;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session)
        l_esbocs = l_session->esbocs;
    if (!l_esbocs) {
        pthread_rwlock_unlock(&s_session_items_lock);
         log_it(L_ERROR, "ESBOCS consensus not initialized for net 0x%016" DAP_UINT64_FORMAT_x, a_net_id.uint64);
        return -1;
    }
    l_esbocs->callback_presign = a_callback;
    log_it(L_INFO, "Presign callback %s for network %s", 
           a_callback ? "set" : "removed", l_esbocs->chain->net_name);
    pthread_rwlock_unlock(&s_session_items_lock);
    return 0;
}

/* *** Consensus-parameter state section ("esbocs_state") ***
 * The consensus parameters below are set by decrees and, until this section
 * existed, lived only in this structure - rebuilt either by the chain walk or by
 * replaying the decree journal. That is the wrong shape for a state: a decree
 * that assigns a value is an OPERATION, and what a snapshot has to carry is the
 * RESULT of the operation, not the operation itself. The journal also grows
 * without bound (a full signed datum per decree for the life of the chain),
 * while the result here is a fixed header plus a small address list.
 *
 * Stored: consensus_version AND consensus_version_since (the boundary is a
 * one-way door - the version only grows and the boundary only moves back, so a
 * restart that lost it would judge strict-era blocks by the lenient rules),
 * min_validators_count, check_signs_structure, empty_block_every_times and the
 * emergency-validator list (a CRUD list: add/remove entries).
 * Restoring it before the tail is read means those blocks are verified against
 * the parameters the previous run ended with. */
#define DAP_CHAIN_ESBOCS_STATE_SECTION "esbocs_state"
// The format versions and their header sizes live in the public header, next to
// the era decision: the loader must address a payload by the size of the version
// that wrote it, and that size is part of the on-disk contract.

typedef struct DAP_ALIGN_PACKED s_esbocs_state_hdr {
    uint32_t version;
    uint32_t reserved;
    uint64_t net_id;
    uint64_t chain_id;
    uint64_t consensus_version;
    uint64_t consensus_version_since;
    uint64_t empty_block_every_times;
    uint32_t min_validators_count;
    uint32_t check_signs_structure;
    uint32_t n_emergency_addrs;
    uint32_t n_minval_era;   // v2: trailing s_esbocs_minval_era_t records (v1: 0)
    // Was reserved2 in v2/v3 headers (always written zero by older builds): now
    // carries the count of trailing dap_chain_protocol_version_era_t records.
    // Keeping it in the existing word means old builds ignore the extra records
    // and new builds read old payloads as zero-era (scalar fallback), with no
    // format-version bump.
    uint32_t n_version_era;
    // v3: block height at which the consensus version's rules begin to bind (0 =
    // the timestamp boundary of the decree, the pre-v3 behaviour). v1/v2 payloads
    // end before this field; the loader validates the size per format version.
    uint64_t consensus_version_height;
} s_esbocs_state_hdr_t;

// The header sizes the loader uses for old payloads are offsets into this struct,
// not free-standing numbers: if a field is moved or added, the build stops here
// instead of silently rejecting every snapshot on disk.
_Static_assert(offsetof(s_esbocs_state_hdr_t, n_minval_era) + sizeof(uint32_t)
        == DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V1,
        "a v1 payload ends after the emergency-list count and its reserved word");
_Static_assert(offsetof(s_esbocs_state_hdr_t, consensus_version_height)
        == DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V2,
        "a v2 payload ends before the activation height");
_Static_assert(sizeof(s_esbocs_state_hdr_t) == DAP_CHAIN_ESBOCS_STATE_HDR_SIZE_V3,
        "a v3 payload is the current header");

// Emergency validators are stored as the signing address the list keeps.
typedef struct DAP_ALIGN_PACKED s_esbocs_emergency_rec {
    uint8_t addr[sizeof(dap_chain_addr_t)];
} s_esbocs_emergency_rec_t;

// The esbocs chain of this net - the consensus the state section dumps into /
// restores from. Resolved per call from the net's chain list: the section
// registry is keyed by section NAME, so it cannot hold a per-chain instance,
// and a static "the" instance breaks as soon as two esbocs chains exist (two
// nets, or a chain recreated in-process).
static dap_chain_esbocs_t *s_esbocs_for_net(uint64_t a_net_id)
{
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){ .uint64 = a_net_id });
    if (!l_net)
        return NULL;
    for (dap_chain_t *l_c = l_net->pub.chains; l_c; l_c = l_c->next) {
        const char *l_cs_type = dap_chain_get_cs_type(l_c);
        if (l_cs_type && !dap_strcmp(l_cs_type, DAP_CHAIN_ESBOCS_CS_TYPE_STR))
            return DAP_CHAIN_ESBOCS(DAP_CHAIN_CS_BLOCKS(l_c));
    }
    return NULL;
}

static int s_esbocs_state_dump(void *a_ctx, uint64_t a_net_id, dap_string_t *a_out)
{
    (void)a_ctx;
    dap_chain_esbocs_t *l_esbocs = s_esbocs_for_net(a_net_id);
    if (!l_esbocs || !l_esbocs->_pvt)
        return 0;   // consensus not created for this net (or already destroyed)
    dap_chain_esbocs_pvt_t *l_pvt = PVT(l_esbocs);
    pthread_rwlock_rdlock(&l_pvt->state_lock);
    uint32_t l_n = 0;
    for (dap_list_t *l_i = l_pvt->emergency_validator_addrs; l_i; l_i = l_i->next)
        ++l_n;
    s_esbocs_state_hdr_t l_hdr = {
        .version = DAP_CHAIN_ESBOCS_STATE_FORMAT,
        .net_id = a_net_id,
        .chain_id = l_esbocs->chain ? l_esbocs->chain->id.uint64 : 0,
        .consensus_version = l_pvt->consensus_version,
        .consensus_version_since = l_pvt->consensus_version_since,
        .empty_block_every_times = atomic_load(&l_pvt->empty_block_every_times),
        .min_validators_count = l_pvt->min_validators_count,
        .check_signs_structure = l_pvt->check_signs_structure ? 1u : 0u,
        .n_emergency_addrs = l_n,
        .n_minval_era = (uint32_t)l_pvt->minval_era_cnt,
        .n_version_era = (uint32_t)l_pvt->version_era_cnt,
        .consensus_version_height = l_pvt->consensus_version_height
    };
    int l_ret = 0;
    if (!dap_string_append_len(a_out, (const char *)&l_hdr, sizeof(l_hdr))) {
        l_ret = -2;
    } else {
        for (dap_list_t *l_i = l_pvt->emergency_validator_addrs; l_i; l_i = l_i->next) {
            s_esbocs_emergency_rec_t l_rec = {};
            const dap_chain_addr_t *l_addr = (const dap_chain_addr_t *)l_i->data;
            if (l_addr)
                memcpy(l_rec.addr, l_addr, sizeof(l_rec.addr));
            if (!dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec))) {
                l_ret = -2;
                break;
            }
        }
        // The era history is what lets a restart keep judging historical blocks by
        // the threshold of their own time; without it the single scalar value would
        // be applied to the whole chain on the next replay.
        for (size_t i = 0; l_ret == 0 && i < l_pvt->minval_era_cnt; ++i) {
            if (!dap_string_append_len(a_out, (const char *)&l_pvt->minval_era[i], sizeof(s_esbocs_minval_era_t))) {
                l_ret = -2;
                break;
            }
        }
        // Version-era history: without it a restart collapses multiple version
        // transitions into the scalar latest version, applying the newest rules
        // to blocks that were produced under an older version.
        for (size_t i = 0; l_ret == 0 && i < l_pvt->version_era_cnt; ++i) {
            if (!dap_string_append_len(a_out, (const char *)&l_pvt->version_era[i],
                                       sizeof(dap_chain_protocol_version_era_t))) {
                l_ret = -2;
                break;
            }
        }
    }
    pthread_rwlock_unlock(&l_pvt->state_lock);
    return l_ret;
}

static int s_esbocs_state_load(void *a_ctx, const uint8_t *a_data, size_t a_size)
{
    (void)a_ctx;
    // The header grew twice, so the format version is read FIRST and the payload is
    // addressed by the size of that version: checking against the current struct
    // would reject every v1/v2 payload before the version is even looked at.
    if (!a_data || a_size < sizeof(uint32_t))
        return -1;
    uint32_t l_format = 0;
    memcpy(&l_format, a_data, sizeof(l_format));
    size_t l_hdr_size = dap_chain_esbocs_state_hdr_size(l_format);
    if (!l_hdr_size) {
        log_it(L_WARNING, "Consensus state: unsupported format version %u (this build understands up to %u)",
               l_format, DAP_CHAIN_ESBOCS_STATE_FORMAT);
        return -2;
    }
    if (a_size < l_hdr_size)
        return -1;
    s_esbocs_state_hdr_t l_hdr = {};
    memcpy(&l_hdr, a_data, l_hdr_size);
    // v1 has no era history: the payload ends after the emergency list and the byte
    // that now holds the era count belongs to the old reserved field. Treat the
    // dumped value as a single era from ts 0 - the same behaviour that version had,
    // made explicit.
    if (l_hdr.version == DAP_CHAIN_ESBOCS_STATE_FORMAT_V1) {
        l_hdr.n_minval_era = 0;
        l_hdr.n_version_era = 0;
    }
    // v2 payloads end the header after the old reserved2 word; never trust it as
    // an era count there (only v3+ writers filled it).
    if (l_hdr.version < DAP_CHAIN_ESBOCS_STATE_FORMAT_V3)
        l_hdr.n_version_era = 0;
    if (!l_hdr.net_id)
        return 0;   // a writer that did not know its net: nothing to attribute this to
    // The load callback carries no net id - the header does. Resolving the net
    // (not a static instance) is what keeps the section correct with several
    // esbocs chains in the process.
    dap_chain_esbocs_t *l_esbocs = s_esbocs_for_net(l_hdr.net_id);
    if (!l_esbocs || !l_esbocs->_pvt || !l_esbocs->chain)
        return 0;   // no consensus for this net: nothing to restore into
    dap_chain_esbocs_pvt_t *l_pvt = PVT(l_esbocs);
    // The record counts come from the file and are untrusted: the payload must
    // actually hold that many records.
    if ((uint64_t)l_hdr.n_emergency_addrs
            > (uint64_t)((a_size - l_hdr_size) / sizeof(s_esbocs_emergency_rec_t)))
        return -4;
    if ((uint64_t)l_hdr.n_emergency_addrs * sizeof(s_esbocs_emergency_rec_t)
            + (uint64_t)l_hdr.n_minval_era * sizeof(s_esbocs_minval_era_t)
            + (uint64_t)l_hdr.n_version_era * sizeof(dap_chain_protocol_version_era_t)
            > a_size - l_hdr_size)
        return -4;
    if (l_hdr.n_minval_era > DAP_CHAIN_ESBOCS_MINVAL_ERA_MAX)
        return -4;
    if (l_hdr.n_version_era > DAP_CHAIN_ESBOCS_VERSION_ERA_MAX)
        return -4;
    // Monotonic fields: never move the version back or the strict-era boundary
    // forward, whatever the file says - a stale snapshot must not loosen rules
    // the running consensus has already tightened.
    pthread_rwlock_wrlock(&l_pvt->state_lock);
    if (l_hdr.consensus_version > l_pvt->consensus_version)
        l_pvt->consensus_version = l_hdr.consensus_version;
    if (l_hdr.consensus_version_since
            && (!l_pvt->consensus_version_since || l_hdr.consensus_version_since < l_pvt->consensus_version_since))
        l_pvt->consensus_version_since = l_hdr.consensus_version_since;
    if (l_hdr.consensus_version_height
            && (!l_pvt->consensus_version_height || l_hdr.consensus_version_height < l_pvt->consensus_version_height))
        l_pvt->consensus_version_height = l_hdr.consensus_version_height;
    if (l_hdr.empty_block_every_times > atomic_load(&l_pvt->empty_block_every_times))
        atomic_store(&l_pvt->empty_block_every_times, (uint_fast16_t)l_hdr.empty_block_every_times);
    if (l_hdr.min_validators_count)
        l_pvt->min_validators_count = (uint16_t)l_hdr.min_validators_count;
    if (l_hdr.check_signs_structure)
        l_pvt->check_signs_structure = true;
    // The emergency list is a CRUD list and is restored as a whole: entries a
    // decree added and did not remove must be back, without duplicating the ones
    // the config already registered.
    const uint8_t *l_ptr = a_data + l_hdr_size;
    size_t l_added = 0;
    for (uint32_t i = 0; i < l_hdr.n_emergency_addrs; ++i) {
        const dap_chain_addr_t *l_addr = (const dap_chain_addr_t *)l_ptr;
        l_ptr += sizeof(s_esbocs_emergency_rec_t);
        bool l_seen = false;
        for (dap_list_t *l_j = l_pvt->emergency_validator_addrs; l_j && !l_seen; l_j = l_j->next)
            l_seen = l_j->data && !memcmp(l_j->data, l_addr, sizeof(dap_chain_addr_t));
        if (l_seen)
            continue;
        dap_chain_addr_t *l_new = DAP_NEW_Z(dap_chain_addr_t);
        if (!l_new)
            continue;
        *l_new = *l_addr;
        l_pvt->emergency_validator_addrs = dap_list_append(l_pvt->emergency_validator_addrs, l_new);
        ++l_added;
    }
    // Era history. A v1 payload carries none: its single value is recorded as one
    // era from ts 0, which is exactly how that version behaved.
    if (l_hdr.n_minval_era) {
        l_pvt->minval_era_cnt = 0;
        for (uint32_t i = 0; i < l_hdr.n_minval_era; ++i) {
            s_esbocs_minval_era_t l_era;
            memcpy(&l_era, l_ptr, sizeof(l_era));
            l_ptr += sizeof(l_era);
            l_pvt->minval_era[l_pvt->minval_era_cnt++] = l_era;
        }
        if (l_pvt->minval_era_cnt)
            l_pvt->min_validators_count = l_pvt->minval_era[l_pvt->minval_era_cnt - 1].value;
    } else if (l_hdr.min_validators_count) {
        l_pvt->minval_era_cnt = 0;
        s_esbocs_minval_era_note_locked(l_pvt, 1 /*ts 0 is "now"*/,
                (uint16_t)l_hdr.min_validators_count);
        if (l_pvt->minval_era_cnt)
            l_pvt->minval_era[0].ts_effective = 0;
    }
    // Consensus version-era history. Merge monotonically through the same
    // helper the decree path uses: a stale snapshot cannot rewrite a boundary
    // forward or duplicate an entry, and older snapshots without the field
    // simply fall back to the scalar version/boundary restored above.
    for (uint32_t i = 0; i < l_hdr.n_version_era; ++i) {
        dap_chain_protocol_version_era_t l_ve;
        memcpy(&l_ve, l_ptr, sizeof(l_ve));
        l_ptr += sizeof(l_ve);
        if (l_ve.version >= dap_chain_protocol_min_version())
            s_esbocs_version_era_note_locked(l_pvt, l_ve.version, l_ve.height, l_ve.since);
    }
    pthread_rwlock_unlock(&l_pvt->state_lock);
    log_it(L_NOTICE, "Consensus state: restored consensus_version %" DAP_UINT64_FORMAT_U
           " (since ts %" DAP_UINT64_FORMAT_U ", from block %" DAP_UINT64_FORMAT_U ", %u version era(s)), "
           "min_validators %u (%u era(s)), check_signs %s, emergency validators %u (+%zu added)",
           l_pvt->consensus_version, l_pvt->consensus_version_since, l_pvt->consensus_version_height,
           (unsigned)l_pvt->version_era_cnt, l_pvt->min_validators_count,
           (unsigned)l_pvt->minval_era_cnt,
           l_pvt->check_signs_structure ? "on" : "off", l_hdr.n_emergency_addrs, l_added);
    return 0;
}

#ifdef DAP_LEDGER_TEST
int dap_chain_esbocs_test_init_chain(dap_chain_t *a_chain)
{
    if (!a_chain || !a_chain->_inheritor)
        return -1;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    if (!l_blocks)
        return -2;
    if (l_blocks->_inheritor)
        return 0;   // already initialized
    dap_chain_esbocs_t *l_esbocs = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_t, -3);
    dap_chain_esbocs_pvt_t *l_pvt = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_pvt_t, -4, l_esbocs);
    pthread_rwlock_init(&l_pvt->state_lock, NULL);
    l_pvt->min_validators_count = 1;
    l_pvt->start_validators_min = 1;
    atomic_store(&l_pvt->empty_block_every_times, DAP_CHAIN_ESBOCS_EMPTY_BLOCK_PERIOD_DEFAULT);
    l_esbocs->_pvt = l_pvt;
    l_esbocs->blocks = l_blocks;
    l_esbocs->chain = a_chain;
    l_blocks->_inheritor = l_esbocs;
    l_blocks->callback_delete = s_callback_delete;
    l_blocks->callback_block_verify = s_callback_block_verify;
    l_blocks->callback_block_sign = s_callback_block_sign;
    return 0;
}

int dap_chain_esbocs_test_state_dump(dap_chain_t *a_chain, dap_string_t *a_out)
{
    if (!a_chain || !a_out)
        return -1;
    return s_esbocs_state_dump(NULL, a_chain->net_id.uint64, a_out);
}

int dap_chain_esbocs_test_state_load(dap_chain_t *a_chain, const uint8_t *a_data, size_t a_size)
{
    (void)a_chain;
    return s_esbocs_state_load(NULL, a_data, a_size);
}
#endif

static int s_callback_new(dap_chain_t *a_chain, dap_config_t *a_chain_cfg)
{
    dap_chain_cs_type_create("blocks", a_chain, a_chain_cfg);
#ifdef  DAP_LEDGER_TEST
    return 0;
#endif
    const char *l_auth_certs_prefix = dap_config_get_item_str(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "auth_certs_prefix");
    if (!l_auth_certs_prefix)
        return -1;
    uint16_t l_validators_count = dap_config_get_item_uint16(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "min_validators_count"),
             l_node_addrs_count = 0;

    const char **l_addrs = dap_config_get_array_str(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "validators_addrs", &l_node_addrs_count);
    if (!l_validators_count || l_node_addrs_count < l_validators_count)
        return -2;

    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    int l_ret = 0;
    dap_chain_esbocs_t *l_esbocs = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_t, -5);
    l_esbocs->_pvt = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_pvt_t, -6, l_esbocs);
    pthread_rwlock_init(&PVT(l_esbocs)->state_lock, NULL);
    l_esbocs->blocks = l_blocks;
    l_blocks->_inheritor = l_esbocs;
    l_blocks->callback_delete = s_callback_delete;
    l_blocks->callback_block_verify = s_callback_block_verify;
    l_blocks->callback_block_sign = s_callback_block_sign;
    l_esbocs->chain = a_chain;

    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    l_esbocs_pvt->debug                    = false;
    l_esbocs_pvt->debug_more               = true;//= dap_config_get_item_bool_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "debug_more", false);
    l_esbocs_pvt->poa_mode                 = dap_config_get_item_bool_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "poa_mode", false);
    l_esbocs_pvt->round_start_sync_timeout = dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "round_start_sync_timeout", 15);
    l_esbocs_pvt->new_round_delay          = dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "new_round_delay", 10);
    l_esbocs_pvt->round_attempts_max       = dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "round_attempts_max", 4);
    l_esbocs_pvt->round_attempt_timeout    = dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "round_attempt_timeout", 10);
    atomic_store(&l_esbocs_pvt->empty_block_every_times,
                 dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "empty_block_every_times",
                                                    DAP_CHAIN_ESBOCS_EMPTY_BLOCK_PERIOD_DEFAULT));
    l_esbocs_pvt->start_validators_min     = l_esbocs_pvt->min_validators_count = l_validators_count;

    dap_chain_net_srv_stake_net_add(a_chain->net_id);
    uint16_t i, l_auth_certs_count = dap_config_get_item_uint16_default(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "auth_certs_count", l_node_addrs_count);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    int l_dot_pos = strlen(l_auth_certs_prefix), l_len = l_dot_pos + 16, l_pos2 = 0;
    char l_cert_name[l_len];
    dap_strncpy(l_cert_name, l_auth_certs_prefix, l_dot_pos);
    for (i = 0; i < l_auth_certs_count; ++i) {
        dap_cert_t *l_cert_cur;
        l_pos2 = snprintf(l_cert_name + l_dot_pos, 16, ".%u", i);
        if ( !(l_cert_cur = dap_cert_find_by_name(l_cert_name)) ) {
            dap_strncpy(l_cert_name + l_dot_pos + l_pos2, ".pub", l_len - l_dot_pos - l_pos2);
            if ( !(l_cert_cur = dap_cert_find_by_name(l_cert_name)) ) {
                if (i >= l_node_addrs_count)
                    log_it(L_ERROR, "Can't find cert \"%s\"", l_cert_name);
                else
                    log_it(L_ERROR, "Can't find cert \"%s\" possibly for address \"%s\"", l_cert_name, l_addrs[i]);
                l_ret = -3;
                break;
            }
        }
        dap_chain_addr_t l_signing_addr;
        log_it(L_NOTICE, "Initialized auth cert \"%s\"", l_cert_name);
        dap_chain_addr_fill_from_key(&l_signing_addr, l_cert_cur->enc_key, a_chain->net_id);

        l_esbocs_pvt->emergency_validator_addrs = dap_list_append(l_esbocs_pvt->emergency_validator_addrs,
                                                                  DAP_DUP(&l_signing_addr));
        if (i >= l_node_addrs_count)
            continue;

        dap_chain_node_addr_t l_signer_node_addr;
        if (dap_chain_node_addr_from_str(&l_signer_node_addr, l_addrs[i])) {
            log_it(L_ERROR, "Wrong address format, should be like 0123::4567::89AB::CDEF");
            l_ret = -4;
            break;
        }
        dap_chain_esbocs_validator_t *l_validator = DAP_NEW_Z(dap_chain_esbocs_validator_t);
        if (!l_validator) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            l_ret = - 5;
            break;
        }
        l_validator->signing_addr = l_signing_addr;
        l_validator->node_addr = l_signer_node_addr;
        l_validator->weight = uint256_1;
        l_esbocs_pvt->poa_validators = dap_list_append(l_esbocs_pvt->poa_validators, l_validator);
        log_it(L_MSG, "add validator addr "NODE_ADDR_FP_STR", signing addr %s", NODE_ADDR_FP_ARGS_S(l_signer_node_addr), dap_chain_addr_to_str_static(&l_signing_addr));

        if (!l_esbocs_pvt->poa_mode) { // auth certs in PoA mode will be first PoS validators keys
            dap_hash_fast_t l_stake_tx_hash = {};
            uint256_t l_weight = dap_chain_net_srv_stake_get_allowed_min_value(a_chain->net_id);
            dap_pkey_t *l_pkey = dap_pkey_from_enc_key(l_cert_cur->enc_key);
            dap_chain_net_srv_stake_key_delegate(l_net, &l_signing_addr, &l_stake_tx_hash,
                                                 l_weight, &l_signer_node_addr, l_pkey);
            DAP_DELETE(l_pkey);
        }
    }
    if (!i)
        l_ret = -6;
    switch (l_ret) {
    case 0: {
        // Preset reward for block signs, before first reward decree
        const char *l_preset_reward_str = dap_config_get_item_str(a_chain_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "preset_reward");
        if (l_preset_reward_str) {
            uint256_t l_preset_reward = dap_chain_balance_scan(l_preset_reward_str);
            if (!IS_ZERO_256(l_preset_reward))
                dap_chain_net_add_reward(l_net, l_preset_reward, 0);
        }
        // Consensus parameters that decrees assign are carried as STATE by their
        // own snapshot section (the decree itself is an operation, not state).
        // The callbacks resolve their chain per net id - no instance is stored
        // here, so a second esbocs chain (another net, or a recreated one) is
        // dumped/restored into the right object regardless of creation order.
        dap_ledger_add_snapshot_section(DAP_CHAIN_ESBOCS_STATE_SECTION, 0,
                s_esbocs_state_dump, s_esbocs_state_load, NULL);
        l_blocks->chain->callback_created = s_callback_created;
        return 0;
    }
    default:
        dap_list_free_full(l_esbocs_pvt->poa_validators, NULL);
        DAP_DEL_MULTY(l_esbocs_pvt, l_esbocs);
        l_blocks->_inheritor = NULL;
        l_blocks->callback_delete = NULL;
        l_blocks->callback_block_verify = NULL;
        log_it(L_ERROR, "Can't init consensus, error %d", l_ret);
        return l_ret;
    }
}

static bool s_store_block_collect(dap_chain_t *a_chain, const char *a_hash, uint256_t a_value, bool a_fees)
{
    char *l_group = a_fees ? dap_chain_cs_blocks_get_fee_group(a_chain->net_name)
                           : dap_chain_cs_blocks_get_reward_group(a_chain->net_name);
    int l_rc = l_group ? dap_global_db_set_sync(l_group, a_hash, &a_value, sizeof(a_value), false)
                       : DAP_GLOBAL_DB_RC_ERROR;
    DAP_DELETE(l_group);
    if (l_rc != DAP_GLOBAL_DB_RC_SUCCESS)
        log_it(L_WARNING, "Can't store %s candidate %s (code %d)", a_fees ? "fee" : "reward", a_hash, l_rc);
    return l_rc == DAP_GLOBAL_DB_RC_SUCCESS;
}

int dap_chain_esbocs_add_block_collect(dap_chain_block_cache_t *a_block_cache,
                                       dap_chain_esbocs_block_collect_t *a_params,
                                       dap_chain_block_autocollect_type_t a_type)
{
    if (!a_block_cache || !a_params || !a_params->block_sign_pkey ||
        (!a_block_cache->parsed && dap_chain_block_cache_ensure(a_block_cache)))
        return -1;
    dap_chain_t *l_chain = a_params->chain;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_chain->net_id);
    if (!l_net || !l_net->pub.ledger)
        return -1;

    int l_stored = 0;
    bool l_ok = true;
    if (a_type == DAP_CHAIN_BLOCK_COLLECT_BOTH || a_type == DAP_CHAIN_BLOCK_COLLECT_FEES) {
        dap_sign_t *l_sign = dap_chain_block_sign_get(a_block_cache->block, a_block_cache->block_size, 0);
        if (l_sign && dap_pkey_compare_with_sign(a_params->block_sign_pkey, l_sign)) {
            uint256_t l_value = uint256_0;
            dap_list_t *l_outs = dap_chain_block_get_list_tx_cond_outs_with_val(l_net->pub.ledger, a_block_cache, &l_value);
            if (!IS_ZERO_256(l_value)) {
                if (s_store_block_collect(l_chain, a_block_cache->block_hash_str, l_value, true))
                    l_stored |= DAP_CHAIN_BLOCK_COLLECT_FEES;
                else
                    l_ok = false;
            }
            dap_list_free_full(l_outs, NULL);
        }
    }
    dap_hash_fast_t l_signer;
    if ((a_type == DAP_CHAIN_BLOCK_COLLECT_BOTH || a_type == DAP_CHAIN_BLOCK_COLLECT_REWARDS) &&
        l_chain->callback_calc_reward && dap_pkey_get_hash(a_params->block_sign_pkey, &l_signer) &&
        dap_chain_block_sign_match_pkey(a_block_cache->block, a_block_cache->block_size, a_params->block_sign_pkey) &&
        // Blocks before reward activation never had a reward: not an error
        // ("could not renew") - the old renew skipped them outright.
        a_block_cache->block->hdr.ts_created >= DAP_REWARD_INIT_TIMESTAMP &&
        !dap_ledger_is_used_reward(l_net->pub.ledger, &a_block_cache->block_hash, &l_signer)) {
        uint256_t l_value = uint256_0;
        if (!l_chain->callback_calc_reward(l_chain, &a_block_cache->block_hash,
                                           a_params->block_sign_pkey, &l_value)) {
            // Cannot value the block right now: storing a base-amount guess would
            // submit a claim the ledger rejects (or credit the wrong sum later).
            log_it(L_WARNING, "Reward for block %s is unavailable locally; not collecting it now",
                   a_block_cache->block_hash_str);
            l_ok = false;
        } else if (!IS_ZERO_256(l_value)) {
            if (s_store_block_collect(l_chain, a_block_cache->block_hash_str, l_value, false))
                l_stored |= DAP_CHAIN_BLOCK_COLLECT_REWARDS;
            else
                l_ok = false;
        }
    }
    return l_ok ? l_stored : -1;
}

// One automatic collection batch is bounded: a validator that has been signing
// for months accumulates thousands of unclaimed blocks, and a single claim with
// all of them is a multi-megabyte transaction that is slow to build and check.
// The remaining candidates are collected in the following rounds.
#define DAP_CHAIN_ESBOCS_COLLECT_BATCH_MAX 1024

static bool s_run_block_collect(dap_chain_esbocs_block_collect_t *a_params, bool a_fees)
{
    char *l_group = a_fees ? dap_chain_cs_blocks_get_fee_group(a_params->chain->net_name)
                           : dap_chain_cs_blocks_get_reward_group(a_params->chain->net_name);
    if (!l_group)
        return false;
    size_t l_min_blocks = a_params->min_blocks ? a_params->min_blocks : 10;
    size_t l_count = 0;
    dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_group, &l_count);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_params->chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    dap_hash_fast_t l_signer = {};
    bool l_have_signer = !a_fees && a_params->block_sign_pkey &&
                         dap_pkey_get_hash(a_params->block_sign_pkey, &l_signer);
    bool l_submitted = false;
    // Rows are only candidates. Keep them across enqueue, partial batches and
    // failures: the ledger and mempool decide what can actually be collected.
    if (l_objs && l_count >= l_min_blocks) {
        dap_hash_fast_t *l_hashes = DAP_NEW_Z_COUNT(dap_hash_fast_t, l_count);
        dap_list_t *l_nodes = DAP_NEW_Z_COUNT(dap_list_t, l_count), *l_list = NULL;
        if (l_hashes && l_nodes) {
            size_t l_valid = 0;
            for (size_t i = 0; i < l_count; i++) {
                if (!l_objs[i].value || l_objs[i].value_len != sizeof(uint256_t) || !l_objs[i].key ||
                    dap_chain_hash_fast_from_hex_str(l_objs[i].key, l_hashes + l_valid)) {
                    // A malformed candidate row (older/corrupt table) must not
                    // keep occupying the table forever: drop it while we see it.
                    if (l_objs[i].key && *l_objs[i].key)
                        dap_global_db_del_sync(l_group, l_objs[i].key);
                    continue;
                }
                if (l_have_signer && l_ledger &&
                    dap_ledger_is_used_reward(l_ledger, l_hashes + l_valid, &l_signer)) {
                    // Already collected on chain: drop the candidate so the table
                    // does not grow with every block the node has ever signed.
                    dap_global_db_del_sync(l_group, l_objs[i].key);
                    continue;
                }
                if (l_valid >= DAP_CHAIN_ESBOCS_COLLECT_BATCH_MAX)
                    continue;
                l_nodes[l_valid].data = l_hashes + l_valid;
                DL_APPEND(l_list, l_nodes + l_valid);
                l_valid++;
            }
            if (l_valid >= l_min_blocks) {
                char *l_tx = dap_chain_mempool_tx_collect_auto(DAP_CHAIN_CS_BLOCKS(a_params->chain),
                        a_params->blocks_sign_key, a_params->collecting_addr, l_list, a_params->minimum_fee,
                        a_fees, l_min_blocks, a_params->collecting_level, DAP_CHAIN_ESBOCS_COLLECT_BATCH_MAX);
                if (l_tx) {
                    log_it(L_NOTICE, "%s collect transaction submitted, hash = %s", a_fees ? "Fee" : "Reward", l_tx);
                    l_submitted = true;
                } else {
                    log_it(L_DEBUG, "%s collect skipped: %s", a_fees ? "Fee" : "Reward",
                           dap_chain_mempool_collect_last_error());
                }
                DAP_DELETE(l_tx);
            }
        }
        DAP_DEL_MULTY(l_hashes, l_nodes);
    }
    dap_global_db_objs_delete(l_objs, l_count);
    DAP_DELETE(l_group);
    return l_submitted;
}

bool dap_chain_esbocs_run_block_collect(dap_chain_esbocs_block_collect_t *a_params)
{
    bool l_fee = s_run_block_collect(a_params, true);
    bool l_reward = s_run_block_collect(a_params, false);
    return l_fee || l_reward;
}

static void s_new_atom_notifier(void *a_arg, dap_chain_t *a_chain, dap_chain_cell_id_t a_id,
                                dap_chain_hash_fast_t *a_atom_hash, void *a_atom, size_t a_atom_size, dap_time_t a_atom_time)
{
    s_esbocs_atom_notifier_ctx_t *l_ctx = a_arg;
    dap_chain_esbocs_session_t *l_session = s_atom_notifier_session_get(l_ctx);
    if (!l_session || !s_session_try_acquire_for_callback(l_session))
        return;
    assert(l_session->chain == a_chain);
    dap_chain_hash_fast_t l_last_block_hash;
    dap_chain_get_atom_last_hash(l_session->chain, a_id, &l_last_block_hash);
    if (!dap_hash_fast_compare(&l_last_block_hash, &l_session->cur_round.last_block_hash)) {
        if (a_atom && a_atom_size)
            s_session_mempool_cleanup_by_block(l_session, (dap_chain_block_t *)a_atom, a_atom_size);
        s_session_try_round_new(l_session);
    }
    if (!PVT(l_session->esbocs)->collecting_addr || !PVT(l_session->esbocs)->block_sign_pkey) {
        s_session_release_after_callback(l_session);
        return;
    }
    dap_chain_esbocs_block_collect_t l_block_collect_params = (dap_chain_esbocs_block_collect_t){
            .collecting_level = PVT(l_session->esbocs)->collecting_level,
            .minimum_fee = PVT(l_session->esbocs)->minimum_fee,
            .chain = a_chain,
            .blocks_sign_key = PVT(l_session->esbocs)->blocks_sign_key,
            .block_sign_pkey = PVT(l_session->esbocs)->block_sign_pkey,
            .collecting_addr = PVT(l_session->esbocs)->collecting_addr,
            .cell_id = a_id
    };
    dap_chain_block_cache_t *l_block_cache = dap_chain_block_cache_get_by_hash(DAP_CHAIN_CS_BLOCKS(a_chain), a_atom_hash);
    int l_stored = dap_chain_esbocs_add_block_collect(l_block_cache, &l_block_collect_params, DAP_CHAIN_BLOCK_COLLECT_BOTH);
    if (l_stored > 0) {
        if (l_stored & DAP_CHAIN_BLOCK_COLLECT_FEES)
            s_run_block_collect(&l_block_collect_params, true);
        if (l_stored & DAP_CHAIN_BLOCK_COLLECT_REWARDS)
            s_run_block_collect(&l_block_collect_params, false);
    }
    s_session_release_after_callback(l_session);
}

static bool s_session_mempool_wakeup_queued(void *a_arg)
{
    dap_chain_esbocs_session_t *l_session = a_arg;
    atomic_store_explicit(&l_session->mempool_wakeup_enqueued, false, memory_order_release);
    if (atomic_load_explicit(&l_session->stopping, memory_order_acquire)) {
        s_session_release_after_callback(l_session);
        return false;
    }
    uint32_t l_pending = atomic_load_explicit(&l_session->pending_mempool_count, memory_order_acquire);
    if (l_pending && l_session->state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START &&
            !l_session->committee_retry_at && l_session->cur_round.round_start_ts) {
        if (!l_session->sync_backoff_level && !l_session->cur_round.sync_sent) {
            debug_if(PVT(l_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U" send START_SYNC immediately because mempool has %u pending datums",
                     l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id, l_pending);
            s_session_send_startsync(l_session);
        }
        if (l_session->ts_fast_path_ready > 1) {
            debug_if(PVT(l_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U" grace period collapsed, mempool has %u pending datums",
                     l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id, l_pending);
            l_session->ts_fast_path_ready = 1;
        }
    }
    s_session_release_after_callback(l_session);
    return false;
}

static void s_mempool_notifier(dap_store_obj_t *a_obj, void *a_arg)
{
    dap_return_if_fail(a_obj && a_arg);
    s_esbocs_mempool_notifier_ctx_t *l_ctx = a_arg;
    dap_chain_esbocs_session_t *l_session = s_mempool_notifier_session_get(l_ctx);
    if (!l_session)
        return;
    dap_global_db_optype_t l_optype = dap_store_obj_get_type(a_obj);
    if (l_optype == DAP_GLOBAL_DB_OPTYPE_DEL) {
        s_session_pending_mempool_dec(l_session, 1);
        return;
    }
    if (l_optype != DAP_GLOBAL_DB_OPTYPE_ADD)
        return;
    atomic_fetch_add_explicit(&l_session->pending_mempool_count, 1, memory_order_acq_rel);
    if (atomic_load_explicit(&l_session->stopping, memory_order_acquire))
        return;
    if (atomic_exchange_explicit(&l_session->mempool_wakeup_enqueued, true, memory_order_acq_rel))
        return;
    if (!s_session_try_acquire_for_callback(l_session)) {
        atomic_store_explicit(&l_session->mempool_wakeup_enqueued, false, memory_order_release);
        return;
    }
    if (!dap_proc_thread_callback_add(l_session->proc_thread, s_session_mempool_wakeup_queued, l_session))
        return;
    atomic_store_explicit(&l_session->mempool_wakeup_enqueued, false, memory_order_release);
    s_session_release_after_callback(l_session);
    log_it(L_WARNING, "Can't enqueue mempool wakeup callback for net:%s chain:%s",
           l_session->chain->net_name, l_session->chain->name);
}

const char *dap_chain_esbocs_get_autocollect_status_reason(dap_chain_net_id_t a_net_id)
{
    const char *l_ret = "consensus session is not started (network is loading/offline or validator is not configured)";
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session) {
        if (!l_session->esbocs || !l_session->esbocs->_pvt)
            l_ret = "ESBOCS consensus state is not initialized";
        else if (!PVT(l_session->esbocs)->block_sign_pkey)
            l_ret = "validator signing certificate is not loaded ([esbocs] blocks-sign-cert)";
        else if (!PVT(l_session->esbocs)->collecting_addr ||
                 dap_chain_addr_is_blank(PVT(l_session->esbocs)->collecting_addr))
            l_ret = "payout address is not configured ([esbocs] fee_addr)";
        else
            l_ret = "active";
    }
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

bool dap_chain_esbocs_get_autocollect_status(dap_chain_net_id_t a_net_id)
{
    return !dap_strcmp(dap_chain_esbocs_get_autocollect_status_reason(a_net_id), "active");
}

static int s_callback_created(dap_chain_t *a_chain, dap_config_t *a_chain_net_cfg)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);

    l_esbocs_pvt->collecting_addr = dap_chain_addr_from_str(dap_config_get_item_str(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "fee_addr"));
    l_esbocs_pvt->collecting_level = dap_chain_coins_to_balance(dap_config_get_item_str_default(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "collecting_level",
                                                                                                dap_config_get_item_str_default(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "set_collect_fee", "10.0")));
    dap_list_t *l_validators = dap_chain_net_srv_stake_get_validators(a_chain->net_id, false, NULL);
    for (dap_list_t *it = l_validators; it; it = it->next) {
        dap_stream_node_addr_t *l_addr = &((dap_chain_net_srv_stake_item_t *)it->data)->node_addr;
        dap_chain_net_add_validator_to_clusters(a_chain, l_addr);
    }
    // In PoA mode there is no stake record to pick validators from, so the loop
    // above is empty and no validator ever becomes a writer of the orders
    // cluster (its default role is GUEST, i.e. read-only). The fee order that
    // the ESBOCS session itself requires (see "Find order minimum fee") is
    // published by the validator into that very cluster, so without this the
    // node can't start its own consensus session. Grant exactly the same
    // membership the PoS path grants: USER on the orders cluster.
    if (l_esbocs_pvt->poa_mode) {
        for (dap_list_t *it = l_esbocs_pvt->poa_validators; it; it = it->next) {
            dap_chain_esbocs_validator_t *l_validator = it->data;
            dap_chain_net_add_validator_to_clusters(a_chain, &l_validator->node_addr);
        }
    }
    dap_chain_esbocs_session_t *l_session = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_session_t, -8);
    l_session->chain = a_chain;
    l_session->esbocs = l_esbocs;
    l_session->proc_thread = dap_proc_thread_get_auto();
    s_esbocs_atom_notifier_ctx_t *l_atom_notifier_ctx = DAP_NEW_Z_RET_VAL_IF_FAIL(s_esbocs_atom_notifier_ctx_t, -9, l_session);
    s_esbocs_mempool_notifier_ctx_t *l_mempool_notifier_ctx = DAP_NEW_Z(s_esbocs_mempool_notifier_ctx_t);
    if (!l_mempool_notifier_ctx) {
        dap_list_free_full(l_validators, NULL);
        DAP_DEL_MULTY(l_atom_notifier_ctx, l_session);
        return -10;
    }
    s_atom_notifier_session_set(l_atom_notifier_ctx, l_session);
    s_mempool_notifier_session_set(l_mempool_notifier_ctx, l_session);
    l_session->atom_notifier_ctx = l_atom_notifier_ctx;
    l_session->mempool_notifier_ctx = l_mempool_notifier_ctx;
    atomic_init(&l_session->stopping, false);
    atomic_init(&l_session->timer_eligible, false);
    atomic_init(&l_session->timer_generation, 0);
    atomic_init(&l_session->inflight_callbacks, 0);
    atomic_init(&l_session->pending_mempool_count, 0);
    atomic_init(&l_session->mempool_wakeup_enqueued, false);
    l_esbocs->session = l_session;
    pthread_rwlock_wrlock(&s_session_items_lock);
    DL_APPEND(s_session_items, l_session);
    pthread_rwlock_unlock(&s_session_items_lock);
    log_it(L_INFO, "Init ESBOCS session for net:%s, chain:%s", a_chain->net_name, a_chain->name);

    const char *l_sign_cert_str = NULL;
    if( (l_sign_cert_str = dap_config_get_item_str(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "blocks-sign-cert")) ) {
        dap_cert_t *l_sign_cert = dap_cert_find_by_name(l_sign_cert_str);
        if (l_sign_cert == NULL) {
            log_it(L_ERROR, "Can't load sign certificate, name \"%s\" is wrong", l_sign_cert_str);
            dap_list_free_full(l_validators, NULL);
            return -1;
        } else if (l_sign_cert->enc_key->priv_key_data) {
            l_esbocs_pvt->blocks_sign_key = l_sign_cert->enc_key;
            log_it(L_INFO, "Loaded \"%s\" certificate for net %s to sign ESBOCS blocks", l_sign_cert_str, a_chain->net_name);
        } else {
            log_it(L_ERROR, "Certificate \"%s\" has no private key", l_sign_cert_str);
            dap_list_free_full(l_validators, NULL);
            return -2;
        }
    } else {
        log_it(L_NOTICE, "No sign certificate provided for net %s, can't sign any blocks. This node can't be a consensus validator", a_chain->net_name);
        dap_list_free_full(l_validators, NULL);
        return -3;
    }
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    dap_chain_node_role_t l_role = dap_chain_net_get_role(l_net);
    if (l_role.enums > NODE_ROLE_MASTER) {
        log_it(L_NOTICE, "Node role is lower than master role, so this node can't be a consensus validator");
        dap_list_free_full(l_validators, NULL);
        return -5;
    }
    dap_chain_addr_t l_my_signing_addr;
    dap_chain_addr_fill_from_key(&l_my_signing_addr, l_esbocs_pvt->blocks_sign_key, a_chain->net_id);
    if (!l_esbocs_pvt->poa_mode) {
        int l_key_state = dap_chain_net_srv_stake_key_delegated(&l_my_signing_addr);
        bool l_auto_lift = s_esbocs_auto_lift_enabled(a_chain);
        if (l_key_state != 1 && !(l_auto_lift && l_key_state == -1)) {
            log_it(L_WARNING, "Signing key is not delegated or its stake is not active. Switch off validator mode");
            dap_list_free_full(l_validators, NULL);
            return -6;
        }
        if (l_key_state == -1) {
            log_it(L_NOTICE, "Pre-decree consensus era: starting validator session with an inactive delegated stake; "
                   "the validator will be lifted automatically after it syncs until the directive penalty rule is in force "
                   "(consensus version %" DAP_UINT64_FORMAT_U ")",
                   dap_chain_protocol_rule_version(DAP_CHAIN_RULE_DIRECTIVE_PENALTY_LIFT));
        }
    } else {
        if (!s_validator_check(&l_my_signing_addr, l_esbocs_pvt->poa_validators)) {
            log_it(L_WARNING, "Signing key is not present in PoA certs list. Switch off validator mode");
            dap_list_free_full(l_validators, NULL);
            return -7;
        }
    }

    l_session->my_addr.uint64 = dap_chain_net_get_cur_addr_int(l_net);
    l_session->my_signing_addr = l_my_signing_addr;
    s_session_peer_version_set(l_session, &l_session->my_signing_addr, DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);

    char *l_sync_group = s_get_penalty_group(l_net->pub.id);
    l_session->db_cluster = dap_global_db_cluster_add(dap_global_db_instance_get_default(), NULL,
                                                      dap_guuid_compose(l_net->pub.id.uint64, DAP_CHAIN_CLUSTER_ID_ESBOCS),
                                                      l_sync_group, ESBOCS_PENALTY_TTL, true,
                                                      DAP_GDB_MEMBER_ROLE_NOBODY, DAP_CLUSTER_TYPE_AUTONOMIC);
    dap_link_manager_add_net_associate(l_net->pub.id.uint64, l_session->db_cluster->links_cluster);
    if (dap_global_db_cluster_add_notify_callback(l_session->db_cluster, s_db_change_notifier, NULL))
        log_it(L_WARNING, "Can't register penalty DB change notifier for net %s", l_net->pub.name);
    if (dap_config_get_item_bool_default(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "penalty_clear_on_start", false))
        dap_global_db_erase_table_sync(l_sync_group);
    DAP_DELETE(l_sync_group);

#ifdef DAP_CHAIN_CS_ESBOCS_DIRECTIVE_SUPPORT
    dap_global_db_role_t l_directives_cluster_role_default = DAP_GDB_MEMBER_ROLE_ROOT;
#else
    dap_global_db_role_t l_directives_cluster_role_default = DAP_GDB_MEMBER_ROLE_GUEST;
#endif
    if (l_esbocs_pvt->poa_mode) {
        // The stake-service list is empty in PoA, so without this loop the
        // committee never becomes a member of the penalty/directives cluster
        // and the PoA session cannot exchange penalty records the way the PoS
        // path does. Mirror exactly the membership the PoS path grants.
        for (dap_list_t *it = l_esbocs_pvt->poa_validators; it; it = it->next) {
            dap_chain_esbocs_validator_t *l_validator = it->data;
            dap_global_db_cluster_member_add(l_session->db_cluster, &l_validator->node_addr,
                                             l_directives_cluster_role_default);
        }
    } else {
        for (dap_list_t *it = l_validators; it; it = it->next) {
            dap_stream_node_addr_t *l_addr = &((dap_chain_net_srv_stake_item_t *)it->data)->node_addr;
            dap_global_db_cluster_member_add(l_session->db_cluster, l_addr, l_directives_cluster_role_default);
        }
    }
    dap_list_free_full(l_validators, NULL);

    //Find order minimum fee
    l_esbocs_pvt->block_sign_pkey = dap_pkey_from_enc_key(l_esbocs_pvt->blocks_sign_key);
    char *l_gdb_group_str = dap_chain_net_srv_order_get_gdb_group(l_net);
    size_t l_orders_count = 0;
    dap_global_db_obj_t * l_orders = dap_global_db_get_all_sync(l_gdb_group_str, &l_orders_count);
    DAP_DELETE(l_gdb_group_str);
    const dap_chain_net_srv_order_t *l_order_service = NULL;
    for (size_t i = 0; i < l_orders_count; i++) {
        const dap_chain_net_srv_order_t *l_order = dap_chain_net_srv_order_check(l_orders[i].key, l_orders[i].value, l_orders[i].value_len);
        if (!l_order) {
            log_it(L_WARNING, "Unreadable order %s", l_orders[i].key);
            continue;
        }
        if (l_order->srv_uid.uint64 != DAP_CHAIN_NET_SRV_STAKE_POS_DELEGATE_ID)
            continue;
        dap_sign_t *l_order_sign = (dap_sign_t*)(l_order->ext_n_sign + l_order->ext_size);
        if (!dap_pkey_compare_with_sign(l_esbocs_pvt->block_sign_pkey, l_order_sign))
            continue;
        if (!l_order_service)
            l_order_service = l_order;
        else if (l_order_service->ts_created < l_order->ts_created)
            l_order_service = l_order;
    }
    if (l_order_service)
        l_esbocs_pvt->minimum_fee = l_order_service->price;
    dap_global_db_objs_delete(l_orders, l_orders_count);

    if (IS_ZERO_256(l_esbocs_pvt->minimum_fee)) {
        log_it(L_ERROR, "No valid order found was signed by this validator delegated key. Switch off validator mode.");
        return -4;
    }
    l_esbocs_pvt->emergency_mode = dap_config_get_item_bool_default(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR, "emergency_mode", false);
    l_esbocs_pvt->require_signs_meta_since = dap_config_get_item_uint64_default(a_chain_net_cfg, DAP_CHAIN_ESBOCS_CS_TYPE_STR,
                                                                                "require_signs_meta_since", 0);
    if (l_esbocs_pvt->emergency_mode && !s_check_emergency_rights(l_esbocs, &l_my_signing_addr)) {
        log_it(L_ERROR, "This validator is not allowed to work in emergency mode. Use special decree to supply it");
        return -5;
    }
    l_session->mempool_gdb_group = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    if (!l_session->mempool_gdb_group) {
        log_it(L_ERROR, "Can't get mempool group for net:%s chain:%s",
               l_session->chain->net_name, l_session->chain->name);
        return -11;
    }
    dap_chain_add_callback_notify(a_chain, s_new_atom_notifier, l_session->proc_thread, l_atom_notifier_ctx);
    dap_chain_add_mempool_notify_callback(a_chain, s_mempool_notifier, l_mempool_notifier_ctx);
    size_t l_mempool_objs_size = dap_global_db_driver_count(l_session->mempool_gdb_group,
                                                            c_dap_global_db_driver_hash_blank, false);
    uint_fast32_t l_pending_bootstrap = l_mempool_objs_size > UINT32_MAX ? UINT32_MAX : (uint_fast32_t)l_mempool_objs_size;
    if (l_pending_bootstrap)
        atomic_fetch_add_explicit(&l_session->pending_mempool_count, l_pending_bootstrap, memory_order_acq_rel);
    debug_if(PVT(l_session->esbocs)->debug, L_MSG,
             "net:%s, chain:%s bootstrap pending mempool count=%u",
             l_session->chain->net_name, l_session->chain->name,
             (unsigned)atomic_load_explicit(&l_session->pending_mempool_count, memory_order_acquire));
    atomic_store_explicit(&l_session->timer_eligible, true, memory_order_release);
    return s_session_timer_start(l_session);
}

bool dap_chain_esbocs_started(dap_chain_net_id_t a_net_id)
{
    bool l_ret = false;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session)
        l_ret = (atomic_load_explicit(&l_session->timer_generation, memory_order_acquire) & 1) != 0;
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

dap_pkey_t *dap_chain_esbocs_get_sign_pkey(dap_chain_net_id_t a_net_id)
{
    dap_pkey_t *l_ret = NULL;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session && l_session->esbocs && l_session->esbocs->_pvt)
        l_ret = PVT(l_session->esbocs)->block_sign_pkey;
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

uint256_t dap_chain_esbocs_get_fee(dap_chain_net_id_t a_net_id)
{
    uint256_t l_ret = uint256_0;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session && l_session->esbocs && l_session->esbocs->_pvt)
        l_ret = PVT(l_session->esbocs)->minimum_fee;
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

void dap_chain_esbocs_stop_timer(dap_chain_net_id_t a_net_id)
{
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session && atomic_exchange_explicit(&l_session->timer_generation, 0, memory_order_acq_rel))
        log_it(L_INFO, "Stop consensus timer for net: %s, chain: %s", l_session->chain->net_name, l_session->chain->name);
    pthread_rwlock_unlock(&s_session_items_lock);
}

void dap_chain_esbocs_start_timer(dap_chain_net_id_t a_net_id)
{
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session && atomic_load_explicit(&l_session->timer_eligible, memory_order_acquire))
        s_session_timer_start(l_session);
    pthread_rwlock_unlock(&s_session_items_lock);
}

bool dap_chain_esbocs_add_validator_to_clusters(dap_chain_net_id_t a_net_id, dap_stream_node_addr_t *a_validator_addr)
{
    dap_return_val_if_fail(a_validator_addr, -1);
    bool l_ret = false;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session) {
        l_ret = dap_chain_net_add_validator_to_clusters(l_session->chain, a_validator_addr);
        if (l_session->db_cluster)
            l_ret &= (bool)dap_global_db_cluster_member_add(l_session->db_cluster, a_validator_addr, DAP_GDB_MEMBER_ROLE_ROOT);
    }
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

bool dap_chain_esbocs_remove_validator_from_clusters(dap_chain_net_id_t a_net_id, dap_stream_node_addr_t *a_validator_addr)
{
    dap_return_val_if_fail(a_validator_addr, -1);
    bool l_ret = false;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session) {
        l_ret = dap_chain_net_remove_validator_from_clusters(l_session->chain, a_validator_addr);
        if (l_session->db_cluster)
            l_ret &= dap_global_db_cluster_member_delete(l_session->db_cluster, a_validator_addr);
    }
    pthread_rwlock_unlock(&s_session_items_lock);
    return l_ret;
}

uint256_t dap_chain_esbocs_get_collecting_level(dap_chain_t *a_chain)
{
    dap_return_val_if_fail(a_chain && !strcmp(dap_chain_get_cs_type(a_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR), uint256_0);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);

    return l_esbocs_pvt->collecting_level;
}

dap_enc_key_t *dap_chain_esbocs_get_sign_key(dap_chain_t *a_chain)
{
    dap_return_val_if_fail(a_chain && !strcmp(dap_chain_get_cs_type(a_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR), NULL);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);

    return l_esbocs_pvt->blocks_sign_key;
}

typedef enum s_esbocs_setter_op {
    ESBOCS_SETTER_OP_MIN_VALIDATORS = 0,
    ESBOCS_SETTER_OP_SIGNS_STRUCT_CHECK,
    ESBOCS_SETTER_OP_EMERGENCY_VALIDATOR,
    ESBOCS_SETTER_OP_EMPTY_BLOCK_PERIOD
} s_esbocs_setter_op_t;

typedef struct s_esbocs_setter_call {
    dap_chain_esbocs_session_t *session;
    dap_chain_t *chain;
    s_esbocs_setter_op_t op;
    // Plain fields instead of a union: the apply handler reads them through a pointer,
    // which trips a maybe-uninitialized false positive in newer GCC builds
    uint16_t min_validators_count;
    bool signs_check_enable;
    struct {
        bool add;
        uint32_t sign_type;
        dap_hash_fast_t validator_hash;
    } emergency_validator;
    uint16_t empty_block_period;
} s_esbocs_setter_call_t;

static int s_esbocs_set_min_validators_count_apply_at(dap_chain_t *a_chain, uint16_t a_new_value,
                                                      uint64_t a_effective_ts);

static int s_esbocs_set_min_validators_count_apply(dap_chain_t *a_chain, uint16_t a_new_value)
{
    return s_esbocs_set_min_validators_count_apply_at(a_chain, a_new_value, 0);
}

// Value of min_validators_count in force at a_ts. The caller holds state_lock (or
// owns the instance, e.g. during init). A zero timestamp means "now": the live
// callers read the parameter for the block they are about to produce, which is
// always newer than every era on record.
static uint16_t s_esbocs_minval_at_locked(const dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_ts)
{
    if (!a_ts)
        return a_pvt->min_validators_count;
    uint16_t l_value = a_pvt->start_validators_min;
    for (size_t i = 0; i < a_pvt->minval_era_cnt; ++i) {
        if (a_pvt->minval_era[i].ts_effective > a_ts)
            break;      // entries are appended in increasing time order
        l_value = a_pvt->minval_era[i].value;
    }
    return l_value;
}

// Append (or replace the tail of) the era record. Caller holds state_lock.
static void s_esbocs_minval_era_note_locked(dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_ts, uint16_t a_value)
{
    if (!a_ts)
        a_ts = dap_time_now();
    // Same instant (a decree re-applied from an anchor and from the journal, or a
    // restart re-deriving the same decree) keeps one record, not two.
    if (a_pvt->minval_era_cnt
            && a_pvt->minval_era[a_pvt->minval_era_cnt - 1].ts_effective == a_ts) {
        a_pvt->minval_era[a_pvt->minval_era_cnt - 1].value = a_value;
        return;
    }
    // An out-of-order timestamp (decree journal applied after a newer anchor) must
    // not corrupt the ordering the lookup relies on: it replaces the tail.
    if (a_pvt->minval_era_cnt
            && a_pvt->minval_era[a_pvt->minval_era_cnt - 1].ts_effective > a_ts) {
        a_pvt->minval_era[a_pvt->minval_era_cnt - 1].ts_effective = a_ts;
        a_pvt->minval_era[a_pvt->minval_era_cnt - 1].value = a_value;
        return;
    }
    if (a_pvt->minval_era_cnt >= DAP_CHAIN_ESBOCS_MINVAL_ERA_MAX) {
        log_it(L_WARNING, "ESBOCS: min_validators era history is full (%d records), "
               "the oldest era is no longer distinguishable", DAP_CHAIN_ESBOCS_MINVAL_ERA_MAX);
        return;
    }
    a_pvt->minval_era[a_pvt->minval_era_cnt].ts_effective = a_ts;
    a_pvt->minval_era[a_pvt->minval_era_cnt].value = a_value;
    ++a_pvt->minval_era_cnt;
}

static int s_esbocs_set_min_validators_count_apply_at(dap_chain_t *a_chain, uint16_t a_new_value, uint64_t a_effective_ts)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    // The state section dumps these fields from the snapshot-save thread.
    if (a_new_value) {
        uint16_t l_old = l_esbocs_pvt->min_validators_count;
        pthread_rwlock_wrlock(&l_esbocs_pvt->state_lock);
        l_esbocs_pvt->min_validators_count = a_new_value;
        s_esbocs_minval_era_note_locked(l_esbocs_pvt, a_effective_ts, a_new_value);
        pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
        // A consensus parameter is only diagnosable with its height: a block rejected
        // as "not enough signs: N of M" is either a genuinely short block or a vote
        // threshold applied at the wrong point in the chain, and the two are told
        // apart by the height at which M changed.
        if (l_old != a_new_value)
            log_it(L_NOTICE, "ESBOCS: min_validators_count %hu -> %hu (effective %" DAP_UINT64_FORMAT_U
                   ", replay block %" DAP_UINT64_FORMAT_U ")",
                   l_old, a_new_value, a_effective_ts ? a_effective_ts : (uint64_t)dap_time_now(),
                   dap_chain_net_replay_block_num());
    } else {
        dap_hash_fast_t l_stake_tx_hash = {};
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        uint256_t l_weight = dap_chain_net_srv_stake_get_allowed_min_value(a_chain->net_id);
        pthread_rwlock_rdlock(&l_esbocs_pvt->state_lock);
        for (dap_list_t *it = l_esbocs_pvt->poa_validators; it; it = it->next) {
            dap_chain_esbocs_validator_t *l_validator = it->data;
            dap_chain_net_srv_stake_key_delegate(l_net, &l_validator->signing_addr, &l_stake_tx_hash,
                                                 l_weight, &l_validator->node_addr, NULL);
        }
        // The anchor that carried the MIN_VALIDATORS decree was rolled back: the
        // parameter returns to its config start value, and that is an era of its own
        // (a block from the rolled-back window was produced under the old threshold).
        l_esbocs_pvt->min_validators_count = l_esbocs_pvt->start_validators_min;
        s_esbocs_minval_era_note_locked(l_esbocs_pvt, a_effective_ts, l_esbocs_pvt->start_validators_min);
        pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    }
    return 0;
}

static int s_esbocs_set_signs_struct_check_apply(dap_chain_t *a_chain, bool a_enable)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    pthread_rwlock_wrlock(&l_esbocs_pvt->state_lock);
    l_esbocs_pvt->check_signs_structure = a_enable;
    pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    return 0;
}

// Record a rule transition. Keep the earliest boundary per version (the same
// one-way rule the scalar fields apply) and keep the list ordered by version.
static void s_esbocs_version_era_note_locked(dap_chain_esbocs_pvt_t *a_pvt, uint64_t a_version,
                                             uint64_t a_height, uint64_t a_since)
{
    for (size_t i = 0; i < a_pvt->version_era_cnt; ++i) {
        s_esbocs_version_era_t *l_e = &a_pvt->version_era[i];
        if (l_e->version != a_version)
            continue;
        if (a_height && (!l_e->height || a_height < l_e->height))
            l_e->height = a_height;
        if (a_since && (!l_e->since || a_since < l_e->since))
            l_e->since = a_since;
        return;
    }
    if (a_pvt->version_era_cnt >= DAP_CHAIN_ESBOCS_VERSION_ERA_MAX) {
        log_it(L_ERROR, "Consensus version era history is full (%d)", DAP_CHAIN_ESBOCS_VERSION_ERA_MAX);
        return;
    }
    size_t l_pos = a_pvt->version_era_cnt;
    while (l_pos && a_pvt->version_era[l_pos - 1].version > a_version) {
        a_pvt->version_era[l_pos] = a_pvt->version_era[l_pos - 1];
        --l_pos;
    }
    a_pvt->version_era[l_pos] = (s_esbocs_version_era_t){
        .version = a_version, .height = a_height, .since = a_since };
    ++a_pvt->version_era_cnt;
}

// Rebuild the scalar live values from the era list (after a removal): the version
// only grows and each boundary only moves earlier, so max version + earliest
// height/since of the remaining entries is the same state the apply path builds.
static void s_esbocs_version_recompute_locked(dap_chain_esbocs_pvt_t *a_pvt)
{
    a_pvt->consensus_version = 0;
    a_pvt->consensus_version_height = 0;
    a_pvt->consensus_version_since = 0;
    for (size_t i = 0; i < a_pvt->version_era_cnt; ++i) {
        const s_esbocs_version_era_t *l_e = &a_pvt->version_era[i];
        if (l_e->version > a_pvt->consensus_version)
            a_pvt->consensus_version = l_e->version;
        if (l_e->height && (!a_pvt->consensus_version_height || l_e->height < a_pvt->consensus_version_height))
            a_pvt->consensus_version_height = l_e->height;
        if (l_e->since && (!a_pvt->consensus_version_since || l_e->since < a_pvt->consensus_version_since))
            a_pvt->consensus_version_since = l_e->since;
    }
}

static int s_esbocs_set_consensus_version_apply(dap_chain_t *a_chain, uint64_t a_version,
                                               uint64_t a_height, uint64_t a_since)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    // The strict era is a one-way door: a later decree (e.g. a version bump
    // 2 -> 3) must not relax history that is already strict. The boundary only
    // moves earlier (the earliest decree that switched the era on wins) and the
    // version only grows. The boundary is written before the version: a verifier
    // thread reading version >= 2 with since still 0 would treat the whole
    // chain (history included) as strict for that race window.
    pthread_rwlock_wrlock(&l_esbocs_pvt->state_lock);
    if (a_version >= dap_chain_protocol_min_version() && a_since
            && (!l_esbocs_pvt->consensus_version_since || a_since < l_esbocs_pvt->consensus_version_since))
        l_esbocs_pvt->consensus_version_since = a_since;
    // Same one-way rule for the height boundary, and it is written before the
    // version for the same reason as above: a verifier that sees version >= 2
    // with a height still 0 would judge the whole chain strictly for that window.
    if (a_version >= dap_chain_protocol_min_version() && a_height
            && (!l_esbocs_pvt->consensus_version_height || a_height < l_esbocs_pvt->consensus_version_height))
        l_esbocs_pvt->consensus_version_height = a_height;
    if (a_version > l_esbocs_pvt->consensus_version)
        l_esbocs_pvt->consensus_version = a_version;
    s_esbocs_version_era_note_locked(l_esbocs_pvt, a_version, a_height, a_since);
    pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    log_it(L_NOTICE, "Consensus version decree applied on chain %s: version %"DAP_UINT64_FORMAT_U
           " (strict era %s %"DAP_UINT64_FORMAT_U ")%s",
           a_chain->name, a_version,
           l_esbocs_pvt->consensus_version_height ? "from block" : "since ts",
           l_esbocs_pvt->consensus_version_height ? l_esbocs_pvt->consensus_version_height
                                                  : l_esbocs_pvt->consensus_version_since,
           a_version >= dap_chain_protocol_min_version() ? ", committee metadata required, active-stake signers enforced" : "");
    return 0;
}

int dap_chain_esbocs_set_consensus_version_at(dap_chain_t *a_chain, uint64_t a_version,
                                              uint64_t a_activate_height, uint64_t a_decree_ts)
{
    dap_return_val_if_fail(a_chain, -1);
    return s_esbocs_set_consensus_version_apply(a_chain, a_version, a_activate_height, a_decree_ts);
}

// An anchor that reverted a CONSENSUS_VERSION decree must undo its transition,
// not only clear the "applied" flag: otherwise a reorg keeps the strict era the
// un-anchored decree introduced.
int dap_chain_esbocs_remove_consensus_version(dap_chain_t *a_chain, uint64_t a_version)
{
    dap_return_val_if_fail(a_chain && a_chain->_inheritor, -1);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_pvt = PVT(l_esbocs);
    if (!l_pvt)
        return -2;
    pthread_rwlock_wrlock(&l_pvt->state_lock);
    bool l_removed = false;
    for (size_t i = 0; i < l_pvt->version_era_cnt; ++i) {
        if (l_pvt->version_era[i].version != a_version)
            continue;
        memmove(&l_pvt->version_era[i], &l_pvt->version_era[i + 1],
                (l_pvt->version_era_cnt - i - 1) * sizeof(l_pvt->version_era[0]));
        --l_pvt->version_era_cnt;
        l_removed = true;
        break;
    }
    if (l_removed) {
        s_esbocs_version_recompute_locked(l_pvt);
    } else if (!l_pvt->version_era_cnt && l_pvt->consensus_version == a_version) {
        // A snapshot written before version eras were persisted restored only
        // the scalar fields. Reverting the decree must still drop them - but
        // only when no era history exists to recompute from.
        l_pvt->consensus_version = 0;
        l_pvt->consensus_version_height = 0;
        l_pvt->consensus_version_since = 0;
        l_removed = true;
    }
    pthread_rwlock_unlock(&l_pvt->state_lock);
    if (l_removed)
        log_it(L_NOTICE, "Consensus version %" DAP_UINT64_FORMAT_U " transition removed on chain %s "
               "(anchor reverted); live version is now %" DAP_UINT64_FORMAT_U,
               a_version, a_chain->name, l_pvt->consensus_version);
    return l_removed ? 0 : -3;
}

int dap_chain_esbocs_set_consensus_version(dap_chain_t *a_chain, uint64_t a_version, uint64_t a_decree_ts)
{
    // Decrees created before the height field existed keep the timestamp boundary.
    return dap_chain_esbocs_set_consensus_version_at(a_chain, a_version, 0, a_decree_ts);
}

uint64_t dap_chain_esbocs_get_consensus_version(dap_chain_t *a_chain)
{
    if (!a_chain || !a_chain->_inheritor)
        return 0;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    if (!l_esbocs || !l_esbocs->_pvt)
        return 0;
    return PVT(l_esbocs)->consensus_version;
}

// Applicable rule version at a chain position: the highest transition whose
// boundary the position has reached. With no recorded transition (an old
// snapshot restored only the scalars) the scalar fields answer exactly as before,
// so this adds no verdict change by itself - it is the selector a later version 3
// needs in order to have its own boundary.
uint64_t dap_chain_esbocs_version_in_force_at_position(dap_chain_t *a_chain, uint64_t a_height,
        uint64_t a_block_ts)
{
    if (!a_chain || !a_chain->_inheritor || !a_chain->_pvt)
        return 0;
    // The helper is public and may be called with a chain of another consensus
    // (none/dag): never cast its inheritor to blocks/esbocs in that case.
    const char *l_cs_type = dap_chain_get_cs_type(a_chain);
    if (!l_cs_type || dap_strcmp(l_cs_type, DAP_CHAIN_ESBOCS_CS_TYPE_STR))
        return 0;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    if (!l_esbocs || !l_esbocs->_pvt)
        return 0;
    dap_chain_esbocs_pvt_t *l_pvt = PVT(l_esbocs);
    uint64_t l_at = a_height ? a_height : (uint64_t)(a_chain->callback_count_atom
            ? a_chain->callback_count_atom(a_chain) : 0);
    uint64_t l_now = a_block_ts;
    if (!l_now) {
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        l_now = (uint64_t)((l_net && l_net->pub.ledger)
                ? dap_ledger_get_blockchain_time(l_net->pub.ledger) : dap_time_now());
    }
    pthread_rwlock_rdlock(&l_pvt->state_lock);
    size_t l_cnt = l_pvt->version_era_cnt;
    if (l_cnt > DAP_CHAIN_ESBOCS_VERSION_ERA_MAX)
        l_cnt = DAP_CHAIN_ESBOCS_VERSION_ERA_MAX;
    s_esbocs_version_era_t l_eras[DAP_CHAIN_ESBOCS_VERSION_ERA_MAX];
    if (l_cnt)
        memcpy(l_eras, l_pvt->version_era, l_cnt * sizeof(l_eras[0]));
    uint64_t l_version = l_pvt->consensus_version;
    uint64_t l_height = l_pvt->consensus_version_height;
    uint64_t l_since = l_pvt->consensus_version_since;
    pthread_rwlock_unlock(&l_pvt->state_lock);
    return dap_chain_protocol_version_in_force_at(l_version, l_height, l_since,
            l_eras, l_cnt, l_at, l_now);
}

uint64_t dap_chain_esbocs_version_in_force_at(dap_chain_t *a_chain, uint64_t a_height)
{
    return dap_chain_esbocs_version_in_force_at_position(a_chain, a_height, 0);
}

bool dap_chain_esbocs_rule_in_force_at_position(dap_chain_t *a_chain, dap_chain_protocol_rule_t a_rule,
        uint64_t a_height, uint64_t a_block_ts)
{
    if (!a_chain)
        return false;
    return dap_chain_protocol_rule_in_version(a_rule,
            dap_chain_esbocs_version_in_force_at_position(a_chain, a_height, a_block_ts));
}

bool dap_chain_esbocs_rule_in_force_at(dap_chain_t *a_chain, dap_chain_protocol_rule_t a_rule, uint64_t a_height)
{
    return dap_chain_esbocs_rule_in_force_at_position(a_chain, a_rule, a_height, 0);
}

// Pre-decree simplification: before the penalty-directive rule is in force a
// delegated validator that comes back online is lifted automatically instead of
// waiting for a LIFT directive vote (which in practice rarely reaches 2/3 of
// all validators and left a routine restart with a 72h penalty). The same rule
// table that turns on the corrected penalty path turns this branch off.
static bool s_esbocs_auto_lift_enabled(dap_chain_t *a_chain)
{
    return a_chain && dap_chain_protocol_penalty_auto_lift(
            dap_chain_esbocs_rule_in_force_at(a_chain,
                DAP_CHAIN_RULE_DIRECTIVE_PENALTY_LIFT, 0));
}


static int s_esbocs_set_emergency_validator_apply(dap_chain_t *a_chain, bool a_add, uint32_t a_sign_type, dap_hash_fast_t *a_validator_hash)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    dap_chain_addr_t l_signing_addr;
    dap_sign_type_t l_type = { .type = a_sign_type };
    dap_chain_addr_fill(&l_signing_addr, l_type, a_validator_hash, a_chain->net_id);
    pthread_rwlock_wrlock(&l_esbocs_pvt->state_lock);
    if (a_add) {
        if (s_check_emergency_rights(l_esbocs, &l_signing_addr)) {
            pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
            return -2;
        }
        dap_chain_addr_t *l_addr_new = DAP_DUP(&l_signing_addr);
        if (!l_addr_new) {
            pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return -4;
        }
        l_esbocs_pvt->emergency_validator_addrs = dap_list_append(
                                    l_esbocs_pvt->emergency_validator_addrs, l_addr_new);
    } else {
        dap_list_t *l_to_remove = s_check_emergency_rights(l_esbocs, &l_signing_addr);
        if (!l_to_remove) {
            pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
            return -3;
        }
        DAP_DELETE(l_to_remove->data);
        l_esbocs_pvt->emergency_validator_addrs = dap_list_delete_link(
                                    l_esbocs_pvt->emergency_validator_addrs, l_to_remove);
    }
    pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    return 0;
}

static int s_esbocs_set_empty_block_period_apply(dap_chain_t *a_chain, uint16_t a_blockgen_period)
{
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    pthread_rwlock_wrlock(&l_esbocs_pvt->state_lock);
    atomic_store(&l_esbocs_pvt->empty_block_every_times, (uint_fast16_t)a_blockgen_period);
    pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    return 0;
}

static int s_esbocs_setter_apply(s_esbocs_setter_call_t *a_call)
{
    switch (a_call->op) {
    case ESBOCS_SETTER_OP_MIN_VALIDATORS:
        return s_esbocs_set_min_validators_count_apply(a_call->chain, a_call->min_validators_count);
    case ESBOCS_SETTER_OP_SIGNS_STRUCT_CHECK:
        return s_esbocs_set_signs_struct_check_apply(a_call->chain, a_call->signs_check_enable);
    case ESBOCS_SETTER_OP_EMERGENCY_VALIDATOR:
        return s_esbocs_set_emergency_validator_apply(a_call->chain, a_call->emergency_validator.add,
                                                      a_call->emergency_validator.sign_type,
                                                      &a_call->emergency_validator.validator_hash);
    case ESBOCS_SETTER_OP_EMPTY_BLOCK_PERIOD:
        return s_esbocs_set_empty_block_period_apply(a_call->chain, a_call->empty_block_period);
    default:
        return -1;
    }
}

static bool s_esbocs_setter_on_proc_thread(void *a_arg)
{
    s_esbocs_setter_call_t *l_call = a_arg;
    int l_result = s_esbocs_setter_apply(l_call);
    if (l_result)
        log_it(L_WARNING, "Async setter op=%u failed in net:%s chain:%s, code=%d",
               (unsigned)l_call->op, l_call->session->chain->net_name, l_call->session->chain->name, l_result);
    s_session_release_after_callback(l_call->session);
    DAP_DELETE(l_call);
    return false;
}

static int s_esbocs_setter_call_exec(dap_chain_esbocs_session_t *a_session, s_esbocs_setter_call_t *a_call)
{
    dap_return_val_if_fail(a_session && a_session->proc_thread, -2);
    if (atomic_load_explicit(&a_session->stopping, memory_order_acquire)) {
        debug_if(a_session->esbocs && a_session->esbocs->_pvt && PVT(a_session->esbocs)->debug_more, L_DEBUG,
                 "Skip setter op=%u for net:%s chain:%s because session is stopping",
                 (unsigned)a_call->op, a_session->chain->net_name, a_session->chain->name);
        return -3;
    }
    if (s_session_is_proc_thread(a_session))
        return s_esbocs_setter_apply(a_call);
    if (!s_session_try_acquire_for_callback(a_session)) {
        debug_if(a_session->esbocs && a_session->esbocs->_pvt && PVT(a_session->esbocs)->debug_more, L_DEBUG,
                 "Skip setter op=%u for net:%s chain:%s because callback acquire rejected",
                 (unsigned)a_call->op, a_session->chain->net_name, a_session->chain->name);
        return -5;
    }
    s_esbocs_setter_call_t *l_call_dup = DAP_DUP(a_call);
    if (!l_call_dup) {
        s_session_release_after_callback(a_session);
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -4;
    }
    if (dap_proc_thread_callback_add(a_session->proc_thread, s_esbocs_setter_on_proc_thread, l_call_dup)) {
        s_session_release_after_callback(a_session);
        DAP_DELETE(l_call_dup);
        return -6;
    }
    return 0;
}

int dap_chain_esbocs_set_min_validators_count(dap_chain_t *a_chain, uint16_t a_new_value)
{
    // Live callers (CLI, decree applied while consensus runs) mean "from now on".
    return dap_chain_esbocs_set_min_validators_count_at(a_chain, a_new_value, 0);
}

int dap_chain_esbocs_set_min_validators_count_at(dap_chain_t *a_chain, uint16_t a_new_value, uint64_t a_effective_ts)
{
    dap_return_val_if_fail(a_chain && !strcmp(dap_chain_get_cs_type(a_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR), -1);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_return_val_if_fail(l_esbocs, -2);
    // Consensus is running: the value only becomes binding through the session's
    // setter queue, which applies it on the consensus thread. The effective time is
    // carried by the apply call, not by the queue: no session runs during a load.
    if (!l_esbocs->session)
        return s_esbocs_set_min_validators_count_apply_at(a_chain, a_new_value, a_effective_ts);
    s_esbocs_setter_call_t l_call = {
        .session = l_esbocs->session,
        .chain = a_chain,
        .op = ESBOCS_SETTER_OP_MIN_VALIDATORS,
        .min_validators_count = a_new_value
    };
    return s_esbocs_setter_call_exec(l_esbocs->session, &l_call);
}

// The value in force at a_ts - the same lookup the block verification uses, exposed
// so callers can ask "what was the committee threshold when this block was made".
uint16_t dap_chain_esbocs_get_min_validators_count_at(dap_chain_net_id_t a_net_id, uint64_t a_ts)
{
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_net_id);
    for (dap_chain_t *it = l_net ? l_net->pub.chains : NULL; it; it = it->next) {
        if (dap_strcmp(dap_chain_get_cs_type(it), DAP_CHAIN_ESBOCS_CS_TYPE_STR))
            continue;
        dap_chain_esbocs_pvt_t *l_pvt = PVT(DAP_CHAIN_ESBOCS(DAP_CHAIN_CS_BLOCKS(it)));
        pthread_rwlock_rdlock(&l_pvt->state_lock);
        uint16_t l_ret = s_esbocs_minval_at_locked(l_pvt, a_ts);
        pthread_rwlock_unlock(&l_pvt->state_lock);
        return l_ret;
    }
    return 0;
}

uint16_t dap_chain_esbocs_get_min_validators_count(dap_chain_net_id_t a_net_id)
{
    uint16_t l_ret = 0;
    pthread_rwlock_rdlock(&s_session_items_lock);
    dap_chain_esbocs_session_t *l_session = s_session_items_find_by_net_id_unsafe(a_net_id);
    if (l_session)
        l_ret = PVT(l_session->esbocs)->min_validators_count;
    pthread_rwlock_unlock(&s_session_items_lock);
    if (l_session)
        return l_ret;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_net_id);
    for (dap_chain_t *it = l_net ? l_net->pub.chains : NULL; it; it = it->next)
        if (!dap_strcmp(dap_chain_get_cs_type(it), DAP_CHAIN_ESBOCS_CS_TYPE_STR))
            return PVT(DAP_CHAIN_ESBOCS(DAP_CHAIN_CS_BLOCKS(it)))->min_validators_count;
    return 0;
}

int dap_chain_esbocs_set_signs_struct_check(dap_chain_t *a_chain, bool a_enable)
{
    dap_return_val_if_fail(a_chain && !strcmp(dap_chain_get_cs_type(a_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR), -1);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_return_val_if_fail(l_esbocs, -2);
    if (!l_esbocs->session)
        return s_esbocs_set_signs_struct_check_apply(a_chain, a_enable);
    s_esbocs_setter_call_t l_call = {
        .session = l_esbocs->session,
        .chain = a_chain,
        .op = ESBOCS_SETTER_OP_SIGNS_STRUCT_CHECK,
        .signs_check_enable = a_enable
    };
    return s_esbocs_setter_call_exec(l_esbocs->session, &l_call);
}

int dap_chain_esbocs_set_emergency_validator(dap_chain_t *a_chain, bool a_add, uint32_t a_sign_type, dap_hash_fast_t *a_validator_hash)
{
    dap_return_val_if_fail(a_chain && !strcmp(dap_chain_get_cs_type(a_chain), DAP_CHAIN_ESBOCS_CS_TYPE_STR), -1);
    dap_return_val_if_fail(a_validator_hash, -2);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_return_val_if_fail(l_esbocs, -3);
    if (!l_esbocs->session)
        return s_esbocs_set_emergency_validator_apply(a_chain, a_add, a_sign_type, a_validator_hash);
    s_esbocs_setter_call_t l_call = {
        .session = l_esbocs->session,
        .chain = a_chain,
        .op = ESBOCS_SETTER_OP_EMERGENCY_VALIDATOR,
        .emergency_validator = {
            .add = a_add,
            .sign_type = a_sign_type,
            .validator_hash = *a_validator_hash
        }
    };
    return s_esbocs_setter_call_exec(l_esbocs->session, &l_call);
}

static void s_callback_delete(dap_chain_cs_blocks_t *a_blocks)
{
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(a_blocks);
    dap_chain_esbocs_session_t *l_session = l_esbocs->session;
    if (!l_session) {
        log_it(L_INFO, "No session found");
        dap_enc_key_delete(PVT(l_esbocs)->blocks_sign_key);
        DAP_DEL_MULTY(PVT(l_esbocs)->block_sign_pkey, PVT(l_esbocs)->collecting_addr, l_esbocs->_pvt, a_blocks->_inheritor);
        return;
    }
    atomic_store_explicit(&l_session->stopping, true, memory_order_release);
    atomic_store_explicit(&l_session->timer_generation, 0, memory_order_release);
    s_esbocs_atom_notifier_ctx_t *l_atom_notifier_ctx = l_session->atom_notifier_ctx;
    s_esbocs_mempool_notifier_ctx_t *l_mempool_notifier_ctx = l_session->mempool_notifier_ctx;
    s_atom_notifier_session_set(l_atom_notifier_ctx, NULL);
    s_mempool_notifier_session_set(l_mempool_notifier_ctx, NULL);
    l_esbocs->session = NULL;
    pthread_rwlock_wrlock(&s_session_items_lock);
    DL_DELETE(s_session_items, l_session);
    pthread_rwlock_unlock(&s_session_items_lock);
    debug_if(PVT(l_esbocs)->debug_more, L_DEBUG,
             "Session stop requested net:%s chain:%s, inflight callbacks=%u",
             l_session->chain->net_name, l_session->chain->name,
             (unsigned)atomic_load_explicit(&l_session->inflight_callbacks, memory_order_acquire));
    size_t l_retry = 0;
    for (; atomic_load_explicit(&l_session->inflight_callbacks, memory_order_acquire) &&
           l_retry < ESBOCS_SESSION_DRAIN_WAIT_ATTEMPTS; l_retry++) {
        if (l_retry && !(l_retry % 1000))
            debug_if(PVT(l_esbocs)->debug_more, L_DEBUG,
                     "Wait inflight callbacks drain net:%s chain:%s inflight=%u",
                     l_session->chain->net_name, l_session->chain->name,
                     (unsigned)atomic_load_explicit(&l_session->inflight_callbacks, memory_order_acquire));
        dap_usleep(ESBOCS_SESSION_DRAIN_WAIT_US);
    }
    uint32_t l_inflight_left = atomic_load_explicit(&l_session->inflight_callbacks, memory_order_acquire);
    if (l_inflight_left) {
        log_it(L_ERROR, "Timeout waiting callbacks drain for net:%s chain:%s, inflight=%u, continue teardown",
               l_session->chain->net_name, l_session->chain->name, l_inflight_left);
    } else {
        debug_if(PVT(l_esbocs)->debug_more, L_DEBUG,
                 "Session callbacks drained net:%s chain:%s",
                 l_session->chain->net_name, l_session->chain->name);
    }
    if (l_atom_notifier_ctx) {
        if (!dap_proc_thread_callback_add_pri(l_session->proc_thread, s_atom_notifier_ctx_delete_queued,
                                              l_atom_notifier_ctx, DAP_QUEUE_MSG_PRIORITY_LOW)) {
            l_session->atom_notifier_ctx = NULL;
        } else {
            log_it(L_WARNING, "Can't enqueue atom notifier context release for net:%s chain:%s, will leak until process exit",
                   l_session->chain->net_name, l_session->chain->name);
        }
    }
    if (l_mempool_notifier_ctx) {
        if (!dap_proc_thread_callback_add_pri(l_session->proc_thread, s_mempool_notifier_ctx_delete_queued,
                                              l_mempool_notifier_ctx, DAP_QUEUE_MSG_PRIORITY_LOW)) {
            l_session->mempool_notifier_ctx = NULL;
        } else {
            log_it(L_WARNING, "Can't enqueue mempool notifier context release for net:%s chain:%s, will leak until process exit",
                   l_session->chain->net_name, l_session->chain->name);
        }
    }
    s_session_round_clear(l_session);
    dap_chain_esbocs_sync_item_t *l_sync_item, *l_sync_tmp;
    HASH_ITER(hh, l_session->sync_items, l_sync_item, l_sync_tmp) {
        HASH_DEL(l_session->sync_items, l_sync_item);
        dap_list_free_full(l_sync_item->messages, NULL);
        DAP_DELETE(l_sync_item);
    }
    dap_chain_esbocs_penalty_item_t *l_pen_item, *l_pen_tmp;
    HASH_ITER(hh, l_session->penalty, l_pen_item, l_pen_tmp) {
        HASH_DEL(l_session->penalty, l_pen_item);
        DAP_DELETE(l_pen_item);
    }
    debug_if(PVT(l_esbocs)->debug_more, L_DEBUG, "Cleanup ESBOCS peer version cache on session delete, entries=%zu",
             s_session_peer_versions_count(l_session));
    s_session_peer_versions_cleanup(l_session, NULL);
    DAP_DELETE(l_session->mempool_gdb_group);
    dap_enc_key_delete(PVT(l_esbocs)->blocks_sign_key);
    DAP_DEL_MULTY(PVT(l_esbocs)->block_sign_pkey, PVT(l_esbocs)->collecting_addr, l_esbocs->_pvt);
    DAP_DEL_MULTY(l_session, a_blocks->_inheritor); // a_blocks->_inheritor - l_esbocs
}

static void *s_callback_list_copy(const void *a_validator, UNUSED_ARG void *a_data)
{
    return DAP_DUP((dap_chain_esbocs_validator_t *)a_validator);
}

static void *s_callback_list_form(const void *a_srv_validator, UNUSED_ARG void *a_data)
{
// sanity check
    dap_return_val_if_pass(!a_srv_validator, NULL);
    dap_chain_net_srv_stake_item_t *l_srv_validator = (dap_chain_net_srv_stake_item_t *)a_srv_validator;
    dap_chain_esbocs_validator_t *l_validator = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_esbocs_validator_t, NULL);
    *l_validator = (dap_chain_esbocs_validator_t) {
        .node_addr = l_srv_validator->node_addr,
        .signing_addr = l_srv_validator->signing_addr,
        .weight = l_srv_validator->value
    };
    return l_validator;
}

static dap_list_t *s_get_validators_list(dap_chain_esbocs_t *a_esbocs, dap_hash_fast_t *a_last_hash, uint64_t a_skip_count,
                                         uint16_t *a_excluded_list, uint16_t a_excluded_list_size)
{
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(a_esbocs);
    dap_list_t *l_ret = NULL;
    dap_list_t *l_validators = NULL;
    if (!l_esbocs_pvt->poa_mode) {
        if (a_excluded_list_size) {
            l_validators =  dap_chain_net_srv_stake_get_validators(a_esbocs->chain->net_id, false, NULL);
            uint16_t l_excluded_num = *a_excluded_list;
            uint16_t l_excluded_list_idx = 0, l_validator_idx = 0;
            dap_list_t *it, *tmp;
            DL_FOREACH_SAFE(l_validators, it, tmp) {
                if (l_validator_idx++ == l_excluded_num) {
                    DAP_DELETE(it->data);
                    l_validators = dap_list_delete_link(l_validators, it);
                    if (l_excluded_list_idx == a_excluded_list_size - 1)
                        break;
                    l_excluded_num = a_excluded_list[++l_excluded_list_idx];
                }
            }
        } else {
            l_validators = dap_chain_net_srv_stake_get_validators(a_esbocs->chain->net_id,
                                                                  true,
                                                                  a_esbocs->session
                                                                  ? &a_esbocs->session->cur_round.excluded_list
                                                                  : NULL);
        }
        uint16_t l_total_validators_count = dap_list_length(l_validators);
        if (l_total_validators_count < l_esbocs_pvt->min_validators_count) {
            log_it(L_MSG, "Can't start new round. Totally active validators count %hu is below minimum count %hu",
                   l_total_validators_count, l_esbocs_pvt->min_validators_count);
            dap_list_free_full(l_validators, NULL);
            return NULL;
        }

        uint256_t l_total_weight = uint256_0;
        for (dap_list_t *it = l_validators; it; it = it->next) {
            if (SUM_256_256(l_total_weight,
                            ((dap_chain_net_srv_stake_item_t *)it->data)->value,
                            &l_total_weight)) {
                log_it(L_CRITICAL, "Total stake locked value overflow"); // Is it possible?
                dap_list_free_full(l_validators, NULL);
                return NULL;
            }
        }

        size_t l_consensus_optimum = (size_t)l_esbocs_pvt->min_validators_count * 2 - 1;
        size_t l_need_vld_cnt = dap_min(l_total_validators_count, l_consensus_optimum);

        dap_pseudo_random_seed(*(uint256_t *)a_last_hash);
        for (uint64_t i = 0; i < a_skip_count * l_need_vld_cnt; i++)
            dap_pseudo_random_get(uint256_0, NULL);
        for (size_t l_current_vld_cnt = 0; l_current_vld_cnt < l_need_vld_cnt; l_current_vld_cnt++) {
            uint256_t l_raw_result;
            uint256_t l_chosen_weight = dap_pseudo_random_get(l_total_weight, &l_raw_result);
#if DAP_ESBOCS_PRNG_DEBUG
            if (l_esbocs_pvt->debug) {
                unsigned l_strlen = 1024, l_off = 0;
                const char *l_chosen_weight_str, *l_total_weight_str, *l_raw_result_str;
                char l_str[l_strlen];
                dap_uint256_to_char(l_chosen_weight, &l_chosen_weight_str);
                l_off = snprintf(l_str, l_strlen,
                                     "Round seed %s, sync attempt %"DAP_UINT64_FORMAT_U", chosen weight %s ",
                                     dap_hash_fast_to_str_static(a_last_hash),
                                     a_skip_count + 1, l_chosen_weight_str);
                dap_uint256_to_char(l_total_weight, &l_total_weight_str);
                l_off += snprintf(l_str + l_off, l_strlen - l_off, "from %s, ", l_total_weight_str);
                dap_uint256_to_char(l_raw_result, &l_raw_result_str);
                l_off += snprintf(l_str + l_off, l_strlen - l_off, "by number %s", l_raw_result_str);
                log_it(L_MSG, "%s", l_str);
            }
#endif
            dap_list_t *l_chosen = NULL;
            uint256_t l_cur_weight = uint256_0;
            for (dap_list_t *it = l_validators; it; it = it->next) {
                SUM_256_256(l_cur_weight,
                            ((dap_chain_net_srv_stake_item_t *)it->data)->value,
                            &l_cur_weight);
                if (compare256(l_chosen_weight, l_cur_weight) == -1) {
                    l_chosen = it;
                    break;
                }
            }
            if (!l_chosen)
                return log_it(L_ERROR, "Can't choose validator with specified weight!"), dap_list_free_full(l_validators, NULL), NULL;
            l_ret = dap_list_append(l_ret, s_callback_list_form(l_chosen->data, NULL));

            SUBTRACT_256_256(l_total_weight,
                             ((dap_chain_net_srv_stake_item_t *)l_chosen->data)->value,
                             &l_total_weight);
            l_validators = dap_list_remove_link(l_validators, l_chosen);
            DAP_DEL_MULTY(l_chosen->data, l_chosen);
        }
        dap_list_free_full(l_validators, NULL);
    } else
        l_ret = dap_list_copy_deep(l_esbocs_pvt->poa_validators, s_callback_list_copy, NULL);

    return l_ret;
}

static int s_callback_addr_compare(dap_list_t *a_list_elem, dap_list_t *a_addr_elem)
{
    dap_chain_esbocs_validator_t *l_validator = a_list_elem->data;
    dap_chain_addr_t *l_addr = a_addr_elem->data;
    if (!l_validator || !l_addr) {
        log_it(L_CRITICAL, "Invalid argument");
        return -1;
    }
    return memcmp(&l_validator->signing_addr.data.hash_fast, &l_addr->data.hash_fast, sizeof(dap_hash_fast_t));
}

static dap_list_t *s_validator_check(dap_chain_addr_t *a_addr, dap_list_t *a_validators)
{
    return dap_list_find(a_validators, a_addr, s_callback_addr_compare);
}

static int s_callback_addr_compare_synced(dap_list_t *a_list_elem, dap_list_t *a_addr_elem)
{
    dap_chain_esbocs_validator_t *l_validator = a_list_elem->data;
    dap_chain_addr_t *l_addr = a_addr_elem->data;
    if (!l_validator || !l_addr) {
        log_it(L_CRITICAL, "Invalid argument");
        return -1;
    }
    return memcmp(&l_validator->signing_addr.data.hash_fast,
                  &l_addr->data.hash_fast, sizeof(dap_hash_fast_t)) ||
            l_validator->sync_status != DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK;
}

static dap_list_t *s_validator_check_synced(dap_chain_addr_t *a_addr, dap_list_t *a_validators)
{
    return dap_list_find(a_validators, a_addr, s_callback_addr_compare_synced);
}

static void s_db_calc_sync_hash(dap_chain_esbocs_session_t *a_session)
{
    a_session->db_hash = c_dap_global_db_driver_hash_blank;
    a_session->db_hash_legacy = c_dap_global_db_driver_hash_blank;
    dap_chain_addr_t l_addr_blank = c_dap_chain_addr_blank;
    l_addr_blank.net_id = a_session->chain->net_id;
    dap_chain_net_srv_stake_mark_validator_active(&l_addr_blank, true);  // Mark all validators active for now
    char *l_penalty_group = s_get_penalty_group(a_session->chain->net_id);
    size_t l_penalties_count = 0;
    dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_penalty_group, &l_penalties_count);
    char **l_penalty_keys = l_penalties_count ? DAP_NEW_Z_COUNT(char *, l_penalties_count) : NULL;
    size_t l_penalty_keys_count = 0;
    bool l_need_legacy_hash = l_penalties_count && !l_penalty_keys;
    if (l_need_legacy_hash)
        log_it(L_WARNING, "Not enough memory for canonical penalty hash, fallback to legacy hash");
    for (size_t i = 0; i < l_penalties_count; i++) {
        dap_chain_addr_t *l_validator_addr = dap_chain_addr_from_str(l_objs[i].key);
        if (!l_validator_addr) {
            log_it(L_WARNING, "Unreadable address in esbocs global DB group");
            dap_global_db_del_sync(l_penalty_group, l_objs[i].key);
            continue;
        }
        if (l_validator_addr->net_id.uint64 != a_session->chain->net_id.uint64) {
            log_it(L_ERROR, "Wrong destination net ID %" DAP_UINT64_FORMAT_x "session net ID %" DAP_UINT64_FORMAT_x,
                                                        l_validator_addr->net_id.uint64, a_session->chain->net_id.uint64);
            dap_global_db_del_sync(l_penalty_group, l_objs[i].key);
            DAP_DELETE(l_validator_addr);
            continue;
        }
        if (dap_chain_net_srv_stake_mark_validator_active(l_validator_addr, false)) {
            log_it(L_ERROR, "Validator with signing address %s not found in network %s",
                                                        l_objs[i].key, a_session->chain->net_name);
            dap_global_db_del_sync(l_penalty_group, l_objs[i].key);
            DAP_DELETE(l_validator_addr);
            continue;
        }
        if (!l_need_legacy_hash) {
            char *l_key = dap_strdup(l_objs[i].key);
            if (l_key)
                l_penalty_keys[l_penalty_keys_count++] = l_key;
            else
                l_need_legacy_hash = true;
        }
        DAP_DELETE(l_validator_addr);
    }
    dap_global_db_objs_delete(l_objs, l_penalties_count);
    dap_store_obj_t *l_last_raw = dap_global_db_driver_read_last(l_penalty_group, false);
    if (l_last_raw) {
        a_session->db_hash_legacy = dap_global_db_driver_hash_get(l_last_raw);
        dap_store_obj_free_one(l_last_raw);
    }
    if (!l_need_legacy_hash) {
        if (l_penalty_keys_count > 1)
            qsort(l_penalty_keys, l_penalty_keys_count, sizeof(char *), s_penalty_key_compare);
        uint32_t l_unique_count = 0;
        size_t l_payload_size = sizeof(uint32_t) + sizeof(dap_chain_net_id_t) + sizeof(dap_chain_id_t) + sizeof(uint32_t);
        for (size_t i = 0; i < l_penalty_keys_count; i++) {
            if (i && !strcmp(l_penalty_keys[i], l_penalty_keys[i - 1]))
                continue;
            l_unique_count++;
            l_payload_size += strlen(l_penalty_keys[i]) + 1;
        }
        byte_t *l_payload = DAP_NEW_Z_SIZE(byte_t, l_payload_size);
        if (l_payload) {
            byte_t *l_payload_pos = l_payload;
            uint32_t l_hash_version = ESBOCS_PENALTY_HASH_VERSION;
            memcpy(l_payload_pos, &l_hash_version, sizeof(l_hash_version));
            l_payload_pos += sizeof(l_hash_version);
            memcpy(l_payload_pos, &a_session->chain->net_id, sizeof(a_session->chain->net_id));
            l_payload_pos += sizeof(a_session->chain->net_id);
            memcpy(l_payload_pos, &a_session->chain->id, sizeof(a_session->chain->id));
            l_payload_pos += sizeof(a_session->chain->id);
            memcpy(l_payload_pos, &l_unique_count, sizeof(l_unique_count));
            l_payload_pos += sizeof(l_unique_count);
            for (size_t i = 0; i < l_penalty_keys_count; i++) {
                if (i && !strcmp(l_penalty_keys[i], l_penalty_keys[i - 1]))
                    continue;
                size_t l_key_len = strlen(l_penalty_keys[i]) + 1;
                memcpy(l_payload_pos, l_penalty_keys[i], l_key_len);
                l_payload_pos += l_key_len;
            }
            dap_hash_fast_t l_penalty_hash = {};
            if (dap_hash_fast(l_payload, l_payload_size, &l_penalty_hash))
                a_session->db_hash = s_sync_hash_from_fast(&l_penalty_hash);
            else {
                debug_if(PVT(a_session->esbocs)->debug_more, L_WARNING,
                         "Can't calculate canonical penalty hash, fallback to legacy hash");
                l_need_legacy_hash = true;
            }
            DAP_DELETE(l_payload);
        } else {
            debug_if(PVT(a_session->esbocs)->debug_more, L_WARNING,
                     "Can't allocate canonical penalty payload (%zu bytes), fallback to legacy hash", l_payload_size);
            l_need_legacy_hash = true;
        }
    }
    if (l_need_legacy_hash)
        a_session->db_hash = a_session->db_hash_legacy;
    for (size_t i = 0; i < l_penalty_keys_count; i++)
        DAP_DELETE(l_penalty_keys[i]);
    DAP_DELETE(l_penalty_keys);
    DAP_DELETE(l_penalty_group);
    debug_if(PVT(a_session->esbocs)->debug_more, L_DEBUG,
             "ESBOCS penalty hashes recalculated: canonical=%s legacy=%s mode=%s keys=%zu",
             dap_global_db_driver_hash_print(a_session->db_hash),
             dap_global_db_driver_hash_print(a_session->db_hash_legacy),
             l_need_legacy_hash ? "legacy-fallback" : "canonical", l_penalty_keys_count);
    a_session->is_actual_hash = true;
}

// Penalty-group updates arrive asynchronously (local directive applies and
// replicated GlobalDB sync). Bump the process-wide generation so the next
// START_SYNC for each session recalculates its hash instead of advertising a
// stale db_hash that peers reject. No session pointer is kept in the callback
// argument, so a notification queued during net reload cannot use freed memory.
static void s_db_change_notifier(dap_store_obj_t *a_obj, void *a_arg)
{
    (void)a_obj;
    (void)a_arg;
    atomic_fetch_add_explicit(&s_penalty_db_generation, 1, memory_order_release);
}

static bool s_session_penalty_hash_refresh_needed(dap_chain_esbocs_session_t *a_session)
{
    uint64_t l_gen = atomic_load_explicit(&s_penalty_db_generation, memory_order_acquire);
    return !a_session->is_actual_hash || a_session->penalty_db_gen_seen != l_gen;
}

static void s_session_penalty_hash_recalc(dap_chain_esbocs_session_t *a_session)
{
    uint64_t l_gen = atomic_load_explicit(&s_penalty_db_generation, memory_order_acquire);
    s_db_calc_sync_hash(a_session);
    a_session->penalty_db_gen_seen = l_gen;
}

static void s_session_send_startsync_hash(dap_chain_esbocs_session_t *a_session, dap_chain_hash_fast_t *a_last_block_hash,
                                          dap_chain_esbocs_validator_t *a_validator, dap_global_db_driver_hash_t a_hash,
                                          uint16_t a_peer_version)
{
    struct sync_params l_params = { .attempt = a_session->cur_round.sync_attempt, .db_hash = a_hash };
    s_message_send_single(a_session, a_validator, DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC, a_peer_version,
                          a_last_block_hash, &l_params, sizeof(l_params));
}

static void s_session_send_startsync_with_unknown_version(dap_chain_esbocs_session_t *a_session, uint16_t a_unknown_peer_version,
                                                          dap_chain_addr_t *a_skip_signing_addr)
{
    if (a_session->cur_round.sync_sent)
        return;
    dap_chain_hash_fast_t l_last_block_hash;
    dap_chain_get_atom_last_hash(a_session->chain, c_dap_chain_cell_id_null, &l_last_block_hash);
    if (!a_session->ts_round_sync_start)
        a_session->ts_round_sync_start = dap_time_now();
    if (!dap_hash_fast_compare(&l_last_block_hash, &a_session->cur_round.last_block_hash))
        return;
    if (s_session_penalty_hash_refresh_needed(a_session))
        s_session_penalty_hash_recalc(a_session);
    if (PVT(a_session->esbocs)->debug) {
        dap_string_t *l_addr_list = dap_string_new("");
        for (dap_list_t *it = a_session->cur_round.validators_list; it; it = it->next)
            dap_string_append_printf(l_addr_list, NODE_ADDR_FP_STR"; ",
                                     NODE_ADDR_FP_ARGS_S(((dap_chain_esbocs_validator_t *)it->data)->node_addr));
        log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U"."
                       " Sent START_SYNC pkt, sync attempt %"DAP_UINT64_FORMAT_U" current validators list: %s DB sync hash (canonical %s legacy %s)",
                            a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                a_session->cur_round.sync_attempt, l_addr_list->str,
                                dap_global_db_driver_hash_print(a_session->db_hash),
                                dap_global_db_driver_hash_print(a_session->db_hash_legacy));
        dap_string_free(l_addr_list, true);
    }
    for (dap_list_t *it = a_session->cur_round.all_validators; it; it = it->next) {
        dap_chain_esbocs_validator_t *l_validator = it->data;
        if (a_skip_signing_addr && dap_chain_addr_compare(&l_validator->signing_addr, a_skip_signing_addr))
            continue;
        uint16_t l_cached_peer_version = s_session_peer_version_get(a_session, &l_validator->signing_addr);
        uint16_t l_peer_version = s_session_peer_version_resolve(a_session, l_validator, a_unknown_peer_version);
        dap_global_db_driver_hash_t l_hash = l_peer_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY ?
                a_session->db_hash_legacy : a_session->db_hash;
        debug_if(PVT(a_session->esbocs)->debug_more, L_DEBUG,
                 "Send START_SYNC to %s with v%hu (%s, cached=%hu fallback=%hu) hash=%s",
                 dap_chain_hash_fast_to_str_static(&l_validator->signing_addr.data.hash_fast), l_peer_version,
                 s_protocol_version_is_supported(l_cached_peer_version) ? "cached" : "fallback",
                 l_cached_peer_version, a_unknown_peer_version, dap_global_db_driver_hash_print(l_hash));
        s_session_send_startsync_hash(a_session, &l_last_block_hash, l_validator, l_hash, l_peer_version);
    }
    a_session->cur_round.sync_sent = true;
}

static void s_session_send_startsync(void *a_arg)
{
    s_session_send_startsync_with_unknown_version((dap_chain_esbocs_session_t *)a_arg,
                                                  DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY, NULL);
}

static void s_session_check_sync_complete(dap_chain_esbocs_session_t *a_session)
{
    if (a_session->state != DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START || a_session->committee_retry_at)
        return;
    uint16_t l_decided = a_session->cur_round.validators_synced_count
                       + a_session->cur_round.validators_rejected_count;
    uint16_t l_total = dap_list_length(a_session->cur_round.validators_list);
    bool l_round_skip = PVT(a_session->esbocs)->emergency_mode ?
                false : !s_validator_check(&a_session->my_signing_addr, a_session->cur_round.validators_list);
    if (l_decided >= l_total) {
        if (a_session->cur_round.validators_synced_count >= PVT(a_session->esbocs)->min_validators_count
                && !l_round_skip) {
            a_session->cur_round.id = s_session_calc_current_round_id(a_session);
            debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                     " All validators decided (%hu synced, %hu rejected), wait to submit candidate",
                         a_session->chain->net_name, a_session->chain->name,
                             a_session->cur_round.id, a_session->cur_round.attempt_num,
                             a_session->cur_round.validators_synced_count,
                             a_session->cur_round.validators_rejected_count);
            s_session_state_change(a_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC, dap_time_now());
        } else if (l_round_skip) {
            // Not a quorum failure: the 9-validator round committee simply does
            // not include this node (every active validator outside the random
            // committee skips the round). Keep this distinct from the real
            // "not enough synced" case below.
            debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                     " All validators decided (%hu synced, %hu rejected; min %hu);"
                     " local signer is not in this round's validators list, round skipped",
                         a_session->chain->net_name, a_session->chain->name,
                             a_session->cur_round.id, a_session->cur_round.attempt_num,
                             a_session->cur_round.validators_synced_count,
                             a_session->cur_round.validators_rejected_count,
                             PVT(a_session->esbocs)->min_validators_count);
            return;
        } else {
            debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                     "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                     " All validators decided but not enough synced (%hu/%hu, %hu rejected)",
                         a_session->chain->net_name, a_session->chain->name,
                             a_session->cur_round.id, a_session->cur_round.attempt_num,
                             a_session->cur_round.validators_synced_count,
                             PVT(a_session->esbocs)->min_validators_count,
                             a_session->cur_round.validators_rejected_count);
            a_session->sync_failed = true;
            s_session_sync_backoff_increase(a_session, "all_decided_not_enough_synced");
            s_session_try_round_new(a_session);
        }
        return;
    }
    if (!a_session->ts_fast_path_ready
            && a_session->cur_round.validators_synced_count >= PVT(a_session->esbocs)->min_validators_count
            && !l_round_skip) {
        a_session->ts_fast_path_ready = dap_time_now();
        debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                 "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                 " Minimum validators synced (%hu/%hu), grace period started (%hu total, %hu decided)",
                     a_session->chain->net_name, a_session->chain->name,
                         a_session->cur_round.id, a_session->cur_round.attempt_num,
                         a_session->cur_round.validators_synced_count,
                         PVT(a_session->esbocs)->min_validators_count,
                         l_total, l_decided);
    }
}

typedef struct s_esbocs_tick {
    dap_chain_esbocs_session_t *session;
    uint_fast64_t generation;
    unsigned retries;
} s_esbocs_tick_t;

static int s_session_timer_arm(s_esbocs_tick_t *a_tick);

static void s_session_timer_release(s_esbocs_tick_t *a_tick)
{
    s_session_release_after_callback(a_tick->session);
    DAP_DELETE(a_tick);
}

static bool s_session_timer_is_current(s_esbocs_tick_t *a_tick)
{
    return !atomic_load_explicit(&a_tick->session->stopping, memory_order_acquire) &&
            atomic_load_explicit(&a_tick->session->timer_generation, memory_order_acquire) == a_tick->generation;
}

static void s_session_timer_failed(s_esbocs_tick_t *a_tick, int a_error)
{
    dap_chain_esbocs_session_t *l_session = a_tick->session;
    uint_fast64_t l_expected = a_tick->generation;
    if (atomic_compare_exchange_strong_explicit(&l_session->timer_generation, &l_expected, 0,
                                                memory_order_acq_rel, memory_order_acquire))
        log_it(L_WARNING, "Consensus timer delivery failed for net:%s chain:%s (error %d)",
               l_session->chain->net_name, l_session->chain->name, a_error);
    s_session_timer_release(a_tick);
}

static void s_session_timer_dropped(void *a_arg)
{
    s_esbocs_tick_t *l_tick = a_arg;
    int l_ret = ECANCELED;
    if (s_session_timer_is_current(l_tick) && l_tick->retries++ < ESBOCS_TIMER_DELIVERY_RETRIES &&
            !(l_ret = s_session_timer_arm(l_tick)))
        return;
    s_session_timer_failed(l_tick, l_ret);
}

static void s_session_proc_state_timer(void *a_arg)
{
    s_esbocs_tick_t *l_tick = a_arg;
    dap_chain_esbocs_session_t *l_session = l_tick->session;
    if (!s_session_timer_is_current(l_tick)) {
        s_session_timer_release(l_tick);
        return;
    }
    if (!(l_tick->generation & 1)) {
        uint_fast64_t l_expected = l_tick->generation;
        if (!atomic_compare_exchange_strong_explicit(&l_session->timer_generation, &l_expected, l_expected | 1,
                                                     memory_order_acq_rel, memory_order_acquire)) {
            s_session_timer_release(l_tick);
            return;
        }
        l_tick->generation |= 1;
        // If another owner-thread entry already set up a round, keep it.
        if (!l_session->cur_round.round_start_ts)
            s_session_try_round_new(l_session);
    }
    s_session_proc_state(l_session);
    if (s_session_timer_is_current(l_tick)) {
        l_tick->retries = 0;
        int l_ret = s_session_timer_arm(l_tick);
        if (l_ret)
            s_session_timer_dropped(l_tick);
    } else
        s_session_timer_release(l_tick);
}

static int s_session_timer_arm(s_esbocs_tick_t *a_tick)
{
    return dap_proc_thread_timer_add_pri_ex(a_tick->session->proc_thread, s_session_proc_state_timer, a_tick,
                                            ESBOCS_STATE_TICK_MS, true, DAP_QUEUE_MSG_PRIORITY_NORMAL,
                                            s_session_timer_dropped);
}

static int s_session_timer_start(dap_chain_esbocs_session_t *a_session)
{
    if (atomic_load_explicit(&a_session->timer_generation, memory_order_acquire))
        return 0;
    s_esbocs_tick_t *l_tick = DAP_NEW_Z(s_esbocs_tick_t);
    if (!l_tick)
        return ENOMEM;
    if (!s_session_try_acquire_for_callback(a_session)) {
        DAP_DELETE(l_tick);
        return ECANCELED;
    }
    l_tick->session = a_session;
    l_tick->generation = atomic_fetch_add_explicit(&s_timer_generation, 2, memory_order_relaxed) + 2;
    uint_fast64_t l_expected = 0;
    if (!atomic_compare_exchange_strong_explicit(&a_session->timer_generation, &l_expected, l_tick->generation,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        s_session_timer_release(l_tick);
        return 0;
    }
    // Submit initial setup through the same timer -> proc handoff as later
    // ticks. If it is not delivered, the session is not reported as started.
    int l_ret;
    for (unsigned l_try = 0; ; ++l_try) {
        l_ret = s_session_timer_arm(l_tick);
        if (!l_ret)
            return 0;
        if ((l_ret != ENOMEM && l_ret != EAGAIN) || l_try == ESBOCS_TIMER_DELIVERY_RETRIES ||
                !s_session_timer_is_current(l_tick))
            break;
    }
    s_session_timer_failed(l_tick, l_ret);
    return l_ret;
}

static void s_session_update_penalty(dap_chain_esbocs_session_t *a_session)
{
    for (dap_list_t *it = a_session->cur_round.all_validators; it; it = it->next) {
        if (((dap_chain_esbocs_validator_t *)it->data)->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK)
            continue;   // Penalty for non synced participants only
        dap_chain_esbocs_penalty_item_t *l_item = NULL;
        dap_chain_addr_t *l_signing_addr = &((dap_chain_esbocs_validator_t *)it->data)->signing_addr;
        HASH_FIND(hh, a_session->penalty, l_signing_addr, sizeof(*l_signing_addr), l_item);
        if (!l_item) {
            l_item = DAP_NEW_Z_RET_IF_FAIL(dap_chain_esbocs_penalty_item_t);
            l_item->signing_addr = *l_signing_addr;
            HASH_ADD(hh, a_session->penalty, signing_addr, sizeof(*l_signing_addr), l_item);
        }
        if (l_item->miss_count < DAP_CHAIN_ESBOCS_PENALTY_KICK) {
            if (PVT(a_session->esbocs)->debug) {
                log_it(L_DEBUG, "Increment miss count %d for addr %s. Miss count for kick is %d",
                                        l_item->miss_count, dap_chain_hash_fast_to_str_static(&l_signing_addr->data.hash_fast), DAP_CHAIN_ESBOCS_PENALTY_KICK);
            }
            l_item->miss_count++;
        }
    }
}

static void s_session_round_clear(dap_chain_esbocs_session_t *a_session)
{
    dap_chain_esbocs_message_item_t *l_message_item, *l_message_tmp;
    HASH_ITER(hh, a_session->cur_round.message_items, l_message_item, l_message_tmp) {
        HASH_DEL(a_session->cur_round.message_items, l_message_item);
        DAP_DEL_MULTY(l_message_item->message, l_message_item);
    }
    dap_chain_esbocs_store_t *l_store_item, *l_store_tmp;
    HASH_ITER(hh, a_session->cur_round.store_items, l_store_item, l_store_tmp) {
        HASH_DEL(a_session->cur_round.store_items, l_store_item);
        DAP_DEL_Z(l_store_item->candidate);
        dap_list_free_full(l_store_item->candidate_signs, NULL);
        DAP_DELETE(l_store_item);
    }
    dap_list_free_full(a_session->cur_round.validators_list, NULL);
    dap_list_free_full(a_session->cur_round.all_validators, NULL);

    DAP_DEL_Z(a_session->cur_round.directive);

    a_session->cur_round = (dap_chain_esbocs_round_t){
            .id = a_session->cur_round.id,
            .attempt_num = 1,
            .last_block_hash = a_session->cur_round.last_block_hash,
            .sync_attempt = a_session->cur_round.sync_attempt
    };
    a_session->db_hash = c_dap_global_db_driver_hash_blank;
    a_session->db_hash_legacy = c_dap_global_db_driver_hash_blank;
    a_session->is_actual_hash = false;
}

static void s_session_round_new(dap_chain_esbocs_session_t *a_session)
{
    // All entries are on the proc owner. This guard is only for reentrant
    // packet processing during setup; it does not represent queued delivery.
    if (atomic_load_explicit(&a_session->stopping, memory_order_acquire) ||
            !atomic_load_explicit(&a_session->timer_eligible, memory_order_acquire) || a_session->round_setup_in_progress)
        return;
    dap_hash_fast_t l_last_block_hash;
    dap_chain_get_atom_last_hash(a_session->chain, c_dap_chain_cell_id_null, &l_last_block_hash);
    bool l_same_tip = dap_hash_fast_compare(&l_last_block_hash, &a_session->cur_round.last_block_hash);
    dap_time_t l_time = dap_time_now();
    // For an absent committee, retry the same round/attempt, not a second
    // transition. A new tip or an existing peer fast-forward is still a new
    // round and takes the ordinary setup path.
    bool l_retry = a_session->committee_retry_at && l_same_tip && !a_session->round_fast_forward;
    if (l_retry && l_time < a_session->committee_retry_at)
        return;
    bool l_round_fast_forward = a_session->round_fast_forward ||
            (l_retry && a_session->committee_retry_fast_forward);
    a_session->round_setup_in_progress = true;
    if (!l_retry) {
        if (!a_session->round_fast_forward)
            s_session_update_penalty(a_session);
        dap_time_t l_prev_round_start_ts = a_session->cur_round.round_start_ts;
        s_session_round_clear(a_session);
        a_session->cur_round.id++;
        a_session->cur_round.sync_attempt++;
        a_session->cur_round.prev_round_start_ts = l_prev_round_start_ts;
        a_session->state = DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START;
        a_session->ts_fast_path_ready = 0;
        if (!l_same_tip) {
            a_session->cur_round.last_block_hash = l_last_block_hash;
            if (!a_session->round_fast_forward)
                a_session->cur_round.sync_attempt = 1;
        }
    }
    a_session->cur_round.round_start_ts = a_session->ts_stage_entry = l_time;
    a_session->ts_round_sync_start = 0;
    a_session->cur_round.sync_sent = false;
    if (!PVT(a_session->esbocs)->emergency_mode) {
        a_session->cur_round.validators_list = s_get_validators_list(a_session->esbocs,
                                                                     &a_session->cur_round.last_block_hash,
                                                                     a_session->cur_round.sync_attempt - 1,
                                                                     NULL, 0);
        if (!a_session->cur_round.validators_list) {
            log_it(L_WARNING, "Minimum active validators not found");
            s_session_sync_backoff_increase(a_session, "minimum_active_validators_not_found");
            a_session->sync_failed = true;
            uint16_t l_retry_delay = s_session_sync_backoff_delay(a_session);
            a_session->committee_retry_at = l_time + (l_retry_delay ? l_retry_delay : 1);
            a_session->committee_retry_fast_forward = l_round_fast_forward;
            a_session->round_fast_forward = false;
            a_session->round_setup_in_progress = false;
            return;
        }
    }
    a_session->committee_retry_at = 0;
    a_session->committee_retry_fast_forward = false;
    a_session->round_fast_forward = l_round_fast_forward;
    // In PoA mode the committee comes from the configured auth certs and there
    // are no stake records at all. The stake query would then hand back an empty
    // list, and since every consensus message (START_SYNC included) is addressed
    // from this "all validators" list, nothing would ever be sent: the round
    // times out with "can't synchronize minimum number of validators" while
    // every node sits waiting for its peers. Mirror the committee source
    // instead of the stake source when the network runs PoA.
    if (PVT(a_session->esbocs)->poa_mode) {
        a_session->cur_round.all_validators =
                dap_list_copy_deep(PVT(a_session->esbocs)->poa_validators, s_callback_list_copy, NULL);
    } else {
        dap_list_t *l_validators = dap_chain_net_srv_stake_get_validators(a_session->chain->net_id, false, NULL);
        a_session->cur_round.all_validators = dap_list_copy_deep(l_validators, s_callback_list_form, NULL);
        dap_list_free_full(l_validators, NULL);
    }
    size_t l_peer_versions_count_before = s_session_peer_versions_count(a_session);
    s_session_peer_versions_cleanup(a_session, a_session->cur_round.all_validators);
    if (!a_session->cur_round.all_validators)
        s_session_peer_versions_cleanup(a_session, NULL);
    s_session_peer_version_set(a_session, &a_session->my_signing_addr, DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
    debug_if(PVT(a_session->esbocs)->debug_more, L_DEBUG,
             "Round peer version cache cleanup: %zu -> %zu entries",
             l_peer_versions_count_before, s_session_peer_versions_count(a_session));
    if (PVT(a_session->esbocs)->debug_more) {
        size_t l_total_count = 0, l_v8_count = 0, l_v9_count = 0, l_unknown_count = 0;
        s_session_peer_versions_collect_stats(a_session, a_session->cur_round.all_validators,
                                              &l_total_count, &l_v8_count, &l_v9_count, &l_unknown_count);
        log_it(L_DEBUG, "Round peer versions summary: validators=%zu cache=%zu v8=%zu v9=%zu unknown=%zu",
               l_total_count, s_session_peer_versions_count(a_session), l_v8_count, l_v9_count, l_unknown_count);
    }
    bool l_round_already_started = a_session->round_fast_forward;
    dap_chain_esbocs_sync_item_t *l_item = NULL, *l_tmp;
    HASH_FIND(hh, a_session->sync_items, &a_session->cur_round.last_block_hash, sizeof(dap_hash_fast_t), l_item);
    if (l_item) {
        debug_if(PVT(a_session->esbocs)->debug,
                 L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U" already started. Process sync messages",
                            a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id);
        l_round_already_started = true;
        for (dap_list_t *it = l_item->messages; it; it = it->next) {
            dap_chain_esbocs_message_t *l_msg = it->data;
            size_t l_msg_size = s_get_esbocs_message_size(l_msg);
            s_session_packet_in(a_session, NULL, (uint8_t *)l_msg, l_msg_size);
        }
    }
    HASH_ITER(hh, a_session->sync_items, l_item, l_tmp) {
        HASH_DEL(a_session->sync_items, l_item);
        dap_list_free_full(l_item->messages, NULL);
        DAP_DELETE(l_item);
    }

    if (!a_session->cur_round.sync_sent) {
        uint16_t l_sync_send_delay = 0;
        if (!l_round_already_started) {
            if (a_session->sync_failed)
                l_sync_send_delay = s_session_sync_backoff_delay(a_session);
            else {
                long long l_time_delta = a_session->esbocs->last_accepted_block_timestamp - a_session->cur_round.prev_round_start_ts;
                if (l_time_delta >= 0 && l_time_delta < PVT(a_session->esbocs)->new_round_delay && a_session->esbocs->last_accepted_block_timestamp)
                    l_sync_send_delay = PVT(a_session->esbocs)->new_round_delay - (uint16_t)l_time_delta;
                else
                    l_sync_send_delay = PVT(a_session->esbocs)->new_round_delay;
            }
            uint32_t l_pending_count = atomic_load_explicit(&a_session->pending_mempool_count, memory_order_acquire);
            if (l_pending_count && !a_session->sync_backoff_level) {
                debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                         "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U" set START_SYNC delay to 0 because mempool has %u pending datums",
                         a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id, l_pending_count);
                l_sync_send_delay = 0;
            }
            a_session->cur_round.round_start_ts = dap_time_now() + l_sync_send_delay;
        }
        debug_if(PVT(a_session->esbocs)->debug, L_MSG,
                 "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U" start. Syncing validators in %u seconds",
                    a_session->chain->net_name, a_session->chain->name,
                        a_session->cur_round.id, l_sync_send_delay);
        if (!l_sync_send_delay)
            s_session_send_startsync(a_session);
    }
    a_session->round_fast_forward = false;
    a_session->round_setup_in_progress = false;
    a_session->sync_failed = false;
    a_session->listen_ensure = 1;
}

static void s_session_attempt_new(dap_chain_esbocs_session_t *a_session)
{
    a_session->ts_stage_entry = dap_time_now();
    if (++a_session->cur_round.attempt_num > PVT(a_session->esbocs)->round_attempts_max) {
        a_session->ts_fast_path_ready = 0;
        a_session->state = DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START;
        return;
    }
    for (dap_list_t *it = a_session->cur_round.validators_list; it; it = it->next) {
        dap_chain_esbocs_validator_t *l_cur = it->data;
        if (!l_cur->is_chosen && l_cur->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK) {
            debug_if(PVT(a_session->esbocs)->debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U". Attempt:%hhu is started",
                                                                a_session->chain->net_name, a_session->chain->name,
                                                                    a_session->cur_round.id, a_session->cur_round.attempt_num);
            s_session_state_change(a_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC, dap_time_now());
            return;
        }
    }
    debug_if(PVT(a_session->esbocs)->debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U". "
                                                    "All validators already tried their attempts",
                                                        a_session->chain->net_name, a_session->chain->name,
                                                            a_session->cur_round.id);
    a_session->cur_round.attempt_num = PVT(a_session->esbocs)->round_attempts_max + 1;
    a_session->ts_fast_path_ready = 0;
    a_session->state = DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START;
}

static uint64_t s_session_calc_current_round_id(dap_chain_esbocs_session_t *a_session)
{
    uint16_t l_total_validators_count = dap_list_length(a_session->cur_round.all_validators);
    struct {
        uint64_t id;
        uint16_t counter;
    } l_id_candidates[l_total_validators_count];
    uint16_t l_fill_idx = 0;
    for (dap_list_t *it = a_session->cur_round.all_validators; it ;it = it->next) {
        dap_chain_esbocs_validator_t *l_validator = it->data;
        if (l_validator->sync_status != DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK)
            continue;
        uint64_t l_id_candidate = 0;
        for (dap_chain_esbocs_message_item_t *l_item = a_session->cur_round.message_items; l_item; l_item = l_item->hh.next) {
            s_esbocs_message_hdr_view_t l_message_hdr = s_esbocs_message_hdr_view_get(l_item->message);
            if (l_message_hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC &&
                    s_sync_params_attempt_get(l_item->message->msg_n_sign) == a_session->cur_round.sync_attempt &&
                    dap_chain_addr_compare(&l_item->signing_addr, &l_validator->signing_addr)) {
                l_id_candidate = l_message_hdr.round_id;
                break;
            }
        }
        if (l_id_candidate == 0) {
            log_it(L_ERROR, "Can't find sync message of synced validator %s", dap_chain_hash_fast_to_str_static(&l_validator->signing_addr.data.hash_fast));
            continue;
        }
        bool l_candidate_found = false;
        for (uint16_t i = 0; i < l_fill_idx; i++)
            if (l_id_candidates[i].id == l_id_candidate) {
                l_id_candidates[i].counter++;
                l_candidate_found = true;
                break;
            }
        if (!l_candidate_found) {
            l_id_candidates[l_fill_idx].id = l_id_candidate;
            l_id_candidates[l_fill_idx].counter = 1;
            if (++l_fill_idx > l_total_validators_count) {
                log_it(L_ERROR, "Count of sync messages with same sync attempt is greater"
                                  " than total validators count %hu > %hu",
                                    l_fill_idx, l_total_validators_count);
                l_fill_idx--;
                break;
            }
        }
    }
    uint64_t l_ret = 0;
    uint16_t l_counter_max = 0;
    for (uint16_t i = 0; i < l_fill_idx; i++) {
        if (l_id_candidates[i].counter > l_counter_max) { // Choose maximum counter
            l_counter_max = l_id_candidates[i].counter;
            l_ret = l_id_candidates[i].id;
        } else if (l_id_candidates[i].counter == l_counter_max) // Choose maximum round ID
            l_ret = dap_max(l_ret, l_id_candidates[i].id);
    }
    return l_ret ? l_ret : a_session->cur_round.id;
}

static int s_signs_sort_callback(dap_list_t *a_sign1, dap_list_t *a_sign2)
{
    dap_sign_t  *l_sign1 = a_sign1->data,
                *l_sign2 = a_sign2->data;
    if (!l_sign1 || !l_sign2) {
        log_it(L_CRITICAL, "Invalid element");
        return 0;
    }
    size_t  l_size1 = dap_sign_get_size(l_sign1),
            l_size2 = dap_sign_get_size(l_sign2),
            l_size_min = dap_min(l_size1, l_size2);

    int l_ret = memcmp(l_sign1, l_sign2, l_size_min);
    if (!l_ret) {
        l_ret = l_size1 == l_size2 ? 0 : l_size1 > l_size2 ? 1 : -1;
    }
    return l_ret;
}

static bool s_session_directive_ready(dap_chain_esbocs_session_t *a_session, bool *a_kick, dap_chain_addr_t *a_signing_addr)
{
    size_t l_list_length = dap_list_length(a_session->cur_round.all_validators);
    if (a_session->cur_round.total_validators_synced * 3 < l_list_length * 2) {
        log_it(L_INFO, "Not enough validator online for directive, %u * 3 < %zu * 2",
                       a_session->cur_round.total_validators_synced, l_list_length );
        return false; // Not a valid round, less than 2/3 participants
    }
    debug_if(PVT(a_session->esbocs)->debug, L_MSG, "Current consensus online %hu from %zu is acceptable, so issue the directive",
                                                    a_session->cur_round.total_validators_synced, l_list_length);
    dap_chain_esbocs_penalty_item_t *l_item, *l_tmp;
    HASH_ITER(hh, a_session->penalty, l_item, l_tmp) {
        int l_key_state = dap_chain_net_srv_stake_key_delegated(&l_item->signing_addr);
        if (l_key_state == 0) {
            HASH_DEL(a_session->penalty, l_item);
            DAP_DELETE(l_item);
            continue;
        }
        if (l_item->miss_count >= DAP_CHAIN_ESBOCS_PENALTY_KICK && l_key_state == 1) {
            *a_kick = true;
            *a_signing_addr = l_item->signing_addr;
            return true;
        }
        if (l_item->miss_count == 0 && l_key_state == -1) {
            if (s_esbocs_auto_lift_enabled(a_session->chain))
                continue; // pre-v2 era lifts an online validator in mark_online, without a vote
            *a_kick = false;
            *a_signing_addr = l_item->signing_addr;
            return true;
        }
    }
    return false;
}

static dap_chain_esbocs_directive_t* s_session_directive_compose(dap_chain_esbocs_session_t *a_session, bool a_kick, dap_chain_addr_t *a_signing_addr) {
    uint32_t l_directive_size = s_directive_calc_size(a_kick ? DAP_CHAIN_ESBOCS_DIRECTIVE_KICK : DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT);
    dap_chain_esbocs_directive_t *l_ret = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(dap_chain_esbocs_directive_t, l_directive_size, NULL);
    l_ret->version = DAP_CHAIN_ESBOCS_DIRECTIVE_VERSION;
    l_ret->type = a_kick ? DAP_CHAIN_ESBOCS_DIRECTIVE_KICK : DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT;
    l_ret->size = l_directive_size;
    l_ret->timestamp = dap_nanotime_now();
    dap_tsd_t *l_tsd = (dap_tsd_t *)l_ret->tsd;
    l_tsd->type = DAP_CHAIN_ESBOCS_DIRECTIVE_TSD_TYPE_ADDR;
    l_tsd->size = sizeof(dap_chain_addr_t);
    *(dap_chain_addr_t*)l_tsd->data = *a_signing_addr;
    return l_ret;
}

static void s_session_state_change(dap_chain_esbocs_session_t *a_session, enum s_esbocs_session_state a_new_state, dap_time_t a_time)
{
    bool l_sync_backoff_reset = a_new_state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC &&
                                a_session->state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START;
    if (a_new_state != DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS)
        a_session->old_state = a_session->state;

    a_session->state = a_new_state;
    a_session->ts_stage_entry = a_time;
    if (l_sync_backoff_reset)
        s_session_sync_backoff_reset(a_session, "sync_quorum_reached");

    switch (a_new_state) {

    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC: {
        dap_chain_esbocs_validator_t *l_validator = NULL;
        if (!a_session->cur_round.validators_list && PVT(a_session->esbocs)->emergency_mode) {
            for (dap_list_t *it = a_session->cur_round.all_validators; it; it = it->next) {
                l_validator = it->data;
                if (l_validator->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK)
                    a_session->cur_round.validators_list = dap_list_append(
                                a_session->cur_round.validators_list, DAP_DUP(l_validator));
            }
        }
        for (dap_list_t *it = a_session->cur_round.validators_list; it; it = it->next) {
            dap_chain_esbocs_validator_t *l_cur = it->data;
            if (l_cur->is_chosen || l_cur->sync_status != DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK)
                continue;
            l_cur->is_chosen = true;
            l_validator = l_cur;
            break;
        }
        if (!l_validator) {
            a_session->cur_round.attempt_num = PVT(a_session->esbocs)->round_attempts_max + 1;
            a_session->ts_fast_path_ready = 0;
            a_session->state = DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START;
            break;
        }
        a_session->cur_round.attempt_submit_validator = l_validator->signing_addr;
        if (dap_chain_addr_compare(&a_session->cur_round.attempt_submit_validator, &a_session->my_signing_addr)) {
            dap_chain_esbocs_directive_t *l_directive = NULL;
#ifdef DAP_CHAIN_CS_ESBOCS_DIRECTIVE_SUPPORT
            if (!a_session->cur_round.directive && !PVT(a_session->esbocs)->emergency_mode) {
                bool l_kick = false;
                dap_chain_addr_t l_signing_addr = { };
                if (s_session_directive_ready(a_session, &l_kick, &l_signing_addr))
                    l_directive = s_session_directive_compose(a_session, l_kick, &l_signing_addr);
            }
#endif
            if (l_directive) {
                dap_hash_fast_t l_directive_hash;
                dap_hash_fast(l_directive, l_directive->size, &l_directive_hash);
                if (PVT(a_session->esbocs)->debug) {
                    log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu. Put on the vote my directive:%s",
                            a_session->chain->net_name, a_session->chain->name,
                                a_session->cur_round.id, a_session->cur_round.attempt_num, dap_chain_hash_fast_to_str_static(&l_directive_hash));
                }
                a_session->esbocs->last_directive_vote_timestamp = dap_time_now();
                s_message_send(a_session, DAP_CHAIN_ESBOCS_MSG_TYPE_DIRECTIVE, &l_directive_hash,
                                    l_directive, l_directive->size, a_session->cur_round.all_validators,
                                    DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
                DAP_DELETE(l_directive);
            } else
                s_session_candidate_submit(a_session);
        } else {
            dap_chain_esbocs_message_item_t *l_pending_null = NULL;
            for (dap_chain_esbocs_message_item_t *l_item = a_session->cur_round.message_items; l_item; l_item = l_item->hh.next) {
                if (l_item->message->hdr.type != DAP_CHAIN_ESBOCS_MSG_TYPE_SUBMIT)
                    continue;
                bool l_is_designated = dap_chain_addr_compare(&l_item->signing_addr, &a_session->cur_round.attempt_submit_validator);
                if (!l_is_designated && !s_validator_check(&l_item->signing_addr, a_session->cur_round.validators_list))
                    continue;
                dap_hash_fast_t *l_candidate_hash = &l_item->message->hdr.candidate_hash;
                if (dap_hash_fast_is_blank(l_candidate_hash)) {
                    if (l_is_designated)
                        l_pending_null = l_item;
                    continue;
                }
                a_session->cur_round.attempt_submit_validator = l_item->signing_addr;
                dap_chain_esbocs_store_t *l_store = NULL;
                HASH_FIND(hh, a_session->cur_round.store_items, l_candidate_hash, sizeof(dap_chain_hash_fast_t), l_store);
                if (l_store) {
                    a_session->cur_round.attempt_candidate_hash = *l_candidate_hash;
                    s_session_state_change(a_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_SIGNS, dap_time_now());
                    s_session_candidate_verify(a_session, l_store->candidate, l_store->candidate_size, l_candidate_hash);
                }
                l_pending_null = NULL;
                break;
            }
            if (l_pending_null)
                s_session_attempt_new(a_session);
        }
    } break;

    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_VOTING: {
        if (a_session->old_state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC) {
            // Clear mark of chosen to submit validator to allow it to submit candidate
            dap_list_t *l_list = s_validator_check(
                        &a_session->cur_round.attempt_submit_validator,
                        a_session->cur_round.validators_list
                        );
            dap_chain_esbocs_validator_t *l_validator = l_list ? l_list->data : NULL;
            if (!l_validator || !l_validator->is_chosen) {
                log_it(L_MSG, "Error: can't find current attmempt submit validator %s in signers list",
                    dap_chain_hash_fast_to_str_static(&a_session->cur_round.attempt_submit_validator.data.hash_fast));
            }
            if (l_validator && l_validator->is_chosen)
                l_validator->is_chosen = false;
        } else if (s_validator_check(&a_session->my_signing_addr, a_session->cur_round.validators_list))
            a_session->old_state = DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC;
    } break;

    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_FINISH: {
        dap_chain_esbocs_store_t *l_store = NULL;
        HASH_FIND(hh, a_session->cur_round.store_items, &a_session->cur_round.attempt_candidate_hash, sizeof(dap_hash_fast_t), l_store);
        if (!l_store) {
            log_it(L_ERROR, "No finish candidate found!");
            break;
        }
        l_store->candidate_signs = dap_list_sort(l_store->candidate_signs, s_signs_sort_callback);
        size_t l_candidate_size_exclude_signs = l_store->candidate_size;
        for (dap_list_t *it = l_store->candidate_signs; it; it = it->next) {
            dap_sign_t *l_candidate_sign = (dap_sign_t *)it->data;
            size_t l_candidate_sign_size = dap_sign_get_size(l_candidate_sign);
            dap_chain_addr_t l_signing_addr_cur;
            dap_chain_addr_fill_from_sign(&l_signing_addr_cur, l_candidate_sign, a_session->chain->net_id);
            dap_chain_block_t *l_signed_candidate = DAP_REALLOC_RET_IF_FAIL(l_store->candidate, l_store->candidate_size + l_candidate_sign_size);
            l_store->candidate = l_signed_candidate;
            if (dap_chain_addr_compare(&l_signing_addr_cur, &a_session->cur_round.attempt_submit_validator) &&
                                       l_store->candidate_size != l_candidate_size_exclude_signs) {
                // If it's the primary attempt validator sign, place it in the beginnig
                if (l_store->candidate_size > l_candidate_size_exclude_signs)
                    memmove((byte_t *)l_store->candidate + l_candidate_size_exclude_signs + l_candidate_sign_size,
                            (byte_t *)l_store->candidate + l_candidate_size_exclude_signs,
                            l_store->candidate_size - l_candidate_size_exclude_signs);
                memcpy((byte_t *)l_store->candidate + l_candidate_size_exclude_signs, l_candidate_sign, l_candidate_sign_size);
            } else
                memcpy(((byte_t *)l_store->candidate) + l_store->candidate_size, l_candidate_sign, l_candidate_sign_size);
            l_store->candidate_size += l_candidate_sign_size;
        }
        l_store->candidate->hdr.meta_n_datum_n_signs_size = l_store->candidate_size - sizeof(l_store->candidate->hdr);
        dap_hash_fast(l_store->candidate, l_store->candidate_size, &l_store->precommit_candidate_hash);
        // Process received earlier PreCommit messages
        dap_chain_esbocs_message_item_t *l_chain_message, *l_chain_message_tmp;
        uint64_t l_cur_round_id = a_session->cur_round.id;
        HASH_ITER(hh, a_session->cur_round.message_items, l_chain_message, l_chain_message_tmp) {
            if (l_chain_message->message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_PRE_COMMIT &&
                dap_hash_fast_compare(&l_chain_message->message->hdr.candidate_hash, &a_session->cur_round.attempt_candidate_hash))
            {
                s_session_candidate_precommit(a_session, l_chain_message->message);
                if (a_session->cur_round.id != l_cur_round_id)
                    break;
            }
        }
        // Send own PreCommit
        s_message_send(a_session, DAP_CHAIN_ESBOCS_MSG_TYPE_PRE_COMMIT, &l_store->candidate_hash,
                            &l_store->precommit_candidate_hash, sizeof(dap_chain_hash_fast_t),
                                a_session->cur_round.validators_list, DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
    } break;

    case DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS: {
        if (a_session->old_state != DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS)
            s_session_state_change(a_session, a_session->old_state, a_time);
        else {
            log_it(L_ERROR, "No previous state registered, can't roll back");
            s_session_try_round_new(a_session);
        }
    }
    default:
        break;
    }
}

static void s_session_proc_state(void *a_arg)
{
    dap_chain_esbocs_session_t *l_session = a_arg;
    if (atomic_load_explicit(&l_session->stopping, memory_order_acquire))
        return;
    bool l_cs_debug = PVT(l_session->esbocs)->debug;
    dap_time_t l_time = dap_time_now();
    switch (l_session->state) {
    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_START: {
        l_session->listen_ensure = 1;
        if (l_session->committee_retry_at) {
            if (l_time >= l_session->committee_retry_at)
                s_session_try_round_new(l_session);
            break; // No committee yet; not the ordinary non-member path.
        }
        if (!l_session->cur_round.sync_sent && l_session->cur_round.round_start_ts && l_time >= l_session->cur_round.round_start_ts)
            s_session_send_startsync(l_session);
        if (l_session->ts_fast_path_ready
                && l_time - l_session->ts_fast_path_ready >= ESBOCS_FAST_PATH_GRACE_SEC) {
            l_session->cur_round.id = s_session_calc_current_round_id(l_session);
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Fast path: grace period elapsed, %hu validators synced",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_session->cur_round.attempt_num,
                                                l_session->cur_round.validators_synced_count);
            s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC, l_time);
            break;
        }
        bool l_round_skip = PVT(l_session->esbocs)->emergency_mode ?
                    false : !s_validator_check(&l_session->my_signing_addr, l_session->cur_round.validators_list);
        dap_time_t l_sync_timeout = (dap_time_t)PVT(l_session->esbocs)->round_start_sync_timeout
                                        + (l_round_skip ? s_get_round_skip_timeout_capped(l_session) : 0);
        if (!l_round_skip
                && l_session->cur_round.validators_synced_count >= PVT(l_session->esbocs)->min_validators_count - 1
                && l_session->cur_round.validators_synced_count < PVT(l_session->esbocs)->min_validators_count)
            l_sync_timeout += ESBOCS_NEAR_QUORUM_EXTENSION_SEC;
        if (l_session->ts_round_sync_start && l_time - l_session->ts_round_sync_start >= l_sync_timeout) {
            if (l_session->cur_round.attempt_num > PVT(l_session->esbocs)->round_attempts_max ) {
                debug_if(PVT(l_session->esbocs)->debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U"."
                                                                " Round finished by reason: attempts is out",
                                                                    l_session->chain->net_name, l_session->chain->name,
                                                                        l_session->cur_round.id);
                s_session_try_round_new(l_session);
                break;
            }
            uint16_t l_min_validators_synced = PVT(l_session->esbocs)->emergency_mode ?
                        l_session->cur_round.total_validators_synced : l_session->cur_round.validators_synced_count;
            if (l_min_validators_synced >= PVT(l_session->esbocs)->min_validators_count && !l_round_skip) {
                l_session->cur_round.id = s_session_calc_current_round_id(l_session);
                debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                            " Minimum count of validators are synchronized, wait to submit candidate",
                                                l_session->chain->net_name, l_session->chain->name,
                                                    l_session->cur_round.id, l_session->cur_round.attempt_num);
                s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC, l_time);
            } else if (l_round_skip) {
                break;
            } else { // timeout start sync
                debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                            " Round finished by reason: can't synchronize minimum number of validators",
                                                l_session->chain->net_name, l_session->chain->name,
                                                    l_session->cur_round.id, l_session->cur_round.attempt_num);
                l_session->sync_failed = true;
                s_session_sync_backoff_increase(l_session, "sync_timeout");
                s_session_try_round_new(l_session);
            }
        }
    } break;
    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC:
        if (l_time - l_session->ts_stage_entry >= PVT(l_session->esbocs)->round_attempt_timeout * l_session->listen_ensure) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Attempt finished by reason: haven't cantidate submitted",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_session->cur_round.attempt_num);
            l_session->listen_ensure = 2;
            s_session_attempt_new(l_session);
        }
        break;
    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_SIGNS:
        if (l_time - l_session->ts_stage_entry >= PVT(l_session->esbocs)->round_attempt_timeout) {
            dap_chain_esbocs_store_t *l_store = NULL;
            HASH_FIND(hh, l_session->cur_round.store_items, &l_session->cur_round.attempt_candidate_hash, sizeof(dap_hash_fast_t), l_store);
            if (!l_store) {
                log_it(L_ERROR, "No round candidate found!");
                l_session->listen_ensure = 4;
                s_session_attempt_new(l_session);
                break;
            }
            if (dap_list_length(l_store->candidate_signs) >= PVT(l_session->esbocs)->min_validators_count) {
                if(l_cs_debug) {
                    log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu"
                                            " Candidate %s collected sings of minimum number of validators, so to sent PRE_COMMIT",
                                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                                    l_session->cur_round.attempt_num, dap_chain_hash_fast_to_str_static(&l_session->cur_round.attempt_candidate_hash));
                }
                s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_FINISH, l_time);
                break;
            }
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Attempt finished by reason: cant't collect minimum number of validator's signs",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_session->cur_round.attempt_num);
            l_session->listen_ensure = 2;
            s_session_attempt_new(l_session);
        }
        break;
    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_FINISH:
        if (l_time - l_session->ts_stage_entry >= PVT(l_session->esbocs)->round_attempt_timeout * 2) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Attempt finished by reason: cant't collect minimum number of validator's precommits with same final hash",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_session->cur_round.attempt_num);
            l_session->listen_ensure = 2;
            s_session_attempt_new(l_session);
        }
        break;
    case DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_VOTING:
        if (l_time - l_session->ts_stage_entry >= PVT(l_session->esbocs)->round_attempt_timeout * 2) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Voting finished by reason: cant't collect minimum number of validator's votes for directive %s",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_session->cur_round.attempt_num,
                                                dap_chain_hash_fast_to_str_static(&l_session->cur_round.directive_hash));
            s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS, l_time);
        }
        break;
    default:
        break;
    }
}

static void s_message_chain_add(dap_chain_esbocs_session_t *a_session,
                                dap_chain_esbocs_message_t *a_message,
                                size_t a_message_size,
                                dap_chain_hash_fast_t *a_message_hash,
                                dap_chain_addr_t *a_signing_addr)
{
    if (NULL == a_message) {
        log_it(L_ERROR, "Argument is NULL for s_message_chain_add");
        return;
    }
    dap_chain_esbocs_round_t *l_round = &a_session->cur_round;
    dap_chain_esbocs_message_item_t *l_message_item = DAP_NEW_Z_RET_IF_FAIL(dap_chain_esbocs_message_item_t);
    if (!a_message_hash) {
        dap_chain_hash_fast_t l_message_hash;
        dap_hash_fast(a_message, a_message_size, &l_message_hash);
        l_message_item->message_hash = l_message_hash;
    } else
        l_message_item->message_hash = *a_message_hash;
    l_message_item->signing_addr = *a_signing_addr;
    l_message_item->message = DAP_DUP_SIZE(a_message, a_message_size);
    HASH_ADD(hh, l_round->message_items, message_hash, sizeof(l_message_item->message_hash), l_message_item);
}

static void s_session_candidate_submit(dap_chain_esbocs_session_t *a_session)
{
    dap_chain_t *l_chain = a_session->chain;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(l_chain);
    size_t l_candidate_size = 0;
    dap_hash_fast_t l_candidate_hash = {0};
    dap_chain_node_mempool_process_all(l_chain, false);
    dap_chain_block_t *l_candidate = l_blocks->callback_new_block_move(l_blocks, &l_candidate_size);
    PVT(a_session->esbocs)->empty_round_count += l_candidate && l_candidate_size ? 0 : 1;
    // Liveness fallback: an idle chain must keep emitting empty blocks even when the current
    // submitter's personal counter has not reached the configured period yet. Without it a run
    // of dead-validator committee draws leaves the chain without blocks and accumulates a huge
    // time gap concentrated in the next recovery block
    dap_time_t l_idle_time = a_session->esbocs->last_accepted_block_timestamp
            ? dap_time_now() - a_session->esbocs->last_accepted_block_timestamp : 0;
    uint16_t l_empty_period = atomic_load_explicit(&PVT(a_session->esbocs)->empty_block_every_times, memory_order_relaxed);
    bool l_empty_block_generation = l_empty_period
            && (PVT(a_session->esbocs)->empty_round_count >= l_empty_period
                || l_idle_time >= (dap_time_t)l_empty_period * (PVT(a_session->esbocs)->new_round_delay + PVT(a_session->esbocs)->round_attempt_timeout));
    if (!l_candidate && l_empty_block_generation) {
        if (PVT(a_session->esbocs)->debug)
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                        " I don't have a candidate. I submit a empty candidate.",
                                l_chain->net_name, l_chain->name,
                                    a_session->cur_round.id, a_session->cur_round.attempt_num);
        if (!l_blocks->callback_block_create) {
            log_it(L_ERROR, "Not found chain callback for block creation");
            return;
        }
        l_candidate = l_blocks->callback_block_create(l_blocks, &l_candidate_size);
    }
    if (l_candidate && l_candidate_size) {
        if (PVT(a_session->esbocs)->emergency_mode)
            l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, DAP_CHAIN_BLOCK_META_EMERGENCY, NULL, 0);
        // Sync/round attempts and excluded keys are stamped ALWAYS (empty excluded
        // list when it is not maintained), so every node can recompute the committee
        // from the block itself and verify its signers; a block without this metadata
        // can no longer dodge the committee check. Emergency mode signers are checked
        // against the emergency validators list instead
        if (!PVT(a_session->esbocs)->emergency_mode && l_candidate_size) {
            static const uint16_t l_no_excluded[1] = {0}; // count = 0
            const uint16_t *l_excluded = a_session->cur_round.excluded_list
                                            ? a_session->cur_round.excluded_list : l_no_excluded;
            l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, DAP_CHAIN_BLOCK_META_SYNC_ATTEMPT,
                                                        &a_session->cur_round.sync_attempt, sizeof(uint64_t));
            if (l_candidate_size)
                l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, DAP_CHAIN_BLOCK_META_ROUND_ATTEMPT,
                                                            &a_session->cur_round.attempt_num, sizeof(uint8_t));
            if (l_candidate_size)
                 l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, DAP_CHAIN_BLOCK_META_EXCLUDED_KEYS,
                                                            l_excluded, (*l_excluded + 1) * sizeof(uint16_t));
        }
        if (l_empty_block_generation && l_candidate_size)
            l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, DAP_CHAIN_BLOCK_META_BLOCKGEN, NULL, 0);
        // Add custom metadata if available
        if (l_candidate_size && a_session->esbocs->callback_set_custom_metadata) {
            size_t l_custom_data_size = 0;
            uint8_t l_meta_type = DAP_CHAIN_BLOCK_META_EVM_DATA;
            uint8_t *l_custom_data = a_session->esbocs->callback_set_custom_metadata(l_candidate, &l_meta_type, &l_custom_data_size);
            if (l_custom_data && l_custom_data_size) {
                l_candidate_size = dap_chain_block_meta_add(&l_candidate, l_candidate_size, l_meta_type, l_custom_data, l_custom_data_size);
                if (PVT(a_session->esbocs)->debug) {
                    log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu. Added custom metadata, size: %zu",
                            l_chain->net_name, l_chain->name,
                                a_session->cur_round.id, a_session->cur_round.attempt_num, l_custom_data_size);
                }
            }
        }
        
        if (l_candidate_size) {
            dap_hash_fast(l_candidate, l_candidate_size, &l_candidate_hash);
            if (PVT(a_session->esbocs)->debug) {
                log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu. Submit my candidate %s",
                        l_chain->net_name, l_chain->name,
                            a_session->cur_round.id, a_session->cur_round.attempt_num, dap_chain_hash_fast_to_str_static(&l_candidate_hash));
            }
            // reset empty round count
            PVT(a_session->esbocs)->empty_round_count = 0;
        }
    }
    if (!l_candidate || !l_candidate_size) { // there is no my candidate, send null hash
        if (PVT(a_session->esbocs)->debug)
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                          " I don't have a candidate. I submit a null candidate.",
                                a_session->chain->net_name, a_session->chain->name,
                                    a_session->cur_round.id, a_session->cur_round.attempt_num);
    }
    s_message_send(a_session, DAP_CHAIN_ESBOCS_MSG_TYPE_SUBMIT, &l_candidate_hash,
                    l_candidate, l_candidate_size, a_session->cur_round.validators_list,
                    DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
    //Save candidate_hash
    memcpy(&(PVT(a_session->esbocs)->candidate_hash), &l_candidate_hash, sizeof(dap_hash_fast_t));
    a_session->esbocs->last_submitted_candidate_timestamp = dap_time_now();
}

static void s_session_candidate_verify(dap_chain_esbocs_session_t *a_session, dap_chain_block_t *a_candidate,
                                       size_t a_candidate_size, dap_hash_fast_t *a_candidate_hash)
{
    if (NULL == a_candidate) {
        log_it(L_ERROR, "Argument is NULL for s_session_candidate_verify");
        return;
    }
    // Process early received messages
    const uint8_t l_message_types[] = {
        DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE,
        DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT,
        DAP_CHAIN_ESBOCS_MSG_TYPE_COMMIT_SIGN
    };
    s_session_process_unprocessed_messages(a_session, a_candidate_hash, l_message_types, sizeof(l_message_types));
    // Process candidate
    a_session->processing_candidate = a_candidate;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_session->chain);
    dap_chain_atom_verify_res_t l_verify_status = l_blocks->chain->callback_atom_verify(l_blocks->chain, a_candidate, a_candidate_size, a_candidate_hash);
    if (l_verify_status == ATOM_ACCEPT || l_verify_status == ATOM_FORK) {
        // validation - OK, gen event Approve
        s_message_send(a_session, DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE, a_candidate_hash,
                       NULL, 0, a_session->cur_round.validators_list,
                       DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
        if (PVT(a_session->esbocs)->debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu Sent APPROVE candidate %s",
                                a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                        a_session->cur_round.attempt_num, dap_chain_hash_fast_to_str_static(a_candidate_hash));
        }
        PVT(a_session->esbocs)->empty_round_count = 0;
    } else {
        // validation - fail, gen event Reject
        s_message_send(a_session, DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT, a_candidate_hash,
                       NULL, 0, a_session->cur_round.validators_list,
                       DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
        if (PVT(a_session->esbocs)->debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu Sent REJECT candidate %s",
                                a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                        a_session->cur_round.attempt_num, dap_chain_hash_fast_to_str_static(a_candidate_hash));
        }
    }
    a_session->processing_candidate = NULL;
}

static void s_session_candidate_precommit(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_message_t *a_message)
{
    if (NULL == a_message) {
        log_it(L_ERROR, "Argument is NULL for s_session_candidate_precommit");
        return;
    }
    bool l_cs_debug = PVT(a_session->esbocs)->debug;
    uint16_t l_cs_level = PVT(a_session->esbocs)->min_validators_count;
    byte_t *l_message_data = a_message->msg_n_sign;
    dap_chain_hash_fast_t *l_candidate_hash = &a_message->hdr.candidate_hash;
    dap_chain_esbocs_store_t *l_store = NULL;
    HASH_FIND(hh, a_session->cur_round.store_items, l_candidate_hash, sizeof(dap_chain_hash_fast_t), l_store);
    if (!l_store) {
        log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                          " Receive PRE_COMMIT message for unknown candidate %s",
                            a_session->chain->net_name, a_session->chain->name,
                                a_session->cur_round.id, a_message->hdr.attempt_num,
                                dap_chain_hash_fast_to_str_static(l_candidate_hash));
        return;
    }

    if (dap_hash_fast_is_blank(&l_store->precommit_candidate_hash))
        // We have not yet precommit candidate. Message will be processed later
        return;
    dap_hash_fast_t *l_precommit_hash = (dap_hash_fast_t *)l_message_data;
    if (!dap_hash_fast_compare(l_precommit_hash, &l_store->precommit_candidate_hash)) {
        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                          " Candidate %s has different final hash of local and remote validators\n"
                          "(%s and %s)",
                                a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                    a_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash),
                                        dap_chain_hash_fast_to_str_static(&l_store->precommit_candidate_hash),
                                        dap_chain_hash_fast_to_str_static(l_precommit_hash));
        }
        return;
    }

    if (l_cs_debug) {
        log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                        " Receive PRE_COMMIT: candidate %s",
                            a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                a_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
    }
    if (++l_store->precommit_count >= l_cs_level && !l_store->decide_commit &&
            dap_hash_fast_compare(&a_session->cur_round.attempt_candidate_hash, l_candidate_hash)) {
        l_store->decide_commit = true;
        debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                    " Candidate %s precommited by minimum number of validators, try to finish this round",
                                        a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                            a_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
        s_session_round_finish(a_session, l_store);
        // ATTENTION: New round will be started by incoming atom notifier event
    }
}

static bool s_session_candidate_to_chain(dap_chain_esbocs_session_t *a_session, dap_chain_hash_fast_t *a_candidate_hash,
                                         dap_chain_block_t *a_candidate, size_t a_candidate_size)
{
    if (NULL == a_candidate) {
        log_it(L_ERROR, "Argument is NULL for s_session_candidate_to_chain");
        return false;
    }
    bool res = false;
    dap_chain_atom_verify_res_t l_res = a_session->chain->callback_atom_add(a_session->chain, a_candidate, a_candidate_size, a_candidate_hash, true);
    switch (l_res) {
    case ATOM_ACCEPT:
        log_it(L_INFO, "block %s added in chain successfully", dap_chain_hash_fast_to_str_static(a_candidate_hash));
        a_session->esbocs->last_accepted_block_timestamp = dap_time_now();
        s_session_sync_backoff_reset(a_session, "block_accepted");
        s_session_mempool_cleanup_by_block(a_session, a_candidate, a_candidate_size);
        res = true;
        break;
    case ATOM_MOVE_TO_THRESHOLD:
        log_it(L_INFO, "Thresholded atom with hash %s", dap_chain_hash_fast_to_str_static(a_candidate_hash));
        break;
    case ATOM_PASS:
        log_it(L_WARNING, "Atom with hash %s not accepted (code ATOM_PASS, already present)", dap_chain_hash_fast_to_str_static(a_candidate_hash));
        break;
    case ATOM_REJECT:
        log_it(L_WARNING,"Atom with hash %s rejected", dap_chain_hash_fast_to_str_static(a_candidate_hash));
        break;
    case ATOM_FORK:
        log_it(L_WARNING,"Atom with hash %s is added to forked branch.", dap_chain_hash_fast_to_str_static(a_candidate_hash));
        break;
    default:
         log_it(L_CRITICAL, "Wtf is this ret code ? Atom hash %s code %d", dap_chain_hash_fast_to_str_static(a_candidate_hash), l_res);
    }
    return res;
}

static void s_session_mempool_cleanup_by_block(dap_chain_esbocs_session_t *a_session, dap_chain_block_t *a_block, size_t a_block_size)
{
    dap_return_if_fail(a_session && a_session->chain && a_session->mempool_gdb_group && a_block && a_block_size);
    const char *l_gdb_group_mempool = a_session->mempool_gdb_group;
    size_t l_datums_count = 0;
    dap_chain_datum_t **l_datums = dap_chain_block_get_datums(a_block, a_block_size, &l_datums_count);
    for (size_t i = 0; i < l_datums_count; i++) {
        if (!l_datums[i])
            continue;
        dap_hash_fast_t l_datum_hash = {};
        dap_chain_datum_calc_hash(l_datums[i], &l_datum_hash);
        char l_datum_hash_str[DAP_HASH_FAST_STR_SIZE];
        dap_hash_fast_to_str(&l_datum_hash, l_datum_hash_str, sizeof(l_datum_hash_str));
        if (dap_global_db_del_sync(l_gdb_group_mempool, l_datum_hash_str) == 0)
            log_it(L_INFO, " ! Delete datum %s from mempool", l_datum_hash_str);
    }
    DAP_DELETE(l_datums);
    size_t l_real = dap_global_db_driver_count(l_gdb_group_mempool, c_dap_global_db_driver_hash_blank, false);
    atomic_store_explicit(&a_session->pending_mempool_count,
                          l_real > UINT32_MAX ? UINT32_MAX : (uint_fast32_t)l_real,
                          memory_order_release);
}

static void s_session_round_finish(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_store_t *l_store)
{
    bool l_cs_debug = PVT(a_session->esbocs)->debug;
    uint16_t l_cs_level = PVT(a_session->esbocs)->min_validators_count;

    if (!dap_hash_fast_compare(&a_session->cur_round.attempt_candidate_hash, &l_store->candidate_hash)) {
        char *l_current_candidate_hash_str = dap_chain_hash_fast_to_str_new(&a_session->cur_round.attempt_candidate_hash);
        char *l_finish_candidate_hash_str = dap_chain_hash_fast_to_str_new(&l_store->candidate_hash);
        debug_if(l_cs_debug, L_WARNING, "Trying to finish candidate of not the current attempt (%s but not %s)",
                                        l_current_candidate_hash_str, l_finish_candidate_hash_str);
        DAP_DEL_MULTY(l_current_candidate_hash_str, l_finish_candidate_hash_str);
        return;
    }

    if (l_store->reject_count >= l_cs_level) {
        debug_if(l_cs_debug, L_WARNING, "Trying to finish rejected candidate %s", dap_chain_hash_fast_to_str_static(&l_store->candidate_hash));
        return;
    }

    if (l_store->approve_count < l_cs_level) {
        debug_if(l_cs_debug, L_WARNING, "Trying to finish not properly approved candidate %s", dap_chain_hash_fast_to_str_static(&l_store->candidate_hash));
        return;
    }

    if (dap_list_length(l_store->candidate_signs) < l_cs_level) {
        debug_if(l_cs_debug, L_WARNING, "Trying to finish not properly signed candidate %s", dap_chain_hash_fast_to_str_static(&l_store->candidate_hash));
        return;
    }

    if (l_store->precommit_count < l_cs_level) {
        debug_if(l_cs_debug, L_WARNING, "Trying to finish not properly precommited candidate %s", dap_chain_hash_fast_to_str_static(&l_store->candidate_hash));
        return;
    }

    if (l_cs_debug) {
        log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu Candidate %s passed the consensus!\n"
                      "Move block %s to chains",
                        a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                            a_session->cur_round.attempt_num,
                            dap_chain_hash_fast_to_str_static(&l_store->candidate_hash),
                            dap_chain_hash_fast_to_str_static(&l_store->precommit_candidate_hash));
    }

    s_session_candidate_to_chain(a_session, &l_store->precommit_candidate_hash, l_store->candidate, l_store->candidate_size);
}

void s_session_sync_queue_add(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_message_t *a_message, size_t a_message_size)
{
    dap_return_if_fail(a_session && a_message && a_message_size);

    void *l_message_copy = DAP_DUP_SIZE_RET_IF_FAIL(a_message, a_message_size);
    dap_chain_esbocs_sync_item_t *l_sync_item = NULL;
    HASH_FIND(hh, a_session->sync_items, &a_message->hdr.candidate_hash, sizeof(dap_hash_fast_t), l_sync_item);
    if (!l_sync_item) {
        l_sync_item = DAP_NEW_Z_RET_IF_FAIL(dap_chain_esbocs_sync_item_t, l_message_copy);
        l_sync_item->last_block_hash = a_message->hdr.candidate_hash;
        HASH_ADD(hh, a_session->sync_items, last_block_hash, sizeof(dap_hash_fast_t), l_sync_item);
    }
    void *l_tail = dap_list_last(l_sync_item->messages);
    l_sync_item->messages = dap_list_append(l_sync_item->messages, l_message_copy);
    if ( dap_list_last(l_sync_item->messages) == l_tail )
        DAP_DELETE(l_message_copy);
}

void s_session_validator_mark_online(dap_chain_esbocs_session_t *a_session, dap_chain_addr_t *a_signing_addr)
{
    dap_list_t *l_list = s_validator_check(a_signing_addr, a_session->cur_round.all_validators);
    if (l_list) {
        bool l_was_synced = ((dap_chain_esbocs_validator_t *)l_list->data)->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK;
        ((dap_chain_esbocs_validator_t *)l_list->data)->sync_status = DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK;
        if (!l_was_synced) 
            a_session->cur_round.total_validators_synced++;
        if (PVT(a_session->esbocs)->debug) {
            log_it(L_DEBUG, "Mark validator %s as online", dap_chain_hash_fast_to_str_static(&a_signing_addr->data.hash_fast));
        }
    } else {
        log_it(L_ERROR, "Can't find validator %s in validators list", dap_chain_hash_fast_to_str_static(&a_signing_addr->data.hash_fast));
    }

    dap_chain_esbocs_penalty_item_t *l_item = NULL;
    HASH_FIND(hh, a_session->penalty, a_signing_addr, sizeof(*a_signing_addr), l_item);
    int l_key_state = dap_chain_net_srv_stake_key_delegated(a_signing_addr);
    bool l_inactive = l_key_state == -1;
    if (l_inactive && l_list && s_esbocs_auto_lift_enabled(a_session->chain)) {
        // Pre-v2 simplification: an accepted START_SYNC from a delegated but
        // inactive key is enough to lift it - clear the replicated penalty
        // record and reactivate the stake entry immediately. Consensus version
        // 2+ disables this branch and keeps the directive vote/72h penalty.
        char *l_penalty_group = s_get_penalty_group(a_session->chain->net_id);
        char *l_key_str = dap_strdup(dap_chain_addr_to_str_static(a_signing_addr));
        int l_del_rc = (l_penalty_group && l_key_str)
                ? dap_global_db_del_sync(l_penalty_group, l_key_str)
                : DAP_GLOBAL_DB_RC_ERROR;
        if (l_del_rc == 0 || l_del_rc == DAP_GLOBAL_DB_RC_NOT_FOUND) {
            if (dap_chain_net_srv_stake_mark_validator_active(a_signing_addr, true))
                log_it(L_WARNING, "Pre-consensus-v2 era: can't reactivate validator %s in stake registry",
                       dap_chain_addr_to_str_static(a_signing_addr));
            log_it(L_NOTICE, "Pre-consensus-v2 era: automatically lifted validator %s after successful sync",
                   dap_chain_addr_to_str_static(a_signing_addr));
            if (l_item) {
                HASH_DEL(a_session->penalty, l_item);
                DAP_DELETE(l_item);
                l_item = NULL;
            }
            l_inactive = false;
        } else {
            log_it(L_WARNING, "Pre-consensus-v2 era: can't remove penalty record for validator %s (error %d), keeping it for the next sync",
                   dap_chain_addr_to_str_static(a_signing_addr), l_del_rc);
        }
        DAP_DEL_MULTY(l_penalty_group, l_key_str);
    }
    if (l_inactive && !l_item) {
        log_it(L_DEBUG, "Validator %s not in penalty list, but currently disabled", dap_chain_hash_fast_to_str_static(&a_signing_addr->data.hash_fast));
        l_item = DAP_NEW_Z_RET_IF_FAIL(dap_chain_esbocs_penalty_item_t);
        l_item->signing_addr = *a_signing_addr;
        l_item->miss_count = DAP_CHAIN_ESBOCS_PENALTY_KICK;
        HASH_ADD(hh, a_session->penalty, signing_addr, sizeof(*a_signing_addr), l_item);
    }
    if (l_item) {
        if (l_item->miss_count > DAP_CHAIN_ESBOCS_PENALTY_KICK)
            l_item->miss_count = DAP_CHAIN_ESBOCS_PENALTY_KICK;
        if (PVT(a_session->esbocs)->debug) {
            log_it(L_DEBUG, "Decrement miss count %d for addr %s. Miss count for kick is %d",
                            l_item->miss_count, dap_chain_hash_fast_to_str_static(&a_signing_addr->data.hash_fast), DAP_CHAIN_ESBOCS_PENALTY_KICK);
        }
        if (l_item->miss_count)
            l_item->miss_count--;
        if (!l_inactive && !l_item->miss_count) {
            HASH_DEL(a_session->penalty, l_item);
            DAP_DELETE(l_item);
        }
    }
}

static void s_session_directive_process(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_directive_t *a_directive, dap_chain_hash_fast_t *a_directive_hash)
{
    if (!a_directive) {
        log_it(L_ERROR, "Invalid arguments in s_session_directive_process");
        return;
    }
    if (a_directive->size != s_directive_calc_size(a_directive->type)) {
        log_it(L_ERROR, "Invalid directive size %u (expected %u)",
               a_directive->size, s_directive_calc_size(a_directive->type));
        return;
    }
    bool l_vote_for = false;
    switch (a_directive->type) {
    case DAP_CHAIN_ESBOCS_DIRECTIVE_KICK:
    case DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT: {
        dap_tsd_t *l_tsd = (dap_tsd_t *)a_directive->tsd;
        if (l_tsd->size != sizeof(dap_chain_addr_t)) {
            log_it(L_ERROR, "Invalid directive TSD size %u (expected %zu)",
                   l_tsd->size, sizeof(dap_chain_addr_t));
            return;
        }
        dap_chain_addr_t *l_voting_addr = (dap_chain_addr_t *)l_tsd->data;
        if (l_voting_addr->net_id.uint64 != a_session->chain->net_id.uint64) {
            log_it(L_WARNING, "Got directive to %s for invalid network id 0x%"DAP_UINT64_FORMAT_x
                                    " (current network id is 0x%"DAP_UINT64_FORMAT_x,
                                        a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK ? "KICK" : "LIFT",
                                            l_voting_addr->net_id.uint64, a_session->chain->net_id.uint64);
            return;
        }
        int l_status = dap_chain_net_srv_stake_key_delegated(l_voting_addr);
        if (l_status == 0) {
            log_it(L_WARNING, "Trying to put to the vote directive type %s for non delegated key %s",
                                    a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK ? "KICK" : "LIFT",
                                    dap_chain_hash_fast_to_str_static(&l_voting_addr->data.hash_fast));
            return;
        }
        dap_chain_esbocs_penalty_item_t *l_item = NULL;
        HASH_FIND(hh, a_session->penalty, l_voting_addr, sizeof(*l_voting_addr), l_item);
        if (l_status == 1) { // Key is active
            if (a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK) {
                if (l_item && l_item->miss_count >= DAP_CHAIN_ESBOCS_PENALTY_KICK)
                    l_vote_for = true;
            } else { // a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT
                if (!l_item || l_item->miss_count < DAP_CHAIN_ESBOCS_PENALTY_KICK)
                    l_vote_for = true;
            }
        } else { // l_status == -1 // Key is inactive
            if (a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT) {
                if (l_item && l_item->miss_count == 0)
                    l_vote_for = true;
            } else { // a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK
                if (!l_item || l_item->miss_count != 0)
                    l_vote_for = true;
            }
        }
    }
    default:;
    }

    if (PVT(a_session->esbocs)->debug) {
        log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu Send VOTE %s directive %s",
                            a_session->chain->net_name, a_session->chain->name, a_session->cur_round.id,
                                    a_session->cur_round.attempt_num, l_vote_for ? "FOR" : "AGAINST",
                                    dap_chain_hash_fast_to_str_static(a_directive_hash));
    }
    a_session->cur_round.directive_hash = *a_directive_hash;
    a_session->cur_round.directive = DAP_DUP_SIZE(a_directive, a_directive->size);

    s_session_state_change(a_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_VOTING, dap_time_now());

    // Process early received directive votes
    const uint8_t l_message_types[] = {
        DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR,
        DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST
    };
    s_session_process_unprocessed_messages(a_session, a_directive_hash, l_message_types, sizeof(l_message_types));
    // Send own vote
    uint8_t l_type = l_vote_for ? DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR : DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST;
    s_message_send(a_session, l_type, a_directive_hash, NULL, 0, a_session->cur_round.all_validators,
                   DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
}

static int s_session_directive_apply(dap_chain_esbocs_directive_t *a_directive, dap_hash_fast_t *a_directive_hash, dap_chain_esbocs_t* a_esbocs)
{
    if (!a_directive) {
        log_it(L_ERROR, "Can't apply NULL directive");
        return -1;
    }
    switch (a_directive->type) {
    case DAP_CHAIN_ESBOCS_DIRECTIVE_KICK:
    case DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT: {
        dap_chain_addr_t *l_key_addr = (dap_chain_addr_t *)((dap_tsd_t *)a_directive->tsd)->data;
        int l_status = dap_chain_net_srv_stake_key_delegated(l_key_addr);
        if (l_status == 0) {
            log_it(L_WARNING, "Invalid key %s with directive type %s applying",
                dap_chain_addr_to_str_static(l_key_addr), a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK ?
                                        "KICK" : "LIFT");
            return -3;
        }
        char *l_penalty_group = s_get_penalty_group(l_key_addr->net_id);
        char *l_key_str = strdup(dap_chain_addr_to_str_static(l_key_addr));
        if (l_status == 1 && a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK) {
            // Offline will be set in gdb notifier for aim of sync supporting
            dap_global_db_set(l_penalty_group, l_key_str, NULL, 0, false, NULL, 0);
            log_it(L_MSG, "Applied %s directive to exclude validator %s with pkey hash %s from consensus",
                            dap_chain_hash_fast_to_str_static(a_directive_hash), l_key_str,
                                dap_chain_hash_fast_to_str_static(&l_key_addr->data.hash_fast));
        } else if (l_status == -1 && a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_LIFT) {
            // Online will be set in gdb notifier for aim of sync supporting
            dap_global_db_del(l_penalty_group, l_key_str, NULL, 0);
            log_it(L_MSG, "Applied %s directive to include validator %s with pkey hash %s in consensus",
                            dap_chain_hash_fast_to_str_static(a_directive_hash), l_key_str,
                                dap_chain_hash_fast_to_str_static(&l_key_addr->data.hash_fast));
        } else {
            log_it(L_MSG, "No need to apply directive %s. Validator %s with pkey hash %s already %s consensus",
                            dap_chain_hash_fast_to_str_static(a_directive_hash), l_key_str,
                                dap_chain_hash_fast_to_str_static(&l_key_addr->data.hash_fast),
                                a_directive->type == DAP_CHAIN_ESBOCS_DIRECTIVE_KICK ?
                                    "excluded from" : "included in");
        }
        DAP_DEL_MULTY(l_penalty_group, l_key_str);
        break;
    }
    default:
        log_it(L_ERROR, "Unknown directive type %hu to apply", a_directive->type);
        return -2;
    }
    return 0;
}

DAP_STATIC_INLINE bool s_block_is_emergency(dap_chain_block_t *a_block, size_t a_block_size)
{
    return dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_EMERGENCY);
}

// Lock-free on purpose: the emergency list mutates under pvt->state_lock, and
// the callers either hold it already (the decree handlers, write side) or take
// the read lock around this call (block verification, CLI listing).
static dap_list_t *s_check_emergency_rights(dap_chain_esbocs_t *a_esbocs, dap_chain_addr_t *a_signing_addr)
{
    for (dap_list_t *it = PVT(a_esbocs)->emergency_validator_addrs; it; it = it->next) {
        dap_chain_addr_t *l_authorized_pkey = it->data;
        if ( !l_authorized_pkey ) {
            log_it(L_ERROR, "Invalid emergency validator address in list");
            continue;
        }
        if (dap_hash_fast_compare(&l_authorized_pkey->data.hash_fast, &a_signing_addr->data.hash_fast))
            return it;
    }
    return NULL;
}

static bool s_check_signing_rights(dap_chain_esbocs_t *a_esbocs, dap_chain_block_t *a_block, size_t a_block_size,
                                   dap_chain_addr_t *a_signing_addr, bool a_first_sign)
{
    uint8_t *l_sync_attempt_ptr = dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_SYNC_ATTEMPT);
    if (!l_sync_attempt_ptr) {
        log_it(L_ERROR, "Can't get block metadata for SYNC_ATTEMPT");
        return false;
    }
    uint64_t l_sync_attempt; memcpy(&l_sync_attempt, l_sync_attempt_ptr, sizeof(l_sync_attempt));
    if (!l_sync_attempt) {
        // Block metadata is attacker-controlled: sync_attempt == 0 would wrap
        // the skip count below to UINT64_MAX and hang the proc thread forever
        log_it(L_ERROR, "Zero SYNC_ATTEMPT in block metadata, reject");
        return false;
    }
    uint8_t l_round_attempt = 0;
    if (a_first_sign) {
        uint8_t *l_round_attempt_ptr = dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_ROUND_ATTEMPT);
        if (!l_round_attempt_ptr) {
            log_it(L_ERROR, "Can't get block metadata for ROUND_ATTEMPT");
            return false;
        }
        l_round_attempt = *l_round_attempt_ptr;
        if (!l_round_attempt) {
            // round_attempt == 0 wraps the list index to (uint64)-1 and NULL-derefs
            log_it(L_ERROR, "Zero ROUND_ATTEMPT in block metadata, reject");
            return false;
        }
    }
    dap_hash_fast_t l_prev_hash = {};
    dap_hash_fast_t *l_prev_hash_ptr = (dap_hash_fast_t *)dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_PREV);
    if (l_prev_hash_ptr)
        l_prev_hash = *l_prev_hash_ptr;
    else if (!dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_GENESIS)) {
        log_it(L_ERROR, "Can't get block metadata for PREV_HASH");
        return false;
    }
    uint16_t *l_excluded_list = (uint16_t *)dap_chain_block_meta_get(a_block, a_block_size, DAP_CHAIN_BLOCK_META_EXCLUDED_KEYS);
    if (!l_excluded_list) {
        log_it(L_ERROR, "Can't get block metadata for EXCLUDED_KEYS");
        return false;
    }
    dap_list_t *l_allowed_validators_list = s_get_validators_list(a_esbocs, &l_prev_hash, l_sync_attempt - 1,
                                                                  l_excluded_list + 1, *l_excluded_list);
    if (!l_allowed_validators_list) {
        log_it(L_ERROR, "Can't get block allowed validators list");
        return false;
    }
    if (a_first_sign) {
        size_t l_list_len = dap_list_length(l_allowed_validators_list);
        if (!l_list_len || l_list_len < l_round_attempt) {
            log_it(L_ERROR, "Round attempt %hhu is greater than length of allowed validators list %zu",
                                                l_round_attempt, l_list_len);
            return false;
        }
        dap_list_t *l_chosen = dap_list_nth(l_allowed_validators_list, l_round_attempt - 1);
        if (!l_chosen || !l_chosen->data) {
            log_it(L_ERROR, "No chosen validator for round attempt %hhu", l_round_attempt);
            return false;
        }
        dap_chain_esbocs_validator_t *l_chosen_validator = l_chosen->data;
        if (dap_hash_fast_compare(&l_chosen_validator->signing_addr.data.hash_fast, &a_signing_addr->data.hash_fast))
            return true;
        return false;
    }
    return s_validator_check(a_signing_addr, l_allowed_validators_list);
}

struct esbocs_msg_args {
    dap_stream_node_addr_t addr_from;
    dap_chain_esbocs_session_t *session;
    size_t message_size;
    byte_t message[];
};

static bool s_process_incoming_message(void *a_arg)
{
    struct esbocs_msg_args *l_args = a_arg;
    if (!atomic_load_explicit(&l_args->session->stopping, memory_order_acquire))
        s_session_packet_in(l_args->session, &l_args->addr_from, l_args->message, l_args->message_size);
    else
        debug_if(PVT(l_args->session->esbocs)->debug_more, L_DEBUG,
                 "Drop queued message for net:%s chain:%s because session is stopping",
                 l_args->session->chain->net_name, l_args->session->chain->name);
    s_session_release_after_callback(l_args->session);
    DAP_DELETE(l_args);
    return false;
}

static bool s_stream_ch_packet_in(dap_stream_ch_t *a_ch, void *a_arg)
{
    dap_stream_ch_pkt_t *l_ch_pkt = (dap_stream_ch_pkt_t *)a_arg;
    if (!l_ch_pkt)
        return false;
    dap_chain_esbocs_message_t *l_message = (dap_chain_esbocs_message_t *)l_ch_pkt->data;
    size_t l_message_size = l_ch_pkt->hdr.data_size;
    // Validate the payload size BEFORE reading the header fields: the old code
    // memcpy'd the ~100-byte header first and over-read short packets
    if (l_message_size < sizeof(dap_chain_esbocs_message_t) ||
            l_message_size > DAP_CHAIN_ATOM_MAX_SIZE + PKT_SIGN_N_HDR_OVERHEAD) {
        log_it(L_WARNING, "Invalid message size %zu, drop this packet", l_message_size);
        return false;
    }
    s_esbocs_message_hdr_view_t l_message_hdr = s_esbocs_message_hdr_view_get(l_message);
    // The uint64 header sizes are attacker-controlled: a plain sum can wrap and
    // pass the exact-equality test, sending the sign pointer far out of bounds
    uint64_t l_expected_size = 0;
    if (__builtin_add_overflow((uint64_t)sizeof(*l_message), l_message_hdr.sign_size, &l_expected_size) ||
            __builtin_add_overflow(l_expected_size, l_message_hdr.message_size, &l_expected_size) ||
            l_expected_size != (uint64_t)l_message_size) {
        log_it(L_WARNING, "Invalid message size %zu, drop this packet", l_message_size);
        return false;
    }
    dap_chain_net_id_t l_message_net_id = {};
    memcpy(&l_message_net_id, &l_message_hdr.net_id_uint64, sizeof(l_message_net_id));
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_message_net_id);
    if (!l_net) {
        log_it(L_WARNING, "Can't find net with ID 0x%" DAP_UINT64_FORMAT_x, l_message_hdr.net_id_uint64);
        return false;
    }
    if (dap_chain_net_get_state(l_net) == NET_STATE_OFFLINE) {
        log_it(L_MSG, "Reject packet because net %s is offline", l_net->pub.name);
        a_ch->stream->esocket->flags |= DAP_SOCK_SIGNAL_CLOSE;
        return false;
    }
    if (l_message_hdr.recv_addr_uint64 != g_node_addr.uint64) {
        dap_stream_node_addr_t l_recv_addr = {};
        memcpy(&l_recv_addr, &l_message_hdr.recv_addr_uint64, sizeof(l_recv_addr));
        log_it(L_WARNING, "Wrong packet destination address" NODE_ADDR_FP_STR, NODE_ADDR_FP_ARGS_S(l_recv_addr));
        return false;
    }
    dap_chain_esbocs_session_t *l_session = NULL;
    bool l_callback_acquired = false;
    pthread_rwlock_rdlock(&s_session_items_lock);
    l_session = s_session_items_find_by_net_id_unsafe(l_net->pub.id);
    if (l_session)
        l_callback_acquired = s_session_try_acquire_for_callback(l_session);
    pthread_rwlock_unlock(&s_session_items_lock);
    if (!l_session) {
        log_it(L_WARNING, "Session for net %s not found", l_net->pub.name);
        a_ch->stream->esocket->flags |= DAP_SOCK_SIGNAL_CLOSE;
        return false;
    }
    if (!l_callback_acquired) {
        log_it(L_MSG, "Drop packet for net %s because ESBOCS session is stopping", l_net->pub.name);
        return false;
    }
    if (!s_protocol_version_is_supported(l_message_hdr.version)) {
        debug_if(PVT(l_session->esbocs)->debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                            " Message is rejected - unsupported protocol version %hu",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message_hdr.version);
        s_session_release_after_callback(l_session);
        return false;
    }
    debug_if(PVT(l_session->esbocs)->debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive pkt type:0x%x from addr:"NODE_ADDR_FP_STR", my_addr:"NODE_ADDR_FP_STR"",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_session->cur_round.attempt_num, l_message_hdr.type,
                                        NODE_ADDR_FP_ARGS_S(a_ch->stream->node), NODE_ADDR_FP_ARGS_S(l_session->my_addr));
    struct esbocs_msg_args *l_args = DAP_NEW_SIZE(struct esbocs_msg_args, sizeof(struct esbocs_msg_args) + l_message_size);
    if (!l_args) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        s_session_release_after_callback(l_session);
        return false;
    }
    *l_args = (struct esbocs_msg_args){ a_ch->stream->node, l_session, l_message_size };
    memcpy(l_args->message, l_message, l_message_size);
    if (dap_proc_thread_callback_add(l_session->proc_thread, s_process_incoming_message, l_args)) {
        s_session_release_after_callback(l_session);
        DAP_DELETE(l_args);
        return false;
    }
    return true;
}

/**
 * @brief s_session_packet_in
 * @param a_arg
 * @param a_sender_node_addr
 * @param a_data_hash
 * @param a_data
 * @param a_data_size
 */
static void s_session_packet_in(dap_chain_esbocs_session_t *a_session, dap_chain_node_addr_t *a_sender_node_addr, uint8_t *a_data, size_t a_data_size)
{
    dap_chain_esbocs_session_t *l_session = a_session;
    dap_chain_esbocs_message_t *l_message = (dap_chain_esbocs_message_t *)a_data;
    s_esbocs_message_hdr_view_t l_message_hdr = s_esbocs_message_hdr_view_get(l_message);
    bool l_cs_debug = PVT(l_session->esbocs)->debug;
    uint16_t l_cs_level = PVT(l_session->esbocs)->min_validators_count;
    uint8_t l_message_type = l_message_hdr.type;
    uint8_t l_message_attempt_num = l_message_hdr.attempt_num;
    uint16_t l_message_version = l_message_hdr.version;
    uint64_t l_message_round_id = l_message_hdr.round_id;
    size_t l_message_data_size = l_message_hdr.message_size;
    void *l_message_data = l_message->msg_n_sign;
    dap_chain_hash_fast_t *l_candidate_hash = &l_message_hdr.candidate_hash;
    dap_sign_t *l_sign = (dap_sign_t *)(l_message_data + l_message_data_size);
    size_t l_sign_size = l_message_hdr.sign_size;
    dap_chain_esbocs_round_t *l_round = &l_session->cur_round;
    dap_chain_addr_t l_signing_addr;
    char l_validator_addr_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {0};
    dap_chain_hash_fast_t l_data_hash = {};
    uint16_t l_prev_peer_version = 0;

    dap_hash_fast(l_message, a_data_size, &l_data_hash);

    if (a_sender_node_addr) { //Process network messages only
        if (l_message_hdr.chain_id_uint64 != l_session->chain->id.uint64) {
            debug_if(l_cs_debug, L_MSG, "Invalid chain ID %"DAP_UINT64_FORMAT_U, l_message_hdr.chain_id_uint64);
            return;
        }
        // check hash message dup
        dap_chain_esbocs_message_item_t *l_message_item_temp = NULL;
        HASH_FIND(hh, l_round->message_items, &l_data_hash, sizeof(dap_chain_hash_fast_t), l_message_item_temp);
        if (l_message_item_temp) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Message rejected: message hash is exists in chain (duplicate)",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_message_attempt_num);
            return;
        }
        uint64_t l_sign_size_zero = 0;
        memcpy((byte_t *)&l_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size), &l_sign_size_zero, sizeof(l_sign_size_zero));
        if (dap_sign_verify_all(l_sign, l_sign_size, l_message, l_message_data_size + sizeof(l_message->hdr))) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Message rejected from addr:"NODE_ADDR_FP_STR" not passed verification",
                                            l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                                l_session->cur_round.attempt_num, NODE_ADDR_FP_ARGS(a_sender_node_addr));
            return;
        }
        uint64_t l_sign_size_restore = l_sign_size;
        memcpy((byte_t *)&l_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size), &l_sign_size_restore, sizeof(l_sign_size_restore));

        // consensus round start sync
        if (l_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC) {
            if (!dap_hash_fast_compare(l_candidate_hash, &l_session->cur_round.last_block_hash)) {
                debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U"."
                                            " Sync message with different last block hash was added to the queue",
                                                l_session->chain->net_name, l_session->chain->name,
                                                    l_session->cur_round.id);
                s_session_sync_queue_add(l_session, l_message, a_data_size);
                return;
            }
        } else if (l_message_round_id != l_session->cur_round.id) {
            // Round mismatch is now a hard drop: the per-round duplicate tables
            // are cleared on every round transition, so processing stale-round
            // APPROVE/COMMIT_SIGN messages allowed replaying an old quorum into
            // the current round. Legitimate peers resync via START_SYNC.
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                            " Message dropped: round number %"DAP_UINT64_FORMAT_U
                                                " doesn't match message's one %"DAP_UINT64_FORMAT_U,
                                                    l_session->chain->net_name, l_session->chain->name,
                                                        l_session->cur_round.id, l_session->cur_round.attempt_num,
                                                            l_session->cur_round.id, l_message_round_id);
            return;
        }
        if (l_message_type != DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC
                && l_message_attempt_num < l_session->cur_round.attempt_num) {
            // Stale-attempt messages are replayed votes from earlier attempts
            debug_if(l_cs_debug, L_MSG, "Drop message with stale attempt %hhu < %hhu",
                     l_message_attempt_num, l_session->cur_round.attempt_num);
            return;
        }

        dap_chain_addr_fill_from_sign(&l_signing_addr, l_sign, l_session->chain->net_id);
        l_prev_peer_version = s_session_peer_version_get(l_session, &l_signing_addr);
        s_session_peer_version_set(l_session, &l_signing_addr, l_message_version);
        debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                 "Incoming %s from %s msg_v=%hu peer_version %hu -> %hu",
                 s_voting_msg_type_to_str(l_message_type),
                 dap_chain_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_message_version,
                 l_prev_peer_version, s_session_peer_version_get(l_session, &l_signing_addr));
        // check messages chain
        dap_chain_esbocs_message_item_t *l_chain_message, *l_chain_message_tmp;
        HASH_ITER(hh, l_round->message_items, l_chain_message, l_chain_message_tmp) {
            bool l_same_type = l_chain_message->message->hdr.type == l_message_type ||
                    (l_chain_message->message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE &&
                        l_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT) ||
                    (l_chain_message->message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT &&
                        l_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE) ||
                    (l_chain_message->message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR &&
                        l_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST) ||
                    (l_chain_message->message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST &&
                        l_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR);
            if (l_same_type && dap_chain_addr_compare(&l_chain_message->signing_addr, &l_signing_addr) &&
                    dap_hash_fast_compare(&l_chain_message->message->hdr.candidate_hash, l_candidate_hash)) {
                if (l_message_type != DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC || // Not sync or same sync attempt
                        s_sync_params_attempt_get(l_message_data) ==
                        s_sync_params_attempt_get(l_chain_message->message->msg_n_sign)) {
                    debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                                " Message rejected: duplicate message %s",
                                                    l_session->chain->net_name, l_session->chain->name,
                                                        l_session->cur_round.id, l_message_attempt_num,
                                                            s_voting_msg_type_to_str(l_message_type));
                    return;
                }
            }
        }
        s_message_chain_add(l_session, l_message, a_data_size, &l_data_hash, &l_signing_addr);
    } else
        dap_chain_addr_fill_from_sign(&l_signing_addr, l_sign, l_session->chain->net_id);

    // Process local & network messages
    if (l_cs_debug)
        dap_chain_hash_fast_to_str_do(&l_signing_addr.data.hash_fast, l_validator_addr_str);

    bool l_not_in_list = false;
    switch (l_message_type) {
    case DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC:
        // Add local sync messages, cause a round clear
        if (!a_sender_node_addr)
            s_message_chain_add(l_session, l_message, a_data_size, &l_data_hash, &l_signing_addr);
        // A kicked validator is lifted only when its peers accept START_SYNC
        // again: the round counts it as synced, the miss counter drops and that
        // is what issues the LIFT directive. Requiring an ACTIVE stake here made
        // one kick last the whole ESBOCS_PENALTY_TTL - the kicked node is
        // delegated but inactive (-1), so every peer dropped its messages and
        // the counter never moved (a routine 10-25 min reload cost 72h of
        // penalty). In the pre-v2 era any delegated key is accepted (5.7
        // compatibility); consensus version 2+ activates the corrected active-
        // stake requirement. Inactive keys stay out of candidate selection
        // (get_validators(only_active)), so this changes liveness bookkeeping
        // only, not who produces blocks.
        {
            // PoA networks have no stake records at all (s_callback_new only
            // delegates the auth certs into the stake service when !poa_mode),
            // so a stake-state check would reject every peer's START_SYNC and
            // the round could never leave the sync stage. Membership in the
            // configured committee is the PoA equivalent of a stake check.
            if (PVT(l_session->esbocs)->poa_mode) {
                l_not_in_list = !s_validator_check(&l_signing_addr, l_session->cur_round.all_validators);
                break;
            }
            int l_key_state = dap_chain_net_srv_stake_key_delegated(&l_signing_addr);
            // Pre-v2 era keeps the 5.7 rule (any delegated key, including an
            // inactive one, may announce START_SYNC); consensus version 2+
            // requires an active delegated stake.
            l_not_in_list = !dap_chain_protocol_start_sync_key_accepted(
                    dap_chain_esbocs_rule_in_force_at(l_session->chain,
                                        DAP_CHAIN_RULE_STRICT_START_SYNC, 0),
                    l_key_state);
        }
        break;
    case DAP_CHAIN_ESBOCS_MSG_TYPE_DIRECTIVE:
    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR:
    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST:
        // Accept all active synced validators
        l_not_in_list = !s_validator_check_synced(&l_signing_addr, l_session->cur_round.all_validators);
        break;
    default:
        // Accept only current round synced validators
        l_not_in_list = !s_validator_check_synced(&l_signing_addr, l_session->cur_round.validators_list);
        break;
    }
    if (l_not_in_list) {
        debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                    " Message rejected: validator key:%s not in the current validators list or not synced yet",
                                        l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                            l_message_attempt_num, l_validator_addr_str);
        return;
    }

    switch (l_message_type) {
    case DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC: {
        if (l_message_data_size != sizeof(struct sync_params)) {
            log_it(L_WARNING, "Invalid START_SYNC message size");
            break;
        }
        uint64_t l_sync_attempt = s_sync_params_attempt_get(l_message_data);
        debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                    " Receive START_SYNC: from validator:%s, sync attempt %"DAP_UINT64_FORMAT_U,
                                        l_session->chain->net_name, l_session->chain->name, l_message_round_id,
                                            l_validator_addr_str, l_sync_attempt);
        if (s_session_penalty_hash_refresh_needed(l_session))
            s_session_penalty_hash_recalc(l_session);
        dap_global_db_driver_hash_t l_msg_hash = s_sync_params_db_hash_get(l_message_data);
        dap_global_db_driver_hash_t l_session_hash = l_message_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY ?
                l_session->db_hash_legacy : l_session->db_hash;
        if (!PVT(l_session->esbocs)->emergency_mode &&
                dap_global_db_driver_hash_compare(&l_msg_hash, &l_session_hash)) {
            debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                     "START_SYNC hash mismatch from %s: msg_v=%hu msg_hash=%s local_hash=%s",
                     dap_chain_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_message_version,
                     dap_global_db_driver_hash_print(l_msg_hash),
                     dap_global_db_driver_hash_print(l_session_hash));
            if (l_message_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY &&
                    !s_protocol_version_is_supported(l_prev_peer_version)) {
                dap_list_t *l_all_validator_list = s_validator_check(&l_signing_addr, l_session->cur_round.all_validators);
                if (l_all_validator_list) {
                    dap_chain_esbocs_validator_t *l_sender_validator = l_all_validator_list->data;
                    debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                             "Send START_SYNC probe v%u to %s after legacy mismatch",
                             DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT,
                             dap_chain_hash_fast_to_str_static(&l_sender_validator->signing_addr.data.hash_fast));
                    s_session_send_startsync_hash(l_session, &l_session->cur_round.last_block_hash,
                                                  l_sender_validator, l_session->db_hash,
                                                  DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
                }
            }
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", sync_attempt %"DAP_UINT64_FORMAT_U
                                        " SYNC message is rejected cause DB hash mismatch",
                                           l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                               l_session->cur_round.sync_attempt);
            dap_list_t *l_reject_list = s_validator_check(&l_signing_addr, l_session->cur_round.validators_list);
            if (l_reject_list) {
                dap_chain_esbocs_validator_t *l_rejected = l_reject_list->data;
                if (l_rejected->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_NONE) {
                    l_rejected->sync_status = DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_REJECTED;
                    l_session->cur_round.validators_rejected_count++;
                    s_session_check_sync_complete(l_session);
                }
            }
            break;
        }
        if (l_sync_attempt != l_session->cur_round.sync_attempt) {
            if (l_sync_attempt < l_session->cur_round.sync_attempt) {
                 debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                             " SYNC message is rejected because current sync attempt %"DAP_UINT64_FORMAT_U
                                             " is greater than meassage sync attempt %"DAP_UINT64_FORMAT_U,
                                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                                    l_session->cur_round.sync_attempt, l_sync_attempt);
                 break;
            } else {
                uint64_t l_attempts_miss = l_sync_attempt - l_session->cur_round.sync_attempt;
                uint32_t l_attempts_miss_max = UINT16_MAX; // TODO calculate it rely on last block aceeption time & min round duration
                if (l_attempts_miss > l_attempts_miss_max) {
                    debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                                " SYNC message is rejected - too much sync attempt difference %"DAP_UINT64_FORMAT_U,
                                                   l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                                       l_attempts_miss);
                    break;
                } else if (l_session->round_fast_forward) {
                    debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                                " SYNC message is rejected - round already in fast-forward state",
                                                   l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id);
                    break;
                } else if (l_session->cur_round.store_items) {
                    debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                                " SYNC fast-forward skipped, round has candidate in progress",
                                                   l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id);
                    break;
                } else {
                    debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U
                                                " SYNC message sync attempt %"DAP_UINT64_FORMAT_U" is greater than"
                                                " current round sync attempt %"DAP_UINT64_FORMAT_U" so fast-forward this round",
                                                   l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                                       l_sync_attempt, l_session->cur_round.sync_attempt);
                    s_session_sync_backoff_decrease(l_session, "fast_forward_sync_attempt");
                    // Process this message in new round, it will increment current sync attempt
                    s_session_sync_queue_add(l_session, l_message, a_data_size);
                    l_session->round_fast_forward = true;
                    l_session->cur_round.id = l_message_round_id - 1;
                    l_session->cur_round.sync_attempt = l_sync_attempt - 1;
                    s_session_try_round_new(l_session);
                }
            }
        } else if (!l_session->cur_round.sync_sent) { // Send it immediately, if was not sent yet
            bool l_reply_probe_sent = false;
            dap_list_t *l_all_validator_list = s_validator_check(&l_signing_addr, l_session->cur_round.all_validators);
            if (!s_protocol_version_is_supported(l_prev_peer_version) && l_all_validator_list) {
                dap_chain_esbocs_validator_t *l_sender_validator = l_all_validator_list->data;
                debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                         "Reply START_SYNC probe v%u to %s (unknown peer version)",
                         DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT,
                         dap_chain_hash_fast_to_str_static(&l_sender_validator->signing_addr.data.hash_fast));
                s_session_send_startsync_hash(l_session, &l_session->cur_round.last_block_hash,
                                              l_sender_validator, l_session->db_hash,
                                              DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
                l_reply_probe_sent = true;
            }
            if (l_all_validator_list) {
                dap_chain_esbocs_validator_t *l_sender_validator = l_all_validator_list->data;
                if (!l_reply_probe_sent) {
                    uint16_t l_reply_version = s_protocol_version_is_supported(l_prev_peer_version) ?
                            s_session_peer_version_resolve(l_session, l_sender_validator, DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY) :
                            DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT;
                    dap_global_db_driver_hash_t l_reply_hash = l_reply_version == DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY ?
                            l_session->db_hash_legacy : l_session->db_hash;
                    debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                             "Reply START_SYNC to %s with v%hu (prev_peer_v=%hu) hash=%s",
                             dap_chain_hash_fast_to_str_static(&l_sender_validator->signing_addr.data.hash_fast),
                             l_reply_version, l_prev_peer_version, dap_global_db_driver_hash_print(l_reply_hash));
                    s_session_send_startsync_hash(l_session, &l_session->cur_round.last_block_hash,
                                                  l_sender_validator, l_reply_hash, l_reply_version);
                }
            }
            debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                     "Broadcast START_SYNC after reply, skip sender %s",
                     dap_chain_hash_fast_to_str_static(&l_signing_addr.data.hash_fast));
            s_session_send_startsync_with_unknown_version(l_session, DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_LEGACY, &l_signing_addr);
        } else if (!s_protocol_version_is_supported(l_prev_peer_version)) {
            dap_list_t *l_all_validator_list = s_validator_check(&l_signing_addr, l_session->cur_round.all_validators);
            if (l_all_validator_list) {
                dap_chain_esbocs_validator_t *l_sender_validator = l_all_validator_list->data;
                debug_if(PVT(l_session->esbocs)->debug_more, L_DEBUG,
                         "Reply START_SYNC probe v%u to %s after sync_sent (unknown peer version)",
                         DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT,
                         dap_chain_hash_fast_to_str_static(&l_sender_validator->signing_addr.data.hash_fast));
                s_session_send_startsync_hash(l_session, &l_session->cur_round.last_block_hash,
                                              l_sender_validator, l_session->db_hash,
                                              DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
            }
        }

        s_session_validator_mark_online(l_session, &l_signing_addr);
        dap_list_t *l_list = s_validator_check(&l_signing_addr, l_session->cur_round.validators_list);
        if (!l_list)
            break;
        dap_chain_esbocs_validator_t *l_validator = l_list->data;
        if (l_validator->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_NONE) {
            l_validator->sync_status = DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK;
            l_session->cur_round.validators_synced_count++;
            s_session_sync_backoff_decrease(l_session, "start_sync_validator_synced");
            s_session_check_sync_complete(l_session);
        }
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_SUBMIT: {
        uint8_t *l_candidate = l_message_data;
        size_t l_candidate_size = l_message_data_size;
        // update last submitted candidate timestamp
        l_session->esbocs->last_submitted_candidate_timestamp = dap_time_now();
        // check for NULL candidate
        if (!l_candidate_size || dap_hash_fast_is_blank(&l_message->hdr.candidate_hash)) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Receive SUBMIT candidate NULL",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_message->hdr.attempt_num);
            if (l_session->state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC
                    && dap_chain_addr_compare(&l_session->cur_round.attempt_submit_validator, &l_signing_addr))
                s_session_attempt_new(l_session);
            break;
        }
        // check submission rights
        if (s_block_is_emergency((dap_chain_block_t *)l_candidate, l_candidate_size)) {
            if (!s_check_emergency_rights(l_session->esbocs, &l_signing_addr)) {
                debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                            " Decline emergency SUBMIT candidate from not authorized validator %s",
                                                l_session->chain->net_name, l_session->chain->name,
                                                    l_session->cur_round.id, l_message->hdr.attempt_num,
                                                        l_validator_addr_str);
                break;
            }
            l_session->cur_round.attempt_submit_validator = l_signing_addr;
        }
        // check candidate hash
        dap_chain_hash_fast_t l_check_hash;
        dap_hash_fast(l_candidate, l_candidate_size, &l_check_hash);
        if (!dap_hash_fast_compare(&l_check_hash, l_candidate_hash)) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Decline SUBMIT candidate with broken hash",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_message->hdr.attempt_num);
            break;
        }
        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive SUBMIT candidate %s, size %zu",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash), l_candidate_size);
        }

        dap_chain_esbocs_store_t *l_store = NULL;
        HASH_FIND(hh, l_session->cur_round.store_items, l_candidate_hash, sizeof(dap_chain_hash_fast_t), l_store);
        if (l_store) {
            log_it(L_WARNING, "Duplicate candidate: %s", dap_chain_hash_fast_to_str_static(l_candidate_hash));
            break;
        }

        // store for new candidate
        l_store = DAP_NEW_Z(dap_chain_esbocs_store_t);
        if (!l_store) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return;
        }
        l_store->candidate_size = l_candidate_size;
        l_store->candidate_hash = *l_candidate_hash;
        l_store->candidate = DAP_DUP_SIZE(l_candidate, l_candidate_size);

        // save new block candidate
        HASH_ADD(hh, l_session->cur_round.store_items, candidate_hash, sizeof(dap_hash_fast_t), l_store);
        // check it and send APPROVE/REJECT
        if (dap_chain_addr_compare(&l_session->cur_round.attempt_submit_validator, &l_signing_addr)
                || (l_session->state == DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_PROC
                    && s_validator_check(&l_signing_addr, l_session->cur_round.validators_list))) {
            l_session->cur_round.attempt_submit_validator = l_signing_addr;
            l_session->cur_round.attempt_candidate_hash = *l_candidate_hash;
            s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_SIGNS, dap_time_now());
            s_session_candidate_verify(l_session, l_store->candidate, l_store->candidate_size, &l_store->candidate_hash);
        }
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE:
    case DAP_CHAIN_ESBOCS_MSG_TYPE_REJECT: {
        dap_chain_esbocs_store_t *l_store = NULL;
        bool l_approve = l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_APPROVE;
        HASH_FIND(hh, l_session->cur_round.store_items, l_candidate_hash, sizeof(dap_chain_hash_fast_t), l_store);
        if (!l_store) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                " Receive %s message for unknown candidate %s, process it later",
                                   l_session->chain->net_name, l_session->chain->name,
                                       l_session->cur_round.id, l_message->hdr.attempt_num,
                                            l_approve ? "APPROVE" : "REJECT", dap_chain_hash_fast_to_str_static(l_candidate_hash));
            dap_chain_esbocs_message_item_t *l_unprocessed_item = NULL;
            HASH_FIND(hh, l_round->message_items, &l_data_hash, sizeof(dap_chain_hash_fast_t), l_unprocessed_item);
            if (l_unprocessed_item)
                l_unprocessed_item->unprocessed = true;
            break;
        }

        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive %s: candidate %s",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message->hdr.attempt_num, l_approve ? "APPROVE" : "REJECT", dap_chain_hash_fast_to_str_static(l_candidate_hash));
        }
        if (l_approve && ++l_store->approve_count >= l_cs_level && !l_store->decide_approve &&
                dap_hash_fast_compare(&l_session->cur_round.attempt_candidate_hash, l_candidate_hash)) {
            l_store->decide_approve = true;
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Candidate %s approved by minimum number of validators, let's sign it",
                        l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                            l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
            size_t l_offset = dap_chain_block_get_sign_offset(l_store->candidate, l_store->candidate_size);
            dap_sign_t *l_candidate_sign = dap_sign_create(PVT(l_session->esbocs)->blocks_sign_key,
                                            l_store->candidate, l_offset + sizeof(l_store->candidate->hdr));
            size_t l_candidate_sign_size = dap_sign_get_size(l_candidate_sign);
            s_message_send(l_session, DAP_CHAIN_ESBOCS_MSG_TYPE_COMMIT_SIGN, l_candidate_hash,
                           l_candidate_sign, l_candidate_sign_size, l_session->cur_round.validators_list,
                           DAP_CHAIN_ESBOCS_PROTOCOL_VERSION_CURRENT);
            DAP_DELETE(l_candidate_sign);
        }
        if (!l_approve && ++l_store->reject_count >= l_cs_level && !l_store->decide_reject &&
                dap_hash_fast_compare(&l_session->cur_round.attempt_candidate_hash, l_candidate_hash)) {
            l_store->decide_reject = true;
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Candidate %s rejected by minimum number of validators, attempt failed",
                        l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                            l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
            s_session_attempt_new(l_session);
        }
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_COMMIT_SIGN: {
        if (l_message_data_size < sizeof(dap_sign_t)) {
            log_it(L_WARNING, "Wrong commit_sign message size, have %zu bytes for candidate sign section"
                                " when requires at least %zu bytes",
                                  l_message_data_size, sizeof(dap_sign_t));
            break;
        }
        dap_sign_t *l_candidate_sign = (dap_sign_t *)l_message_data;
        size_t l_candidate_sign_size = dap_sign_get_size(l_candidate_sign);
        if (l_candidate_sign_size != l_message_data_size) {
            log_it(L_WARNING, "Wrong commit_sign message size, have %zu bytes for candidate sign section"
                                " when requires %zu bytes",
                                  l_candidate_sign_size, l_message_data_size);
            break;
        }

        dap_chain_esbocs_store_t *l_store = NULL;
        HASH_FIND(hh, l_session->cur_round.store_items, l_candidate_hash, sizeof(dap_chain_hash_fast_t), l_store);
        if (!l_store) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                " Receive COMMIT_SIGN message for unknown candidate %s, process it later",
                                    l_session->chain->net_name, l_session->chain->name,
                                        l_session->cur_round.id, l_message->hdr.attempt_num,
                                            dap_chain_hash_fast_to_str_static(l_candidate_hash));
            dap_chain_esbocs_message_item_t *l_unprocessed_item = NULL;
            HASH_FIND(hh, l_round->message_items, &l_data_hash, sizeof(dap_chain_hash_fast_t), l_unprocessed_item);
            if (l_unprocessed_item)
                l_unprocessed_item->unprocessed = true;
            break;
        }
        dap_list_t *l_list = s_validator_check(&l_signing_addr, l_session->cur_round.validators_list);
        if (!l_list) {
            log_it(L_WARNING, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                " Decline COMMIT_SIGN message for validator %s not present in current validator's list",
                                    l_session->chain->net_name, l_session->chain->name,
                                        l_session->cur_round.id, l_message->hdr.attempt_num,
                                            l_validator_addr_str);
            break;
        }
        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive COMMIT_SIGN: candidate %s",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
        }
        // check candidate's sign
        size_t l_offset = dap_chain_block_get_sign_offset(l_store->candidate, l_store->candidate_size);
        int l_sign_verified = dap_sign_verify_by_pkey(l_candidate_sign, l_store->candidate,
                                                l_offset + sizeof(l_store->candidate->hdr), s_get_pkey(l_candidate_sign, l_session->chain->net_id));
        if (l_sign_verified != 0) {
            log_it(L_WARNING, "Candidate: %s sign is incorrect: code %d", dap_chain_hash_fast_to_str_static(l_candidate_hash), l_sign_verified);
            break;
        }
        l_store->candidate_signs = dap_list_append(l_store->candidate_signs,
                                                   DAP_DUP_SIZE(l_candidate_sign, l_candidate_sign_size));
        if (dap_list_length(l_store->candidate_signs) == l_round->validators_synced_count) {
            if (PVT(l_session->esbocs)->debug)
                log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                              " Candidate %s collected signs of all synced validators",
                                    l_session->chain->net_name, l_session->chain->name, l_round->id,
                                        l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash));
            s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_WAIT_FINISH, dap_time_now());
        }
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_DIRECTIVE: {
#ifndef DAP_CHAIN_CS_ESBOCS_DIRECTIVE_SUPPORT
        debug_if(l_cs_debug, L_MSG, "Directive processing is disabled");
        break;
#endif
        if (l_session->cur_round.directive) {
            log_it(L_WARNING, "Only one directive can be processed by round");
            break;
        }
        dap_chain_esbocs_directive_t *l_directive = l_message_data;
        size_t l_directive_size = l_message_data_size;
        if (l_directive_size < sizeof(dap_chain_esbocs_directive_t) || l_directive_size != l_directive->size) {
            log_it(L_WARNING, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                              " Receive DIRECTIVE with invalid size %zu)",
                                    l_session->chain->net_name, l_session->chain->name,
                                        l_session->cur_round.id, l_message->hdr.attempt_num,
                                            l_directive_size);
            break;
        }
        // check directive hash
        dap_chain_hash_fast_t l_directive_hash;
        dap_hash_fast(l_directive, l_directive_size, &l_directive_hash);
        if (!dap_hash_fast_compare(&l_directive_hash, l_candidate_hash)) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        " Receive DIRECTIVE hash broken",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_message->hdr.attempt_num);
            break;
        }
        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive DIRECTIVE hash %s, size %zu",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message->hdr.attempt_num, dap_chain_hash_fast_to_str_static(l_candidate_hash), l_directive_size);
        }
        l_session->esbocs->last_directive_vote_timestamp = dap_time_now();
        s_session_directive_process(l_session, l_directive, &l_directive_hash);
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR:
    case DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST: {
#ifndef DAP_CHAIN_CS_ESBOCS_DIRECTIVE_SUPPORT
        debug_if(l_cs_debug, L_MSG, "Directive processing is disabled");
        break;
#endif
        if (dap_hash_fast_is_blank(l_candidate_hash)) {
            log_it(L_WARNING, "Receive VOTE %s for empty directive",
                                    l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR ?
                                        "FOR" : "AGAINST");
            break;
        }
        if (!dap_hash_fast_compare(&l_session->cur_round.directive_hash, l_candidate_hash)) {
            debug_if(l_cs_debug, L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                                        "Received VOTE %s unknown directive, it will be processed later",
                                            l_session->chain->net_name, l_session->chain->name,
                                                l_session->cur_round.id, l_message->hdr.attempt_num,
                                                    l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR ?
                                                        "FOR" : "AGAINST");
            dap_chain_esbocs_message_item_t *l_unprocessed_item = NULL;
            HASH_FIND(hh, l_round->message_items, &l_data_hash, sizeof(dap_chain_hash_fast_t), l_unprocessed_item);
            if (l_unprocessed_item)
                l_unprocessed_item->unprocessed = true;
            break;
        }
        if (l_cs_debug) {
            log_it(L_MSG, "net:%s, chain:%s, round:%"DAP_UINT64_FORMAT_U", attempt:%hhu."
                            " Receive VOTE %s directive %s",
                                l_session->chain->net_name, l_session->chain->name, l_session->cur_round.id,
                                    l_message->hdr.attempt_num, l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR ?
                                    "FOR" : "AGAINST", dap_chain_hash_fast_to_str_static(l_candidate_hash));
        }
        if (l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_FOR) {
            if (!l_session->cur_round.directive_applied &&
                    ++l_session->cur_round.votes_for_count * 3 >=
                        dap_list_length(l_session->cur_round.all_validators) * 2) {
                s_session_directive_apply(l_session->cur_round.directive, &l_session->cur_round.directive_hash, l_session->esbocs);
                l_session->cur_round.directive_applied = true;
                s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS, dap_time_now());
            }
        } else // l_message->hdr.type == DAP_CHAIN_ESBOCS_MSG_TYPE_VOTE_AGAINST
            if (++l_session->cur_round.votes_against_count * 3 >=
                    dap_list_length(l_session->cur_round.all_validators) * 2)
                s_session_state_change(l_session, DAP_CHAIN_ESBOCS_SESSION_STATE_PREVIOUS, dap_time_now());
    } break;

    case DAP_CHAIN_ESBOCS_MSG_TYPE_PRE_COMMIT:
        s_session_candidate_precommit(l_session, l_message);
    default:
        break;
    }
}

static void s_message_send_single(dap_chain_esbocs_session_t *a_session, dap_chain_esbocs_validator_t *a_validator,
                                  uint8_t a_message_type, uint16_t a_protocol_version, dap_hash_fast_t *a_block_hash,
                                  const void *a_data, size_t a_data_size)
{
    size_t l_message_size = sizeof(dap_chain_esbocs_message_hdr_t) + a_data_size;
    dap_chain_esbocs_message_t *l_message = DAP_NEW_Z_SIZE_RET_IF_FAIL(dap_chain_esbocs_message_t, l_message_size);
    *l_message = (dap_chain_esbocs_message_t) {
        .hdr = (dap_chain_esbocs_message_hdr_t) { 
            .version = a_protocol_version,
            .type = a_message_type, 
            .attempt_num = a_session->cur_round.attempt_num, 
            .round_id = a_session->cur_round.id,
            .message_size = a_data_size,
            .ts_created = dap_time_now(),
            .net_id = a_session->chain->net_id,
            .chain_id = a_session->chain->id,
            .candidate_hash = *a_block_hash
        }
    };
    if (a_data && a_data_size)
        memcpy(l_message->msg_n_sign, a_data, a_data_size);
    memcpy((byte_t *)&l_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, recv_addr),
           &a_validator->node_addr, sizeof(a_validator->node_addr));
    uint64_t l_sign_size_field = 0;
    memcpy((byte_t *)&l_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size),
           &l_sign_size_field, sizeof(l_sign_size_field));
    dap_sign_t *l_sign = dap_sign_create(PVT(a_session->esbocs)->blocks_sign_key, l_message, l_message_size);
    size_t l_sign_size = dap_sign_get_size(l_sign);
    l_sign_size_field = l_sign_size;
    memcpy((byte_t *)&l_message->hdr + offsetof(dap_chain_esbocs_message_hdr_t, sign_size),
           &l_sign_size_field, sizeof(l_sign_size_field));
    dap_chain_esbocs_message_t *l_message_signed = DAP_REALLOC_RET_IF_FAIL(l_message, l_message_size + l_sign_size, l_sign, l_message);
    l_message = l_message_signed;
    memcpy(l_message->msg_n_sign + a_data_size, l_sign, l_sign_size);
    DAP_DELETE(l_sign);
    if (a_validator->node_addr.uint64 != a_session->my_addr.uint64) {
        dap_stream_ch_pkt_send_by_addr(&a_validator->node_addr, DAP_STREAM_CH_ESBOCS_ID,
                                       a_message_type, l_message, l_message_size + l_sign_size);
        DAP_DELETE(l_message);
        return;
    }
    struct esbocs_msg_args *l_args = DAP_NEW_SIZE(struct esbocs_msg_args,
                                                  sizeof(struct esbocs_msg_args) + l_message_size + l_sign_size);
    if (!l_args) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        DAP_DELETE(l_message);
        return;
    }
    l_args->addr_from = a_session->my_addr;
    l_args->session = a_session;
    l_args->message_size = l_message_size + l_sign_size;
    memcpy(l_args->message, l_message, l_message_size + l_sign_size);
    if (!s_session_try_acquire_for_callback(a_session)) {
        debug_if(PVT(a_session->esbocs)->debug_more, L_DEBUG,
                 "Drop local loopback message %s because session is stopping",
                 s_voting_msg_type_to_str(a_message_type));
        DAP_DELETE(l_args);
        DAP_DELETE(l_message);
        return;
    }
    if (dap_proc_thread_callback_add(a_session->proc_thread, s_process_incoming_message, l_args)) {
        s_session_release_after_callback(a_session);
        DAP_DELETE(l_args);
    }
    DAP_DELETE(l_message);
}

static void s_message_send(dap_chain_esbocs_session_t *a_session, uint8_t a_message_type, dap_hash_fast_t *a_block_hash,
                                    const void *a_data, size_t a_data_size, dap_list_t *a_validators,
                                    uint16_t a_unknown_peer_version)
{
    for (dap_list_t *it = a_validators; it; it = it->next) {
        dap_chain_esbocs_validator_t *l_validator = it->data;
        if ( l_validator->sync_status == DAP_CHAIN_ESBOCS_VALIDATOR_SYNC_OK || a_message_type == DAP_CHAIN_ESBOCS_MSG_TYPE_START_SYNC ) {
            uint16_t l_cached_version = s_session_peer_version_get(a_session, &l_validator->signing_addr);
            uint16_t l_protocol_version = s_session_peer_version_resolve(a_session, l_validator, a_unknown_peer_version);
            debug_if(PVT(a_session->esbocs)->debug, L_MSG, "Send pkt type 0x%x to "NODE_ADDR_FP_STR, a_message_type,
                                                           NODE_ADDR_FP_ARGS_S(l_validator->node_addr));
            debug_if(PVT(a_session->esbocs)->debug_more, L_DEBUG,
                     "Send %s to %s with v%hu (%s, cached=%hu fallback=%hu)",
                     s_voting_msg_type_to_str(a_message_type),
                     dap_chain_hash_fast_to_str_static(&l_validator->signing_addr.data.hash_fast),
                     l_protocol_version, s_protocol_version_is_supported(l_cached_version) ? "cached" : "fallback",
                     l_cached_version, a_unknown_peer_version);
            s_message_send_single(a_session, l_validator, a_message_type, l_protocol_version, a_block_hash, a_data, a_data_size);
        }
    }
}


static size_t s_callback_block_sign(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_t **a_block_ptr, size_t a_block_size)
{
    assert(a_blocks);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(a_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);
    if (!l_esbocs_pvt->blocks_sign_key) {
        log_it(L_WARNING, "Can't sign block with blocks-sign-cert in [esbocs] section");
        return 0;
    }
    if (!a_block_ptr || !(*a_block_ptr) || !a_block_size) {
        log_it(L_WARNING, "Block size or block pointer is NULL");
        return 0;
    }
    return dap_chain_block_sign_add(a_block_ptr, a_block_size, l_esbocs_pvt->blocks_sign_key);
}

static uint64_t s_get_precached_key_hash(dap_list_t **a_precached_keys_list, dap_sign_t *a_source_sign, dap_hash_fast_t *a_result)
{
    if (DAP_SIGN_GET_PKEY_HASHING_FLAG(a_source_sign->header.hash_type))
        return !dap_sign_get_pkey_hash(a_source_sign, a_result);

    bool l_found = false;
    struct precached_key *l_key = NULL;
    dap_list_t *l_cur;
    for (l_cur = *a_precached_keys_list; l_cur; l_cur = l_cur->next) {
        l_key = (struct precached_key*)l_cur->data;
        if (l_key->pkey_size == a_source_sign->header.sign_pkey_size &&
                !memcmp(l_key->sign_pkey, dap_sign_get_pkey(a_source_sign, NULL), l_key->pkey_size)) {
            l_found = true;
            l_key->frequency++;
            break;
        }
    }
    if (l_found) {
        if (a_result)
            *a_result = l_key->pkey_hash;
        uint64_t l_freq = l_key->frequency;
        while (l_cur != *a_precached_keys_list) {
            struct precached_key* l_prev_key = (struct precached_key*)l_cur->prev->data;
            if (l_key->frequency > l_prev_key->frequency) {
                l_cur->prev->data = l_cur->data;
                l_cur->data = l_prev_key;
                l_key = l_prev_key;
                l_cur = l_cur->prev;
            } else
                break;
        }
        return l_freq;
    }
    struct precached_key *l_key_new = DAP_NEW_Z_SIZE(struct precached_key,
                                                   sizeof(struct precached_key) + a_source_sign->header.sign_pkey_size);
    l_key_new->pkey_size = a_source_sign->header.sign_pkey_size;
    l_key_new->frequency = 0;
    memcpy(l_key_new->sign_pkey, dap_sign_get_pkey(a_source_sign, NULL), l_key_new->pkey_size);
    if (DAP_SIGN_GET_PKEY_HASHING_FLAG(a_source_sign->header.hash_type)) {
        memcpy(&l_key_new->pkey_hash, l_key_new->sign_pkey, sizeof(dap_hash_fast_t));
    } else {
        dap_sign_get_pkey_hash(a_source_sign, &l_key_new->pkey_hash);
    }
    *a_precached_keys_list = dap_list_append(*a_precached_keys_list, l_key_new);
    if (a_result)
        *a_result = l_key_new->pkey_hash;
    return 0;
}

static int s_callback_block_verify(dap_chain_cs_blocks_t *a_blocks, dap_chain_block_t *a_block, dap_hash_fast_t *a_block_hash, size_t a_block_size, uint64_t a_block_num)
{
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(a_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);

    if (l_esbocs->session && l_esbocs->session->processing_candidate == a_block) {
        // It's a block candidate, don't check signs
        if (a_block->hdr.version <= 1) {
            log_it(L_ERROR, "Block %s has version %d, which is not supported", dap_hash_fast_to_str_static(a_block_hash), a_block->hdr.version);
            return -3;
        }
        if (l_esbocs->callback_presign && !l_esbocs->callback_presign(a_block)) {
            log_it(L_WARNING, "Block %s has invalid custom metadata", dap_hash_fast_to_str_static(a_block_hash));
            return -5;
        }
        return 0;
    }

    size_t l_block_size = a_block_size; // /* Can't calc it for many old bugged blocks */ dap_chain_block_get_size(a_block);
    size_t l_signs_count = 0;
    size_t l_offset = dap_chain_block_get_sign_offset(a_block, l_block_size);
    dap_sign_t **l_signs = dap_sign_get_unique_signs(a_block->meta_n_datum_n_sign+l_offset,
                                            l_block_size-sizeof(a_block->hdr)-l_offset, &l_signs_count);
    if (!l_signs_count){
        log_it(L_ERROR, "No any signatures at all for block %s", dap_hash_fast_to_str_static(a_block_hash));
        DAP_DELETE(l_signs);
        return -2;
    }

    // The threshold in force when this block was produced, not today's: a replay
    // applies every MIN_VALIDATORS decree of the zerochain before the main chain,
    // and the committee of 2024 blocks was smaller than the current one. The block's
    // own timestamp is the era key; live verification of a new block reads the
    // latest era (its time is later than every recorded change).
    pthread_rwlock_rdlock(&l_esbocs_pvt->state_lock);
    uint16_t l_min_validators_era = s_esbocs_minval_at_locked(l_esbocs_pvt, a_block->hdr.ts_created);
    pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
    if (l_signs_count < l_min_validators_era) {
        log_it(L_ERROR, "Corrupted block  %s: not enough signs: %zu of %hu", dap_hash_fast_to_str_static(a_block_hash),
                                    l_signs_count, l_min_validators_era);
        DAP_DELETE(l_signs);
        return -1;
    }

    bool l_block_is_emergency = s_block_is_emergency(a_block, l_block_size);
    // Committee-metadata enforcement window: after the operator-set cutoff a
    // block without SYNC_ATTEMPT metadata is rejected (old history still loads).
    // Emergency blocks are exempt: in emergency mode the committee metadata is
    // not maintained, such blocks carry the EMERGENCY metadata instead
    if (l_esbocs_pvt->require_signs_meta_since
            && (uint64_t)a_block->hdr.ts_created >= l_esbocs_pvt->require_signs_meta_since
            && !dap_chain_block_meta_get(a_block, l_block_size, DAP_CHAIN_BLOCK_META_SYNC_ATTEMPT)
            && !l_block_is_emergency) {
        log_it(L_ERROR, "Block %s created at %"DAP_UINT64_FORMAT_U" carries no sync metadata (enforced since %"DAP_UINT64_FORMAT_U")",
                dap_hash_fast_to_str_static(a_block_hash), (uint64_t)a_block->hdr.ts_created, l_esbocs_pvt->require_signs_meta_since);
        DAP_DELETE(l_signs);
        return -5;
    }

    // Parse the rest signs
    int l_ret = 0;
    uint16_t l_signs_verified_count = 0;
    size_t l_block_excl_sign_size = dap_chain_block_get_sign_offset(a_block, l_block_size) + sizeof(a_block->hdr);
    // Get the header on signing operation time
    size_t l_block_original = a_block->hdr.meta_n_datum_n_signs_size;
    dap_chain_block_t *l_block = a_blocks->chain->is_mapped
        ? DAP_DUP_SIZE(a_block, l_block_size)
        : a_block;
    l_block->hdr.meta_n_datum_n_signs_size = l_block_excl_sign_size - sizeof(l_block->hdr);
    // A block carrying the sync metadata declares its committee, so its signers are checked
    // against the committee recomputed from that metadata
    bool l_meta_present = dap_chain_block_meta_get(l_block, l_block_size, DAP_CHAIN_BLOCK_META_SYNC_ATTEMPT) != NULL;
    // Strict-era boundary comes from an unambiguous consensus milestone, never from a
    // per-block sign: historical blocks carry the committee metadata too (Backbone block
    // 108272), so metadata presence cannot decide the era. Two boundaries exist and either
    // of them turns the strict era on for blocks at/after it:
    //   * the applied consensus-version decree: strict for blocks created at/after the
    //     ts_created of the decree datum (deterministic on every replay);
    //   * the operator cutoff [esbocs] require_signs_meta_since (checked separately above).
    // Blocks older than the boundary replay with the lenient historical semantics: any
    // delegated stake (even deactivated) authorized a signer of that era.
    uint64_t l_block_ts = (uint64_t)a_block->hdr.ts_created;
    // A decree may carry an activation HEIGHT; it wins over the timestamp boundary
    // because it binds at the same chain position on every node, while the decree's
    // creation time judges blocks produced before the decree was even anchored.
    // Versioned protocol rules: each check asks the rule table at the block's
    // own position; a height boundary from the decree binds at that block and
    // older timestamp-only decrees keep their timestamp boundary.
    bool l_meta_rule = dap_chain_esbocs_rule_in_force_at_position(a_blocks->chain,
                                            DAP_CHAIN_RULE_COMMITTEE_METADATA, a_block_num, l_block_ts);
    bool l_signers_rule = dap_chain_esbocs_rule_in_force_at_position(a_blocks->chain,
                                            DAP_CHAIN_RULE_ACTIVE_STAKE_SIGNERS, a_block_num, l_block_ts);
    bool l_meta_cutoff = l_esbocs_pvt->require_signs_meta_since
            && l_block_ts >= l_esbocs_pvt->require_signs_meta_since;
    // In the corrected era a block without the committee metadata is forbidden
    // outright (emergency blocks are exempt: they carry the EMERGENCY metadata).
    if (l_meta_rule && !l_meta_present && !l_block_is_emergency) {
        log_it(L_ERROR, "Block %s created at %"DAP_UINT64_FORMAT_U" carries no committee metadata: "
                        "forbidden by consensus version %"DAP_UINT64_FORMAT_U" decree",
                dap_hash_fast_to_str_static(a_block_hash), l_block_ts,
                l_esbocs_pvt->consensus_version);
        DAP_DELETE(l_signs);
        if (a_blocks->chain->is_mapped)
            DAP_DELETE(l_block);
        return -5;
    }
    bool l_signs_check_required = l_signers_rule || l_meta_cutoff;
    for (size_t i = 0; i < l_signs_count; i++) {
        dap_sign_t *l_sign = l_signs[i];
        dap_chain_addr_t l_signing_addr = { .net_id = a_blocks->chain->net_id };
        s_get_precached_key_hash(&l_esbocs_pvt->precached_keys, l_sign, &l_signing_addr.data.hash_fast);
        if (!l_esbocs_pvt->poa_mode) {
             // Signer stake check, era-aware. In the strict era (at/after the
             // consensus boundary) a signer must hold an ACTIVE delegated stake.
             // Historical blocks before the boundary keep the original semantics:
             // only a fully absent stake rejected the signer - validators of that
             // era did sign while their stakes were already deactivated, and the
             // chain must replay (Backbone block 108272, prod 2026-10).
             bool l_stake_invalid = l_signs_check_required
                 ? dap_chain_net_srv_stake_key_delegated(&l_signing_addr) != 1
                 : !dap_chain_net_srv_stake_key_delegated(&l_signing_addr);
             if (l_stake_invalid) {
                if (l_esbocs_pvt->debug) {
                    char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                    log_it(L_ATT, "Unknown PoS signer %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                }
                if (!i && l_signs_check_required) {
                    // In the strict era the first sign must belong to the delegated
                    // submitter: skipping it with `continue` bypassed the designated-
                    // submitter check. Before the consensus boundary the lenient
                    // historical path is kept (the first signer of an old block may
                    // be absent from the stake registry entirely, the remaining
                    // verified signs decide - Backbone block 108272)
                    l_ret = -5;
                    break;
                }
                continue;
            }
        } else {
            // Compare signature with auth_certs
            if (!s_validator_check(&l_signing_addr, l_esbocs_pvt->poa_validators)) {
                if (l_esbocs_pvt->debug) {
                    char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                    log_it(L_ATT, "Unknown PoA signer %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                }
                if (!i && l_signs_check_required) {
                    // Strict era only, same as the PoS path: before the consensus
                    // boundary a first signer outside the current auth_certs list
                    // (e.g. an old certificate rotation) is skipped as before
                    l_ret = -5;
                    break;
                }
                continue;
            }
        }
        if (i == 0) {
            // The emergency list is mutated by decree handlers and the snapshot
            // load under state_lock; this verify thread takes it for the read.
            bool l_is_emergency_validator = false;
            if (l_block_is_emergency) {
                pthread_rwlock_rdlock(&l_esbocs_pvt->state_lock);
                l_is_emergency_validator = s_check_emergency_rights(l_esbocs, &l_signing_addr) != NULL;
                pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
            }
            if (l_block_is_emergency && !l_is_emergency_validator) {
                if (l_esbocs_pvt->debug) {
                    char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                    log_it(L_ATT, "Restricted emergency block submitter %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                }
                l_ret = -5;
                break;
            } else if (!l_block_is_emergency && l_signs_check_required &&
                       !s_check_signing_rights(l_esbocs, l_block, l_block_size, &l_signing_addr, true)) {
                if (l_esbocs_pvt->debug) {
                    char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                    log_it(L_ATT, "Restricted block submitter %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                }
                l_ret = -5;
                break;
            }
        } else {
            if (l_block_is_emergency) {
                // Emergency block signer must be an emergency validator or a member of the
                // declared committee
                bool l_is_emergency_validator = false;
                pthread_rwlock_rdlock(&l_esbocs_pvt->state_lock);
                l_is_emergency_validator = s_check_emergency_rights(l_esbocs, &l_signing_addr) != NULL;
                pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
                if (!l_is_emergency_validator && l_signs_check_required &&
                        !s_check_signing_rights(l_esbocs, l_block, l_block_size, &l_signing_addr, false)) {
                    if (l_esbocs_pvt->debug) {
                        char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                        dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                        log_it(L_ATT, "Restricted emergency block signer %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                    }
                    l_ret = -5;
                    break;
                }
            } else if (l_signs_check_required &&
                    !s_check_signing_rights(l_esbocs, l_block, l_block_size, &l_signing_addr, false)) {
                if (l_esbocs_pvt->debug) {
                    char l_block_hash_str[DAP_HASH_FAST_STR_SIZE];
                    dap_hash_fast_to_str(a_block_hash, l_block_hash_str, DAP_HASH_FAST_STR_SIZE);
                    log_it(L_ATT, "Restricted block signer %s for block %s", dap_hash_fast_to_str_static(&l_signing_addr.data.hash_fast), l_block_hash_str);
                }
                l_ret = -5;
                break;
            }
        }
        if (!dap_sign_verify_by_pkey(l_sign, l_block, l_block_excl_sign_size, s_get_pkey(l_sign, l_esbocs->chain->net_id)))
            l_signs_verified_count++;
    }
    DAP_DELETE(l_signs);
    // Restore the original header
    if ( a_blocks->chain->is_mapped )
        DAP_DELETE(l_block);
    else
        l_block->hdr.meta_n_datum_n_signs_size = l_block_original;
    if (l_signs_verified_count < l_min_validators_era) {
        debug_if(l_esbocs_pvt->debug, L_ERROR, "Corrupted block %s: not enough authorized signs: %u of %u",
                    dap_hash_fast_to_str_static(a_block_hash), l_signs_verified_count, l_min_validators_era);
        return l_ret ? l_ret : -4;
    }
    return 0;
}

static char *s_esbocs_decree_put(dap_chain_datum_decree_t *a_decree, dap_chain_net_t *a_net)
{
    // Put the transaction to mempool or directly to chains
    size_t l_decree_size = dap_chain_datum_decree_get_size(a_decree);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_DECREE, a_decree, l_decree_size);
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_chain_type(a_net, CHAIN_TYPE_DECREE);
    if (!l_chain) {
        return NULL;
    }
    // Processing will be made according to autoprocess policy
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, "hex");
    DAP_DELETE(l_datum);
    return l_ret;
}

static dap_chain_datum_decree_t *s_esbocs_decree_set_min_validators_count(dap_chain_net_t *a_net, dap_chain_t *a_chain,
                                                                          uint256_t a_value, dap_cert_t *a_cert)
{
    size_t l_total_tsd_size = sizeof(dap_tsd_t) + sizeof(uint256_t);
    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, a_chain->id,
                                                                    *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree)
        return NULL;
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_STAKE_MIN_VALIDATORS_COUNT;
    dap_tsd_write(l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_STAKE_MIN_SIGNERS_COUNT, &a_value, sizeof(uint256_t));
    return dap_chain_datum_decree_sign_in_cycle(&a_cert, l_decree, 1, NULL);
}

static dap_chain_datum_decree_t *s_esbocs_decree_set_empty_block_every_times(dap_chain_net_t *a_net, dap_chain_t *a_chain,
                                                                          uint16_t a_value, dap_cert_t *a_cert)
{
    size_t l_total_tsd_size = sizeof(dap_tsd_t) + sizeof(uint16_t);
    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, a_chain->id,
                                                                    *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree)
        return NULL;
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_EMPTY_BLOCKGEN;
    dap_tsd_write(l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_BLOCKGEN_PERIOD, &a_value, sizeof(uint16_t));
    return dap_chain_datum_decree_sign_in_cycle(&a_cert, l_decree, 1, NULL);
}

static dap_chain_datum_decree_t *s_esbocs_decree_set_signs_check(dap_chain_net_t *a_net, dap_chain_t *a_chain,
                                                                 bool a_enable, dap_cert_t *a_cert)
{
    size_t l_total_tsd_size = sizeof(dap_tsd_t) + sizeof(uint8_t);
    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, a_chain->id,
                                                                    *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree)
        return NULL;
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_CHECK_SIGNS_STRUCTURE;
    uint8_t l_data = a_enable ? 1 : 0;
    dap_tsd_write(l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_ACTION, &l_data, sizeof(uint8_t));
    return dap_chain_datum_decree_sign_in_cycle(&a_cert, l_decree, 1, NULL);
}

// Mean block interval over the last a_span blocks, 0 when the chain has too little
// history to measure it. A height scheduled from a time interval is only as good as
// the cadence it is derived from, and the configured round timings are nominal.
static uint64_t s_esbocs_block_interval_sec(dap_chain_t *a_chain, uint64_t a_span)
{
    uint64_t l_tip = 0;
    dap_chain_hash_fast_t l_tip_hash = {};
    if (!dap_chain_cs_blocks_get_tip(a_chain, &l_tip, &l_tip_hash) || l_tip <= 1)
        return 0;
    uint64_t l_span = a_span < l_tip - 1 ? a_span : l_tip - 1;
    if (!l_span)
        return 0;
    dap_chain_hash_fast_t l_old_hash = {};
    if (!dap_chain_cs_blocks_hash_by_num(a_chain, l_tip - l_span, &l_old_hash))
        return 0;
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_block_cache_t *l_tip_bc = dap_chain_block_cache_get_by_hash(l_blocks, &l_tip_hash);
    dap_chain_block_cache_t *l_old_bc = dap_chain_block_cache_get_by_hash(l_blocks, &l_old_hash);
    if (!l_tip_bc || !l_old_bc || !l_tip_bc->ts_created || l_tip_bc->ts_created <= l_old_bc->ts_created)
        return 0;
    uint64_t l_avg = (uint64_t)(l_tip_bc->ts_created - l_old_bc->ts_created) / l_span;
    return l_avg ? l_avg : 1;
}

static dap_chain_datum_decree_t *s_esbocs_decree_set_consensus_version(dap_chain_net_t *a_net, dap_chain_t *a_chain,
                                                                       uint64_t a_version, uint64_t a_activate_height,
                                                                       uint64_t a_activate_ts, dap_cert_t *a_cert)
{
    size_t l_total_tsd_size = sizeof(dap_tsd_t) + sizeof(uint64_t)
            + (a_activate_height ? sizeof(dap_tsd_t) + sizeof(uint64_t) : 0);
    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, a_chain->id,
                                                                    *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree)
        return NULL;
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_CONSENSUS_VERSION;
    // The datum's timestamp stays the compatibility boundary: builds that predate the
    // height field compare blocks against it, so the creator sets it to the moment the
    // activation height is expected to be reached.
    if (a_activate_ts)
        l_decree->header.ts_created = (dap_time_t)a_activate_ts;
    dap_tsd_write(l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_CONSENSUS_VERSION,
                  &a_version, sizeof(uint64_t));
    if (a_activate_height) {
        dap_tsd_t *l_version_tsd = (dap_tsd_t *)l_decree->data_n_signs;
        dap_tsd_write(l_decree->data_n_signs + dap_tsd_size(l_version_tsd),
                      DAP_CHAIN_DATUM_DECREE_TSD_TYPE_CONSENSUS_VERSION_HEIGHT,
                      &a_activate_height, sizeof(uint64_t));
    }
    return dap_chain_datum_decree_sign_in_cycle(&a_cert, l_decree, 1, NULL);
}

static dap_chain_datum_decree_t *s_esbocs_decree_set_emergency_validator(dap_chain_net_t *a_net, dap_chain_t *a_chain,
                                                                         dap_hash_fast_t *a_pkey_hash, dap_sign_type_t a_sign_type,
                                                                         bool a_add, dap_cert_t *a_cert)
{
    size_t l_total_tsd_size = sizeof(dap_tsd_t) * 3 + sizeof(uint8_t) + sizeof(uint32_t) + sizeof(dap_hash_fast_t);
    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, a_chain->id,
                                                                    *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree)
        return NULL;
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_EMERGENCY_VALIDATORS;
    uint8_t l_data = a_add ? 1 : 0;
    byte_t *l_ptr = dap_tsd_write(l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_ACTION, &l_data, sizeof(uint8_t));
    uint32_t l_type_numeric = a_sign_type.type;
    l_ptr = dap_tsd_write(l_ptr, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_SIGNATURE_TYPE, &l_type_numeric, sizeof(uint32_t));
    dap_tsd_write(l_ptr, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_HASH, a_pkey_hash, sizeof(dap_hash_fast_t));
    return dap_chain_datum_decree_sign_in_cycle(&a_cert, l_decree, 1, NULL);
}

static void s_print_emergency_validators(json_object *json_obj_out, dap_list_t *a_validator_addrs, int a_version)
{
    json_object *json_arr_validators = json_object_new_array();
    size_t i=1;
    for (dap_list_t *it = a_validator_addrs; it; it = it->next, i++) {
        json_object *json_obj_validator = json_object_new_object();
        dap_chain_addr_t *l_addr = it->data;
        json_object_object_add(json_obj_validator, a_version == 1 ? "#" : "num", json_object_new_uint64(i));
        json_object_object_add(json_obj_validator, a_version == 1 ? "addr hash" : "addr_hash", json_object_new_string(dap_chain_hash_fast_to_str_static(&l_addr->data.hash_fast)));
        json_object_array_add(json_arr_validators, json_obj_validator);
    }
    json_object_object_add(json_obj_out, a_version == 1 ? "Current emergency validators list" : "current_emergency_validators_list", json_arr_validators);
}

/**
 * @brief
 * parse and execute cellframe-node-cli esbocs commands
 * @param argc arguments count
 * @param argv array with arguments
 * @param arg_func
 * @param str_reply
 * @return
 */
static int s_cli_esbocs(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    int l_arg_index = 1;
    dap_chain_net_t *l_chain_net = NULL;
    dap_chain_t *l_chain = NULL;
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
        
    if (dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &l_arg_index, a_argc, a_argv, &l_chain, &l_chain_net,
                                                                CHAIN_TYPE_ANCHOR))
        return -3;
    const char *l_chain_type = dap_chain_get_cs_type(l_chain);
    if (strcmp(l_chain_type, DAP_CHAIN_ESBOCS_CS_TYPE_STR)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHAIN_TYPE_ERR,"Type of chain \"%s\" is not block. Chain with current consensus \"%s\" is not supported by this command",
                        l_chain->name, l_chain_type);
            return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHAIN_TYPE_ERR;
    }
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(l_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_chain_esbocs_pvt_t *l_esbocs_pvt = PVT(l_esbocs);

    enum {
        SUBCMD_UNDEFINED = 0,
        SUBCMD_MIN_VALIDATORS_COUNT,
        SUBCMD_CHECK_SIGNS_STRUCTURE,
        SUBCMD_CONSENSUS_VERSION,
        SUBCMD_EMERGENCY_VALIDATOR,
        SUBCMD_STATUS,
        SUBCMD_EMPTY_BLOCKGEN_PERIOD
    } l_subcmd = SUBCMD_UNDEFINED;
    const char *l_subcmd_strs[] = {
        [SUBCMD_UNDEFINED] = NULL,
        [SUBCMD_MIN_VALIDATORS_COUNT] = "min_validators_count",
        [SUBCMD_CHECK_SIGNS_STRUCTURE] = "check_signs_structure",
        [SUBCMD_CONSENSUS_VERSION] = "consensus_version",
        [SUBCMD_EMERGENCY_VALIDATOR] = "emergency_validators",
        [SUBCMD_STATUS] = "status",
        [SUBCMD_EMPTY_BLOCKGEN_PERIOD] = "empty_block_every_times"
    };

    const size_t l_subcmd_str_count = sizeof(l_subcmd_strs) / sizeof(char *);
    const char *l_subcmd_str_arg = NULL;
    // Parse commands
    for (size_t i = 1; i < l_subcmd_str_count; i++) {
        if (dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, l_arg_index + 1, l_subcmd_strs[i], &l_subcmd_str_arg)) {
            l_subcmd = i;
            break;
        }
    }
    dap_cert_t *l_poa_cert = NULL;
    l_arg_index++;
    bool l_subcommand_show = false, l_subcommand_add = false;
    if (l_subcmd) {
        if ((dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "set") > 0 && l_subcmd == SUBCMD_MIN_VALIDATORS_COUNT) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "enable") > 0 && l_subcmd == SUBCMD_CHECK_SIGNS_STRUCTURE) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "disable") > 0 && l_subcmd == SUBCMD_CHECK_SIGNS_STRUCTURE) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "-value") > 0 && l_subcmd == SUBCMD_CONSENSUS_VERSION) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "add") > 0 && l_subcmd == SUBCMD_EMERGENCY_VALIDATOR) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "remove") > 0 && l_subcmd == SUBCMD_EMERGENCY_VALIDATOR) ||
                (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "set") > 0 && l_subcmd == SUBCMD_EMPTY_BLOCKGEN_PERIOD))
        {
            if (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "enable") != -1 ||
                    dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "add") != -1)
                l_subcommand_add = true;
            const char *l_cert_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-cert", &l_cert_str);
            if (!l_cert_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR,"Command '%s' requires parameter -cert", l_subcmd_strs[l_subcmd]);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR;
            }
            l_poa_cert = dap_cert_find_by_name(l_cert_str);
            if (!l_poa_cert) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CERT_ERR,"Specified certificate not found");
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CERT_ERR;
            }
            if (!l_poa_cert->enc_key || !l_poa_cert->enc_key->priv_key_data) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_PVT_KEY_ERR,"Specified certificate doesn't contain a private key");
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_PVT_KEY_ERR;
            }
        } else if (dap_cli_server_cmd_check_option(a_argv, l_arg_index, l_arg_index + 1, "show") > 0)
            l_subcommand_show = true;
        else if (l_subcmd != SUBCMD_STATUS)
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_UNKNOWN,"Unrecognized subcommand '%s'", a_argv[l_arg_index]);
    }

    int ret = 0;
    // Do subcommand action
    switch (l_subcmd) {

    case SUBCMD_MIN_VALIDATORS_COUNT: {        
        if (!l_subcommand_show) {
            const char *l_value_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-val_count", &l_value_str);
            if (!l_value_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR,"Command '%s' requires parameter -val_count", l_subcmd_strs[l_subcmd]);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR;
            }
            uint256_t l_value = dap_uint256_scan_uninteger(l_value_str);
            if (IS_ZERO_256(l_value)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_UNREC_COM_ERR,"Unrecognized number in '-val_count' param");
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_UNREC_COM_ERR;
            }
            dap_chain_datum_decree_t *l_decree = s_esbocs_decree_set_min_validators_count(
                                                    l_chain_net, l_chain, l_value, l_poa_cert);
            char *l_decree_hash_str = NULL;
            if (l_decree && (l_decree_hash_str = s_esbocs_decree_put(l_decree, l_chain_net))) {
                json_object * json_obj_out = json_object_new_object();
                json_object_object_add(json_obj_out,"status", json_object_new_string("Minimum validators count has been set"));
                json_object_object_add(json_obj_out, a_version == 1 ? "decree hash" : "decree_hash", json_object_new_string(l_decree_hash_str));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
                DAP_DEL_MULTY(l_decree, l_decree_hash_str);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_MINVALSET_ERR,"Minimum validators count setting failed");
                DAP_DEL_Z(l_decree);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_MINVALSET_ERR;
            }
        } else{
            json_object * json_obj_out = json_object_new_object();
            json_object_object_add(json_obj_out, a_version == 1 ? "Minimum validators count" : "min_validators_count", json_object_new_uint64(l_esbocs_pvt->min_validators_count));
            json_object_array_add(*a_json_arr_reply, json_obj_out);
        }            
    } break;

    case SUBCMD_EMPTY_BLOCKGEN_PERIOD: {        
        if (!l_subcommand_show) {
            const char *l_value_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-round_count", &l_value_str);
            if (!l_value_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR,"Command '%s' requires parameter -round_count", l_subcmd_strs[l_subcmd]);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_PARAM_ERR;
            }
            uint16_t l_value = strtoul(l_value_str, NULL, 10);
            dap_chain_datum_decree_t *l_decree = s_esbocs_decree_set_empty_block_every_times(
                                                    l_chain_net, l_chain, l_value, l_poa_cert);
            char *l_decree_hash_str = NULL;
            if (l_decree && (l_decree_hash_str = s_esbocs_decree_put(l_decree, l_chain_net))) {
                json_object * json_obj_out = json_object_new_object();
                json_object_object_add(json_obj_out,"status", json_object_new_string("Blockgen period has been set"));
                json_object_object_add(json_obj_out, a_version == 1 ? "decree hash" : "decree_hash", json_object_new_string(l_decree_hash_str));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
                DAP_DEL_MULTY(l_decree, l_decree_hash_str);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_BLOCKGEN_PERIOD_ERR,"Blockgen period setting failed");
                DAP_DEL_Z(l_decree);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_BLOCKGEN_PERIOD_ERR;
            }
        } else{
            json_object * json_obj_out = json_object_new_object();
            json_object_object_add(json_obj_out, "empty_block_every_times", json_object_new_uint64(l_esbocs_pvt->empty_block_every_times));
            json_object_array_add(*a_json_arr_reply, json_obj_out);
        }            
    } break;

    case SUBCMD_CHECK_SIGNS_STRUCTURE: {
        json_object * json_obj_out = json_object_new_object();
        if (!l_subcommand_show) {
            dap_chain_datum_decree_t *l_decree = s_esbocs_decree_set_signs_check(l_chain_net, l_chain, l_subcommand_add, l_poa_cert);
            char *l_decree_hash_str = NULL;
            if (l_decree && (l_decree_hash_str = s_esbocs_decree_put(l_decree, l_chain_net))) {
                json_object_object_add(json_obj_out, a_version == 1 ? "Checking signs structure has been" : "sig_check_status", l_subcommand_add ? json_object_new_string("enabled") : json_object_new_string("disabled"));
                json_object_object_add(json_obj_out, a_version == 1 ? "Decree hash" : "decree_hash", json_object_new_string(l_decree_hash_str));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
                DAP_DEL_MULTY(l_decree, l_decree_hash_str);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,"Checking signs structure setting failed");
                DAP_DEL_Z(l_decree);
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
        } else{
            json_object_object_add(json_obj_out, a_version == 1 ? "Checking signs structure is" : "sig_check_status", l_esbocs_pvt->check_signs_structure ? json_object_new_string("enabled") : json_object_new_string("disabled"));
            json_object_array_add(*a_json_arr_reply, json_obj_out);
        }            
    } break;

    case SUBCMD_CONSENSUS_VERSION: {
        json_object * json_obj_out = json_object_new_object();
        if (!l_subcommand_show) {
            const char *l_version_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-value", &l_version_str);
            if (!l_version_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                       "Command '%s' requires parameter -value <consensus_version>", l_subcmd_strs[l_subcmd]);
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
            uint64_t l_version = strtoull(l_version_str, NULL, 10);
            if (l_version < dap_chain_protocol_min_version()) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                       "Consensus version must be >= %" DAP_UINT64_FORMAT_U
                                       " (version 1 is the pre-decree era)",
                                       dap_chain_protocol_min_version());
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
            // Activation point. A height is required for the corrected era: a decree
            // without one keeps the older timestamp boundary, and the point of this
            // command is a switch every node reaches at the same chain position.
            // -activate_block: absolute height (must be ahead of the chain).
            // -activate_in:    interval from now, converted through the measured
            //                  block cadence (fallback: the configured round timings).
            const char *l_block_str = NULL, *l_in_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-activate_block", &l_block_str);
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-activate_in", &l_in_str);
            if (!l_block_str && !l_in_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                       "Command '%s' requires -activate_in <interval> or -activate_block <height>:"
                                       " the strict era starts at a block, not at the decree's creation time",
                                       l_subcmd_strs[l_subcmd]);
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
            uint64_t l_tip_num = 0;
            dap_chain_hash_fast_t l_tip_hash = {};
            dap_chain_cs_blocks_get_tip(l_chain, &l_tip_num, &l_tip_hash);
            uint64_t l_activate_height = 0, l_activate_ts = 0, l_interval_sec = 0;
            const char *l_interval_source = "measured";
            if (l_block_str) {
                l_activate_height = strtoull(l_block_str, NULL, 10);
            } else {
                l_interval_sec = dap_chain_datum_decree_parse_interval_sec(l_in_str);
                if (!l_interval_sec) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                           "Can't parse interval '%s' (use e.g. 90s, 30m, 36h, 7d)", l_in_str);
                    json_object_put(json_obj_out);
                    return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
                }
                uint64_t l_block_interval = s_esbocs_block_interval_sec(l_chain, 2000);
                if (!l_block_interval) {
                    uint16_t l_round_delay = dap_config_get_item_uint16_default(l_chain->config, "esbocs", "new_round_delay", 10);
                    uint16_t l_attempt_timeout = dap_config_get_item_uint16_default(l_chain->config, "esbocs", "round_attempt_timeout", 10);
                    l_block_interval = (uint64_t)(l_round_delay + l_attempt_timeout);
                    l_interval_source = "config";
                }
                l_activate_height = l_tip_num + l_interval_sec / (l_block_interval ? l_block_interval : 1);
                l_activate_ts = (uint64_t)dap_time_now() + l_interval_sec;
            }
            // A height that is not ahead of the chain would make the switch judge
            // blocks already accepted with the lenient rules; the margin leaves room
            // for the anchor to be included and for the nodes to pick the decree up.
            if (l_activate_height < l_tip_num + 10) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                       "Activation block %" DAP_UINT64_FORMAT_U " must be at least 10 blocks ahead of"
                                       " the chain height %" DAP_UINT64_FORMAT_U,
                                       l_activate_height, l_tip_num);
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
            dap_chain_datum_decree_t *l_decree = s_esbocs_decree_set_consensus_version(l_chain_net, l_chain, l_version,
                                                                                      l_activate_height, l_activate_ts, l_poa_cert);
            char *l_decree_hash_str = NULL;
            if (l_decree && (l_decree_hash_str = s_esbocs_decree_put(l_decree, l_chain_net))) {
                json_object_object_add(json_obj_out, "Consensus version decree has been", json_object_new_string(l_version_str));
                json_object_object_add(json_obj_out, "Decree hash", json_object_new_string(l_decree_hash_str));
                json_object_object_add(json_obj_out, "Activation block",
                                       json_object_new_uint64(l_activate_height));
                if (l_interval_sec) {
                    json_object_object_add(json_obj_out, "Interval sec", json_object_new_uint64(l_interval_sec));
                    json_object_object_add(json_obj_out, "Block interval source",
                                           json_object_new_string(l_interval_source));
                    json_object_object_add(json_obj_out, "Activation ts",
                                           json_object_new_uint64(l_activate_ts));
                }
                json_object_object_add(json_obj_out, "Notice",
                                       json_object_new_string("anchor the decree before the activation block"));
                log_it(L_NOTICE, "Consensus version %" DAP_UINT64_FORMAT_U " decree schedules the strict era at block %"
                       DAP_UINT64_FORMAT_U " (chain height %" DAP_UINT64_FORMAT_U ", %s cadence)",
                       l_version, l_activate_height, l_tip_num, l_interval_source);
                json_object_array_add(*a_json_arr_reply, json_obj_out);
                DAP_DEL_MULTY(l_decree, l_decree_hash_str);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR,
                                       "Consensus version decree failed");
                DAP_DEL_Z(l_decree);
                json_object_put(json_obj_out);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CHECKING_ERR;
            }
        } else {
            json_object_object_add(json_obj_out, "Consensus version is",
                                   json_object_new_uint64(l_esbocs_pvt->consensus_version));
            json_object_object_add(json_obj_out, "Strict era",
                                   json_object_new_string(l_esbocs_pvt->consensus_version >= dap_chain_protocol_min_version() ? "enabled" : "not enabled"));
            json_object_object_add(json_obj_out, "Strict era since",
                                   json_object_new_uint64(l_esbocs_pvt->consensus_version_since));
            json_object_object_add(json_obj_out, "Strict era from block",
                                   json_object_new_uint64(l_esbocs_pvt->consensus_version_height));
            json_object_object_add(json_obj_out, "Consensus version in force",
                                   json_object_new_uint64(dap_chain_esbocs_version_in_force_at(l_chain, 0)));
            json_object_array_add(*a_json_arr_reply, json_obj_out);
        }
    } break;

    case SUBCMD_EMERGENCY_VALIDATOR: {
        if (!l_subcommand_show) {
            const char *l_hash_str = NULL, *l_type_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-pkey_hash", &l_hash_str);
            if (!l_hash_str) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_ERR,"Command '%s' requires parameter -pkey_hash", l_subcmd_strs[l_subcmd]);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_ERR;
            }
            dap_hash_fast_t l_pkey_hash;
            if (dap_chain_hash_fast_from_str(l_hash_str, &l_pkey_hash)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_FORMAT_ERR,"Invalid hash format in 'pkey_hash' param");
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_HASH_FORMAT_ERR;
            }
            dap_sign_type_t l_sig_type = { .type = SIG_TYPE_DILITHIUM };
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-sig_type", &l_type_str);
            if (l_type_str)
                l_sig_type = dap_sign_type_from_str(l_type_str);
            dap_chain_datum_decree_t *l_decree = s_esbocs_decree_set_emergency_validator(l_chain_net, l_chain, &l_pkey_hash, l_sig_type, l_subcommand_add, l_poa_cert);
            char *l_decree_hash_str = NULL;
            if (l_decree && (l_decree_hash_str = s_esbocs_decree_put(l_decree, l_chain_net))) {
                json_object * json_obj_out = json_object_new_object();
                json_object_object_add(json_obj_out, a_version == 1 ? "Emergency validator" : "emergency_validator", json_object_new_string(dap_chain_hash_fast_to_str_static(&l_pkey_hash)));
                json_object_object_add(json_obj_out, "status", l_subcommand_add ? json_object_new_string("added") : json_object_new_string("deleted"));
                json_object_object_add(json_obj_out, a_version == 1 ? "Decree hash" : "decree_hash", json_object_new_string(l_decree_hash_str));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
                DAP_DEL_MULTY(l_decree, l_decree_hash_str);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_ADD_DEL_ERR,
                                        "Emergency validator %s failed", l_subcommand_add ? "adding" : "deleting");
                DAP_DEL_Z(l_decree);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_ADD_DEL_ERR;
            }
        } else {
            json_object * json_obj_out = json_object_new_object();
            // The list mutates under state_lock (decree handlers, snapshot load);
            // the CLI thread reads it under the read side.
            pthread_rwlock_rdlock(&l_esbocs_pvt->state_lock);
            s_print_emergency_validators(json_obj_out, l_esbocs_pvt->emergency_validator_addrs, a_version);
            pthread_rwlock_unlock(&l_esbocs_pvt->state_lock);
            json_object_array_add(*a_json_arr_reply, json_obj_out);
            }
    } break;

    case SUBCMD_STATUS: {
        const char * l_net_str = NULL, *l_chain_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-net", &l_net_str);
        if (!l_net_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_NET,"Command '%s' requires parameter -net", l_subcmd_strs[l_subcmd]);
            return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_NET;
        }
        dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-chain", &l_chain_str);

        dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_str);
        if (!l_net) {
            log_it(L_WARNING, "Can't find net %s", l_net_str);
            return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_CANT_FIND_NET;
        }

        dap_chain_esbocs_session_t *l_session = NULL;
        pthread_rwlock_rdlock(&s_session_items_lock);
        if (l_chain_str) {
            l_session = s_session_items_find_by_chain_name_unsafe(l_chain_str);
            if (!l_session) {
                pthread_rwlock_unlock(&s_session_items_lock);
                log_it(L_WARNING, "Session for net %s chain %s not found", l_net->pub.name, l_chain_str);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_SESSION;
            }
        } else {
            l_session = s_session_items_find_by_net_id_unsafe(l_net->pub.id);
            if (!l_session) {
                pthread_rwlock_unlock(&s_session_items_lock);
                log_it(L_WARNING, "Session for net %s not found", l_net->pub.name);
                return -DAP_CHAIN_NODE_CLI_COM_ESBOCS_NO_SESSION;
            }
        }

        char *l_penalty_group = s_get_penalty_group(l_net->pub.id);
        size_t l_penalties_count = 0;
        json_object * l_json_obj_banlist = json_object_new_object();
        json_object * l_json_arr_banlist = json_object_new_array();
        dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_penalty_group, &l_penalties_count);
        for (size_t i = 0; i < l_penalties_count; i++) {
            dap_chain_node_info_t *l_node_info = (dap_chain_node_info_t*)l_objs[i].value;
            if (!l_node_info || l_objs[i].value_len < sizeof(*l_node_info)) {
                // Penalty records keep the validator chain address in the key
                // and an empty value (s_session_directive_apply writes NULL/0);
                // do not read the value as a node info structure in that case.
                if (l_objs[i].key && *l_objs[i].key) {
                    json_object *l_ban_key = json_object_new_object();
                    json_object_object_add(l_ban_key, "signing_addr", json_object_new_string(l_objs[i].key));
                    json_object_array_add(l_json_arr_banlist, l_ban_key);
                }
                continue;
            }
            if (dap_chain_node_addr_is_blank(&l_node_info->address)) {
                log_it(L_ERROR, "Node address is empty");
                continue;
            }
            json_object* l_ban_validator =  json_object_new_object();
            json_object_object_add(l_ban_validator, "node_addr", json_object_new_string(dap_stream_node_addr_to_str_static(l_node_info->address)));
            json_object_array_add(l_json_arr_banlist, l_ban_validator);
        }
        dap_global_db_objs_delete(l_objs, l_penalties_count);
        DAP_DELETE(l_penalty_group);
        if (!json_object_array_length(l_json_arr_banlist)) {
            json_object_object_add(l_json_obj_banlist, a_version == 1 ? "BANLIST" : "banlist", json_object_new_string("empty"));
            json_object_put(l_json_arr_banlist);
        } else {
            json_object_object_add(l_json_obj_banlist, a_version == 1 ? "BANLIST" : "banlist", l_json_arr_banlist);
        }
        json_object_array_add(*a_json_arr_reply, l_json_obj_banlist);   

        json_object* l_json_obj_status = json_object_new_object();
        json_object_object_add(l_json_obj_status, "ban_list_count", json_object_new_int(l_penalties_count));
        json_object_object_add(l_json_obj_status, "sync_attempt", json_object_new_uint64(l_session->cur_round.sync_attempt));
        json_object_object_add(l_json_obj_status, "round_id", json_object_new_uint64(l_session->cur_round.id));
        json_object_array_add(*a_json_arr_reply, l_json_obj_status);
        if (l_session->esbocs->last_submitted_candidate_timestamp) {
            char l_time_buf[DAP_TIME_STR_SIZE] = {'\0'};
            dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_session->esbocs->last_submitted_candidate_timestamp);
            json_object_object_add(l_json_obj_status, "last_submitted_candidate_timestamp", json_object_new_string(l_time_buf));
        }
        dap_chain_datum_iter_t *l_datum_iter = l_session->chain->callback_datum_iter_create(l_session->chain);
        dap_chain_datum_t * l_last_datum =  l_session->chain->callback_datum_iter_get_last(l_datum_iter);
        if (l_last_datum) {
            char l_time_buf[DAP_TIME_STR_SIZE] = {'\0'};
            dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_last_datum->header.ts_create);
            json_object_object_add(l_json_obj_status, "last_accepted_block_time", json_object_new_string(l_time_buf));
        }
        l_session->chain->callback_datum_iter_delete(l_datum_iter);

        if (l_session->esbocs->last_directive_accept_timestamp) {
            char l_time_buf[DAP_TIME_STR_SIZE] = {'\0'};
            dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_session->esbocs->last_directive_accept_timestamp);
            json_object_object_add(l_json_obj_status, "last_directive_accept_timestamp", json_object_new_string(l_time_buf));
        }

        if (l_session->esbocs->last_directive_vote_timestamp) {
            char l_time_buf[DAP_TIME_STR_SIZE] = {'\0'};
            dap_time_to_str_rfc822(l_time_buf, DAP_TIME_STR_SIZE, l_session->esbocs->last_directive_vote_timestamp);
            json_object_object_add(l_json_obj_status, "last_directive_vote_timestamp", json_object_new_string(l_time_buf));
        }
        pthread_rwlock_unlock(&s_session_items_lock);
    } break;

    default:
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_ESBOCS_SUB_ERR,"Unrecognized subcommand '%s'", a_argv[l_arg_index - 1]);
    }
    return ret;
}

int dap_chain_esbocs_set_empty_block_every_times(dap_chain_t *a_chain, uint16_t a_blockgen_period)
{
    dap_return_val_if_pass(!a_chain || !DAP_CHAIN_ESBOCS(a_chain), -1);
    dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(a_chain);
    dap_chain_esbocs_t *l_esbocs = DAP_CHAIN_ESBOCS(l_blocks);
    dap_return_val_if_pass(!l_esbocs || !PVT(l_esbocs), -2);
    if (!l_esbocs->session)
        return s_esbocs_set_empty_block_period_apply(a_chain, a_blockgen_period);
    s_esbocs_setter_call_t l_call = {
        .session = l_esbocs->session,
        .chain = a_chain,
        .op = ESBOCS_SETTER_OP_EMPTY_BLOCK_PERIOD,
        .empty_block_period = a_blockgen_period
    };
    return s_esbocs_setter_call_exec(l_esbocs->session, &l_call);
}