/*
 * Authors:
 * Daniil Frolov <daniil.frolov@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * DeM Labs Open source community https://github.com/demlabsinc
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
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>

#include "dap_chain_net_srv_voting.h"
#include "dap_chain_net.h"     // dap_chain_net_protocol_rule_in_force_at, replay block number
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_net_tx.h"
#include "dap_chain_mempool.h"
#include "dap_chain_ledger_snapshot.h"
#include "dap_string.h"
#include "dap_chain_policy.h"
#include "dap_common.h"
#include "dap_strfuncs.h"
#include "uthash.h"
#include "utlist.h"
#include "dap_cli_server.h"
#include "dap_chain_wallet_cache.h"

#define LOG_TAG "chain_net_voting"

// Voting status enumeration
typedef enum {
    DAP_CHAIN_NET_VOTING_STATUS_ACTIVE = 0,
    DAP_CHAIN_NET_VOTING_STATUS_EXPIRED,
    DAP_CHAIN_NET_VOTING_STATUS_CANCELLED,
    DAP_CHAIN_NET_VOTING_STATUS_COMPLETED
} dap_chain_net_voting_status_t;

typedef struct dap_chain_net_voting_params_offsets{
    dap_chain_datum_tx_t* voting_tx;
    // true when voting_tx is a private copy (a poll rebuilt from a snapshot
    // section whose block is not in the local cell files); the ledger owns
    // every other datum and frees it itself.
    bool voting_tx_owned;
    size_t voting_question_offset;
    size_t voting_question_length;
    dap_list_t *option_offsets_list;
    dap_time_t voting_expire;
    uint64_t votes_max_count;
    bool delegate_key_required;
    bool vote_changing_allowed;
    char token_ticker[DAP_CHAIN_TICKER_SIZE_MAX];
    dap_chain_net_voting_status_t status;
    dap_hash_fast_t cancelled_by_tx_hash;
} dap_chain_net_voting_params_offsets_t;

typedef struct dap_chain_net_vote_option {
    size_t vote_option_offset;
    size_t vote_option_length;
} dap_chain_net_vote_option_t;

typedef struct dap_chain_net_voting_cond_outs {
    dap_chain_hash_fast_t tx_hash;
    int out_idx;
    dap_hash_fast_t pkey_hash;
    UT_hash_handle hh;
} dap_chain_net_voting_cond_outs_t;

typedef struct dap_chain_net_vote {
    dap_chain_hash_fast_t vote_hash;
    dap_chain_hash_fast_t pkey_hash;
    uint64_t answer_idx;
    uint256_t weight;
} dap_chain_net_vote_t;

typedef struct dap_chain_net_votings {
    dap_chain_hash_fast_t voting_hash;
    dap_chain_net_voting_params_offsets_t voting_params;
    dap_list_t *votes;
    dap_chain_net_id_t net_id;

    // Guards `votes` (dap_list_t of dap_chain_net_vote_t): mutated (append/delete_link/free)
    // from the ledger verificator/deleted-callback threads on every vote tx concurrently
    // with CLI reads (poll dump/results/list) - previously had zero synchronization at all,
    // same class of bug already found and fixed for srv_stake's itemlist.
    pthread_rwlock_t votes_rwlock;
    pthread_rwlock_t s_tx_outs_rwlock;
    dap_chain_net_voting_cond_outs_t *voting_spent_cond_outs;

    // Incremental vote tally, maintained at the two votes-list mutation points
    // (s_vote_verificator's apply block and the vote-delete callback) under
    // votes_rwlock, so 'poll dump' / vote-info readers sum nothing per request.
    // Indexed by answer_idx; there is one spare slot because the ledger-side
    // validator accepts answer_idx == option count (it tests '>' and not '>='),
    // and such a vote must not overflow the arrays.
    uint64_t tally_slots;        // option count + 1
    uint64_t *tally_votes;       // tally_slots entries
    uint256_t *tally_weights;    // tally_slots entries
    uint64_t votes_count;
    uint256_t total_weight;

    UT_hash_handle hh;
} dap_chain_net_votings_t;

static dap_chain_net_votings_t *s_votings;
static pthread_rwlock_t s_votings_rwlock;

static int s_vote_verificator(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply);
static int s_datum_tx_voting_coin_check_cond_out(dap_chain_net_t *a_net, dap_hash_fast_t a_voting_hash, dap_hash_fast_t a_tx_cond_hash, int a_cond_out_idx, dap_hash_fast_t *a_vote_hash);
/// -1 error, 0 - unspent, 1 - spent
static int s_datum_tx_voting_coin_check_spent(dap_chain_net_t *a_net, dap_hash_fast_t a_voting_hash,
                                              dap_hash_fast_t a_tx_prev_hash, int a_out_idx, dap_hash_fast_t *a_pkey_hash);
static int s_datum_tx_voting_verification_callback(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply);
static bool s_datum_tx_voting_verification_delete_callback(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in);
static int s_cli_voting(int argc, char **argv, void **a_str_reply, int a_version);

static bool s_vote_tx_get_pkey_hash(dap_chain_datum_tx_t *a_tx, dap_hash_fast_t *a_pkey_hash)
{
    dap_return_val_if_fail(a_tx && a_pkey_hash, false);
    dap_sign_t *l_pkey_sign = NULL;
    uint8_t *l_tx_item = NULL;
    size_t l_size = 0;
    int i = 0;
    TX_ITEM_ITER_TX_TYPE(l_tx_item, TX_ITEM_TYPE_SIG, l_size, i, a_tx) {
        l_pkey_sign = dap_chain_datum_tx_item_sign_get_sig((dap_chain_tx_sig_t *)l_tx_item);
    }
    return l_pkey_sign && dap_sign_get_pkey_hash(l_pkey_sign, a_pkey_hash);
}

static size_t s_voting_cond_outs_delete_by_pkey(dap_chain_net_votings_t *a_voting, dap_hash_fast_t *a_pkey_hash)
{
    dap_return_val_if_fail(a_voting && a_pkey_hash, 0);
    size_t l_deleted_count = 0;
    dap_chain_net_voting_cond_outs_t *l_out = NULL, *l_tmp = NULL;
    pthread_rwlock_wrlock(&a_voting->s_tx_outs_rwlock);
    HASH_ITER(hh, a_voting->voting_spent_cond_outs, l_out, l_tmp) {
        if (!dap_hash_fast_compare(a_pkey_hash, &l_out->pkey_hash))
            continue;
        HASH_DEL(a_voting->voting_spent_cond_outs, l_out);
        DAP_DELETE(l_out);
        l_deleted_count++;
    }
    pthread_rwlock_unlock(&a_voting->s_tx_outs_rwlock);
    return l_deleted_count;
}

static void s_voting_restore_previous_vote(dap_ledger_t *a_ledger, dap_chain_net_votings_t *a_voting,
                                           dap_hash_fast_t *a_deleted_hash, dap_hash_fast_t *a_pkey_hash,
                                           dap_time_t a_deleted_ts)
{
    dap_return_if_fail(a_ledger && a_voting && a_deleted_hash && a_pkey_hash);
    pthread_rwlock_rdlock(&a_voting->votes_rwlock);
    bool l_already_voted = false;
    for (dap_list_t *it = a_voting->votes; it; it = it->next)
        if (dap_hash_fast_compare(&((dap_chain_net_vote_t *)it->data)->pkey_hash, a_pkey_hash)) {
            l_already_voted = true;
            break;
        }
    pthread_rwlock_unlock(&a_voting->votes_rwlock);
    if (l_already_voted)
        return;

    dap_hash_fast_t l_prev_vote_hash = {};
    dap_time_t l_prev_vote_ts = 0;
    dap_ledger_datum_iter_t *l_iter = dap_ledger_datum_iter_create(a_ledger->net);
    if (!l_iter)
        return;
    for (dap_chain_datum_tx_t *l_tx = dap_ledger_datum_iter_get_first(l_iter); l_tx; l_tx = dap_ledger_datum_iter_get_next(l_iter)) {
        dap_hash_fast_t l_tx_hash = {};
        dap_hash_fast(l_tx, dap_chain_datum_tx_get_size(l_tx), &l_tx_hash);
        if (dap_hash_fast_compare(&l_tx_hash, a_deleted_hash))
            continue;
        if (a_deleted_ts && l_tx->header.ts_created > a_deleted_ts)
            continue;
        dap_chain_tx_vote_t *l_vote_tx_item = (dap_chain_tx_vote_t *)dap_chain_datum_tx_item_get(l_tx, NULL, NULL, TX_ITEM_TYPE_VOTE, NULL);
        if (!l_vote_tx_item || !dap_hash_fast_compare(&l_vote_tx_item->voting_hash, &a_voting->voting_hash))
            continue;
        if (dap_chain_datum_tx_item_get_tsd_by_type(l_tx, VOTING_TSD_TYPE_CANCEL))
            continue;
        dap_hash_fast_t l_pkey_hash = {};
        if (!s_vote_tx_get_pkey_hash(l_tx, &l_pkey_hash) || !dap_hash_fast_compare(&l_pkey_hash, a_pkey_hash))
            continue;
        if (l_tx->header.ts_created >= l_prev_vote_ts) {
            l_prev_vote_ts = l_tx->header.ts_created;
            l_prev_vote_hash = l_tx_hash;
        }
    }
    dap_ledger_datum_iter_delete(l_iter);
    char l_deleted_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
    char l_voting_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
    char l_pkey_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
    dap_chain_hash_fast_to_str(a_deleted_hash, l_deleted_hash_str, sizeof(l_deleted_hash_str));
    dap_chain_hash_fast_to_str(&a_voting->voting_hash, l_voting_hash_str, sizeof(l_voting_hash_str));
    dap_chain_hash_fast_to_str(a_pkey_hash, l_pkey_hash_str, sizeof(l_pkey_hash_str));
    if (dap_hash_fast_is_blank(&l_prev_vote_hash)) {
        log_it(L_DEBUG, "Ledger delete vote %s for poll %s: no previous vote for voter %s",
               l_deleted_hash_str, l_voting_hash_str, l_pkey_hash_str);
        return;
    }
    dap_chain_datum_tx_t *l_prev_vote_tx = dap_ledger_tx_find_by_hash(a_ledger, &l_prev_vote_hash);
    if (l_prev_vote_tx) {
        char l_prev_vote_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        dap_chain_hash_fast_to_str(&l_prev_vote_hash, l_prev_vote_hash_str, sizeof(l_prev_vote_hash_str));
        log_it(L_INFO, "Ledger delete vote %s for poll %s: restore previous vote %s for voter %s",
               l_deleted_hash_str, l_voting_hash_str, l_prev_vote_hash_str, l_pkey_hash_str);
        s_vote_verificator(a_ledger, TX_ITEM_TYPE_VOTE, l_prev_vote_tx, &l_prev_vote_hash, true);
    } else {
        char l_prev_vote_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        dap_chain_hash_fast_to_str(&l_prev_vote_hash, l_prev_vote_hash_str, sizeof(l_prev_vote_hash_str));
        log_it(L_DEBUG, "Ledger delete vote %s for poll %s: previous vote %s for voter %s is not available",
               l_deleted_hash_str, l_voting_hash_str, l_prev_vote_hash_str, l_pkey_hash_str);
    }
}

static bool s_tag_check_voting(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx,  dap_chain_datum_tx_item_groups_t *a_items_grp, dap_chain_tx_tag_action_type_t *a_action)
{
    //voting open 
    if (a_items_grp->items_voting) {
        *a_action = DAP_CHAIN_TX_TAG_ACTION_OPEN;
        return true;
    }

    //voting use
    if (a_items_grp->items_vote) {
        *a_action = DAP_CHAIN_TX_TAG_ACTION_USE;
        return true;
    }

    return false;
}

static int s_voting_verificator(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply);

// Snapshot section "polls": the list of polls per net plus their final vote
// state (votes, tally, spent conditional outs) in a trailer. A vote replay is
// not idempotent by itself, so votes are restored only for polls that the
// section had to CREATE (the replay did not produce them): in that case no vote
// transaction of the covered range ran, and the trailer is the only source.
// For polls the datum replay already created, restoring the trailer would have
// to guess whether a covered vote is still current (vote changing, cancels), so
// it is skipped - the replay is authoritative there.
typedef struct DAP_PACKED s_snapshot_poll_rec {
    dap_chain_hash_fast_t voting_hash;
    uint64_t net_id;
    uint64_t votes_count;
    uint32_t status;
    uint32_t options_count;
} s_snapshot_poll_rec_t;

// Trailer after the fixed records. An older snapshot has no trailer at all;
// the loader then stops after the poll records (remainder < trailer size).
// VOT2 carried states/votes/cond-outs; VOT3 adds the voting transaction datums,
// so a poll can be rebuilt from the section alone - without them a poll whose
// block is not yet in the local cell files (the scan ended below the snapshot
// anchor) could not be created when the full-apply mode suppresses the replay.
#define S_SNAPSHOT_POLLS_TRAILER_MAGIC_V2 0x32544f56u   // "VOT2"
#define S_SNAPSHOT_POLLS_TRAILER_MAGIC    0x33544f56u   // "VOT3"
typedef struct DAP_PACKED s_snapshot_polls_trailer_base {
    uint32_t magic;
    uint32_t n_states;
    uint32_t n_votes;
    uint32_t n_cond_outs;
} s_snapshot_polls_trailer_base_t;

typedef struct DAP_PACKED s_snapshot_polls_trailer {
    s_snapshot_polls_trailer_base_t base;
    uint32_t n_poll_txs;
    uint32_t reserved;
} s_snapshot_polls_trailer_t;

typedef struct DAP_PACKED s_snapshot_poll_tx_rec {
    dap_chain_hash_fast_t voting_hash;
    uint64_t tx_size;       // followed by tx_size bytes of dap_chain_datum_tx_t
} s_snapshot_poll_tx_rec_t;

typedef struct DAP_PACKED s_snapshot_poll_state_rec {
    dap_chain_hash_fast_t voting_hash;
    uint32_t status;
    uint32_t reserved;
    dap_chain_hash_fast_t cancelled_by_tx;
} s_snapshot_poll_state_rec_t;

typedef struct DAP_PACKED s_snapshot_poll_vote_rec {
    dap_chain_hash_fast_t voting_hash;
    dap_chain_hash_fast_t vote_hash;
    dap_chain_hash_fast_t pkey_hash;
    uint64_t answer_idx;
    uint256_t weight;
} s_snapshot_poll_vote_rec_t;

typedef struct DAP_PACKED s_snapshot_poll_cond_rec {
    dap_chain_hash_fast_t voting_hash;
    dap_chain_hash_fast_t tx_hash;
    dap_chain_hash_fast_t pkey_hash;
    int32_t out_idx;
    uint32_t reserved;
} s_snapshot_poll_cond_rec_t;

static void s_voting_tally_apply(dap_chain_net_votings_t *a_voting, uint64_t a_answer_idx,
                                 const uint256_t *a_weight, int a_sign);

static int s_snapshot_polls_dump(void *a_ctx, uint64_t a_net_id, dap_string_t *a_out)
{
    (void)a_ctx;
    uint64_t l_count = 0;
    uint32_t l_n_states = 0, l_n_votes = 0, l_n_cond = 0, l_n_txs = 0;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    for (dap_chain_net_votings_t *l_v = s_votings; l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id)
            continue;
        ++l_count;
        ++l_n_states;
        if (l_v->voting_params.voting_tx)
            ++l_n_txs;
        pthread_rwlock_rdlock(&l_v->votes_rwlock);
        l_n_votes += (uint32_t)dap_list_length(l_v->votes);
        pthread_rwlock_unlock(&l_v->votes_rwlock);
        pthread_rwlock_rdlock(&l_v->s_tx_outs_rwlock);
        l_n_cond += (uint32_t)HASH_COUNT(l_v->voting_spent_cond_outs);
        pthread_rwlock_unlock(&l_v->s_tx_outs_rwlock);
    }
    bool l_ok = dap_string_append_len(a_out, (const char *)&l_count, sizeof(l_count)) != NULL;
    for (dap_chain_net_votings_t *l_v = s_votings; l_ok && l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id)
            continue;
        s_snapshot_poll_rec_t l_rec = {
            .voting_hash = l_v->voting_hash,
            .net_id = l_v->net_id.uint64,
            .votes_count = l_v->votes_count,
            .status = (uint32_t)l_v->voting_params.status,
            .options_count = (uint32_t)dap_list_length(l_v->voting_params.option_offsets_list)
        };
        l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL;
    }
    s_snapshot_polls_trailer_t l_tr = { .base = {
            .magic = S_SNAPSHOT_POLLS_TRAILER_MAGIC,
            .n_states = l_n_states, .n_votes = l_n_votes, .n_cond_outs = l_n_cond },
            .n_poll_txs = l_n_txs };
    if (l_ok)
        l_ok = dap_string_append_len(a_out, (const char *)&l_tr, sizeof(l_tr)) != NULL;
    for (dap_chain_net_votings_t *l_v = s_votings; l_ok && l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id)
            continue;
        s_snapshot_poll_state_rec_t l_rec = {
            .voting_hash = l_v->voting_hash,
            .status = (uint32_t)l_v->voting_params.status,
            .cancelled_by_tx = l_v->voting_params.cancelled_by_tx_hash
        };
        l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL;
    }
    for (dap_chain_net_votings_t *l_v = s_votings; l_ok && l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id)
            continue;
        pthread_rwlock_rdlock(&l_v->votes_rwlock);
        for (dap_list_t *it = l_v->votes; l_ok && it; it = it->next) {
            dap_chain_net_vote_t *l_vote = (dap_chain_net_vote_t *)it->data;
            s_snapshot_poll_vote_rec_t l_rec = {
                .voting_hash = l_v->voting_hash,
                .vote_hash = l_vote->vote_hash,
                .pkey_hash = l_vote->pkey_hash,
                .answer_idx = l_vote->answer_idx,
                .weight = l_vote->weight
            };
            l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL;
        }
        pthread_rwlock_unlock(&l_v->votes_rwlock);
    }
    for (dap_chain_net_votings_t *l_v = s_votings; l_ok && l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id)
            continue;
        pthread_rwlock_rdlock(&l_v->s_tx_outs_rwlock);
        for (dap_chain_net_voting_cond_outs_t *l_out = l_v->voting_spent_cond_outs; l_ok && l_out;
                l_out = l_out->hh.next) {
            s_snapshot_poll_cond_rec_t l_rec = {
                .voting_hash = l_v->voting_hash,
                .tx_hash = l_out->tx_hash,
                .pkey_hash = l_out->pkey_hash,
                .out_idx = l_out->out_idx
            };
            l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL;
        }
        pthread_rwlock_unlock(&l_v->s_tx_outs_rwlock);
    }
    // Voting transaction datums: the poll's parameters are offsets into this
    // datum, and the section must be able to rebuild a poll whose block is not
    // in the local cell files yet (full-apply mode does not replay it).
    for (dap_chain_net_votings_t *l_v = s_votings; l_ok && l_v; l_v = l_v->hh.next) {
        if (l_v->net_id.uint64 != a_net_id || !l_v->voting_params.voting_tx)
            continue;
        size_t l_tx_size = dap_chain_datum_tx_get_size(l_v->voting_params.voting_tx);
        s_snapshot_poll_tx_rec_t l_rec = { .voting_hash = l_v->voting_hash, .tx_size = l_tx_size };
        l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL
                && dap_string_append_len(a_out, (const char *)l_v->voting_params.voting_tx,
                                         (ssize_t)l_tx_size) != NULL;
    }
    pthread_rwlock_unlock(&s_votings_rwlock);
    return l_ok ? 0 : -2;
}

static dap_chain_net_votings_t *s_snapshot_poll_find(const dap_chain_hash_fast_t *a_hash)
{
    dap_chain_net_votings_t *l_v = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, a_hash, sizeof(*a_hash), l_v);
    pthread_rwlock_unlock(&s_votings_rwlock);
    return l_v;
}

static int s_snapshot_polls_load(void *a_ctx, const uint8_t *a_data, size_t a_size)
{
    (void)a_ctx;
    if (!a_data || a_size < sizeof(uint64_t))
        return -1;
    const uint8_t *l_ptr = a_data, *l_end = a_data + a_size;
    uint64_t l_count = 0;
    memcpy(&l_count, l_ptr, sizeof(l_count));
    l_ptr += sizeof(l_count);
    if (l_count > (uint64_t)(l_end - l_ptr) / sizeof(s_snapshot_poll_rec_t))
        return -2;
    s_snapshot_poll_rec_t *l_recs = DAP_NEW_Z_COUNT(s_snapshot_poll_rec_t, l_count ? l_count : 1);
    if (!l_recs)
        return -8;
    memcpy(l_recs, l_ptr, sizeof(*l_recs) * l_count);
    l_ptr += sizeof(*l_recs) * l_count;

    // Trailer. An older snapshot ends right after the poll records; a VOT2
    // trailer has no poll transactions, VOT3 does.
    s_snapshot_polls_trailer_base_t l_base = {};
    const uint8_t *l_states = NULL, *l_votes = NULL, *l_cond = NULL, *l_txs = NULL;
    uint32_t l_n_txs = 0;
    if ((size_t)(l_end - l_ptr) >= sizeof(l_base)) {
        memcpy(&l_base, l_ptr, sizeof(l_base));
        size_t l_tr_size = 0;
        if (l_base.magic == S_SNAPSHOT_POLLS_TRAILER_MAGIC_V2) {
            l_tr_size = sizeof(l_base);
        } else if (l_base.magic == S_SNAPSHOT_POLLS_TRAILER_MAGIC
                && (size_t)(l_end - l_ptr) >= sizeof(s_snapshot_polls_trailer_t)) {
            s_snapshot_polls_trailer_t l_tr;
            memcpy(&l_tr, l_ptr, sizeof(l_tr));
            l_tr_size = sizeof(l_tr);
            l_n_txs = l_tr.n_poll_txs;
        } else {
            l_base = (s_snapshot_polls_trailer_base_t){ 0 }; // unknown trailer: replay result stands
        }
        if (l_tr_size) {
            l_ptr += l_tr_size;
            // Validate every block before applying anything.
            if ((size_t)(l_end - l_ptr) < (size_t)l_base.n_states * sizeof(s_snapshot_poll_state_rec_t)) {
                DAP_DELETE(l_recs);
                return -3;
            }
            l_states = l_ptr;
            l_ptr += (size_t)l_base.n_states * sizeof(s_snapshot_poll_state_rec_t);
            if ((size_t)(l_end - l_ptr) < (size_t)l_base.n_votes * sizeof(s_snapshot_poll_vote_rec_t)) {
                DAP_DELETE(l_recs);
                return -4;
            }
            l_votes = l_ptr;
            l_ptr += (size_t)l_base.n_votes * sizeof(s_snapshot_poll_vote_rec_t);
            if ((size_t)(l_end - l_ptr) < (size_t)l_base.n_cond_outs * sizeof(s_snapshot_poll_cond_rec_t)) {
                DAP_DELETE(l_recs);
                return -5;
            }
            l_cond = l_ptr;
            l_ptr += (size_t)l_base.n_cond_outs * sizeof(s_snapshot_poll_cond_rec_t);
            if (l_n_txs) {
                const uint8_t *l_p = l_ptr;
                for (uint32_t i = 0; i < l_n_txs; ++i) {
                    if ((size_t)(l_end - l_p) < sizeof(s_snapshot_poll_tx_rec_t)) {
                        DAP_DELETE(l_recs);
                        return -6;
                    }
                    s_snapshot_poll_tx_rec_t l_tx_rec;
                    memcpy(&l_tx_rec, l_p, sizeof(l_tx_rec));
                    l_p += sizeof(l_tx_rec);
                    if (l_tx_rec.tx_size < sizeof(dap_chain_datum_tx_t)
                            || l_tx_rec.tx_size > (uint64_t)(l_end - l_p)) {
                        DAP_DELETE(l_recs);
                        return -6;
                    }
                    l_p += l_tx_rec.tx_size;
                }
                l_txs = l_ptr;
            }
        }
    }

    // Polls the section creates here; only for them the trailer state applies.
    dap_chain_hash_fast_t *l_created = DAP_NEW_Z_COUNT(dap_chain_hash_fast_t, l_count ? l_count : 1);
    if (!l_created) {
        DAP_DELETE(l_recs);
        return -8;
    }
    size_t l_created_count = 0;
    for (uint64_t i = 0; i < l_count; ++i) {
        s_snapshot_poll_rec_t *l_rec = &l_recs[i];
        dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){ .uint64 = l_rec->net_id });
        dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
        if (!l_ledger)
            continue;
        if (s_snapshot_poll_find(&l_rec->voting_hash))
            continue; // already created by the datum replay: replay is authoritative
        dap_chain_datum_tx_t *l_tx = dap_ledger_tx_find_by_hash(l_ledger, &l_rec->voting_hash);
        size_t l_section_tx_size = 0;
        if (!l_tx && l_txs) {
            // The block may not be in the local cell files yet (the scan ended
            // below the snapshot anchor): recreate the poll from the datum the
            // section carries instead of losing it until the catch-up.
            const uint8_t *l_p = l_txs;
            for (uint32_t k = 0; k < l_n_txs; ++k) {
                s_snapshot_poll_tx_rec_t l_tx_rec;
                memcpy(&l_tx_rec, l_p, sizeof(l_tx_rec));
                l_p += sizeof(l_tx_rec);
                if (dap_hash_fast_compare(&l_tx_rec.voting_hash, &l_rec->voting_hash)) {
                    l_tx = (dap_chain_datum_tx_t *)l_p;
                    l_section_tx_size = (size_t)l_tx_rec.tx_size;
                    break;
                }
                l_p += l_tx_rec.tx_size;
            }
        }
        if (!l_tx)
            continue;
        // The poll keeps a pointer into its transaction for the process lifetime;
        // the section buffer is freed after this callback, so a section-provided
        // datum is copied BEFORE the poll is created (the poll then owns the copy).
        if (l_section_tx_size) {
            dap_chain_datum_tx_t *l_tx_copy = DAP_DUP_SIZE(l_tx, l_section_tx_size);
            if (!l_tx_copy)
                continue;
            l_tx = l_tx_copy;
        }
        dap_hash_fast_t l_hash = l_rec->voting_hash;
        if (s_voting_verificator(l_ledger, TX_ITEM_TYPE_VOTING, l_tx, &l_hash, true) != DAP_LEDGER_CHECK_OK) {
            if (l_section_tx_size)
                DAP_DELETE(l_tx);
            continue;
        }
        if (l_section_tx_size) {
            dap_chain_net_votings_t *l_v = s_snapshot_poll_find(&l_hash);
            if (!l_v) { // the verificator stores it, but never keep an untracked copy
                DAP_DELETE(l_tx);
                continue;
            }
            l_v->voting_params.voting_tx_owned = true;
        }
        l_created[l_created_count++] = l_rec->voting_hash;
    }

    int l_ret = 0;
    // Final status/cancellation of the polls this load created.
    for (uint32_t i = 0; i < l_base.n_states; ++i) {
        s_snapshot_poll_state_rec_t l_rec;
        memcpy(&l_rec, l_states + (size_t)i * sizeof(l_rec), sizeof(l_rec));
        bool l_is_created = false;
        for (size_t k = 0; k < l_created_count; ++k)
            if (dap_hash_fast_compare(&l_created[k], &l_rec.voting_hash)) {
                l_is_created = true;
                break;
            }
        if (!l_is_created)
            continue;
        dap_chain_net_votings_t *l_v = s_snapshot_poll_find(&l_rec.voting_hash);
        if (!l_v)
            continue;
        pthread_rwlock_wrlock(&s_votings_rwlock);
        l_v->voting_params.status = (dap_chain_net_voting_status_t)l_rec.status;
        l_v->voting_params.cancelled_by_tx_hash = l_rec.cancelled_by_tx;
        pthread_rwlock_unlock(&s_votings_rwlock);
    }
    // Votes and the conditional outs they marked.
    for (uint32_t i = 0; i < l_base.n_votes; ++i) {
        s_snapshot_poll_vote_rec_t l_rec;
        memcpy(&l_rec, l_votes + (size_t)i * sizeof(l_rec), sizeof(l_rec));
        bool l_is_created = false;
        for (size_t k = 0; k < l_created_count; ++k)
            if (dap_hash_fast_compare(&l_created[k], &l_rec.voting_hash)) {
                l_is_created = true;
                break;
            }
        if (!l_is_created)
            continue;
        dap_chain_net_votings_t *l_v = s_snapshot_poll_find(&l_rec.voting_hash);
        if (!l_v)
            continue;
        dap_chain_net_vote_t *l_new = DAP_NEW_Z(dap_chain_net_vote_t);
        if (!l_new) {
            l_ret = -7;
            goto polls_done;
        }
        l_new->vote_hash = l_rec.vote_hash;
        l_new->pkey_hash = l_rec.pkey_hash;
        l_new->answer_idx = l_rec.answer_idx;
        l_new->weight = l_rec.weight;
        pthread_rwlock_wrlock(&l_v->votes_rwlock);
        bool l_dup = false;
        for (dap_list_t *it = l_v->votes; it; it = it->next)
            if (dap_hash_fast_compare(&((dap_chain_net_vote_t *)it->data)->vote_hash, &l_new->vote_hash)) {
                l_dup = true;
                break;
            }
        if (!l_dup) {
            l_v->votes = dap_list_append(l_v->votes, l_new);
            s_voting_tally_apply(l_v, l_new->answer_idx, &l_new->weight, +1);
        }
        pthread_rwlock_unlock(&l_v->votes_rwlock);
        if (l_dup)
            DAP_DELETE(l_new);
    }
    for (uint32_t i = 0; i < l_base.n_cond_outs; ++i) {
        s_snapshot_poll_cond_rec_t l_rec;
        memcpy(&l_rec, l_cond + (size_t)i * sizeof(l_rec), sizeof(l_rec));
        bool l_is_created = false;
        for (size_t k = 0; k < l_created_count; ++k)
            if (dap_hash_fast_compare(&l_created[k], &l_rec.voting_hash)) {
                l_is_created = true;
                break;
            }
        if (!l_is_created)
            continue;
        dap_chain_net_votings_t *l_v = s_snapshot_poll_find(&l_rec.voting_hash);
        if (!l_v)
            continue;
        pthread_rwlock_wrlock(&l_v->s_tx_outs_rwlock);
        dap_chain_net_voting_cond_outs_t *l_exists = NULL;
        HASH_FIND(hh, l_v->voting_spent_cond_outs, &l_rec.tx_hash, sizeof(l_rec.tx_hash), l_exists);
        if (!l_exists) {
            dap_chain_net_voting_cond_outs_t *l_new = DAP_NEW_Z(dap_chain_net_voting_cond_outs_t);
            if (!l_new) {
                pthread_rwlock_unlock(&l_v->s_tx_outs_rwlock);
                l_ret = -8;
                goto polls_done;
            }
            l_new->tx_hash = l_rec.tx_hash;
            l_new->out_idx = (int)l_rec.out_idx;
            l_new->pkey_hash = l_rec.pkey_hash;
            HASH_ADD(hh, l_v->voting_spent_cond_outs, tx_hash, sizeof(l_rec.tx_hash), l_new);
        }
        pthread_rwlock_unlock(&l_v->s_tx_outs_rwlock);
    }
    log_it(L_NOTICE, "Ledger snapshot: polls section restored %zu created poll(s), "
           "%u vote(s), %u spent conditional out(s)", l_created_count,
           l_base.n_votes, l_base.n_cond_outs);

polls_done:
    DAP_DEL_Z(l_created);
    DAP_DELETE(l_recs);
    return l_ret;
}

int dap_chain_net_srv_voting_init()
{
    pthread_rwlock_init(&s_votings_rwlock, NULL);
    dap_chain_ledger_voting_verificator_add(s_datum_tx_voting_verification_callback, s_datum_tx_voting_verification_delete_callback);
    dap_ledger_add_snapshot_section("polls", 0, s_snapshot_polls_dump, s_snapshot_polls_load, NULL);
    dap_cli_cmd_t *l_poll_cmd = dap_cli_server_cmd_add(
                "poll", s_cli_voting, NULL, "Voting/poll commands",
                            "poll create -net <net_name> -question <\"Question_string\"> -options <\"Option0\", \"Option1\" ... \"OptionN\"> [-expire <poll_expire_time_in_RCF822>]"
                                           " [-max_votes_count <Votes_count>] [-delegated_key_required] [-vote_changing_allowed] -fee <value_datoshi> -w <fee_wallet_name> [-token <ticker>]\n"
                            "poll cancel -net <net_name> -hash <poll_hash> -fee <value_datoshi> -w <fee_wallet_name>\n"
                            "poll vote -net <net_name> -hash <poll_hash> -option_idx <option_index> [-cert <delegate_cert_name>] -fee <value_datoshi> -w <fee_wallet_name>\n"
                            "poll list -net <net_name> [-token <ticker>]\n"
                            "poll dump -net <net_name> -hash <poll_hash>\n"
                            "Hint:\n"
                            "\texample value_coins (only natural) 1.0 123.4567\n"
                            "\texample value_datoshi (only integer) 1 20 0.4321e+4\n");
    dap_cli_server_alias_add(l_poll_cmd, NULL, "voting");
    dap_chain_net_srv_uid_t l_uid = { .uint64 = DAP_CHAIN_NET_SRV_VOTING_ID };
    dap_ledger_service_add(l_uid, "poll", s_tag_check_voting);

    return 0;
}

void dap_chain_net_srv_voting_deinit()
{

}
// Drops all poll state of a net. dap_ledger_purge() fires no tx notifiers, so
// after "remove -chains"/reorder the in-memory polls would survive the wipe
// while the chain gets reloaded from scratch - and the verificator's blind
// HASH_ADD would then duplicate them with split tallies.
void dap_chain_net_srv_voting_purge_net(dap_chain_net_id_t a_net_id)
{
    dap_chain_net_votings_t *l_voting = NULL, *l_tmp = NULL;
    pthread_rwlock_wrlock(&s_votings_rwlock);
    HASH_ITER(hh, s_votings, l_voting, l_tmp) {
        if (l_voting->net_id.uint64 != a_net_id.uint64)
            continue;
        HASH_DEL(s_votings, l_voting);
        pthread_rwlock_wrlock(&l_voting->votes_rwlock);
        pthread_rwlock_wrlock(&l_voting->s_tx_outs_rwlock);
        DAP_DEL_Z(l_voting->tally_votes);
        DAP_DEL_Z(l_voting->tally_weights);
        if (l_voting->voting_params.option_offsets_list)
            dap_list_free_full(l_voting->voting_params.option_offsets_list, NULL);
        if (l_voting->votes)
            dap_list_free_full(l_voting->votes, NULL);
        dap_chain_net_voting_cond_outs_t *l_el = NULL, *l_el_tmp = NULL;
        HASH_ITER(hh, l_voting->voting_spent_cond_outs, l_el, l_el_tmp) {
            HASH_DEL(l_voting->voting_spent_cond_outs, l_el);
            DAP_DELETE(l_el);
        }
        pthread_rwlock_unlock(&l_voting->s_tx_outs_rwlock);
        pthread_rwlock_unlock(&l_voting->votes_rwlock);
        pthread_rwlock_destroy(&l_voting->votes_rwlock);
        pthread_rwlock_destroy(&l_voting->s_tx_outs_rwlock);
        if (l_voting->voting_params.voting_tx_owned)
            DAP_DEL_Z(l_voting->voting_params.voting_tx);
        DAP_DELETE(l_voting);
    }
    pthread_rwlock_unlock(&s_votings_rwlock);
}

uint64_t* dap_chain_net_voting_get_result(dap_ledger_t* a_ledger, dap_chain_hash_fast_t* a_voting_hash)
{
    if(!a_voting_hash){
        return NULL;
    }

    uint64_t* l_voting_results = NULL;

    dap_chain_net_votings_t * l_voting = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, a_voting_hash, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    if(!l_voting || l_voting->net_id.uint64 != a_ledger->net->pub.id.uint64){
        char* l_hash_str = dap_hash_fast_to_str_new(a_voting_hash);
        log_it(L_ERROR, "Can't find poll with hash %s in net %s", l_hash_str, a_ledger->net->pub.name);
        DAP_DEL_Z(l_hash_str);
        return NULL;
    }

    size_t l_options_count = dap_list_length(l_voting->voting_params.option_offsets_list);
    l_voting_results = DAP_NEW_Z_COUNT_RET_VAL_IF_FAIL(uint64_t, l_options_count, NULL);

    pthread_rwlock_rdlock(&l_voting->votes_rwlock);
    for (dap_list_t *l_temp = l_voting->votes; l_temp; l_temp = l_temp->next) {
        dap_chain_net_vote_t* l_vote = l_temp->data;
        // Was `continue` here, which skipped the l_temp = l_temp->next advance in the old
        // while-loop form - an infinite loop if a vote ever had an out-of-range answer_idx.
        // Rewritten as a for-loop so `continue` (now unreachable dead branch, kept for
        // clarity) can no longer do that.
        if (l_vote->answer_idx >= l_options_count)
            continue;
        l_voting_results[l_vote->answer_idx]++;
    }
    pthread_rwlock_unlock(&l_voting->votes_rwlock);

    return l_voting_results;
}

static int s_voting_verificator(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply)
{
    if (!a_apply) {
        dap_chain_net_votings_t * l_voting = NULL;
        pthread_rwlock_rdlock(&s_votings_rwlock);
        HASH_FIND(hh, s_votings, a_tx_hash, sizeof(dap_hash_fast_t), l_voting);
        pthread_rwlock_unlock(&s_votings_rwlock);
        if (l_voting && l_voting->net_id.uint64 == a_ledger->net->pub.id.uint64) {
            log_it(L_DEBUG, "Poll with hash %s is already presents in net %s",  dap_hash_fast_to_str_static(a_tx_hash), a_ledger->net->pub.name);
            return -1;
        }

        dap_list_t* l_tsd_list = dap_chain_datum_tx_items_get(a_tx_in, TX_ITEM_TYPE_TSD, NULL);
        size_t l_question_len = 0, l_options_count = 0;
        for (dap_list_t *it = l_tsd_list; it; it = it->next) {
            dap_tsd_t *l_tsd = (dap_tsd_t *)((dap_chain_tx_tsd_t *)it->data)->tsd;
            switch (l_tsd->type) {
            case VOTING_TSD_TYPE_QUESTION:
                l_question_len = l_tsd->size;
                break;
            case VOTING_TSD_TYPE_ANSWER:
                l_options_count++;
                break;
            default:
                break;
            }
        }
        dap_list_free(l_tsd_list);

        if (!l_question_len || !l_options_count) {
            log_it(L_WARNING, "Poll with hash %s contain no question or answer options", dap_hash_fast_to_str_static(a_tx_hash));
            return -2;
        }

        return DAP_LEDGER_CHECK_OK;
    }

    dap_chain_net_votings_t *l_item = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_net_votings_t, -DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY);
    l_item->voting_hash = *a_tx_hash;
    l_item->voting_params.voting_tx = a_tx_in;
    l_item->net_id = a_ledger->net->pub.id;
    pthread_rwlock_init(&l_item->votes_rwlock, NULL);
    pthread_rwlock_init(&l_item->s_tx_outs_rwlock, NULL);

    dap_list_t* l_tsd_list = dap_chain_datum_tx_items_get(a_tx_in, TX_ITEM_TYPE_TSD, NULL);
    unsigned l_tsd_count = (unsigned)dap_list_length(l_tsd_list);
    for (dap_list_t *it = l_tsd_list; it; it = it->next) {
        dap_chain_tx_tsd_t *l_tx_tsd = it->data;
        dap_tsd_t *l_tsd = (dap_tsd_t *)l_tx_tsd->tsd;
        if (l_tx_tsd->header.size < sizeof(dap_tsd_t) ||
                l_tx_tsd->header.size != dap_tsd_size(l_tsd)) {
            log_it(L_WARNING, "Incorrect size %" DAP_UINT64_FORMAT_U " of TX_TSD item for poll %s",
                   l_tx_tsd->header.size, dap_hash_fast_to_str_static(a_tx_hash));
            return -DAP_LEDGER_CHECK_INVALID_SIZE;
        }
        dap_chain_net_vote_option_t *l_vote_option = NULL;
        switch(l_tsd->type){
        case VOTING_TSD_TYPE_QUESTION:
            if (!l_tsd->size) {
                log_it(L_WARNING, "Incorrect size %u of TSD section QUESTION for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            l_item->voting_params.voting_question_offset = (size_t)(l_tsd->data - (byte_t*)l_item->voting_params.voting_tx);
            l_item->voting_params.voting_question_length = l_tsd->size;
            break;
        case VOTING_TSD_TYPE_ANSWER:
            if (!l_tsd->size) {
                log_it(L_WARNING, "Incorrect size %u of TSD section ANSWER for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            l_vote_option = DAP_NEW_Z(dap_chain_net_vote_option_t);
            l_vote_option->vote_option_offset = (size_t)(l_tsd->data - (byte_t*)l_item->voting_params.voting_tx);
            l_vote_option->vote_option_length = l_tsd->size;
            l_item->voting_params.option_offsets_list = dap_list_append(l_item->voting_params.option_offsets_list, l_vote_option);
            break;
        case VOTING_TSD_TYPE_EXPIRE:
            if (l_tsd->size != sizeof(dap_time_t)) {
                log_it(L_WARNING, "Incorrect size %u of TSD section EXPIRE for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            memcpy(&l_item->voting_params.voting_expire, l_tsd->data, sizeof(l_item->voting_params.voting_expire));
            break;
        case VOTING_TSD_TYPE_MAX_VOTES_COUNT:
            if (l_tsd->size != sizeof(uint64_t)) {
                log_it(L_WARNING, "Incorrect size %u of TSD section MAX_VOTES_COUNT for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            memcpy(&l_item->voting_params.votes_max_count, l_tsd->data, sizeof(l_item->voting_params.votes_max_count));
            break;
        case VOTING_TSD_TYPE_DELEGATED_KEY_REQUIRED:
            if (l_tsd->size != sizeof(byte_t)) {
                log_it(L_WARNING, "Incorrect size %u of TSD section DELEGATED_KEY_REQUIRED for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            l_item->voting_params.delegate_key_required = *(byte_t *)l_tsd->data;
            break;
        case VOTING_TSD_TYPE_VOTE_CHANGING_ALLOWED:
            if (l_tsd->size != sizeof(byte_t)) {
                log_it(L_WARNING, "Incorrect size %u of TSD section VOTE_CHANGING_ALLOWED for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            l_item->voting_params.vote_changing_allowed = *(byte_t *)l_tsd->data;
            break;
        case VOTING_TSD_TYPE_TOKEN:
            if (!l_tsd->size || l_tsd->size >= DAP_CHAIN_TICKER_SIZE_MAX) {
                log_it(L_WARNING, "Incorrect size %u of TSD section TOKEN for poll %s", l_tsd->size, dap_hash_fast_to_str_static(a_tx_hash));
                return -DAP_LEDGER_CHECK_INVALID_SIZE;
            }
            dap_strncpy(l_item->voting_params.token_ticker, (char *)l_tsd->data, sizeof(l_item->voting_params.token_ticker) - 1);
        default:
            break;
        }
    }
    dap_list_free(l_tsd_list);

    if (!*l_item->voting_params.token_ticker)
        strcpy(l_item->voting_params.token_ticker, a_ledger->net->pub.native_ticker);
    l_item->tally_slots = dap_list_length(l_item->voting_params.option_offsets_list) + 1;
    l_item->tally_votes = DAP_NEW_Z_COUNT(uint64_t, l_item->tally_slots);
    l_item->tally_weights = DAP_NEW_Z_COUNT(uint256_t, l_item->tally_slots);
    if (!l_item->tally_votes || !l_item->tally_weights) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        DAP_DEL_Z(l_item->tally_votes);
        DAP_DEL_Z(l_item->tally_weights);
        dap_list_free_full(l_item->voting_params.option_offsets_list, NULL);
        pthread_rwlock_destroy(&l_item->votes_rwlock);
        pthread_rwlock_destroy(&l_item->s_tx_outs_rwlock);
        DAP_DELETE(l_item);
        return -DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY;
    }
    pthread_rwlock_wrlock(&s_votings_rwlock);
    HASH_ADD(hh, s_votings, voting_hash, sizeof(dap_hash_fast_t), l_item);
    pthread_rwlock_unlock(&s_votings_rwlock);
    log_it(L_NOTICE, "Poll with hash %s succefully added to ledger (%" DAP_UINT64_FORMAT_U " option(s), %u TSD item(s))",
           dap_hash_fast_to_str_static(a_tx_hash),
           dap_list_length(l_item->voting_params.option_offsets_list), (unsigned)l_tsd_count);
    log_it(L_NOTICE, "Poll with hash %s succefully added to ledger", dap_hash_fast_to_str_static(a_tx_hash));
    return DAP_LEDGER_CHECK_OK;
}

// a_sign > 0 adds a vote, a_sign < 0 removes one. Callers hold
// a_voting->votes_rwlock for writing (both mutation points already do).
static void s_voting_tally_apply(dap_chain_net_votings_t *a_voting, uint64_t a_answer_idx, const uint256_t *a_weight, int a_sign)
{
    if (!a_voting->tally_votes || a_answer_idx >= a_voting->tally_slots)
        return;
    if (a_sign > 0) {
        ++a_voting->tally_votes[a_answer_idx];
        SUM_256_256(a_voting->tally_weights[a_answer_idx], *a_weight, &a_voting->tally_weights[a_answer_idx]);
        SUM_256_256(a_voting->total_weight, *a_weight, &a_voting->total_weight);
        ++a_voting->votes_count;
    } else {
        if (a_voting->tally_votes[a_answer_idx])
            --a_voting->tally_votes[a_answer_idx];
        SUBTRACT_256_256(a_voting->tally_weights[a_answer_idx], *a_weight, &a_voting->tally_weights[a_answer_idx]);
        SUBTRACT_256_256(a_voting->total_weight, *a_weight, &a_voting->total_weight);
        if (a_voting->votes_count)
            --a_voting->votes_count;
    }
}

static int s_vote_verificator(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply)
{
    dap_chain_tx_vote_t *l_vote_tx_item = (dap_chain_tx_vote_t*)dap_chain_datum_tx_item_get(a_tx_in, NULL, NULL, TX_ITEM_TYPE_VOTE, NULL);
    if (!l_vote_tx_item) {
        log_it(L_ERROR, "Can't find vote item for tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
        return -4;
    }

    dap_chain_net_votings_t *l_voting = NULL;
    pthread_rwlock_wrlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, &l_vote_tx_item->voting_hash, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    if (!l_voting || l_voting->net_id.uint64 != a_ledger->net->pub.id.uint64) {
        log_it(L_ERROR, "Can't find poll with hash %s in net %s",
               dap_chain_hash_fast_to_str_static(&l_vote_tx_item->voting_hash), a_ledger->net->pub.name);
        return -5;
    }

    // Get last sign item from transaction
    dap_hash_fast_t l_pkey_hash = {};
    dap_sign_t *l_pkey_sign = NULL, *l_wallet_sign = NULL;
    uint8_t *l_tx_item = NULL; size_t l_size; int i, l_sign_num = 0;
    TX_ITEM_ITER_TX_TYPE(l_tx_item, TX_ITEM_TYPE_SIG, l_size, i, a_tx_in) {
        l_pkey_sign = dap_chain_datum_tx_item_sign_get_sig((dap_chain_tx_sig_t *)l_tx_item);
        if (!l_wallet_sign)
            l_wallet_sign = l_pkey_sign;
        l_sign_num++;
    }
    dap_sign_get_pkey_hash(l_pkey_sign, &l_pkey_hash);
    if (--l_sign_num && dap_chain_datum_tx_verify_sign(a_tx_in, l_sign_num)) {
        log_it(L_WARNING, "Last vote tx %s sign verification failed", dap_chain_hash_fast_to_str_static(a_tx_hash));
        return -22;
    }

    // Check if the vote is a cancel vote
    dap_chain_tx_tsd_t *l_tsd_cancel = dap_chain_datum_tx_item_get_tsd_by_type(a_tx_in, VOTING_TSD_TYPE_CANCEL);
    if (l_tsd_cancel) {
        dap_tsd_t *l_tsd = (dap_tsd_t *)l_tsd_cancel->tsd;
        dap_chain_hash_fast_t l_voting_hash = *((dap_chain_hash_fast_t*)l_tsd->data);
        dap_chain_datum_tx_t *l_tx_voting = dap_ledger_tx_find_by_hash(a_ledger, &l_voting_hash);
        dap_sign_t *l_tx_sign = NULL;
        TX_ITEM_ITER_TX_TYPE(l_tx_item, TX_ITEM_TYPE_SIG, l_size, i, l_tx_voting) {
            l_tx_sign = dap_chain_datum_tx_item_sign_get_sig((dap_chain_tx_sig_t *)l_tx_item);
        }
        if (!l_tx_sign) {
            log_it(L_ERROR, "Can't find tx sign for tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
            return -15;
        }
        
        dap_hash_fast_t l_pkey_hash_owner = {};
        dap_hash_fast_t l_pkey_hash_tx = {};
        dap_sign_get_pkey_hash(l_pkey_sign, &l_pkey_hash_owner);
        dap_sign_get_pkey_hash(l_tx_sign, &l_pkey_hash_tx);
        if (!dap_hash_fast_compare(&l_pkey_hash_owner, &l_pkey_hash_tx)) {
            log_it(L_ERROR, "Signs are not equal for tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
            return -15;
        }
        if (a_apply) {
            pthread_rwlock_wrlock(&s_votings_rwlock);
            l_voting->voting_params.status = DAP_CHAIN_NET_VOTING_STATUS_CANCELLED;
            l_voting->voting_params.cancelled_by_tx_hash = *a_tx_hash;
            pthread_rwlock_unlock(&s_votings_rwlock);
        }
        log_it(L_NOTICE, "Poll %s has been cancelled by tx %s", dap_hash_fast_to_str_static(&l_voting->voting_hash), dap_hash_fast_to_str_static(a_tx_hash));
        return DAP_LEDGER_CHECK_OK;
    }

    // The comparison is `>`, not `>=`: the poll's tally reserves one slot past the
    // answers (tally_slots = options + 1), and the votes already in the chain use it -
    // 104 votes for one measured poll are spread over indices 0..4 while the poll
    // carries four answers. Tightening this to `>=` (commit be55d19ca, an RPC-overload
    // change that had no business altering consensus) makes those historical votes
    // invalid: the vote transaction is rejected as a verificator failure and
    // everything spending its result goes with it - on Backbone that subtree held the
    // CPUNK/QEVM distributions. A rule must not judge what the network already agreed on.
    // The legacy era accepted the slot past the last answer (the tally reserves it);
    // the new rules accept only the answers themselves. Which one binds is decided
    // by the net's consensus era at this vote's block.
    size_t l_options_count = dap_list_length(l_voting->voting_params.option_offsets_list);
    bool l_new_rules = dap_chain_net_protocol_rule_in_force_at(a_ledger->net,
            DAP_CHAIN_RULE_VOTING_ANSWER_INDEX, dap_chain_net_replay_block_num());
    bool l_index_invalid = !dap_chain_protocol_voting_answer_index_valid(l_new_rules,
            l_vote_tx_item->answer_idx, l_options_count);
    if (l_index_invalid) {
        log_it(L_WARNING, "Invalid vote option index %" DAP_UINT64_FORMAT_U " for vote tx %s "
               "(poll %s has %zu option(s))", l_vote_tx_item->answer_idx,
               dap_chain_hash_fast_to_str_static(a_tx_hash),
               dap_hash_fast_to_str_static(&l_vote_tx_item->voting_hash),
               l_options_count);
        return -6;
    }
    pthread_rwlock_rdlock(&l_voting->votes_rwlock);
    size_t l_votes_count = l_voting->votes_count;
    pthread_rwlock_unlock(&l_voting->votes_rwlock);
    if (l_voting->voting_params.votes_max_count && l_votes_count >= l_voting->voting_params.votes_max_count){
        log_it(L_WARNING, "The required number of votes has been collected for poll %s", dap_chain_hash_fast_to_str_static(&l_voting->voting_hash));
        return -7;
    }
    if (l_voting->voting_params.voting_expire && l_voting->voting_params.voting_expire <= a_tx_in->header.ts_created) {
        log_it(L_WARNING, "The voting %s has been expired", dap_chain_hash_fast_to_str_static(&l_voting->voting_hash));
        return -8;
    }

    if (l_voting->voting_params.delegate_key_required &&
            !dap_chain_net_srv_stake_check_pkey_hash(a_ledger->net->pub.id, &l_pkey_hash)){
        log_it(L_WARNING, "Poll %s required a delegated key", dap_chain_hash_fast_to_str_static(&l_voting->voting_hash));
        return -10;
    }

    // l_old_vote (a dap_list_t* node pointer into l_voting->votes) is found here under a
    // short rdlock and used again later (in the a_apply block) without holding the lock
    // continuously in between. That's safe: mutations of a given poll's votes list only
    // ever happen from this same verificator callback, which the ledger invokes serially
    // (ledger_rwlock wrlock is held by the ledger for the whole tx-add including verificator
    // calls) - so there is exactly one writer at a time for this list, never a concurrent
    // second writer that could delete/free the node found here. Concurrent CLI readers
    // (poll dump/results/list) only ever read, never mutate.
    dap_list_t *l_old_vote = NULL;
    pthread_rwlock_rdlock(&l_voting->votes_rwlock);
    for (dap_list_t *it = l_voting->votes; it; it = it->next) {
        if (dap_hash_fast_compare(&((dap_chain_net_vote_t *)it->data)->pkey_hash, &l_pkey_hash)) {
            if (!l_voting->voting_params.vote_changing_allowed) {
                dap_hash_fast_t l_vote_hash = ((dap_chain_net_vote_t *)it->data)->vote_hash;
                pthread_rwlock_unlock(&l_voting->votes_rwlock);
                char l_vote_hash_str[DAP_HASH_FAST_STR_SIZE];
                dap_hash_fast_to_str(&l_vote_hash, l_vote_hash_str, DAP_HASH_FAST_STR_SIZE);
                log_it(L_WARNING, "The poll %s don't allow change your vote %s",
                       dap_hash_fast_to_str_static(&l_voting->voting_hash), l_vote_hash_str);
                return -11;
            }
            l_old_vote = it;
            break;
        }
    }
    pthread_rwlock_unlock(&l_voting->votes_rwlock);

    uint256_t l_weight = {};
    /*dap_time_t l_spent_cutoff_ts = 0;
    bool l_spent_cutoff_active = dap_chain_policy_get_ts_start(a_ledger->net->pub.id,
                                    DAP_CHAIN_POLICY_VOTING_SPENT_CUTOFF, &l_spent_cutoff_ts)
                                 && l_spent_cutoff_ts;*/
    // check inputs
    dap_list_t *l_ins_list = dap_chain_datum_tx_items_get(a_tx_in, TX_ITEM_TYPE_IN, NULL);
    if (!l_ins_list) {
        log_it(L_WARNING, "Can't get inputs from vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
        return -12;
    }
    for (dap_list_t *it = l_ins_list; it; it = it->next) {
        dap_chain_tx_in_t *l_tx_in = (dap_chain_tx_in_t *)it->data;
        dap_chain_datum_tx_t *l_tx_prev_temp = dap_ledger_tx_find_by_hash(a_ledger, &l_tx_in->header.tx_prev_hash);
        byte_t *l_prev_out_union = dap_chain_datum_tx_out_get_by_out_idx(
                                                    l_tx_prev_temp, l_tx_in->header.tx_out_prev_idx);
        if (!l_prev_out_union) {
            dap_list_free(l_ins_list);
            return -18;
        }
        const char *l_ticker_in = NULL;
        
        switch (*l_prev_out_union) {
        case TX_ITEM_TYPE_OUT_OLD: {
            dap_chain_tx_out_old_t *l_prev_out = (dap_chain_tx_out_old_t *)l_prev_out_union;
            l_ticker_in = dap_ledger_tx_get_token_ticker_by_hash(a_ledger, &l_tx_in->header.tx_prev_hash);
            if (SUM_256_256(l_weight, GET_256_FROM_64(l_prev_out->header.value), &l_weight)) {
                log_it(L_WARNING, "Integer overflow while parsing vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
                dap_list_free(l_ins_list);
                return -DAP_LEDGER_CHECK_INTEGER_OVERFLOW;
            }
            break;
        }
        case TX_ITEM_TYPE_OUT: {
            dap_chain_tx_out_t *l_prev_out = (dap_chain_tx_out_t *)l_prev_out_union;
            l_ticker_in = dap_ledger_tx_get_token_ticker_by_hash(a_ledger, &l_tx_in->header.tx_prev_hash);
            if (SUM_256_256(l_weight, l_prev_out->header.value, &l_weight)) {
                log_it(L_WARNING, "Integer overflow while parsing vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
                dap_list_free(l_ins_list);
                return -DAP_LEDGER_CHECK_INTEGER_OVERFLOW;
            }
            break;
        }
        case TX_ITEM_TYPE_OUT_STD: {
            dap_chain_tx_out_std_t *l_prev_out = (dap_chain_tx_out_std_t *)l_prev_out_union;
            l_ticker_in = l_prev_out->token;
            if (SUM_256_256(l_weight, l_prev_out->value, &l_weight)) {
                log_it(L_WARNING, "Integer overflow while parsing vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
                dap_list_free(l_ins_list);
                return -DAP_LEDGER_CHECK_INTEGER_OVERFLOW;
            }
            break;
        }
        case TX_ITEM_TYPE_OUT_EXT: {
            dap_chain_tx_out_ext_t *l_prev_out = (dap_chain_tx_out_ext_t *)l_prev_out_union;
            l_ticker_in = l_prev_out->token;
            if (SUM_256_256(l_weight, l_prev_out->header.value, &l_weight)) {
                log_it(L_WARNING, "Integer overflow while parsing vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
                dap_list_free(l_ins_list);
                return -DAP_LEDGER_CHECK_INTEGER_OVERFLOW;
            }
            break;
        }
        default:
            log_it(L_WARNING, "Unexpected tx item type %d in vote tx %s", *l_prev_out_union, dap_hash_fast_to_str_static(a_tx_hash));
            dap_list_free(l_ins_list);
            return -19;
        }
        if (dap_strcmp(l_ticker_in, l_voting->voting_params.token_ticker)) {
            log_it(L_DEBUG, "Coin with ticker %s is not allowed for poll %s", l_ticker_in, dap_hash_fast_to_str_static(&l_vote_tx_item->voting_hash));
            continue;
        }
        int l_spent_rc = s_datum_tx_voting_coin_check_spent(a_ledger->net, l_vote_tx_item->voting_hash,
                                               l_tx_in->header.tx_prev_hash, l_tx_in->header.tx_out_prev_idx,
                                               l_old_vote ? &l_pkey_hash : NULL);
        if (l_spent_rc) {
            /*if (l_spent_rc == 1 && !(l_spent_cutoff_active &&
                    dap_ledger_get_blockchain_time(a_ledger) > l_spent_cutoff_ts)) {
                log_it(L_WARNING, "Coin %s:%u spent-check rc=1 but allowing vote tx %s poll %s",
                       dap_hash_fast_to_str_static(&l_tx_in->header.tx_prev_hash), l_tx_in->header.tx_out_prev_idx,
                       dap_hash_fast_to_str_static(a_tx_hash), dap_hash_fast_to_str_static(&l_vote_tx_item->voting_hash));
                continue;
            }*/
            log_it(L_WARNING, "Coin %s:%u spent-check rc=%d for vote tx %s poll %s",
                   dap_hash_fast_to_str_static(&l_tx_in->header.tx_prev_hash), l_tx_in->header.tx_out_prev_idx, l_spent_rc,
                   dap_hash_fast_to_str_static(a_tx_hash), dap_hash_fast_to_str_static(&l_vote_tx_item->voting_hash));
            dap_list_free(l_ins_list);
            return -20;
        }
    }
    dap_list_free(l_ins_list);

    if (IS_ZERO_256(l_weight)) {
        log_it(L_ERROR, "No unspent coins found in vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
        return -13;
    }

    // check out conds
    dap_list_t *l_tsd_list = dap_chain_datum_tx_items_get(a_tx_in, TX_ITEM_TYPE_TSD, NULL);
    for (dap_list_t *it = l_tsd_list; it; it = it->next) {
        dap_tsd_t *l_tsd = (dap_tsd_t *)((dap_chain_tx_tsd_t*)it->data)->tsd;
        dap_hash_fast_t l_hash = ((dap_chain_tx_voting_tx_cond_t*)l_tsd->data)->tx_hash;
        int l_out_idx = ((dap_chain_tx_voting_tx_cond_t*)l_tsd->data)->out_idx;
        if (l_tsd->type != VOTING_TSD_TYPE_VOTE_TX_COND)
            return dap_list_free(l_tsd_list), -14;
        dap_chain_datum_tx_t *l_tx_prev_temp = dap_ledger_tx_find_by_hash(a_ledger, &l_hash);
        dap_chain_tx_out_cond_t *l_prev_out = (dap_chain_tx_out_cond_t *)dap_chain_datum_tx_out_get_by_out_idx(l_tx_prev_temp, l_out_idx);
        if (!l_prev_out || l_prev_out->header.item_type != TX_ITEM_TYPE_OUT_COND ||
                l_prev_out->header.subtype == DAP_CHAIN_TX_OUT_COND_SUBTYPE_FEE)
            return dap_list_free(l_tsd_list), -16;
        if (!dap_ledger_check_condition_owner(a_ledger, &l_hash, l_prev_out->header.subtype, l_out_idx, l_wallet_sign)) {
            log_it(L_WARNING, "TX hash %s out #%d owner verification error", dap_hash_fast_to_str_static(&l_hash), l_out_idx);
            return dap_list_free(l_tsd_list), -17;
        }
        if (s_datum_tx_voting_coin_check_cond_out(a_ledger->net, l_vote_tx_item->voting_hash, l_hash, l_out_idx,
                                                  l_old_vote ? &l_pkey_hash : NULL))
            return dap_list_free(l_tsd_list), -15;
        if (SUM_256_256(l_weight, l_prev_out->header.value, &l_weight)) {
            log_it(L_WARNING, "Integer overflow while parsing vote tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
            return dap_list_free(l_tsd_list), -DAP_LEDGER_CHECK_INTEGER_OVERFLOW;
        }
    }

    if (a_apply) {
        // Mark conditional outs
        pthread_rwlock_wrlock(&l_voting->s_tx_outs_rwlock);
        if (l_old_vote) {
            dap_hash_fast_t *l_old_pkey_hash = &((dap_chain_net_vote_t *)l_old_vote->data)->pkey_hash;
            dap_chain_net_voting_cond_outs_t *it = NULL, *tmp;
            HASH_ITER(hh, l_voting->voting_spent_cond_outs, it, tmp) {
                if (!dap_hash_fast_compare(l_old_pkey_hash, &it->pkey_hash))
                    continue;
                HASH_DEL(l_voting->voting_spent_cond_outs, it);
                DAP_DELETE(it);
            }
        }
        for (dap_list_t *it = l_tsd_list; it; it = it->next) {
            dap_tsd_t *l_tsd = (dap_tsd_t *)((dap_chain_tx_tsd_t *)it->data)->tsd;
            if (l_tsd->type != VOTING_TSD_TYPE_VOTE_TX_COND)
                continue;
            dap_chain_net_voting_cond_outs_t *l_tx_out = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_net_voting_cond_outs_t, -DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY);
            l_tx_out->tx_hash = ((dap_chain_tx_voting_tx_cond_t *)l_tsd->data)->tx_hash;
            l_tx_out->out_idx = ((dap_chain_tx_voting_tx_cond_t *)l_tsd->data)->out_idx;
            l_tx_out->pkey_hash = l_pkey_hash;
            HASH_ADD(hh, l_voting->voting_spent_cond_outs, tx_hash, sizeof(dap_hash_fast_t), l_tx_out);
        }
        pthread_rwlock_unlock(&l_voting->s_tx_outs_rwlock);

        dap_chain_net_vote_t *l_vote_item = DAP_NEW_Z_RET_VAL_IF_FAIL(dap_chain_net_vote_t, -DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY);
        l_vote_item->vote_hash = *a_tx_hash;
        l_vote_item->pkey_hash = l_pkey_hash;
        l_vote_item->answer_idx = l_vote_tx_item->answer_idx;
        l_vote_item->weight = l_weight;

        pthread_rwlock_wrlock(&l_voting->votes_rwlock);
        if (l_old_vote) {
            // change vote & move it to the end of list
            log_it(L_NOTICE, "Vote %s of poll %s has been changed",
                dap_hash_fast_to_str_static(&((dap_chain_net_vote_t *)l_old_vote->data)->vote_hash), dap_hash_fast_to_str_static(&l_voting->voting_hash));
            dap_chain_net_vote_t *l_old_vote_data = l_old_vote->data;
            s_voting_tally_apply(l_voting, l_old_vote_data->answer_idx, &l_old_vote_data->weight, -1);
            DAP_DELETE(l_old_vote->data);
            l_voting->votes = dap_list_delete_link(l_voting->votes, l_old_vote);
        } else {
            log_it(L_NOTICE, "Vote %s of poll %s has been accepted", dap_hash_fast_to_str_static(a_tx_hash), dap_hash_fast_to_str_static(&l_voting->voting_hash));
        }
        l_voting->votes = dap_list_append(l_voting->votes, l_vote_item);
        s_voting_tally_apply(l_voting, l_vote_item->answer_idx, &l_vote_item->weight, +1);
        pthread_rwlock_unlock(&l_voting->votes_rwlock);
    }
    dap_list_free(l_tsd_list);

    return DAP_LEDGER_CHECK_OK;
}

int s_datum_tx_voting_verification_callback(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_hash, bool a_apply)
{
    if (a_type == TX_ITEM_TYPE_VOTING)
        return s_voting_verificator(a_ledger, a_type, a_tx_in, a_tx_hash, a_apply);
    if (a_type == TX_ITEM_TYPE_VOTE)
        return s_vote_verificator(a_ledger, a_type, a_tx_in, a_tx_hash, a_apply);
    log_it(L_ERROR, "Item %d is not supported in polls", a_type);
    return -3;
}

static bool s_datum_tx_voting_verification_delete_callback(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx_in)
{
    dap_hash_fast_t l_hash = {};
    dap_hash_fast(a_tx_in, dap_chain_datum_tx_get_size(a_tx_in), &l_hash);

    if (a_type == TX_ITEM_TYPE_VOTING){
        dap_chain_net_votings_t * l_voting = NULL;
        pthread_rwlock_wrlock(&s_votings_rwlock);
        HASH_FIND(hh, s_votings, &l_hash, sizeof(dap_hash_fast_t), l_voting);
        if(!l_voting){
            char* l_hash_str = dap_hash_fast_to_str_new(&l_hash);
            log_it(L_ERROR, "Can't find poll with hash %s in net %s", l_hash_str, a_ledger->net->pub.name);
            DAP_DEL_Z(l_hash_str);
            pthread_rwlock_unlock(&s_votings_rwlock);
            return false;
        }
        HASH_DEL(s_votings, l_voting);
        pthread_rwlock_unlock(&s_votings_rwlock);

        char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        dap_chain_hash_fast_to_str(&l_hash, l_hash_str, sizeof(l_hash_str));

        // Free under votes_rwlock: a reader that already holds the pointer can
        // still be walking tallies or the votes list (it found the poll before
        // the HASH_DEL); the wrlock handshake guarantees it has finished.
        // voting_spent_cond_outs is guarded by s_tx_outs_rwlock.
        pthread_rwlock_wrlock(&l_voting->votes_rwlock);
        pthread_rwlock_wrlock(&l_voting->s_tx_outs_rwlock);
        log_it(L_INFO, "Ledger delete voting poll tx %s: removed poll state with %u vote(s)",
               l_hash_str, (uint32_t)dap_list_length(l_voting->votes));

        DAP_DEL_Z(l_voting->tally_votes);
        DAP_DEL_Z(l_voting->tally_weights);
        if (l_voting->voting_params.option_offsets_list)
            dap_list_free_full(l_voting->voting_params.option_offsets_list, NULL);

        if(l_voting->votes)
            dap_list_free_full(l_voting->votes, NULL);

        dap_chain_net_voting_cond_outs_t *l_el = NULL, *l_tmp = NULL;
        if(l_voting->voting_spent_cond_outs && l_voting->voting_spent_cond_outs->hh.tbl->num_items){
            HASH_ITER(hh, l_voting->voting_spent_cond_outs, l_el, l_tmp){
                if (l_el){
                    HASH_DEL(l_voting->voting_spent_cond_outs, l_el);
                    DAP_DELETE(l_el);
                }
            }
        }
        pthread_rwlock_unlock(&l_voting->s_tx_outs_rwlock);
        pthread_rwlock_unlock(&l_voting->votes_rwlock);
        pthread_rwlock_destroy(&l_voting->votes_rwlock);
        pthread_rwlock_destroy(&l_voting->s_tx_outs_rwlock);

        if (l_voting->voting_params.voting_tx_owned)
            DAP_DEL_Z(l_voting->voting_params.voting_tx);
        DAP_DELETE(l_voting);

        return true;
    } else if (a_type == TX_ITEM_TYPE_VOTE){
        dap_chain_tx_vote_t *l_vote_tx_item = (dap_chain_tx_vote_t *)dap_chain_datum_tx_item_get(a_tx_in, NULL, NULL, TX_ITEM_TYPE_VOTE, NULL);
        if(!l_vote_tx_item){
            log_it(L_ERROR, "Can't find vote item");
            return false;
        }

        dap_chain_net_votings_t *l_voting = NULL;
        pthread_rwlock_wrlock(&s_votings_rwlock);
        HASH_FIND(hh, s_votings, &l_vote_tx_item->voting_hash, sizeof(dap_hash_fast_t), l_voting);
        pthread_rwlock_unlock(&s_votings_rwlock);
        if(!l_voting || l_voting->net_id.uint64 != a_ledger->net->pub.id.uint64) {
            char *l_hash_str = dap_chain_hash_fast_to_str_new(&l_hash);
            log_it(L_ERROR, "Can't find poll with hash %s in net %s", l_hash_str, a_ledger->net->pub.name);
            DAP_DELETE(l_hash_str);
            return false;
        }

        dap_chain_tx_tsd_t *l_tsd_cancel = dap_chain_datum_tx_item_get_tsd_by_type(a_tx_in, VOTING_TSD_TYPE_CANCEL);
        if (l_tsd_cancel) {
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
            char l_voting_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
            dap_chain_hash_fast_to_str(&l_hash, l_hash_str, sizeof(l_hash_str));
            dap_chain_hash_fast_to_str(&l_voting->voting_hash, l_voting_hash_str, sizeof(l_voting_hash_str));
            if (dap_hash_fast_compare(&l_voting->voting_params.cancelled_by_tx_hash, &l_hash)) {
                l_voting->voting_params.status = DAP_CHAIN_NET_VOTING_STATUS_ACTIVE;
                l_voting->voting_params.cancelled_by_tx_hash = (dap_hash_fast_t){};
                log_it(L_INFO, "Ledger delete cancel vote %s for poll %s: restored ACTIVE state",
                       l_hash_str, l_voting_hash_str);
            } else {
                log_it(L_DEBUG, "Ledger delete cancel vote %s for poll %s: poll cancellation state already differs",
                       l_hash_str, l_voting_hash_str);
            }
            return true;
        }

        dap_hash_fast_t l_pkey_hash = {};
        if (!s_vote_tx_get_pkey_hash(a_tx_in, &l_pkey_hash))
            return false;

        size_t l_cond_outs_removed = s_voting_cond_outs_delete_by_pkey(l_voting, &l_pkey_hash);
        bool l_vote_removed = false;
        pthread_rwlock_wrlock(&l_voting->votes_rwlock);
        for (dap_list_t *l_vote = l_voting->votes; l_vote; l_vote = l_vote->next)
            if (dap_hash_fast_compare(&((dap_chain_net_vote_t *)l_vote->data)->vote_hash, &l_hash)) {
                s_voting_tally_apply(l_voting, ((dap_chain_net_vote_t *)l_vote->data)->answer_idx,
                                     &((dap_chain_net_vote_t *)l_vote->data)->weight, -1);
                DAP_DELETE(l_vote->data);
                l_voting->votes = dap_list_delete_link(l_voting->votes, l_vote);
                l_vote_removed = true;
                break;
            }
        pthread_rwlock_unlock(&l_voting->votes_rwlock);
        char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        char l_voting_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        char l_pkey_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE] = {};
        dap_chain_hash_fast_to_str(&l_hash, l_hash_str, sizeof(l_hash_str));
        dap_chain_hash_fast_to_str(&l_voting->voting_hash, l_voting_hash_str, sizeof(l_voting_hash_str));
        dap_chain_hash_fast_to_str(&l_pkey_hash, l_pkey_hash_str, sizeof(l_pkey_hash_str));
        log_it(L_INFO, "Ledger delete vote %s for poll %s: removed current vote state %s and %zu spent conditional out(s) for voter %s",
               l_hash_str, l_voting_hash_str, l_vote_removed ? "entry" : "entry-not-found",
               l_cond_outs_removed, l_pkey_hash_str);
        s_voting_restore_previous_vote(a_ledger, l_voting, &l_hash, &l_pkey_hash, a_tx_in->header.ts_created);
    }

    return true;
}

dap_list_t* dap_get_options_list_from_str(const char* a_str)
{
    dap_list_t* l_ret = NULL;
    char * l_options_str_dup = strdup(a_str);
    if (!l_options_str_dup) {
        log_it(L_ERROR, "Memory allocation error in %s, line %d", __PRETTY_FUNCTION__, __LINE__);
        return 0;
    }

    size_t l_opt_str_len = strlen(l_options_str_dup);
    char* l_option_start_ptr = l_options_str_dup;
    dap_string_t* l_option_str = dap_string_new(NULL);
    for (size_t i = 0; i <= l_opt_str_len; i++){
        if(i == l_opt_str_len){
            l_option_str = dap_string_append_len(l_option_str, l_option_start_ptr, &l_options_str_dup[i] - l_option_start_ptr);
            char* l_option = dap_string_free(l_option_str, false);
            l_option = dap_strstrip(l_option);// removes leading and trailing spaces
            l_ret = dap_list_append(l_ret, l_option);
            break;
        }
        if (l_options_str_dup [i] == ','){
            if(i > 0 && l_options_str_dup [i-1] == '\\'){
                l_option_str = dap_string_append_len(l_option_str, l_option_start_ptr, i-1);
                l_option_start_ptr = &l_options_str_dup [i];
                continue;
            }
            l_option_str = dap_string_append_len(l_option_str, l_option_start_ptr, &l_options_str_dup[i] - l_option_start_ptr);
            l_option_start_ptr = &l_options_str_dup [i+1];
            char* l_option = dap_string_free(l_option_str, false);
            l_option_str = dap_string_new(NULL);
            l_option = dap_strstrip(l_option);// removes leading and trailing spaces
            l_ret = dap_list_append(l_ret, l_option);
        }
    }

    free(l_options_str_dup);

    return l_ret;
}

static int s_cli_voting(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object **json_arr_reply = (json_object **)a_str_reply;
    enum {CMD_NONE=0, CMD_CREATE, CMD_CANCEL, CMD_VOTE, CMD_LIST, CMD_DUMP};

    const char* l_net_str = NULL;
    int arg_index = 1;
    dap_chain_net_t *l_net = NULL;

    const char *l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 1, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type, "base58"))
        return -1;


    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_str);
    // Select chain network
    if(!l_net_str) {
        dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_NET_PARAM_MISSING, "command requires parameter '-net'");
        return -DAP_CHAIN_NET_VOTE_VOTING_NET_PARAM_MISSING;
    } else {
        if((l_net = dap_chain_net_by_name(l_net_str)) == NULL) { // Can't find such network
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_NET_PARAM_NOT_VALID, "command requires parameter '-net' to be valid chain network name");            
            return -DAP_CHAIN_NET_VOTE_VOTING_NET_PARAM_NOT_VALID;
        }
    }

    int l_cmd = CMD_NONE;
    if (dap_cli_server_cmd_find_option_val(a_argv, 1, 2, "create", NULL))
        l_cmd = CMD_CREATE;
    else if (dap_cli_server_cmd_find_option_val(a_argv, 1, 2, "cancel", NULL))
        l_cmd = CMD_CANCEL;
    else if (dap_cli_server_cmd_find_option_val(a_argv, 1, 2, "vote", NULL))
        l_cmd = CMD_VOTE;
    else if (dap_cli_server_cmd_find_option_val(a_argv, 1, 2, "list", NULL))
        l_cmd = CMD_LIST;
    else if (dap_cli_server_cmd_find_option_val(a_argv, 1, 2, "dump", NULL))
        l_cmd = CMD_DUMP;


    switch(l_cmd){
    case CMD_CREATE:{
        const char* l_question_str = NULL;
        const char* l_options_list_str = NULL;
        const char* l_voting_expire_str = NULL;
        const char* l_max_votes_count_str = NULL;
        const char* l_fee_str = NULL;
        const char* l_wallet_str = NULL;
        const char *l_token_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-question", &l_question_str);
        if (!l_question_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_QUESTION_PARAM_MISSING, "Poll requires a question parameter to be valid.");
            return -DAP_CHAIN_NET_VOTE_CREATE_QUESTION_PARAM_MISSING;
        }

        if (strlen(l_question_str) > DAP_CHAIN_DATUM_TX_VOTING_QUESTION_MAX_LENGTH){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_QUESTION_CONTAIN_MAX_CHARACTERS, 
            "The question must contain no more than %d characters", DAP_CHAIN_DATUM_TX_VOTING_QUESTION_MAX_LENGTH);
            return -DAP_CHAIN_NET_VOTE_CREATE_QUESTION_CONTAIN_MAX_CHARACTERS;
        }

        dap_list_t *l_options_list = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-options", &l_options_list_str);
        if (!l_options_list_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_OPTION_PARAM_MISSING, "Poll requires a question parameter to be valid.");
            return -DAP_CHAIN_NET_VOTE_CREATE_OPTION_PARAM_MISSING;
        }
        // Parse options list
        l_options_list = dap_get_options_list_from_str(l_options_list_str);
        if(!l_options_list || dap_list_length(l_options_list) < 2){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_NUMBER_OPTIONS_ERROR, "Number of options must be 2 or greater.");
            return -DAP_CHAIN_NET_VOTE_CREATE_NUMBER_OPTIONS_ERROR;
        }

        if(dap_list_length(l_options_list)>DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_COUNT){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CONTAIN_MAX_OPTIONS, 
            "The voting can contain no more than %d options", DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_COUNT);            
            return -DAP_CHAIN_NET_VOTE_CREATE_CONTAIN_MAX_OPTIONS;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_fee_str);
        if (!l_fee_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_FEE_PARAM_NOT_VALID, "Poll requires parameter -fee to be valid.");
            return -DAP_CHAIN_NET_VOTE_CREATE_FEE_PARAM_NOT_VALID;
        }
        uint256_t l_value_fee = dap_chain_balance_scan(l_fee_str);

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
        if (!l_wallet_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_WALLET_PARAM_NOT_VALID, "Poll requires parameter -w to be valid.");
            return -DAP_CHAIN_NET_VOTE_CREATE_WALLET_PARAM_NOT_VALID;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-expire", &l_voting_expire_str);
        dap_time_t l_time_expire = 0;
        if (l_voting_expire_str)
            l_time_expire = dap_time_from_str_rfc822(l_voting_expire_str);
        if (l_voting_expire_str && !l_time_expire){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_WRONG_TIME_FORMAT, 
                                    "Wrong time format. -expire parameter must be in format \"Day Month Year HH:MM:SS Timezone\" e.g. \"19 August 2024 22:00:00 +00\"");
            return -DAP_CHAIN_NET_VOTE_CREATE_WRONG_TIME_FORMAT;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-max_votes_count", &l_max_votes_count_str);
        uint64_t l_max_count = 0;
        if (l_max_votes_count_str)
            l_max_count = strtoul(l_max_votes_count_str, NULL, 10);

        bool l_is_delegated_key = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-delegated_key_required", NULL) ? true : false;
        bool l_is_vote_changing_allowed = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-vote_changing_allowed", NULL) ? true : false;
        const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
        dap_chain_wallet_t *l_wallet_fee = dap_chain_wallet_open(l_wallet_str, c_wallets_path,NULL);
        if (!l_wallet_fee) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_WALLET_DOES_NOT_EXIST, "Wallet %s does not exist", l_wallet_str);
            return -DAP_CHAIN_NET_VOTE_CREATE_WALLET_DOES_NOT_EXIST;
        }


        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_token_str);
        if (l_token_str && !dap_ledger_token_ticker_check(l_net->pub.ledger, l_token_str)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_WRONG_TOKEN, "Token %s does not exist", l_token_str);
            return -DAP_CHAIN_NET_VOTE_CREATE_WRONG_TOKEN;
        }

        char *l_hash_ret = NULL;
        int res = dap_chain_net_vote_create(l_question_str,
                                            l_options_list,
                                            l_time_expire,
                                            l_max_count,
                                            l_value_fee,
                                            l_is_delegated_key,
                                            l_is_vote_changing_allowed,
                                            l_wallet_fee,
                                            l_net,
                                            l_token_str,
                                            l_hash_out_type,
                                            &l_hash_ret);
        dap_list_free(l_options_list);
        dap_chain_wallet_close(l_wallet_fee);

        switch (res) {
            case DAP_CHAIN_NET_VOTE_CREATE_OK: {
                json_object* json_obj_inf = json_object_new_object();
                if (a_version == 1) {
                    json_object_object_add(json_obj_inf, "Datum add successfully", json_object_new_string(l_hash_ret));
                } else {
                    json_object_object_add(json_obj_inf, "status", json_object_new_string("success"));
                    json_object_object_add(json_obj_inf, "tx_hash", json_object_new_string(l_hash_ret));
                }
                json_object_array_add(*json_arr_reply, json_obj_inf);
                DAP_DELETE(l_hash_ret);
                return DAP_CHAIN_NET_VOTE_CREATE_OK;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_LENGTH_QUESTION_OVERSIZE_MAX: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_LENGTH_QUESTION_OVERSIZE_MAX, "The question must contain no more than %d characters",
                                                  DAP_CHAIN_DATUM_TX_VOTING_QUESTION_MAX_LENGTH);
                return DAP_CHAIN_NET_VOTE_CREATE_LENGTH_QUESTION_OVERSIZE_MAX;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_COUNT_OPTION_OVERSIZE_MAX: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_COUNT_OPTION_OVERSIZE_MAX, "The poll can contain no more than %d options",
                                                  DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_COUNT);
                return DAP_CHAIN_NET_VOTE_CREATE_COUNT_OPTION_OVERSIZE_MAX;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_FEE_IS_ZERO: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_FEE_IS_ZERO, "The commission amount must be greater than zero");
                return DAP_CHAIN_NET_VOTE_CREATE_FEE_IS_ZERO;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_SOURCE_ADDRESS_IS_INVALID: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_SOURCE_ADDRESS_IS_INVALID, "Source address is invalid");
                return DAP_CHAIN_NET_VOTE_CREATE_SOURCE_ADDRESS_IS_INVALID;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_NOT_ENOUGH_FUNDS_TO_TRANSFER: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_NOT_ENOUGH_FUNDS_TO_TRANSFER, "Not enough funds to transfer");
                return DAP_CHAIN_NET_VOTE_CREATE_NOT_ENOUGH_FUNDS_TO_TRANSFER;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_MAX_COUNT_OPTION_EXCEEDED: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_MAX_COUNT_OPTION_EXCEEDED, "The option must contain no more than %d characters",
                                                  DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_LENGTH);
                return DAP_CHAIN_NET_VOTE_CREATE_MAX_COUNT_OPTION_EXCEEDED;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_OPTION_TSD_ITEM: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_OPTION_TSD_ITEM, "Can't create poll with expired time");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_OPTION_TSD_ITEM;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_INPUT_TIME_MORE_CURRENT_TIME: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_INPUT_TIME_MORE_CURRENT_TIME, "Can't create poll with expired time");
                return DAP_CHAIN_NET_VOTE_CREATE_INPUT_TIME_MORE_CURRENT_TIME;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_EXPIRE_TIME: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_EXPIRE_TIME, "Can't create expired tsd item.");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_EXPIRE_TIME;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_DELEGATE_KEY: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_DELEGATE_KEY, "Can't create delegated key req tsd item.");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_DELEGATE_KEY;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_NET_FEE_OUT: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_NET_FEE_OUT, "Can't add net fee out.");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_NET_FEE_OUT;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_OUT_WITH_VALUE_BACK: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_OUT_WITH_VALUE_BACK, "Can't add out with value back");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_OUT_WITH_VALUE_BACK;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_SIGNED_TX: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_SIGNED_TX, "Can not sign transaction");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_SIGNED_TX;
            } break;
            case DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_POOL_DATUM_IN_MEMPOOL: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_POOL_DATUM_IN_MEMPOOL, "Can not pool transaction in mempool");
                return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_POOL_DATUM_IN_MEMPOOL;
            } break;
            default: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CREATE_UNKNOWN_ERR, "Unknown error. Code: %d", res);
                return -DAP_CHAIN_NET_VOTE_CREATE_UNKNOWN_ERR;
            }
        }
    }break;
    case CMD_CANCEL:{
        const char* l_hash_str = NULL;
        const char* l_fee_str = NULL;
        const char* l_wallet_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_hash_str);
        if(!l_hash_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_HASH_NOT_FOUND, "Command 'vote' require the parameter -hash");
            return -DAP_CHAIN_NET_VOTE_VOTING_HASH_NOT_FOUND;
        }

        dap_hash_fast_t l_voting_hash = {};
        if (dap_chain_hash_fast_from_str(l_hash_str, &l_voting_hash)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_HASH_INVALID, "Hash string is not recognozed as hex of base58 hash");
            return -DAP_CHAIN_NET_VOTE_VOTING_HASH_INVALID;
        }

        dap_chain_net_votings_t *l_voting = NULL;
        pthread_rwlock_rdlock(&s_votings_rwlock);
        HASH_FIND(hh, s_votings, &l_voting_hash, sizeof(l_voting_hash), l_voting);
        pthread_rwlock_unlock(&s_votings_rwlock);
        if (!l_voting) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE, "Can't find poll with hash %s", l_hash_str);
            return -DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_fee_str);
        if (!l_fee_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_NOT_VALID, "Command 'vote' requires paramete -fee to be valid.");
            return -DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_NOT_VALID;
        }
        uint256_t l_value_fee = dap_chain_balance_scan(l_fee_str);
        if (IS_ZERO_256(l_value_fee)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_BAD_TYPE, "command requires parameter '-fee' to be valid uint256");            
            return -DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_BAD_TYPE;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
        if (!l_wallet_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_WALLET_PARAM_NOT_VALID, "Command 'vote' requires parameter -w to be valid.");
            return -DAP_CHAIN_NET_VOTE_VOTING_WALLET_PARAM_NOT_VALID;
        }

        const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
        dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path,NULL);
        if (!l_wallet) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_WALLET_DOES_NOT_EXIST, "Wallet %s does not exist", l_wallet_str);
            return -DAP_CHAIN_NET_VOTE_VOTING_WALLET_DOES_NOT_EXIST;
        }

        char *l_hash_tx;

        dap_chain_net_vote_cancel_result_t res = dap_chain_net_vote_cancel(*json_arr_reply, l_value_fee, l_wallet, &l_voting_hash, l_net, l_hash_out_type, &l_hash_tx);
        dap_chain_wallet_close(l_wallet);

        switch (res) {
            case DAP_CHAIN_NET_VOTE_CANCEL_OK: {
                json_object* json_obj_inf = json_object_new_object();
                json_object_object_add(json_obj_inf, "Datum add successfully to mempool", json_object_new_string(l_hash_tx));
                json_object_array_add(*json_arr_reply, json_obj_inf);
                return DAP_CHAIN_NET_VOTE_CANCEL_OK;
            } break;
            case DAP_CHAIN_NET_VOTE_CANCEL_HASH_NOT_FOUND: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CANCEL_HASH_NOT_FOUND, "Can't find poll with hash %s", l_hash_str);
                return -DAP_CHAIN_NET_VOTE_CANCEL_HASH_NOT_FOUND;
            } break;
            case DAP_CHAIN_NET_VOTE_CANCEL_HASH_INVALID: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CANCEL_HASH_INVALID, "Hash string is not recognozed as hex of base58 hash");
                return -DAP_CHAIN_NET_VOTE_CANCEL_HASH_INVALID;
            } break;
            case DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_NOT_VALID: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_NOT_VALID, "Command 'vote' requires paramete -fee to be valid.");
                return -DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_NOT_VALID;
            } break;
            case DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_BAD_TYPE: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_BAD_TYPE, "command requires parameter '-fee' to be valid uint256");
                return -DAP_CHAIN_NET_VOTE_CANCEL_FEE_PARAM_BAD_TYPE;
            } break;
            case DAP_CHAIN_NET_VOTE_CANCEL_NO_RIGHTS: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_CANCEL_NO_RIGHTS, "You don't have rights to cancel this poll.");
                return -DAP_CHAIN_NET_VOTE_CANCEL_NO_RIGHTS;
            } break;
            default: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_UNKNOWN_ERR, "Undefined error code: %d", res);
            } break;
        }
        return res;
    }break;
    case CMD_VOTE:{
        const char* l_cert_name = NULL;
        const char* l_fee_str = NULL;
        const char* l_wallet_str = NULL;
        const char* l_hash_str = NULL;
        const char* l_option_idx_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_hash_str);
        if(!l_hash_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_HASH_NOT_FOUND, "Command 'vote' require the parameter -hash");
            return -DAP_CHAIN_NET_VOTE_VOTING_HASH_NOT_FOUND;
        }

        dap_hash_fast_t l_voting_hash = {};
        if (dap_chain_hash_fast_from_str(l_hash_str, &l_voting_hash)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_HASH_INVALID, "Hash string is not recognozed as hex of base58 hash");
            return -DAP_CHAIN_NET_VOTE_VOTING_HASH_INVALID;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_name);
        dap_cert_t * l_cert = dap_cert_find_by_name(l_cert_name);
        if (l_cert_name){
            if (l_cert == NULL) {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_FIND_CERT, "Can't find \"%s\" certificate", l_cert_name);
                return -DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_FIND_CERT;
            }
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_fee_str);
        if (!l_fee_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_NOT_VALID, "Command 'vote' requires paramete -fee to be valid.");
            return -DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_NOT_VALID;
        }
        uint256_t l_value_fee = dap_chain_balance_scan(l_fee_str);
        if (IS_ZERO_256(l_value_fee)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_BAD_TYPE, "command requires parameter '-fee' to be valid uint256");            
            return -DAP_CHAIN_NET_VOTE_VOTING_FEE_PARAM_BAD_TYPE;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
        if (!l_wallet_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_WALLET_PARAM_NOT_VALID, "Command 'vote' requires parameter -w to be valid.");
            return -DAP_CHAIN_NET_VOTE_VOTING_WALLET_PARAM_NOT_VALID;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-option_idx", &l_option_idx_str);
        if (!l_option_idx_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_OPTION_IDX_PARAM_NOT_VALID, "Command 'vote' requires parameter -option_idx to be valid.");
            return -DAP_CHAIN_NET_VOTE_VOTING_OPTION_IDX_PARAM_NOT_VALID;
        }

        const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
        dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path,NULL);
        if (!l_wallet) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_WALLET_DOES_NOT_EXIST, "Wallet %s does not exist", l_wallet_str);
            return -DAP_CHAIN_NET_VOTE_VOTING_WALLET_DOES_NOT_EXIST;
        }

        uint64_t l_option_idx_count = strtoul(l_option_idx_str, NULL, 10);

        char *l_hash_tx;

        int res = dap_chain_net_vote_voting(l_cert, l_value_fee, l_wallet, l_voting_hash, l_option_idx_count,
                                            l_net, l_hash_out_type, &l_hash_tx);
        dap_chain_wallet_close(l_wallet);

        switch (res) {
            case DAP_CHAIN_NET_VOTE_VOTING_OK: {
                json_object* json_obj_inf = json_object_new_object();
                if (a_version == 1) {
                    json_object_object_add(json_obj_inf, "Datum add successfully to mempool", json_object_new_string(l_hash_tx));
                } else {
                    json_object_object_add(json_obj_inf, "status", json_object_new_string("success"));
                    json_object_object_add(json_obj_inf, "tx_hash", json_object_new_string(l_hash_tx));
                }
                json_object_array_add(*json_arr_reply, json_obj_inf);
                DAP_DELETE(l_hash_tx);
                return DAP_CHAIN_NET_VOTE_CREATE_OK;
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_FIND_VOTE: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_FIND_VOTE, "Can't find poll with hash %s", l_hash_str);
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_THIS_VOTING_HAVE_MAX_VALUE_VOTES: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_THIS_VOTING_HAVE_MAX_VALUE_VOTES, 
                                                  "This poll already received the required number of votes.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_ALREADY_EXPIRED: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_ALREADY_EXPIRED, "This poll is already expired.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CANCELLED: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CANCELLED, "This poll is cancelled.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_NO_KEY_FOUND_IN_CERT: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_NO_KEY_FOUND_IN_CERT, 
                                                    "No key found in \"%s\" certificate", l_cert_name);                
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CERT_REQUIRED: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CERT_REQUIRED, 
                                                    "This poll required a delegated key. Parameter -cert must contain a valid certificate name");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_KEY_IS_NOT_DELEGATED: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_KEY_IS_NOT_DELEGATED, "Your key is not delegated.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_DOES_NOT_ALLOW_CHANGE_YOUR_VOTE: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_DOES_NOT_ALLOW_CHANGE_YOUR_VOTE, "The poll doesn't allow change your vote.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_SOURCE_ADDRESS_INVALID: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_SOURCE_ADDRESS_INVALID, "source address is invalid");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_NOT_ENOUGH_FUNDS_TO_TRANSFER: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_NOT_ENOUGH_FUNDS_TO_TRANSFER, "Not enough funds to transfer");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_UNSPENT_UTX0_FOR_PARTICIPATION_THIS_VOTING: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_UNSPENT_UTX0_FOR_PARTICIPATION_THIS_VOTING, 
                                                  "You have not unspent UTXO for participation in this voting.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_INVALID_OPTION_INDEX: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_INVALID_OPTION_INDEX, "Invalid option index.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_VOTE_ITEM: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_VOTE_ITEM, "Can't create vote item.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_TSD_TX_COND_ITEM: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_TSD_TX_COND_ITEM, "Can't create tsd tx cond item.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_NET_FEE_OUT: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_NET_FEE_OUT, "Can't add net fee out.");
            } break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_OUT_WITH_VALUE_BACK: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_OUT_WITH_VALUE_BACK, "Can't add out with value back");
            }
                break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_SIGN_TX: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_SIGN_TX, "Can't sign tx");
            }
                break;
            case DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_POOL_IN_MEMPOOL: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_POOL_IN_MEMPOOL, "Can't add datum to mempool");
            }
                break;
            default: {
                dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_VOTING_UNKNOWN_ERR, "Undefined error code: %d", res);
            } break;
        }
        return res;
    }break;
    case CMD_LIST:{
        json_object* json_vote_out = json_object_new_object();
        json_object_object_add(json_vote_out, "net_name", json_object_new_string(l_net->pub.name));
        json_object* json_arr_voting_out = json_object_new_array();
        dap_chain_net_votings_t *l_voting = NULL, *l_tmp;
        const char *l_token_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_token_str);
        const char *l_limit_str = NULL, *l_offset_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
        size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
        size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;
        pthread_rwlock_rdlock(&s_votings_rwlock);
        HASH_ITER(hh, s_votings, l_voting, l_tmp){
            if (l_voting->net_id.uint64 != l_net->pub.id.uint64)
                continue;
            if (l_token_str && strcmp(l_token_str, l_voting->voting_params.token_ticker) != 0)
                continue;
            if (l_offset > 0) { --l_offset; continue; }
            json_object* json_obj_vote = json_object_new_object();
            json_object_object_add( json_obj_vote, "poll_tx",
                                    json_object_new_string(dap_chain_hash_fast_to_str_static(&l_voting->voting_hash)));            
            char* l_voting_question = (char*)l_voting->voting_params.voting_tx + l_voting->voting_params.voting_question_offset;
            json_object_object_add( json_obj_vote, "question", 
                                    json_object_new_string_len(l_voting_question, l_voting->voting_params.voting_question_length) );
            json_object_object_add(json_obj_vote, "token", json_object_new_string(l_voting->voting_params.token_ticker));
            
            // Add status information
            const char *l_status_str = "active";
            switch (l_voting->voting_params.status) {
                case DAP_CHAIN_NET_VOTING_STATUS_ACTIVE:
                    if (l_voting->voting_params.voting_expire && l_voting->voting_params.voting_expire < dap_time_now())
                        l_status_str = "expired";
                    else
                        l_status_str = "active";
                    break;
                case DAP_CHAIN_NET_VOTING_STATUS_EXPIRED:
                    l_status_str = "expired";
                    break;
                case DAP_CHAIN_NET_VOTING_STATUS_CANCELLED:
                    l_status_str = "cancelled";
                    break;
                case DAP_CHAIN_NET_VOTING_STATUS_COMPLETED:
                    l_status_str = "completed";
                    break;
                default:
                    l_status_str = "unknown";
                    break;
            }
            json_object_object_add(json_obj_vote, "status", json_object_new_string(l_status_str));
            json_object_array_add(json_arr_voting_out, json_obj_vote);
            if (l_limit > 0 && !--l_limit)
                break;
        }
        pthread_rwlock_unlock(&s_votings_rwlock);
        json_object_array_add(*json_arr_reply, json_vote_out);
        if (json_object_array_length(json_arr_voting_out) == 0) {
            json_object* json_obj_no_polls = json_object_new_object();
            if (l_token_str) {
                json_object_object_add(json_obj_no_polls, "token", json_object_new_string(l_token_str));
            }
            json_object_object_add(json_obj_no_polls, "error", json_object_new_string("No polls found"));
            json_object_array_add(*json_arr_reply, json_obj_no_polls);
            json_object_put(json_arr_voting_out);
        } else {
            json_object * l_json_arr_polls = json_object_new_object();
            json_object_object_add(l_json_arr_polls, "polls", json_arr_voting_out);
            json_object_array_add(*json_arr_reply, l_json_arr_polls);
        }
    }break;
    case CMD_DUMP:{
        const char* l_hash_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_hash_str);
        if(!l_hash_str){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_HASH_PARAM_NOT_FOUND, "Command 'results' require the parameter -hash");
            return -DAP_CHAIN_NET_VOTE_DUMP_HASH_PARAM_NOT_FOUND;
        }

        bool l_need_vote_list  = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-need_vote_list", NULL);
        const char *l_limit_str = NULL, *l_offset_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
        size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
        size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;
        dap_hash_fast_t l_voting_hash = {};
        if (dap_chain_hash_fast_from_str(l_hash_str, &l_voting_hash)) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_HASH_PARAM_INVALID,
                                   "Can't recognize hash string as a valid HEX or BASE58 format hash");
            return -DAP_CHAIN_NET_VOTE_DUMP_HASH_PARAM_INVALID;
        }
        dap_chain_net_votings_t *l_voting = NULL;
        pthread_rwlock_rdlock(&s_votings_rwlock);
        HASH_FIND(hh, s_votings, &l_voting_hash, sizeof(l_voting_hash), l_voting);
        pthread_rwlock_unlock(&s_votings_rwlock);
        if (!l_voting) {
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE, "Can't find poll with hash %s", l_hash_str);
            return -DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE;
        }

        uint64_t l_options_count = 0;
        l_options_count = dap_list_length(l_voting->voting_params.option_offsets_list);
        if(!l_options_count){
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_NO_OPTIONS, "No options. May be datum is crashed.");
            return -DAP_CHAIN_NET_VOTE_DUMP_NO_OPTIONS;
        }

        struct voting_results { 
            uint256_t weights; uint64_t num_of_votes;
        } l_results[l_options_count];
        memset(l_results, 0, sizeof(l_results));

        uint256_t l_total_weight = { };
        int l_votes_count = 0, i = 0;
        size_t l_shown = 0;
        json_object* l_json_arr_vote_list = json_object_new_array();
        // The per-answer sums come from the incremental tally, maintained at
        // every votes-list mutation; this loop only formats the optional vote
        // list (it used to re-sum the whole list under the lock on every call).
        pthread_rwlock_rdlock(&l_voting->votes_rwlock);
        l_votes_count = (int)l_voting->votes_count;
        l_total_weight = l_voting->total_weight;
        for (i = 0; i < (int)l_options_count; ++i) {
            l_results[i].num_of_votes = l_voting->tally_votes ? l_voting->tally_votes[i] : 0;
            l_results[i].weights = l_voting->tally_weights ? l_voting->tally_weights[i] : uint256_0;
        }
        for (dap_list_t *l_vote_item = l_voting->votes; l_vote_item; l_vote_item = l_vote_item->next) {
            dap_chain_net_vote_t *l_vote = l_vote_item->data;
            if (l_need_vote_list) {
                if (l_offset > 0) { --l_offset; continue; }
                if (l_limit == 0 || l_shown < l_limit) {
                    json_object* l_json_obj = json_object_new_object();
                    json_object_object_add(l_json_obj, "vote_hash", json_object_new_string(dap_hash_fast_to_str_static(&l_vote->vote_hash)));
                    json_object_object_add(l_json_obj, "pkey_hash", json_object_new_string(dap_hash_fast_to_str_static(&l_vote->pkey_hash)));
                    json_object_object_add(l_json_obj, "answer_idx", json_object_new_int(l_vote->answer_idx));
                    json_object_object_add(l_json_obj, "weight", json_object_new_string(dap_uint256_to_char(l_vote->weight, NULL)));
                    json_object_array_add(l_json_arr_vote_list, l_json_obj);
                    l_shown++;
                }
            }
        }
        pthread_rwlock_unlock(&l_voting->votes_rwlock);

        json_object* json_vote_out = json_object_new_object();
        json_object_object_add(json_vote_out, "poll_tx", json_object_new_string(l_hash_str));

        // get creator address from voting tx
        dap_ledger_t *l_ledger = l_net->pub.ledger;
        dap_chain_hash_fast_from_str(l_hash_str, &l_voting_hash);
        dap_chain_datum_tx_t *l_voting_tx = dap_ledger_tx_find_by_hash(l_ledger, &l_voting_hash);
        if (!l_voting_tx) {
            json_object_put(l_json_arr_vote_list);
            json_object_put(json_vote_out);
            dap_json_rpc_error_add(*json_arr_reply, DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE, "Can't find poll with hash %s", l_hash_str);
            return -DAP_CHAIN_NET_VOTE_DUMP_CAN_NOT_FIND_VOTE;
        }
        dap_chain_tx_sig_t *l_tx_sig = (dap_chain_tx_sig_t *)dap_chain_datum_tx_item_get(l_voting_tx, NULL, NULL, TX_ITEM_TYPE_SIG, NULL);
        dap_sign_t *l_sign = dap_chain_datum_tx_item_sign_get_sig(l_tx_sig);
        dap_chain_addr_t l_creator_addr = {0};
        dap_chain_addr_fill_from_sign(&l_creator_addr, l_sign, l_net->pub.id);
        json_object_object_add(json_vote_out,"creator_addr", json_object_new_string(dap_chain_addr_to_str_static(&l_creator_addr))); 

        json_object_object_add(json_vote_out, "question", 
                               json_object_new_string_len((char*)l_voting->voting_params.voting_tx + l_voting->voting_params.voting_question_offset,
                               l_voting->voting_params.voting_question_length));
        json_object_object_add(json_vote_out, "token", json_object_new_string(l_voting->voting_params.token_ticker));

        // Add status information
        const char *l_status_str = "active";
        switch (l_voting->voting_params.status) {
            case DAP_CHAIN_NET_VOTING_STATUS_ACTIVE:
                if (l_voting->voting_params.voting_expire && l_voting->voting_params.voting_expire < dap_time_now())
                    l_status_str = "expired";
                else
                    l_status_str = "active";
                break;
            case DAP_CHAIN_NET_VOTING_STATUS_EXPIRED:
                l_status_str = "expired";
                break;
            case DAP_CHAIN_NET_VOTING_STATUS_CANCELLED:
                l_status_str = "cancelled";
                break;
            case DAP_CHAIN_NET_VOTING_STATUS_COMPLETED:
                l_status_str = "completed";
                break;
            default:
                l_status_str = "unknown";
                break;
        }
        json_object_object_add(json_vote_out, "status", json_object_new_string(l_status_str));
        if (l_voting->voting_params.status == DAP_CHAIN_NET_VOTING_STATUS_CANCELLED) {
            json_object_object_add(json_vote_out, "cancelled_by_tx", 
                                    json_object_new_string(dap_chain_hash_fast_to_str_static(&l_voting->voting_params.cancelled_by_tx_hash)));
        }

        if (l_voting->voting_params.voting_expire) {
            char l_tmp_buf[DAP_TIME_STR_SIZE];
            dap_time_to_str_rfc822(l_tmp_buf, DAP_TIME_STR_SIZE, l_voting->voting_params.voting_expire);
            json_object_object_add(json_vote_out, "expiration", 
                                    json_object_new_string(l_tmp_buf));
        }
        if (l_voting->voting_params.votes_max_count){
            json_object_object_add(json_vote_out, "votes_max",
                                   json_object_new_uint64( l_voting->voting_params.votes_max_count ));
            json_object_object_add( json_vote_out, "votes_available",
                                    json_object_new_uint64( l_voting->voting_params.votes_max_count - l_votes_count ));
        }
        
        json_object_object_add(json_vote_out, "can_change_status",
                               json_object_new_boolean(l_voting->voting_params.vote_changing_allowed));
        json_object_object_add(json_vote_out, "delegated_key_required",
                               json_object_new_boolean(l_voting->voting_params.delegate_key_required));
        json_object* json_arr_vote_out = json_object_new_array();
        
        for (dap_list_t *l_option = l_voting->voting_params.option_offsets_list; l_option; l_option = l_option->next, ++i) {
            json_object* json_vote_obj = json_object_new_object();
            json_object_object_add(json_vote_obj, "option_id", json_object_new_int(i));
            dap_chain_net_vote_option_t* l_vote_option = (dap_chain_net_vote_option_t*)l_option->data;
            json_object_object_add( json_vote_obj, "option_text",
                                    json_object_new_string_len((char*)l_voting->voting_params.voting_tx + l_vote_option->vote_option_offset,
                                                                l_vote_option->vote_option_length) );
            json_object_object_add(json_vote_obj, "votes_count", json_object_new_uint64( l_results[i].num_of_votes) );
            int l_percentage = l_votes_count ? ((double)(l_results[i].num_of_votes * 100))/l_votes_count + 0.5 : 0;
            json_object_object_add(json_vote_obj, "votes_percent", json_object_new_int(l_percentage) );
            uint256_t l_weight_percentage = { };
            DIV_256_COIN(l_results[i].weights, l_total_weight, &l_weight_percentage);
            MULT_256_COIN(l_weight_percentage, dap_chain_coins_to_balance("100.0"), &l_weight_percentage);
            const char *l_weight_percentage_str = dap_uint256_decimal_to_round_char(l_weight_percentage, 2, true),
                       *l_w_coins, *l_w_datoshi = dap_uint256_to_char(l_results[i].weights, &l_w_coins);
            json_object_object_add(json_vote_obj, "votes_sum", json_object_new_string(l_w_coins));
            json_object_object_add(json_vote_obj, "votes_sum_datoshi", json_object_new_string(l_w_datoshi));
            json_object_object_add(json_vote_obj, "votes_sum_weight", json_object_new_string(l_weight_percentage_str));
            json_object_array_add(json_arr_vote_out, json_vote_obj);
        }
        json_object_object_add(json_vote_out, "results", json_arr_vote_out);
        json_object_object_add(json_vote_out, "votes_count", json_object_new_uint64(l_votes_count));
        const char *l_tw_coins, *l_tw_datoshi = dap_uint256_to_char(l_total_weight, &l_tw_coins);
        json_object_object_add(json_vote_out, "total_sum", json_object_new_string(l_tw_coins));
        json_object_object_add(json_vote_out, "total_sum_datoshi", json_object_new_string(l_tw_datoshi));
        if (l_need_vote_list) {
            if (json_object_array_length(l_json_arr_vote_list) > 0 ) {
                json_object_object_add(json_vote_out, "votes_list", l_json_arr_vote_list);
            } else {
                json_object_put(l_json_arr_vote_list);
                json_object_object_add(json_vote_out, "votes_list", json_object_new_string("empty"));
            }
        } else {
            json_object_put(l_json_arr_vote_list);
        }
        json_object_array_add(*json_arr_reply, json_vote_out);
    } break;
    default:
        break;
    }
    return 0;
}

/**
 * @brief Check if a coin (identified by TX hash) is already spent for a given voting.
 *
 * Traverses the TX input tree using iterative BFS (breadth-first search)
 * to find any branch that leads to an existing vote TX for this voting.
 * Only inputs matching the voting token ticker are followed.
 *
 * @return -1 invalid params, -3 TX not found, 0 not spent, 1 spent
 */
static int s_tx_is_spent(dap_ledger_t *a_ledger, dap_hash_fast_t *a_tx_hash, dap_hash_fast_t *a_voting_hash, dap_hash_fast_t *a_pkey_hash,
                         dap_chain_net_votings_t *a_voting, dap_time_t a_voting_ts)
{
    if (!a_ledger || !a_tx_hash || !a_voting_hash || !a_voting) {
        log_it(L_ERROR, "Invalid input parameters");
        return -1;
    }

    if (!dap_ledger_tx_find_by_hash(a_ledger, a_tx_hash)) {
        log_it(L_ERROR, "Can't find tx %s", dap_chain_hash_fast_to_str_static(a_tx_hash));
        return -3;
    }
    // BFS visited set entry for TX tree traversal
    typedef struct s_tx_visited {
        dap_hash_fast_t tx_hash;
        UT_hash_handle hh;
    } s_tx_visited_t;

    int l_result = 0;
    s_tx_visited_t *l_visited = NULL, *l_vis_cur, *l_vis_tmp;
    dap_list_t *l_queue = dap_list_append(NULL, DAP_DUP(a_tx_hash));

    while (l_queue) {
        dap_hash_fast_t *l_current_hash = l_queue->data;
        l_queue = dap_list_delete_link(l_queue, l_queue);

        s_tx_visited_t *l_found = NULL;
        HASH_FIND(hh, l_visited, l_current_hash, sizeof(dap_hash_fast_t), l_found);
        if (l_found) {
            DAP_DELETE(l_current_hash);
            continue;
        }

        s_tx_visited_t *l_vis_entry = DAP_NEW_Z(s_tx_visited_t);
        l_vis_entry->tx_hash = *l_current_hash;
        HASH_ADD(hh, l_visited, tx_hash, sizeof(dap_hash_fast_t), l_vis_entry);

        dap_chain_datum_tx_t *l_tx = dap_ledger_tx_find_by_hash(a_ledger, l_current_hash);
        DAP_DELETE(l_current_hash);
        if (!l_tx)
            continue;

        if (l_tx->header.ts_created < a_voting_ts)
            continue;

        dap_chain_tx_vote_t *l_vote = (dap_chain_tx_vote_t *)dap_chain_datum_tx_item_get(l_tx, NULL, NULL, TX_ITEM_TYPE_VOTE, NULL);
        if (l_vote && dap_hash_fast_compare(&l_vote->voting_hash, &a_voting->voting_hash)) {
            pthread_rwlock_rdlock(&a_voting->votes_rwlock);
            for (dap_list_t *it = a_voting->votes; it; it = it->next) {
                dap_chain_net_vote_t *l_net_vote = (dap_chain_net_vote_t *)it->data;
                if (dap_hash_fast_compare(&l_net_vote->vote_hash, &l_vis_entry->tx_hash)) {
                    if (a_voting->voting_params.vote_changing_allowed && !dap_hash_fast_is_blank(a_pkey_hash) &&
                        dap_hash_fast_compare(&l_net_vote->pkey_hash, a_pkey_hash))
                        break;
                    l_result = 1;
                    pthread_rwlock_unlock(&a_voting->votes_rwlock);
                    goto cleanup;
                }
            }
            pthread_rwlock_unlock(&a_voting->votes_rwlock);
        }

        dap_list_t *l_ins_list = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_IN, NULL);
        l_ins_list = dap_list_concat(l_ins_list, dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_IN_COND, NULL));

        for (dap_list_t *it = l_ins_list; it; it = it->next) {
            dap_hash_fast_t l_prev_hash;
            uint32_t l_prev_idx;
            if (*(byte_t *)it->data == TX_ITEM_TYPE_IN_COND) {
                dap_chain_tx_in_cond_t *in = it->data;
                l_prev_hash = in->header.tx_prev_hash;
                l_prev_idx = in->header.tx_out_prev_idx;
            } else {
                dap_chain_tx_in_t *in = it->data;
                l_prev_hash = in->header.tx_prev_hash;
                l_prev_idx = in->header.tx_out_prev_idx;
            }
            dap_chain_datum_tx_t *l_tx_prev = dap_ledger_tx_find_by_hash(a_ledger, &l_prev_hash);
            if (!l_tx_prev)
                continue;

            byte_t *l_prev_out = dap_chain_datum_tx_out_get_by_out_idx(l_tx_prev, l_prev_idx);
            if (!l_prev_out)
                continue;

            const char *l_tx_token = NULL;
            switch (*l_prev_out) {
            case TX_ITEM_TYPE_OUT:
                l_tx_token = dap_ledger_tx_get_token_ticker_by_hash(a_ledger, &l_prev_hash);
                break;
            case TX_ITEM_TYPE_OUT_EXT:
                l_tx_token = ((dap_chain_tx_out_ext_t *)l_prev_out)->token;
                break;
            case TX_ITEM_TYPE_OUT_COND: {
                dap_chain_tx_out_cond_t *l_out_cond = (dap_chain_tx_out_cond_t *)l_prev_out;
                if (l_out_cond->header.subtype != DAP_CHAIN_TX_OUT_COND_SUBTYPE_FEE) {
                    l_tx_token = a_ledger->net->pub.native_ticker;
                    break;
                }
                if (s_datum_tx_voting_coin_check_cond_out(a_ledger->net, *a_voting_hash, l_prev_hash, l_prev_idx, a_pkey_hash) != 0) {
                    dap_list_free(l_ins_list);
                    l_result = 1;
                    goto cleanup;
                }
                l_tx_token = dap_ledger_tx_get_token_ticker_by_hash(a_ledger, &l_prev_hash);
            } break;
            default:
                continue;
            }
            if (dap_strcmp(l_tx_token, a_voting->voting_params.token_ticker))
                continue;

            l_queue = dap_list_append(l_queue, DAP_DUP(&l_prev_hash));
        }
        dap_list_free(l_ins_list);
    }

cleanup:
    for (dap_list_t *it = l_queue; it; it = it->next)
        DAP_DELETE(it->data);
    dap_list_free(l_queue);

    HASH_ITER(hh, l_visited, l_vis_cur, l_vis_tmp)
    {
        HASH_DEL(l_visited, l_vis_cur);
        DAP_DELETE(l_vis_cur);
    }
    return l_result;
}

static int s_datum_tx_voting_coin_check_spent(dap_chain_net_t *a_net, dap_hash_fast_t a_voting_hash,
                                              dap_hash_fast_t a_tx_prev_hash, int a_out_idx, dap_hash_fast_t *a_pkey_hash)
{
    int l_coin_is_spent = 0;

    dap_chain_net_votings_t *l_voting = NULL;
    pthread_rwlock_wrlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, &a_voting_hash, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    if (!l_voting) {
        log_it(L_ERROR, "Can't find poll %s", dap_hash_fast_to_str_static(&a_voting_hash));
        return -1;
    }

    dap_ledger_t *l_ledger = a_net->pub.ledger;
    dap_chain_datum_tx_t *l_voting_tx = dap_ledger_tx_find_by_hash(l_ledger, &a_voting_hash);
    if (!l_voting_tx) {
        log_it(L_ERROR, "Can't find poll tx %s", dap_hash_fast_to_str_static(&a_voting_hash));
        return -2;
    }

    if (s_datum_tx_voting_coin_check_cond_out(a_net, a_voting_hash, a_tx_prev_hash, a_out_idx, a_pkey_hash) != 0)
        return 1;

    return s_tx_is_spent(l_ledger, &a_tx_prev_hash, &a_voting_hash, a_pkey_hash, l_voting, l_voting_tx->header.ts_created);

}

static int s_datum_tx_voting_coin_check_cond_out(dap_chain_net_t *a_net, dap_hash_fast_t a_voting_hash,
                                                 dap_hash_fast_t a_tx_cond_hash, int a_cond_out_idx,
                                                 dap_hash_fast_t *a_pkey_hash)
{

    dap_chain_net_votings_t * l_voting = NULL;
    pthread_rwlock_wrlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, &a_voting_hash, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    if(!l_voting || l_voting->net_id.uint64 != a_net->pub.id.uint64) {
        log_it(L_ERROR, "Can't find poll with hash %s in net %s",
            dap_chain_hash_fast_to_str_static(&a_voting_hash), a_net->pub.name);
        return -1;
    }

    dap_chain_net_voting_cond_outs_t *l_tx_out = NULL;
    pthread_rwlock_wrlock(&l_voting->s_tx_outs_rwlock);
    HASH_FIND(hh, l_voting->voting_spent_cond_outs, &a_tx_cond_hash, sizeof(dap_hash_fast_t), l_tx_out);
    pthread_rwlock_unlock(&l_voting->s_tx_outs_rwlock);

    if (l_tx_out && l_tx_out->out_idx == a_cond_out_idx)
        return a_pkey_hash ? !dap_hash_fast_compare(a_pkey_hash, &l_tx_out->pkey_hash) : 1;

    return 0;
}

int dap_chain_net_vote_create(const char *a_question, dap_list_t *a_options, dap_time_t a_expire_vote,
                              uint64_t a_max_vote, uint256_t a_fee, bool a_delegated_key_required,
                              bool a_vote_changing_allowed, dap_chain_wallet_t *a_wallet,
                              dap_chain_net_t *a_net, const char *a_token_ticker,
                              const char *a_hash_out_type, char **a_hash_output) {

    if (strlen(a_question) > DAP_CHAIN_DATUM_TX_VOTING_QUESTION_MAX_LENGTH){
        return DAP_CHAIN_NET_VOTE_CREATE_LENGTH_QUESTION_OVERSIZE_MAX;
    }

    // Parse options list

    if(dap_list_length(a_options) > DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_COUNT){
        return DAP_CHAIN_NET_VOTE_CREATE_COUNT_OPTION_OVERSIZE_MAX;
    }

    if (IS_ZERO_256(a_fee)) {
        return DAP_CHAIN_NET_VOTE_CREATE_FEE_IS_ZERO;
    }

    dap_enc_key_t *l_priv_key = NULL;
    l_priv_key = dap_chain_wallet_get_key(a_wallet, 0);

    const dap_chain_addr_t *l_addr_from = (const dap_chain_addr_t *) dap_chain_wallet_get_addr(a_wallet, a_net->pub.id);

    if(!l_addr_from) {
        return DAP_CHAIN_NET_VOTE_CREATE_SOURCE_ADDRESS_IS_INVALID;
    }

    const char *l_native_ticker = a_net->pub.native_ticker;
    uint256_t l_net_fee = {}, l_total_fee = {}, l_value_transfer;
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_net_fee, a_fee, &l_total_fee);

    dap_ledger_t* l_ledger = a_net->pub.ledger;
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs_with_val(a_net, l_native_ticker, l_addr_from, &l_list_used_out, l_total_fee, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker, l_addr_from, l_total_fee, &l_value_transfer);
    if (!l_list_used_out) {
        return DAP_CHAIN_NET_VOTE_CREATE_NOT_ENOUGH_FUNDS_TO_TRANSFER;
    }
    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();

    // Add Voting item
    dap_chain_tx_voting_t* l_voting_item = dap_chain_datum_tx_item_voting_create();

    dap_chain_datum_tx_add_item(&l_tx, l_voting_item);
    DAP_DELETE(l_voting_item);

    // Add question to tsd data
    dap_chain_tx_tsd_t* l_question_tsd = dap_chain_datum_voting_question_tsd_create(a_question, strlen(a_question));
    dap_chain_datum_tx_add_item(&l_tx, l_question_tsd);

    // Add options to tsd
    dap_list_t *l_temp = a_options;
    while(l_temp){
        if(strlen((char*)l_temp->data) > DAP_CHAIN_DATUM_TX_VOTING_OPTION_MAX_LENGTH){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_MAX_COUNT_OPTION_EXCEEDED;
        }
        dap_chain_tx_tsd_t* l_option = dap_chain_datum_voting_answer_tsd_create((char*)l_temp->data, strlen((char*)l_temp->data));
        if(!l_option){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_OPTION_TSD_ITEM;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_option);
        DAP_DEL_Z(l_option);

        l_temp = l_temp->next;
    }

    // add voting expire time if needed
    if(a_expire_vote != 0){
        dap_time_t l_expired_vote = a_expire_vote;
        if (l_expired_vote < dap_time_now()){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_INPUT_TIME_MORE_CURRENT_TIME;
        }

        dap_chain_tx_tsd_t* l_expired_item = dap_chain_datum_voting_expire_tsd_create(l_expired_vote);
        if(!l_expired_item){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_EXPIRE_TIME;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_expired_item);
        DAP_DEL_Z(l_expired_item);
    }

    // Add vote max count if needed
    if (a_max_vote != 0) {
        dap_chain_tx_tsd_t* l_max_votes_item = dap_chain_datum_voting_max_votes_count_tsd_create(a_max_vote);
        if(!l_max_votes_item){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_EXPIRE_TIME;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_max_votes_item);
        DAP_DEL_Z(l_max_votes_item);
    }

    if (a_delegated_key_required) {
        dap_chain_tx_tsd_t* l_delegated_key_req_item = dap_chain_datum_voting_delegated_key_required_tsd_create(true);
        if(!l_delegated_key_req_item){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_DELEGATE_KEY;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_delegated_key_req_item);
        DAP_DEL_Z(l_delegated_key_req_item);
    }

    if(a_vote_changing_allowed){
        dap_chain_tx_tsd_t* l_vote_changing_item = dap_chain_datum_voting_vote_changing_allowed_tsd_create(true);
        if(!l_vote_changing_item){
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_DELEGATE_KEY;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_vote_changing_item);
        DAP_DEL_Z(l_vote_changing_item);
    }

    if (a_token_ticker) {
        dap_chain_tx_tsd_t *l_voting_token_item = dap_chain_datum_voting_token_tsd_create(a_token_ticker);
        if (!l_voting_token_item) {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_CREATE_TSD_TOKEN;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_voting_token_item);
        DAP_DEL_Z(l_voting_token_item);
    }

    // add 'in' items
    uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
    assert(EQUAL_256(l_value_to_items, l_value_transfer));
    dap_list_free_full(l_list_used_out, NULL);
    uint256_t l_value_pack = {};
    // Network fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_native_ticker) == 1)
            SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
        else {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_NET_FEE_OUT;
        }
    }
    // Validator's fee
    if (!IS_ZERO_256(a_fee)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, a_fee) == 1)
            SUM_256_256(l_value_pack, a_fee, &l_value_pack);
        else {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_NET_FEE_OUT;
        }
    }
    // coin back
    uint256_t l_value_back;
    SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
    if(!IS_ZERO_256(l_value_back)) {
        if(dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_from, l_value_back, l_native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_ADD_OUT_WITH_VALUE_BACK;
        }
    }

    // add 'sign' items
    if(dap_chain_datum_tx_add_sign_item(&l_tx, l_priv_key) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_SIGNED_TX;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash;
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    DAP_DELETE(l_tx);
    dap_chain_t* l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);

    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    if (l_ret) {
        *a_hash_output = l_ret;
        return DAP_CHAIN_NET_VOTE_CREATE_OK;
    } else {
        return DAP_CHAIN_NET_VOTE_CREATE_CAN_NOT_POOL_DATUM_IN_MEMPOOL;
    }
}

int dap_chain_net_vote_voting(dap_cert_t *a_cert, uint256_t a_fee, dap_chain_wallet_t *a_wallet, dap_hash_fast_t a_hash,
                              uint64_t a_option_idx, dap_chain_net_t *a_net, const char *a_hash_out_type,
                              char **a_hash_tx_out) {


    dap_chain_net_votings_t *l_voting = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, &a_hash, sizeof(dap_hash_fast_t),l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    if (!l_voting || l_voting->net_id.uint64 != a_net->pub.id.uint64)
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_FIND_VOTE;

    pthread_rwlock_rdlock(&l_voting->votes_rwlock);
    size_t l_votes_count = l_voting->votes_count;
    pthread_rwlock_unlock(&l_voting->votes_rwlock);
    if (l_voting->voting_params.votes_max_count && l_votes_count >= l_voting->voting_params.votes_max_count)
        return DAP_CHAIN_NET_VOTE_VOTING_THIS_VOTING_HAVE_MAX_VALUE_VOTES;

    if (l_voting->voting_params.voting_expire && dap_time_now() > l_voting->voting_params.voting_expire)
        return DAP_CHAIN_NET_VOTE_VOTING_ALREADY_EXPIRED;
    
    if (l_voting->voting_params.status == DAP_CHAIN_NET_VOTING_STATUS_CANCELLED)
        return DAP_CHAIN_NET_VOTE_VOTING_CANCELLED;

    dap_chain_addr_t *l_addr_from = dap_chain_wallet_get_addr(a_wallet, a_net->pub.id);
    if (!l_addr_from)
        return DAP_CHAIN_NET_VOTE_VOTING_SOURCE_ADDRESS_INVALID;

    dap_hash_fast_t l_pkey_hash = {0};
    if (l_voting->voting_params.delegate_key_required) {
        if (!a_cert)
            return DAP_CHAIN_NET_VOTE_VOTING_CERT_REQUIRED;
        if (dap_cert_get_pkey_hash(a_cert, &l_pkey_hash))
            return DAP_CHAIN_NET_VOTE_VOTING_NO_KEY_FOUND_IN_CERT;
        if (!dap_chain_net_srv_stake_check_pkey_hash(a_net->pub.id, &l_pkey_hash))
            return DAP_CHAIN_NET_VOTE_VOTING_KEY_IS_NOT_DELEGATED;
    } else
        l_pkey_hash = l_addr_from->data.hash_fast;

    bool l_vote_changed = false;
    pthread_rwlock_rdlock(&l_voting->votes_rwlock);
    for (dap_list_t *it = l_voting->votes; it; it = it->next)
        if (dap_hash_fast_compare(&((dap_chain_net_vote_t *)it->data)->pkey_hash, &l_pkey_hash)) {
            if (!l_voting->voting_params.vote_changing_allowed) {
                pthread_rwlock_unlock(&l_voting->votes_rwlock);
                return DAP_CHAIN_NET_VOTE_VOTING_DOES_NOT_ALLOW_CHANGE_YOUR_VOTE;
            }
            l_vote_changed = true;
            break;
        }
    pthread_rwlock_unlock(&l_voting->votes_rwlock);

    const char *l_token_ticker = l_voting->voting_params.token_ticker;
    uint256_t l_net_fee = {}, l_total_fee = a_fee, l_value_transfer, l_fee_transfer;
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    if (l_net_fee_used)
        SUM_256_256(l_net_fee, a_fee, &l_total_fee);

    bool l_native_tx = !dap_strcmp(l_token_ticker, a_net->pub.native_ticker);
    dap_ledger_t *l_ledger = a_net->pub.ledger;
    // Was always doing the full dap_ledger_get_list_tx_outs_unspent_by_addr ledger_items scan
    // (P.13) for every single vote, unlike the sibling call sites in this same file (vote
    // creation/cancel, lines ~1805/2299) which try the O(1) wallet-cache lookup first and only
    // fall back to the full ledger scan on -101 (cache disabled/not yet loaded for this addr).
    // Apply the same established fallback pattern here.
    dap_list_t *l_list_used_out = NULL;
    if (dap_chain_wallet_cache_tx_find_outs(a_net, l_token_ticker, l_addr_from, &l_list_used_out, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs(l_ledger, l_token_ticker, l_addr_from, &l_value_transfer);
    if (!l_list_used_out || (l_native_tx && compare256(l_value_transfer, l_total_fee) < 0)) {
        dap_list_free_full(l_list_used_out, NULL);
        return DAP_CHAIN_NET_VOTE_VOTING_NOT_ENOUGH_FUNDS_TO_TRANSFER;
    }

    // check outputs UTXOs
    uint256_t l_value_transfer_new = {};
    dap_list_t *it, *tmp;
    DL_FOREACH_SAFE(l_list_used_out, it, tmp) {
        dap_chain_tx_used_out_item_t *l_out = (dap_chain_tx_used_out_item_t *)it->data;
        if (s_datum_tx_voting_coin_check_spent(a_net, a_hash, l_out->tx_hash_fast, l_out->num_idx_out,
                                               l_vote_changed ? &l_pkey_hash : NULL)) {
            l_list_used_out = dap_list_delete_link(l_list_used_out, it);
            continue;
        }
        if (SUM_256_256(l_value_transfer_new, l_out->value, &l_value_transfer_new))
            return DAP_CHAIN_NET_VOTE_VOTING_INTEGER_OVERFLOW;
    }

    if (IS_ZERO_256(l_value_transfer_new) || (l_native_tx && compare256(l_value_transfer_new, l_total_fee) <= 0))
        return DAP_CHAIN_NET_VOTE_VOTING_UNSPENT_UTX0_FOR_PARTICIPATION_THIS_VOTING;

    l_value_transfer = l_value_transfer_new;

    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();

    uint256_t l_value_back = l_value_transfer, l_fee_back = {};
    if (!l_native_tx) {
        dap_list_t *l_list_fee_outs = dap_ledger_get_list_tx_outs_with_val(l_ledger, a_net->pub.native_ticker, l_addr_from, l_total_fee, &l_fee_transfer);
        if (!l_list_fee_outs) {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_VOTING_NOT_ENOUGH_FUNDS_TO_TRANSFER;
        }
        uint256_t l_value_fee_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_fee_outs);
        assert(EQUAL_256(l_value_fee_items, l_fee_transfer));
        dap_list_free_full(l_list_fee_outs, NULL);
        SUBTRACT_256_256(l_fee_transfer, l_total_fee, &l_fee_back);
    } else
        SUBTRACT_256_256(l_value_transfer, l_total_fee, &l_value_back);

    // add 'in' items
    uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
    assert(EQUAL_256(l_value_to_items, l_value_transfer));
    dap_list_free_full(l_list_used_out, NULL);

    // Add vote item
    if (a_option_idx >= dap_list_length(l_voting->voting_params.option_offsets_list)){
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_INVALID_OPTION_INDEX;
    }
    dap_chain_tx_vote_t* l_vote_item = dap_chain_datum_tx_item_vote_create(&a_hash, &a_option_idx);
    if(!l_vote_item){
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_VOTE_ITEM;
    }
    dap_chain_datum_tx_add_item(&l_tx, l_vote_item);
    DAP_DEL_Z(l_vote_item);

    // add out conds items
    dap_list_t *l_outs = dap_ledger_get_list_tx_cond_outs(l_ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_ALL, l_token_ticker, l_addr_from);
    for (dap_list_t *it = l_outs; it; it = it->next) {
        dap_chain_tx_used_out_item_t *l_out_item = (dap_chain_tx_used_out_item_t *)it->data;
        if (s_datum_tx_voting_coin_check_cond_out(a_net, a_hash, l_out_item->tx_hash_fast, l_out_item->num_idx_out,
                                                  l_vote_changed ? &l_pkey_hash : NULL) != 0)
            continue;
        dap_chain_tx_tsd_t *l_item = dap_chain_datum_voting_vote_tx_cond_tsd_create(l_out_item->tx_hash_fast, l_out_item->num_idx_out);
        if(!l_item){
            dap_chain_datum_tx_delete(l_tx);

            dap_list_free_full(l_outs, NULL);
            return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_CREATE_TSD_TX_COND_ITEM;
        }
        dap_chain_datum_tx_add_item(&l_tx, l_item);
        DAP_DEL_Z(l_item);
    }
    dap_list_free_full(l_outs, NULL);

    // Network fee
    if (l_net_fee_used && dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, a_net->pub.native_ticker) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_NET_FEE_OUT;
    }

    // Validator's fee
    if (!IS_ZERO_256(a_fee) && dap_chain_datum_tx_add_fee_item(&l_tx, a_fee) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_NET_FEE_OUT;
    }

    // coin back
    if (!IS_ZERO_256(l_value_back) && dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_from, l_value_back, l_token_ticker) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_OUT_WITH_VALUE_BACK;
    }
    if (!IS_ZERO_256(l_fee_back) && dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_from, l_fee_back, a_net->pub.native_ticker) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_ADD_OUT_WITH_VALUE_BACK;
    }

    dap_enc_key_t *l_priv_key = dap_chain_wallet_get_key(a_wallet, 0);
    // add 'sign' items with wallet sign
    if (dap_chain_datum_tx_add_sign_item(&l_tx, l_priv_key) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        dap_enc_key_delete(l_priv_key);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_SIGN_TX;
    }
    dap_enc_key_delete(l_priv_key);

    // add 'sign' items with delegated key if needed
    if (a_cert && dap_chain_datum_tx_add_sign_item(&l_tx, a_cert->enc_key) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_SIGN_TX;
    }

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash;
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    DAP_DELETE(l_tx);
    dap_chain_t* l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);

    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);
    if (l_ret) {
        *a_hash_tx_out = l_ret;
        return DAP_CHAIN_NET_VOTE_VOTING_OK;
    } else {
        return DAP_CHAIN_NET_VOTE_VOTING_CAN_NOT_POOL_IN_MEMPOOL;
    }
}

dap_chain_net_vote_info_t *s_dap_chain_net_vote_extract_info(dap_chain_net_votings_t *a_voting) {
    if (!a_voting) {
        return NULL;
    }
    dap_chain_net_vote_info_t *l_info = DAP_NEW(dap_chain_net_vote_info_t);

    l_info->question.question_size = a_voting->voting_params.voting_question_length;
    l_info->question.question_str = (char*)((byte_t*)a_voting->voting_params.voting_tx + a_voting->voting_params.voting_question_offset);
    l_info->hash = a_voting->voting_hash;
    l_info->is_expired = (l_info->expired = a_voting->voting_params.voting_expire);
    l_info->is_max_count_votes = (l_info->max_count_votes = a_voting->voting_params.votes_max_count);
    l_info->is_changing_allowed = a_voting->voting_params.vote_changing_allowed;
    l_info->is_delegate_key_required = a_voting->voting_params.delegate_key_required;
    l_info->options.count_option = dap_list_length(a_voting->voting_params.option_offsets_list);
    dap_chain_net_vote_info_option_t **l_options = DAP_NEW_Z_COUNT(dap_chain_net_vote_info_option_t*, l_info->options.count_option);
    pthread_rwlock_rdlock(&a_voting->votes_rwlock);
    for (uint64_t i = 0; i < l_info->options.count_option; i++){
        dap_list_t* l_option = dap_list_nth(a_voting->voting_params.option_offsets_list, (uint64_t)i);
        dap_chain_net_vote_option_t* l_vote_option = (dap_chain_net_vote_option_t*)l_option->data;
        dap_chain_net_vote_info_option_t *l_option_info = DAP_NEW(dap_chain_net_vote_info_option_t);
        l_option_info->option_idx = i;
        l_option_info->description_size = l_vote_option->vote_option_length;
        l_option_info->description = (char*)((byte_t*)a_voting->voting_params.voting_tx + l_vote_option->vote_option_offset);
        l_option_info->votes_count = (a_voting->tally_votes && (uint64_t)i < a_voting->tally_slots)
                                        ? a_voting->tally_votes[i] : 0;
        l_option_info->weight = (a_voting->tally_weights && (uint64_t)i < a_voting->tally_slots)
                                        ? a_voting->tally_weights[i] : uint256_0;
        l_option_info->hashes_tx_votes = NULL;
        l_options[i] = l_option_info;
    }
    // One pass over the votes to attach hashes to their options (the sums come
    // from the tally; this loop used to be options x votes).
    for (dap_list_t *it = a_voting->votes; it; it = it->next) {
        dap_chain_net_vote_t *l_vote = it->data;
        if (l_vote->answer_idx >= l_info->options.count_option)
            continue;
        dap_chain_net_vote_info_option_t *l_option_info = l_options[l_vote->answer_idx];
        if (l_option_info)
            l_option_info->hashes_tx_votes = dap_list_append(l_option_info->hashes_tx_votes, &l_vote->vote_hash);
    }
    pthread_rwlock_unlock(&a_voting->votes_rwlock);
    l_info->options.options = l_options;
    return l_info;
}

dap_list_t *dap_chain_net_vote_list(dap_chain_net_t *a_net) {
    if (!a_net)
        return NULL;
    dap_chain_net_votings_t *l_voting = NULL, *l_tmp;
    dap_list_t *l_list = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_ITER(hh, s_votings, l_voting, l_tmp){
        if (l_voting->net_id.uint64 != a_net->pub.id.uint64)
            continue;
        dap_chain_net_vote_info_t *l_info = s_dap_chain_net_vote_extract_info(l_voting);
        if (!l_info)
            continue;
        l_list = dap_list_append(l_list, l_info);
    }
    pthread_rwlock_unlock(&s_votings_rwlock);
    return l_list;
}

dap_chain_net_vote_info_t *dap_chain_net_vote_extract_info(dap_chain_net_t *a_net, dap_hash_fast_t *a_voting)
{
    if (!a_net || !a_voting)
        return NULL;
    dap_chain_net_votings_t *l_voting = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, a_voting, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);
    return l_voting ? s_dap_chain_net_vote_extract_info(l_voting) : NULL;
}

void dap_chain_net_vote_info_free(dap_chain_net_vote_info_t *a_info){
    if (!a_info)
        return;
    size_t l_count_options = a_info->options.count_option;
    for (size_t i = 0; i < l_count_options; i++) {
        dap_chain_net_vote_info_option_t *l_option = a_info->options.options[i];
        if (l_option) {
            // Free the vote hashes list (but not the hash data itself since it's referenced)
            if (l_option->hashes_tx_votes) {
                dap_list_free(l_option->hashes_tx_votes);
            }
            DAP_DELETE(l_option);
        }
    }
    DAP_DELETE(a_info->options.options);
    DAP_DELETE(a_info);
}

dap_chain_net_vote_cancel_result_t dap_chain_net_vote_cancel(json_object *a_json_reply, uint256_t a_fee, dap_chain_wallet_t *a_wallet, dap_hash_fast_t *a_voting_hash, dap_chain_net_t *a_net, const char *a_hash_out_type, char **a_hash_tx_out)
{
    if (!a_wallet || !a_net || !a_hash_tx_out)
        return DAP_CHAIN_NET_VOTE_CANCEL_UNKNOWN_ERR;

    dap_chain_net_votings_t *l_voting = NULL;
    pthread_rwlock_rdlock(&s_votings_rwlock);
    HASH_FIND(hh, s_votings, a_voting_hash, sizeof(dap_hash_fast_t), l_voting);
    pthread_rwlock_unlock(&s_votings_rwlock);

    if (!l_voting) {
        return DAP_CHAIN_NET_VOTE_CANCEL_HASH_NOT_FOUND;
    }

    if (l_voting->voting_params.status != DAP_CHAIN_NET_VOTING_STATUS_ACTIVE) {
        return DAP_CHAIN_NET_VOTE_CANCEL_VOTING_NOT_ACTIVE;
    }

    if (l_voting->voting_params.voting_expire && dap_time_now() > l_voting->voting_params.voting_expire) {
        return DAP_CHAIN_NET_VOTE_CANCEL_VOTING_EXPIRED;
    }

    dap_chain_datum_tx_t *l_voting_tx = l_voting->voting_params.voting_tx;
    if (!l_voting_tx) {
        return DAP_CHAIN_NET_VOTE_CANCEL_VOTING_TX_NOT_FOUND;
    }

    dap_chain_addr_t *l_addr_from = dap_chain_wallet_get_addr(a_wallet, a_net->pub.id);
    if (!l_addr_from) {
        return DAP_CHAIN_NET_VOTE_CANCEL_SOURCE_ADDRESS_INVALID;
    }

    // Check if the voting transaction was signed by this wallet
    bool l_is_owner = false;
    dap_chain_addr_t l_owner_addr = {};
    dap_chain_tx_sig_t *l_tx_sig = (dap_chain_tx_sig_t*)dap_chain_datum_tx_item_get(l_voting_tx, NULL, NULL, TX_ITEM_TYPE_SIG, NULL);
    if (l_tx_sig) {
        dap_sign_t *l_sign = dap_chain_datum_tx_item_sign_get_sig(l_tx_sig);
        dap_chain_addr_fill_from_sign(&l_owner_addr, l_sign, a_net->pub.id);
        if (dap_chain_addr_compare(&l_owner_addr, l_addr_from)) {
            l_is_owner = true;
        }
    }

    if (!l_is_owner) {
        log_it(L_ERROR, "Voting %s was not signed by this wallet %s , owner %s", dap_chain_hash_fast_to_str_static(a_voting_hash), dap_chain_addr_to_str_static(l_addr_from), dap_chain_addr_to_str_static(&l_owner_addr));
        return DAP_CHAIN_NET_VOTE_CANCEL_NO_RIGHTS;
    }
    
    // Calculate fees
    const char *l_native_ticker = a_net->pub.native_ticker;
    uint256_t l_net_fee = {}, l_total_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(a_net->pub.id, &l_net_fee, &l_addr_fee);
    SUM_256_256(l_net_fee, a_fee, &l_total_fee);
    dap_ledger_t *l_ledger = a_net->pub.ledger;

    // Get funds for fees
    uint256_t l_value_transfer;
    dap_list_t *l_list_used_out = NULL;
    
    if (dap_chain_wallet_cache_tx_find_outs_with_val(a_net, l_native_ticker, l_addr_from, &l_list_used_out, l_total_fee, &l_value_transfer) == -101)
        l_list_used_out = dap_ledger_get_list_tx_outs_with_val(l_ledger, l_native_ticker, l_addr_from, l_total_fee, &l_value_transfer);
    
    if (!l_list_used_out) {
        return DAP_CHAIN_NET_VOTE_CANCEL_NOT_ENOUGH_FUNDS;
    }

    // Create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    uint64_t l_answer_idx = 0;
    dap_chain_tx_vote_t *l_vote_item = dap_chain_datum_tx_item_vote_create(a_voting_hash, &l_answer_idx);
    if(!l_vote_item){
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_CREATE_VOTE_ITEM;
    }
    dap_chain_datum_tx_add_item(&l_tx, l_vote_item);
    DAP_DEL_Z(l_vote_item);

    // Add TSD with voting hash to cancel
    dap_chain_tx_tsd_t *l_cancel_tsd = dap_chain_datum_voting_cancel_tsd_create(l_voting->voting_hash);
    if (!l_cancel_tsd) {
        dap_chain_datum_tx_delete(l_tx);
        dap_list_free_full(l_list_used_out, NULL);
        return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_SIGN_TX;
    }
    dap_chain_datum_tx_add_item(&l_tx, l_cancel_tsd);
    DAP_DEL_Z(l_cancel_tsd);

    // Add 'in' items
    uint256_t l_value_to_items = dap_chain_datum_tx_add_in_item_list(&l_tx, l_list_used_out);
    assert(EQUAL_256(l_value_to_items, l_value_transfer));
    dap_list_free_full(l_list_used_out, NULL);

    uint256_t l_value_pack = {};
    
    // Network fee
    if (l_net_fee_used) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_native_ticker) == 1)
            SUM_256_256(l_value_pack, l_net_fee, &l_value_pack);
        else {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_POOL_IN_MEMPOOL;
        }
    }

    // Validator's fee
    if (!IS_ZERO_256(a_fee)) {
        if (dap_chain_datum_tx_add_fee_item(&l_tx, a_fee) == 1)
            SUM_256_256(l_value_pack, a_fee, &l_value_pack);
        else {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_POOL_IN_MEMPOOL;
        }
    }

    // Coin back
    uint256_t l_value_back;
    SUBTRACT_256_256(l_value_transfer, l_value_pack, &l_value_back);
    if (!IS_ZERO_256(l_value_back)) {
        if (dap_chain_datum_tx_add_out_ext_item(&l_tx, l_addr_from, l_value_back, l_native_ticker) != 1) {
            dap_chain_datum_tx_delete(l_tx);
            return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_POOL_IN_MEMPOOL;
        }
    }

    // Add signature
    dap_enc_key_t *l_priv_key = dap_chain_wallet_get_key(a_wallet, 0);
    if (dap_chain_datum_tx_add_sign_item(&l_tx, l_priv_key) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_SIGN_TX;
    }

    // Create datum and add to mempool
    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_hash_fast_t l_tx_hash;
    dap_hash_fast(l_tx, l_tx_size, &l_tx_hash);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    DAP_DELETE(l_tx);
    
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_TX);
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, a_hash_out_type);
    DAP_DELETE(l_datum);

    if (l_ret) {
        *a_hash_tx_out = l_ret;
        return DAP_CHAIN_NET_VOTE_CANCEL_OK;
    } else {
        return DAP_CHAIN_NET_VOTE_CANCEL_CAN_NOT_POOL_IN_MEMPOOL;
    }
}
