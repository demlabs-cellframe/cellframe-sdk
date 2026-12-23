/*
 * Authors:
 * Dmitriy A. Gearasimov <gerasimov.dmitriy@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * Kelvin Project https://github.com/kelvinblockchain
 * Copyright  (c) 2017-2018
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
#include <stdlib.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>
#include "errno.h"
#include "uthash.h"
#include "utlist.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#include <io.h>
#include <time.h>
#include <pthread.h>
#endif

#include "dap_cert.h"
#include "dap_common.h"
#include "dap_enc_base58.h"
#include "dap_string.h"
#include "dap_strfuncs.h"
#include "dap_hash.h"
#include "dap_chain_datum.h"
#include "dap_chain_ledger_snapshot.h"
#include "dap_chain_cs.h"
#include "dap_chain_cs_dag.h"
#include "dap_global_db.h"
#include "dap_global_db_driver.h"
#include "dap_chain_node_cli.h"
#include "dap_chain_node_cli_cmd.h"
#include "dap_chain_cell.h"
#include "dap_chain_net.h"
#include "dap_chain_ledger.h"

#define LOG_TAG "dap_chain_cs_dag"

/* *** DAG event index (no-rescan startup) ***
 * One record per accepted event: hash, absolute file offset, size, ordinal. On
 * startup the event cache (events, datums, the unlinked frontier) is rebuilt by
 * feeding every indexed event through the normal add path in RESTORE mode,
 * which skips the PoA verification - the same trust model as the blocks skip
 * zone. Events above the index form the tail the loader processes normally.
 */
#define DAG_INDEX_MAGIC "CFDAGIDX"
#define DAG_INDEX_VERSION 2

typedef struct DAP_PACKED s_dag_idx_hdr {
    char magic[8];
    uint32_t version;
    uint32_t hsize;
    uint64_t net_id;
    uint64_t cell_id;
    uint64_t count;
    uint64_t file_size;             // cell file size at the last header flush
    uint8_t last_hash[sizeof(dap_chain_hash_fast_t)];  // hash of the last indexed event
} s_dag_idx_hdr_t;

typedef struct DAP_PACKED s_dag_idx_rec {
    uint8_t hash[sizeof(dap_chain_hash_fast_t)];
    uint64_t offset;    // absolute position of the event body in the cell file
    uint64_t size;
    uint64_t num;
} s_dag_idx_rec_t;

// The element types keep their full definitions below; the index helpers only
// need them as pointers.
typedef struct dap_chain_cs_dag_event_item dap_chain_cs_dag_event_item_t;
typedef struct dap_chain_cs_dag_blocked dap_chain_cs_dag_blocked_t;

typedef struct dap_chain_cs_dag_pvt {
    pthread_mutex_t events_mutex;
    dap_chain_cs_dag_event_item_t * events;
    dap_chain_cs_dag_event_item_t * datums;
    dap_chain_cs_dag_event_item_t * events_treshold;
    dap_chain_cs_dag_event_item_t * events_treshold_conflicted;
    dap_chain_cs_dag_event_item_t * events_lasts_unlinked;
    dap_chain_cs_dag_blocked_t *removed_events_from_treshold;
    dap_interval_timer_t treshold_free_timer;
    uint64_t tx_count;
    // Monotonic event ordinal for the events table; see the add path for why it
    // cannot be a HASH_COUNT call. Reset by the purge that clears the table.
    uint64_t events_count;
    // Records covered by the current .dagindex (restored or appended). The ledger
    // snapshot stores it as a watermark: records below it were already applied to
    // the ledger when the snapshot was taken, so the replay can skip that work.
    _Atomic uint64_t index_records;
    // Per-chain index stream (see s_dag_index_append for why it cannot be shared).
    FILE *index_file;
    bool index_adopted;             // continue an existing index instead of creating one
    dap_chain_hash_fast_t index_last_hash;
    pthread_mutex_t index_mutex;
} dap_chain_cs_dag_pvt_t;

#define PVT(a) ((dap_chain_cs_dag_pvt_t *) a->_pvt )

static _Thread_local bool s_dag_restore_mode;
// File offset of the body currently being fed to the add path by the index
// replay; zero on the live path. Threshold events must remember where their
// body sits so the promotion indexes it instead of appending a duplicate.
static _Thread_local uint64_t s_dag_current_file_offset;
// Restore timing split (nanoseconds), logged once per replay.
static _Thread_local uint64_t s_restore_t_datum, s_restore_t_frontier, s_restore_t_body;
static _Thread_local uint64_t s_restore_n_skipped;

static dap_chain_atom_verify_res_t s_chain_callback_atom_add(dap_chain_t *a_chain,
        dap_chain_atom_ptr_t a_atom, size_t a_atom_size, dap_hash_fast_t *a_hash, bool a_atom_new);
// The index stream state is PER CHAIN (dap_chain_cs_dag_pvt_t.index_*): two DAG
// chains load in one process (Backbone and KelVPN zerochains, their scans
// overlapping), and the old process-wide stream/counter made each chain's
// appends close, truncate and renumber the other chain's index - the surviving
// index then began with record #1 in the middle of the file and every start had
// to rescan (live on 0-rpc, 2026-10-23).
// The DAG private struct is defined below the index helpers; these thin wrappers
// keep the per-chain applied-record counter accessible from both places.
static void s_dag_index_records_store(dap_chain_t *a_chain, uint64_t a_count);
static uint64_t s_dag_index_records_get(dap_chain_t *a_chain);
static dap_chain_cs_dag_pvt_t *s_dag_index_pvt(dap_chain_t *a_chain);

static char *s_dag_index_path(dap_chain_t *a_chain)
{
    dap_chain_cell_t *l_cell = a_chain ? dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id) : NULL;
    return l_cell ? dap_strdup_printf("%s.dagindex", l_cell->file_storage_path) : NULL;
}

static dap_chain_cs_dag_pvt_t *s_dag_index_pvt(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_t *l_dag = a_chain ? DAP_CHAIN_CS_DAG(a_chain) : NULL;
    return (l_dag && l_dag->_pvt) ? PVT(l_dag) : NULL;
}

static void s_dag_index_flush_header(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_pvt_t *l_pvt = s_dag_index_pvt(a_chain);
    if (!l_pvt || !l_pvt->index_file)
        return;
    // Every field is listed explicitly: gcc and clang build this file with
    // -Werror, where a partial designated initializer trips
    // -Wmissing-field-initializers (Apple clang, used by local builds, does not warn).
    s_dag_idx_hdr_t l_hdr = {
        .magic = { 0 },
        .version = DAG_INDEX_VERSION,
        .hsize = sizeof(s_dag_idx_hdr_t),
        .net_id = a_chain->net_id.uint64,
        .cell_id = a_chain->active_cell_id.uint64,
        .count = atomic_load(&l_pvt->index_records),
        .file_size = 0,
        .last_hash = { 0 }
    };
    memcpy(l_hdr.last_hash, &l_pvt->index_last_hash, sizeof(l_hdr.last_hash));
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    struct stat l_st = {0};
    // stat(), not fseeko on the cell's FILE: the non-mapped loader reads that
    // stream sequentially and any seek here truncates its view of the file.
    if (l_cell && l_cell->file_storage_path[0] && !stat(l_cell->file_storage_path, &l_st) && l_st.st_size > 0)
        l_hdr.file_size = (uint64_t)l_st.st_size;
    memcpy(l_hdr.magic, DAG_INDEX_MAGIC, sizeof(l_hdr.magic));
    if (!fflush(l_pvt->index_file) && !fseeko(l_pvt->index_file, 0, SEEK_SET)
            && fwrite(&l_hdr, sizeof(l_hdr), 1, l_pvt->index_file) == 1)
        fflush(l_pvt->index_file);
    fseeko(l_pvt->index_file, 0, SEEK_END);
}

static void s_dag_index_append_at(dap_chain_t *a_chain, const dap_chain_hash_fast_t *a_hash,
                                  uint64_t a_offset, size_t a_size)
{
    if (s_dag_restore_mode || !a_chain || !a_hash || !a_size || !a_offset)
        return;
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    dap_chain_cs_dag_pvt_t *l_pvt = s_dag_index_pvt(a_chain);
    if (!l_cell || !l_pvt)
        return;
    uint64_t l_off = a_offset;
    pthread_mutex_lock(&l_pvt->index_mutex);
    if (!l_pvt->index_file) {
        // Continue an adopted index; a chain whose index was not restored starts
        // a fresh one (its own file only - this stream is per chain).
        char *l_path = s_dag_index_path(a_chain);
        l_pvt->index_file = l_path ? fopen(l_path, l_pvt->index_adopted ? "r+b" : "wb") : NULL;
        DAP_DELETE(l_path);
        if (!l_pvt->index_file) {
            pthread_mutex_unlock(&l_pvt->index_mutex);
            return;
        }
        if (l_pvt->index_adopted) {
            fseeko(l_pvt->index_file, 0, SEEK_END);
            off_t l_size = ftello(l_pvt->index_file);
            uint64_t l_recs = l_size > (off_t)sizeof(s_dag_idx_hdr_t)
                    ? (uint64_t)(l_size - sizeof(s_dag_idx_hdr_t)) / sizeof(s_dag_idx_rec_t) : 0;
            atomic_store(&l_pvt->index_records, l_recs);
        } else {
            atomic_store(&l_pvt->index_records, 0);
            s_dag_index_flush_header(a_chain);
        }
    }
    uint64_t l_records = atomic_load(&l_pvt->index_records);
    s_dag_idx_rec_t l_rec = { .offset = l_off, .size = a_size, .num = l_records + 1 };
    memcpy(l_rec.hash, a_hash, sizeof(l_rec.hash));
    if (fwrite(&l_rec, sizeof(l_rec), 1, l_pvt->index_file) == 1) {
        atomic_store(&l_pvt->index_records, l_records + 1);
        l_pvt->index_last_hash = *a_hash;
        // Flush the header on every LIVE append: the restore validates the LAST
        // record against header.last_hash, so a lagging count/hash rejects a
        // valid index. A bulk (re)load appends the whole chain through here and
        // one header write (two seeks, a stat of the cell file and two flushes)
        // per record dominated the load - flush every 1024th record there, plus
        // on the first live append after it. A crash inside that window leaves
        // a stale header; the restore then refuses the index and the cell scan
        // runs, which is exactly the pre-index behaviour.
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        bool l_bulk = l_net && dap_chain_net_is_replay(l_net);
        if (!l_bulk || !((l_records + 1) % 1024))
            s_dag_index_flush_header(a_chain);
    }
    pthread_mutex_unlock(&l_pvt->index_mutex);
}

// Index a body that lives in the cell file or in a freshly appended atom: the
// offset comes from the mapped window when the pointer is inside it, and from
// the loader's position when a non-mapped loader feeds the atom.
static void s_dag_index_append(dap_chain_t *a_chain, const dap_chain_hash_fast_t *a_hash,
                               const void *a_event_ptr, size_t a_size)
{
    if (s_dag_restore_mode || !a_chain || !a_event_ptr)
        return;
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    if (!l_cell)
        return;
    uint64_t l_off = 0;
    if (a_chain->is_mapped && (const char *)a_event_ptr >= l_cell->map
            && (const char *)a_event_ptr < l_cell->map_end)
        l_off = (uint64_t)l_cell->cur_vol_start + (uint64_t)((const char *)a_event_ptr - l_cell->map);
    else
        l_off = dap_chain_cell_load_offset();
    s_dag_index_append_at(a_chain, a_hash, l_off, a_size);
}

static void s_dag_index_drop(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_pvt_t *l_pvt = s_dag_index_pvt(a_chain);
    if (l_pvt) {
        pthread_mutex_lock(&l_pvt->index_mutex);
        if (l_pvt->index_file) {
            fclose(l_pvt->index_file);
            l_pvt->index_file = NULL;
        }
        atomic_store(&l_pvt->index_records, 0);
        l_pvt->index_adopted = false;
        pthread_mutex_unlock(&l_pvt->index_mutex);
    }
    char *l_path = s_dag_index_path(a_chain);
    if (l_path) {
        remove(l_path);
        DAP_DELETE(l_path);
    }
}

// Set while replaying index records the ledger snapshot already covers.
static _Thread_local bool s_dag_restore_skip_apply;


// Index position per DAG chain as stored in the ledger snapshot ("dag_state"
// section, applied early - before the chain loader runs). Several networks load
// one after another in the same process, so each entry carries its network id:
// a per-net load must not clobber the other network's watermarks.
typedef struct s_dag_watermark {
    uint64_t net_id;
    uint64_t chain_id;
    uint64_t records;
} s_dag_watermark_t;

typedef struct DAP_PACKED s_dag_wm_hdr {
    uint64_t net_id;
    uint32_t n;
    uint32_t rsv;
} s_dag_wm_hdr_t;
#define S_DAG_WATERMARKS_MAX 16
static s_dag_watermark_t s_dag_watermarks[S_DAG_WATERMARKS_MAX];
static size_t s_dag_watermarks_count;

static uint64_t s_dag_watermark_get(uint64_t a_net_id, uint64_t a_chain_id)
{
    for (size_t i = 0; i < s_dag_watermarks_count; ++i)
        if (s_dag_watermarks[i].net_id == a_net_id && s_dag_watermarks[i].chain_id == a_chain_id)
            return s_dag_watermarks[i].records;
    return 0;
}

static int s_dag_snapshot_dump(void *a_ctx, uint64_t a_net_id, dap_string_t *a_out)
{
    (void)a_ctx;
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){ .uint64 = a_net_id });
    if (!l_net)
        return 0;
    s_dag_wm_hdr_t l_hdr = { a_net_id, 0, 0 };
    size_t l_body_at = a_out->len;
    if (!dap_string_append_len(a_out, (const char *)&l_hdr, sizeof(l_hdr)))
        return -2;
    for (dap_chain_t *l_c = l_net->pub.chains; l_c; l_c = l_c->next) {
        // Identify the chain by its consensus implementation, not by the config
        // string: a zerochain can be registered as "dag-poa" and would be skipped.
        dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(l_c);
        if (!l_dag || !l_dag->_pvt || l_c->callback_atom_add != s_chain_callback_atom_add)
            continue;
        s_dag_watermark_t l_wm = { .net_id = a_net_id, .chain_id = l_c->id.uint64,
                .records = s_dag_index_records_get(l_c) };
        if (!dap_string_append_len(a_out, (const char *)&l_wm, sizeof(l_wm)))
            return -2;
        ++l_hdr.n;
    }
    if (!l_hdr.n) {
        dap_string_truncate(a_out, l_body_at);
        return 0;
    }
    memcpy(a_out->str + l_body_at, &l_hdr, sizeof(l_hdr));
    return 0;
}

static int s_dag_snapshot_load(void *a_ctx, const uint8_t *a_data, size_t a_size)
{
    (void)a_ctx;
    s_dag_wm_hdr_t l_hdr = {};
    if (!a_data || a_size < sizeof(l_hdr))
        return -1;
    memcpy(&l_hdr, a_data, sizeof(l_hdr));
    // Older builds wrote {chain_id, records} (16 bytes) per entry; the network id
    // came from the section header. Accept both so a snapshot written before the
    // per-net fix keeps its watermark.
    size_t l_entry_size = sizeof(s_dag_watermark_t);
    if (a_size == sizeof(l_hdr) + l_hdr.n * 16)
        l_entry_size = 16;
    else if (a_size < sizeof(l_hdr) + l_hdr.n * sizeof(s_dag_watermark_t))
        return -2;
    // Append, do not reset: the networks' snapshots are read one after another and
    // both sets of watermarks must survive until the chains load.
    const uint8_t *l_ptr = a_data + sizeof(l_hdr);
    for (uint32_t i = 0; i < l_hdr.n && s_dag_watermarks_count < S_DAG_WATERMARKS_MAX;
            ++i, l_ptr += l_entry_size) {
        s_dag_watermark_t l_wm = {};
        if (l_entry_size == 16) {
            uint64_t l_pair[2] = {};
            memcpy(l_pair, l_ptr, sizeof(l_pair));
            l_wm = (s_dag_watermark_t){ .net_id = l_hdr.net_id, .chain_id = l_pair[0], .records = l_pair[1] };
        } else
            memcpy(&l_wm, l_ptr, sizeof(l_wm));
        bool l_dup = false;
        for (size_t k = 0; k < s_dag_watermarks_count && !l_dup; ++k)
            l_dup = s_dag_watermarks[k].net_id == l_wm.net_id && s_dag_watermarks[k].chain_id == l_wm.chain_id;
        if (!l_dup)
            s_dag_watermarks[s_dag_watermarks_count++] = l_wm;
    }
    log_it(L_INFO, "DAG snapshot: %u index watermark(s) for net 0x%016" DAP_UINT64_FORMAT_x " loaded",
           l_hdr.n, l_hdr.net_id);
    return 0;
}

struct dap_chain_cs_dag_event_item {
    dap_chain_hash_fast_t hash;
    dap_chain_hash_fast_t datum_hash;
    dap_nanotime_t ts_added;
    dap_time_t ts_created;
    dap_chain_cs_dag_event_t *event;
    size_t event_size;
    uint64_t event_number;
    int ret_code;
    char *mapped_region;
    // File offset of the body when the event entered the cache from the cell
    // file (load/scan). Zero for live events - those are not in the file yet,
    // the promotion from the threshold writes and indexes them.
    uint64_t file_offset;
    UT_hash_handle hh, hh_select, hh_datums;
};

struct dap_chain_cs_dag_blocked {
    dap_chain_hash_fast_t hash;
    UT_hash_handle hh;
};

static void s_dag_index_records_store(dap_chain_t *a_chain, uint64_t a_count)
{
    dap_chain_cs_dag_t *l_dag = a_chain ? DAP_CHAIN_CS_DAG(a_chain) : NULL;
    if (l_dag && l_dag->_pvt)
        atomic_store(&PVT(l_dag)->index_records, a_count);
}

static uint64_t s_dag_index_records_get(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_t *l_dag = a_chain ? DAP_CHAIN_CS_DAG(a_chain) : NULL;
    return (l_dag && l_dag->_pvt) ? atomic_load(&PVT(l_dag)->index_records) : 0;
}

static int s_chain_cs_dag_new(dap_chain_t *a_chain, dap_config_t *a_chain_cfg);
static void s_chain_cs_dag_start(dap_chain_t *a_chain);
static void s_chain_cs_dag_delete(dap_chain_t *a_chain);
static void s_dap_chain_cs_dag_purge(dap_chain_t *a_chain);
static int64_t s_dag_restore_index(dap_chain_t *a_chain, uint64_t *a_resume_offset);
static void s_threshold_free(dap_chain_cs_dag_t *a_dag);
static dap_chain_cs_dag_event_item_t *s_dag_proc_treshold(dap_chain_cs_dag_t *a_dag);

// Atomic element organization callbacks
static dap_chain_atom_verify_res_t s_chain_callback_atom_add(dap_chain_t * a_chain, dap_chain_atom_ptr_t , size_t, dap_hash_fast_t *a_atom_hash, bool a_atom_new);                      //    Accept new event in dag
static dap_chain_atom_ptr_t s_chain_callback_atom_add_from_treshold(dap_chain_t * a_chain, size_t *a_event_size_out);                    //    Accept new event in dag from treshold
static dap_chain_atom_verify_res_t s_chain_callback_atom_verify(dap_chain_t * a_chain, dap_chain_atom_ptr_t , size_t, dap_hash_fast_t *a_atom_hash);                   //    Verify new event in dag
static size_t s_chain_callback_atom_get_static_hdr_size(void);                               //    Get dag event header size

static dap_chain_atom_iter_t* s_chain_callback_atom_iter_create(dap_chain_t * a_chain, dap_chain_cell_id_t a_cell_id, dap_hash_fast_t *a_hash_from);

static dap_chain_atom_ptr_t s_chain_callback_atom_iter_find_by_hash(dap_chain_atom_iter_t * a_atom_iter ,
                                                                       dap_chain_hash_fast_t * a_atom_hash, size_t * a_atom_size);
static dap_chain_atom_ptr_t s_chain_callback_atom_iter_get_by_num(dap_chain_atom_iter_t *a_atom_iter, uint64_t a_atom_num);
static dap_chain_datum_t *s_chain_callback_atom_find_by_datum_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                                   dap_chain_hash_fast_t *a_event_hash, int *a_ret_code);
static dap_chain_datum_t** s_chain_callback_atom_get_datum(dap_chain_atom_ptr_t a_event, size_t a_atom_size, size_t *a_datums_count);
static dap_time_t s_chain_callback_atom_get_timestamp(dap_chain_atom_ptr_t a_atom) { return ((dap_chain_cs_dag_event_t *)a_atom)->header.ts_created; }
//    Get event(s) from dag
static dap_chain_atom_ptr_t s_chain_callback_atom_iter_get(dap_chain_atom_iter_t *a_atom_iter, dap_chain_iter_op_t a_operation, size_t *a_atom_size);
static dap_chain_atom_ptr_t *s_chain_callback_atom_iter_get_links( dap_chain_atom_iter_t * a_atom_iter , size_t *a_links_size,
                                                                  size_t ** a_links_size_ptr );  //    Get list of linked events

// Delete iterator
static void s_chain_callback_atom_iter_delete(dap_chain_atom_iter_t * a_atom_iter );                  //    Get the fisrt event from dag

static bool s_chain_callback_datums_pool_proc(dap_chain_t * a_chain, dap_chain_datum_t *a_datum);
static size_t s_callback_add_datums(dap_chain_t *a_chain, dap_chain_datum_t **a_datums, size_t a_datums_count);

// Datum ops
static dap_chain_datum_iter_t *s_chain_callback_datum_iter_create(dap_chain_t *a_chain);
static void s_chain_callback_datum_iter_delete(dap_chain_datum_iter_t *a_datum_iter);
static dap_chain_datum_t *s_chain_callback_datum_iter_get_first(dap_chain_datum_iter_t *a_datum_iter); // Get the fisrt datum from dag
static dap_chain_datum_t *s_chain_callback_datum_iter_get_next(dap_chain_datum_iter_t *a_datum_iter); // Get the next datum from dag

static int s_cli_dag(int argc, char ** argv, void **a_str_reply, int a_version);
void s_dag_events_lasts_process_new_last_event(dap_chain_cs_dag_t * a_dag, dap_chain_cs_dag_event_item_t * a_event_item);

static uint64_t s_dap_chain_callback_get_count_tx(dap_chain_t *a_chain);
static uint64_t s_dap_chain_callback_get_count_tx_increase(dap_chain_t *a_chain);
static uint64_t s_dap_chain_callback_get_count_tx_decrease(dap_chain_t *a_chain);
static dap_list_t *s_dap_chain_callback_get_txs(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse);

static uint64_t s_dap_chain_callback_get_count_atom(dap_chain_t *a_chain);
static json_object *s_dap_chain_callback_atom_to_json(json_object **a_arr_out, dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom, size_t a_atom_size, const char *a_hash_out_type, int a_version);
static dap_list_t *s_callback_get_atoms(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse);

static bool s_seed_mode = false, s_debug_more = false, s_threshold_enabled = false;

// CLI dispatcher cost class: event/round list and find walk whole event tables.
static bool s_cli_dag_is_heavy(int a_argc, char **a_argv)
{
    for (int i = 1; i < a_argc; i++)
        if (a_argv[i] && (!strcmp(a_argv[i], "list") || !strcmp(a_argv[i], "find")))
            return true;
    return false;
}

/**
 * @brief dap_chain_cs_dag_init
 * @return always 0
 */
int dap_chain_cs_dag_init()
{
    srand((unsigned int) time(NULL));
    dap_chain_cs_type_add( "dag", s_chain_cs_dag_new, s_chain_cs_dag_start);
    s_seed_mode         = dap_config_get_item_bool_default(g_config, "general", "seed_mode",        false);
    s_debug_more        = dap_config_get_item_bool_default(g_config, "dag",     "debug_more",       false);
    s_threshold_enabled = dap_config_get_item_bool_default(g_config, "dag",     "threshold_enabled",false);
    debug_if(s_debug_more, L_DEBUG, "Thresholding %s", s_threshold_enabled ? "enabled" : "disabled");
    dap_cli_server_cmd_add ("dag", s_cli_dag, NULL, "DAG commands",
        "dag event sign -net <net_name> [-chain <chain_name>] -event <event_hash>\n"
            "\tAdd sign to event <event hash> in round.new. Hash doesn't include other signs so event hash\n"
            "\tdoesn't changes after sign add to event. \n\n"
        "dag event dump -net <net_name> [-chain <chain_name>] -event <event_hash> -from {events | events_lasts | threshold | round.new  | round.<Round_id_in_hex>} [-H {hex | base58(default)}]\n"
            "\tDump event info\n\n"
        "dag event list -net <net_name> [-chain <chain_name>] -from {events | events_lasts | threshold | round.new | round.<Round_id_in_hex>} [-limit] [-offset] [-head] [-h]\n"
                            "\tOR [-from_hash <event_hash> -to_hash <event_hash>] OR [-from_date <YYMMDD> -to_date <YYMMDD>]\n\n"
            "\tShow event list. Filter priority: date range -> hash range -> offset/limit.\n"
            "\tDate and hash ranges cannot be mixed. Limit/offset paginates within filtered results.\n\n"
        "dag event count -net <net_name> [-chain <chain_name>]\n"
            "\tShow count event \n\n"
        "dag round complete -net <net_name> [-chain <chain_name>] \n"
            "\tComplete the current new round, verify it and if everything is ok - publish new events in chain\n"
        "dag round find -net <net_name> [-chain <chain_name>] -datum <datum_hash> \n"
            "\tSearches for rounds that have events that contain the specified datum.\n\n"
        "dag event last -net <net_name> [-chain <chain_name>] \n"
            "\tShow last event in chain\n\n"
        "dag event find -net <net_name> [-chain <chain_name>] -datum <datum_hash>\n"
            "\tSearches for events that contain the specified datum.\n\n"
                                        );
    dap_cli_server_cmd_heavy_check_set("dag", s_cli_dag_is_heavy);
    log_it(L_NOTICE,"Initialized DAG chain items organization class");
    return 0;
}

/**
 * @brief dap_chain_cs_dag_deinit
 */
void dap_chain_cs_dag_deinit(void)
{

}

/**
 * @brief s_chain_cs_dag_new
 * @param a_chain
 * @param a_chain_cfg
 */
static int s_chain_cs_dag_new(dap_chain_t * a_chain, dap_config_t * a_chain_cfg)
{
    dap_chain_cs_dag_t *l_dag = DAP_NEW_Z(dap_chain_cs_dag_t);
    if (!l_dag){
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }
    l_dag->_pvt = DAP_NEW_Z(dap_chain_cs_dag_pvt_t);
    if (!l_dag->_pvt){
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        DAP_DELETE(l_dag);
        return -1;
    }
    l_dag->chain = a_chain;

    pthread_mutexattr_t l_mutex_attr;
    pthread_mutexattr_init(&l_mutex_attr);
    pthread_mutexattr_settype(&l_mutex_attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&PVT(l_dag)->events_mutex, &l_mutex_attr);
    pthread_mutexattr_destroy(&l_mutex_attr);
    pthread_mutex_init(&PVT(l_dag)->index_mutex, NULL);

    a_chain->callback_delete = s_chain_cs_dag_delete;
    a_chain->callback_purge = s_dap_chain_cs_dag_purge;

    // Atom element callbacks
    a_chain->callback_atom_add = s_chain_callback_atom_add ;  // Accept new element in chain
    a_chain->callback_restore_index = s_dag_restore_index;     // No-rescan startup
    a_chain->callback_atom_add_from_treshold = s_chain_callback_atom_add_from_treshold;  // Accept new elements in chain from treshold
    a_chain->callback_atom_verify = s_chain_callback_atom_verify ;  // Verify new element in chain
    a_chain->callback_atom_get_hdr_static_size = s_chain_callback_atom_get_static_hdr_size; // Get dag event hdr size

    a_chain->callback_atom_iter_create = s_chain_callback_atom_iter_create;
    a_chain->callback_atom_iter_delete = s_chain_callback_atom_iter_delete;
    a_chain->callback_atom_iter_get = s_chain_callback_atom_iter_get;               // Linear pass through
    a_chain->callback_atom_find_by_hash = s_chain_callback_atom_iter_find_by_hash;  // Get element by hash
    a_chain->callback_atom_get_by_num = s_chain_callback_atom_iter_get_by_num;
    a_chain->callback_atom_iter_get_links = s_chain_callback_atom_iter_get_links;

    a_chain->callback_atom_get_datums = s_chain_callback_atom_get_datum;
    a_chain->callback_atom_get_timestamp = s_chain_callback_atom_get_timestamp;

    a_chain->callback_datum_find_by_hash = s_chain_callback_atom_find_by_datum_hash;

    a_chain->callback_add_datums = s_callback_add_datums;

    // Datum operations callbacks
    a_chain->callback_datum_iter_create = s_chain_callback_datum_iter_create; // Datum iterator create
    a_chain->callback_datum_iter_delete = s_chain_callback_datum_iter_delete; // Datum iterator delete
    a_chain->callback_datum_iter_get_first = s_chain_callback_datum_iter_get_first; // Get the fisrt datum from chain
    a_chain->callback_datum_iter_get_next = s_chain_callback_datum_iter_get_next; // Get the next datum from chain from the current one

    // Get tx list
    a_chain->callback_get_txs = s_dap_chain_callback_get_txs;
    // Get tx count
    a_chain->callback_count_tx = s_dap_chain_callback_get_count_tx;
    a_chain->callback_count_tx_increase = s_dap_chain_callback_get_count_tx_increase;
    a_chain->callback_count_tx_decrease = s_dap_chain_callback_get_count_tx_decrease;
    // Get atom count in chain
    a_chain->callback_count_atom = s_dap_chain_callback_get_count_atom;
    // Get atom list in chain
    a_chain->callback_get_atoms = s_callback_get_atoms;
    a_chain->callback_atom_dump_json = s_dap_chain_callback_atom_to_json;

    // Others
    a_chain->_inheritor = l_dag;
    // The ledger snapshot carries this chain's applied-index position, applied
    // EARLY (before the loader runs): the index replay below the watermark can
    // then skip the ledger application, which the snapshot already reflects.
    dap_ledger_add_snapshot_section("dag_state", DAP_LEDGER_SNAPSHOT_SECTION_FLAG_EARLY,
                                    s_dag_snapshot_dump, s_dag_snapshot_load, NULL);

    const char * l_static_genesis_event_hash_str = dap_config_get_item_str_default(a_chain_cfg,"dag","static_genesis_event",NULL);
    if ( l_static_genesis_event_hash_str ){
        int lhr;
        if ( (lhr= dap_chain_hash_fast_from_str(l_static_genesis_event_hash_str,&l_dag->static_genesis_event_hash) )!= 0 ){
            log_it( L_ERROR, "Can't read hash from static_genesis_event \"%s\", ret code %d ", l_static_genesis_event_hash_str, lhr);
        }
    }
    uint16_t l_list_len = 0;
    const char **l_hard_accept_list = dap_config_get_array_str(a_chain_cfg, "dag-poa", "hard_accept_list", &l_list_len);
    log_it(L_MSG, "HAL contains %d whitelisted events", l_list_len);
    for (uint16_t i = 0; i < l_list_len; i++) {
        dap_chain_cs_dag_hal_item_t *l_hal_item = DAP_NEW_Z(dap_chain_cs_dag_hal_item_t);
        if (!l_hal_item){
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            DAP_DEL_Z(l_dag->_pvt);
            DAP_DELETE(l_dag);
            return -1;
        }
        dap_chain_hash_fast_from_str(l_hard_accept_list[i], &l_hal_item->hash);
        HASH_ADD(hh, l_dag->hal, hash, sizeof(l_hal_item->hash), l_hal_item);
    }

    l_dag->is_static_genesis_event = (l_static_genesis_event_hash_str != NULL) && dap_config_get_item_bool_default(a_chain_cfg,"dag","is_static_genesis_event",false);

    l_dag->is_single_line = dap_config_get_item_bool_default(a_chain_cfg,"dag","is_single_line",false);
    l_dag->is_celled = dap_config_get_item_bool_default(a_chain_cfg,"dag","is_celled",false);
    l_dag->is_add_directly = dap_config_get_item_bool_default(a_chain_cfg,"dag","is_add_directly",false);
    l_dag->datum_add_hashes_count = dap_config_get_item_uint16_default(a_chain_cfg,"dag","datum_add_hashes_count",1);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
#ifndef DAP_LEDGER_TEST
    l_dag->gdb_group_events_round_new = dap_strdup_printf(l_dag->is_celled ? "dag-%s-%s-%016llx-round.new" : "dag-%s-%s-round.new",
                                          l_net->pub.gdb_groups_prefix, a_chain->name, 0LLU);
#else
    l_dag->gdb_group_events_round_new = dap_strdup_printf(l_dag->is_celled ? "dag-%s-%s-%016llx-round.new" : "dag-%s-%s-round.new",
                                        "Snet", a_chain->name, 0LLU);
#endif
    log_it (L_NOTICE, "DAG chain initialized (%s)", l_dag->is_single_line ? "single line" : "multichain");
    return 0;
}

/**
 * @brief s_chain_cs_dag_start
 * @param a_chain
 */
static void s_chain_cs_dag_start(dap_chain_t *a_chain)
{
    dap_return_if_pass(!a_chain || !a_chain->_inheritor);
    dap_chain_cs_dag_t *l_dag = a_chain->_inheritor;
    dap_return_if_pass(!PVT(l_dag));
    PVT(l_dag)->treshold_free_timer = dap_interval_timer_create(900000, (dap_timer_callback_t)s_threshold_free, l_dag);
}

static void s_threshold_free(dap_chain_cs_dag_t *a_dag)
{
    dap_chain_cs_dag_pvt_t *l_pvt = PVT(a_dag);
    dap_chain_cs_dag_event_item_t *l_current = NULL, *l_tmp = NULL;
    dap_nanotime_t  l_time_cut_off = dap_nanotime_now() - dap_nanotime_from_sec(7200); //7200 sec = 2 hours.
    pthread_mutex_lock(&l_pvt->events_mutex);
    //Free threshold
    HASH_ITER(hh, l_pvt->events_treshold, l_current, l_tmp) {
        if (l_current->ts_added < l_time_cut_off) {
            dap_chain_cs_dag_blocked_t *l_el = DAP_NEW(dap_chain_cs_dag_blocked_t);
            if (!l_el) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                pthread_mutex_unlock(&l_pvt->events_mutex);
                return;
            }
            l_el->hash = l_current->hash;
            HASH_ADD(hh, l_pvt->removed_events_from_treshold, hash, sizeof(dap_chain_hash_fast_t), l_el);
            char *l_hash_dag = dap_hash_fast_to_str_new(&l_current->hash);
            if (!a_dag->chain->is_mapped && !l_current->mapped_region)
                DAP_DELETE(l_current->event);
            HASH_DEL(l_pvt->events_treshold, l_current);
            DAP_DELETE(l_current);
            log_it(L_NOTICE, "Removed DAG event with %s hash from trashold.", l_hash_dag);
            DAP_DELETE(l_hash_dag);
        }
    }
    //Fee treshold conflicted
    HASH_ITER(hh, l_pvt->events_treshold_conflicted, l_current, l_tmp) {
        if (l_current->ts_added < l_time_cut_off) {
            char *l_hash_dag = dap_hash_fast_to_str_new(&l_current->hash);
            if (!a_dag->chain->is_mapped && !l_current->mapped_region)
                DAP_DELETE(l_current->event);
            HASH_DEL(l_pvt->events_treshold_conflicted, l_current);
            DAP_DELETE(l_current);
            log_it(L_NOTICE, "Removed DAG event with %s hash from trashold.", l_hash_dag);
            DAP_DELETE(l_hash_dag);
        }
    }
    pthread_mutex_unlock(&l_pvt->events_mutex);
}

static void s_dap_chain_cs_dag_purge(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_pvt_t *l_dag_pvt = PVT(DAP_CHAIN_CS_DAG(a_chain));
    s_dag_index_drop(a_chain);   // offsets are meaningless after a rewrite
    pthread_mutex_lock(&l_dag_pvt->events_mutex);
    HASH_CLEAR(hh_datums, l_dag_pvt->datums);
    dap_chain_cs_dag_event_item_t *l_event_current, *l_event_tmp;
    // Clang bug at this, l_event_current should change at every loop cycle
    HASH_ITER(hh, l_dag_pvt->events, l_event_current, l_event_tmp) {
        HASH_DEL(l_dag_pvt->events, l_event_current);
        if (!a_chain->is_mapped && !l_event_current->mapped_region)
            DAP_DELETE(l_event_current->event);
        DAP_DELETE(l_event_current);
    }
    l_dag_pvt->events_count = 0;    // the table is empty again
    HASH_ITER(hh, l_dag_pvt->events_lasts_unlinked, l_event_current, l_event_tmp) {
        HASH_DEL(l_dag_pvt->events_lasts_unlinked, l_event_current);
        //if (!a_chain->is_mapped && !l_event_current->mapped_region)
        //    DAP_DELETE(l_event_current->event);
        DAP_DELETE(l_event_current);
    }
    HASH_ITER(hh, l_dag_pvt->events_treshold, l_event_current, l_event_tmp) {
        HASH_DEL(l_dag_pvt->events_treshold, l_event_current);
        if (!a_chain->is_mapped && !l_event_current->mapped_region)
            DAP_DELETE(l_event_current->event);
        DAP_DELETE(l_event_current);
    }
    HASH_ITER(hh, l_dag_pvt->events_treshold_conflicted, l_event_current, l_event_tmp) {
        HASH_DEL(l_dag_pvt->events_treshold_conflicted, l_event_current);
        if (!a_chain->is_mapped && !l_event_current->mapped_region)
            DAP_DELETE(l_event_current->event);
        DAP_DELETE(l_event_current);
    }
    pthread_mutex_unlock(&l_dag_pvt->events_mutex);
    dap_chain_cell_delete_all(a_chain);
}

/**
 * @brief s_chain_cs_dag_delete
 * @param a_dag
 * @return
 */
static void s_chain_cs_dag_delete(dap_chain_t * a_chain)
{
    dap_return_if_pass(!a_chain || !a_chain->_inheritor);
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG ( a_chain );
    dap_return_if_pass(!PVT(l_dag));
    dap_interval_timer_delete(PVT(l_dag)->treshold_free_timer);
    s_dap_chain_cs_dag_purge(a_chain);
    if (PVT(l_dag)->index_file) {
        fclose(PVT(l_dag)->index_file);
        PVT(l_dag)->index_file = NULL;
    }
    pthread_mutex_destroy(& PVT(l_dag)->index_mutex);
    pthread_mutex_destroy(& PVT(l_dag)->events_mutex);
    if(l_dag->callback_delete )
        l_dag->callback_delete(l_dag);
    if(l_dag->_inheritor)
        DAP_DELETE(l_dag->_inheritor);
    if(l_dag->_pvt)
        DAP_DELETE(l_dag->_pvt);
}


static int s_dap_chain_add_atom_to_events_table(dap_chain_cs_dag_t *a_dag, dap_chain_cs_dag_event_item_t *a_event_item)
{
    // Loader context: the datum below came out of an accepted DAG event. Trusted
    // replay keys its check bypasses on this context (dap_chain_net_replay_in_loader).
    dap_chain_net_replay_loader_push();
    dap_chain_datum_t *l_datum = (dap_chain_datum_t*) dap_chain_cs_dag_event_get_datum(a_event_item->event, a_event_item->event_size);
    if (!l_datum) {
        log_it(L_WARNING, "Corrupted event, failed to extract datum from event.");
        dap_chain_net_replay_loader_pop();
        return -2;
    }
    if(a_event_item->event_size < sizeof(l_datum->header) ){
        log_it(L_WARNING, "Corrupted event, too small to fit datum in it");
        dap_chain_net_replay_loader_pop();
        return -1;
    }
    size_t l_datum_size = dap_chain_datum_size(l_datum);
    size_t l_datum_size_max = dap_chain_cs_dag_event_get_datum_size_maximum(a_event_item->event, a_event_item->event_size);
    if(l_datum_size >l_datum_size_max ){
        log_it(L_WARNING, "Corrupted event, too big size %zd in header when event's size max is only %zd", l_datum_size, l_datum_size_max);
        return -1;
    }
    dap_hash_fast_t l_datum_hash;
    dap_chain_datum_calc_hash(l_datum, &l_datum_hash);
    uint64_t l_t0 = s_dag_restore_mode ? dap_nanotime_now() : 0;
    int l_ret;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_dag->chain->net_id);
    dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
    // Below the snapshot's watermark the effects are already in the restored
    // ledger. A transaction is skipped only when the ledger really tracks it
    // (the watermark is taken from the index, and an event applied between the
    // ledger payload and the section dump would otherwise be lost); non-ledger
    // datums (decrees/anchors/certificates) are persistent and idempotent.
    bool l_skip_apply = s_dag_restore_skip_apply && l_ledger
            && (l_datum->header.type_id != DAP_CHAIN_DATUM_TX
                || dap_ledger_tx_is_known(l_ledger, &l_datum_hash));
    if (l_skip_apply) {
        l_ret = DAP_LEDGER_CHECK_ALREADY_CACHED;
        if (l_datum->header.type_id == DAP_CHAIN_DATUM_TX && a_dag->chain->callback_count_tx_increase)
            a_dag->chain->callback_count_tx_increase(a_dag->chain);
    } else if (l_datum->header.type_id == DAP_CHAIN_DATUM_TOKEN && l_datum_size >= sizeof(dap_chain_datum_token_t)
            && (((dap_chain_datum_token_t *)l_datum->data)->type == DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE
                || ((dap_chain_datum_token_t *)l_datum->data)->type == DAP_CHAIN_DATUM_TOKEN_TYPE_OLD_PRIVATE_UPDATE
                || ((dap_chain_datum_token_t *)l_datum->data)->type == DAP_CHAIN_DATUM_TOKEN_TYPE_OLD_NATIVE_UPDATE)) {
        // Replay order merge: a token PERMISSION update is released at main's block
        // time instead of before the whole main chain, so historical main datums see
        // the token permissions of their own era (live nodes interleave the chains).
        // Only updates are deferred. Declarations carry the initial state and must be
        // in place for the emissions that follow them; emissions carry value, not
        // permissions, and a live node applies them as soon as the zerochain delivers
        // them. Deferring emissions made their DAG event time (which may be later than
        // the block of the transaction that spends them) the availability time, and
        // every such gap seeded a PREV_TX_NOT_FOUND cascade (measured: first missing
        // emissions at blocks 4-6, the first cascade root at block 335).
        // The threshold path records the body offset in event_item->file_offset; a
        // straight accept during a cell scan does not, so derive it from the current
        // mapping window with the same arithmetic the threshold path uses.
        uint64_t l_defer_off = a_event_item->file_offset;
        if (!l_defer_off && a_dag->chain->is_mapped) {
            dap_chain_cell_t *l_defer_cell = dap_chain_cell_find_by_id(a_dag->chain, a_dag->chain->active_cell_id);
            const char *l_defer_ev = (const char *)a_event_item->event;
            if (l_defer_cell && l_defer_ev >= l_defer_cell->map && l_defer_ev < l_defer_cell->map_end)
                l_defer_off = (uint64_t)l_defer_cell->cur_vol_start
                        + (uint64_t)(l_defer_ev - l_defer_cell->map);
        }
        if (l_defer_off
                && dap_chain_net_replay_defer_try(a_dag->chain, a_event_item->ts_created, l_defer_off,
                                                  (uint32_t)a_event_item->event_size, &l_datum_hash))
            l_ret = 0;
        else
            l_ret = dap_chain_datum_add(a_dag->chain, l_datum, l_datum_size, &l_datum_hash, NULL);
    } else {
        l_ret = dap_chain_datum_add(a_dag->chain, l_datum, l_datum_size, &l_datum_hash, NULL);
    }
    if (l_t0) {
        s_restore_t_datum += (uint64_t)(dap_nanotime_now() - l_t0);
        if (l_skip_apply)
            s_restore_n_skipped++;
    }
    // Note: tx_count increment moved to dap_ledger_tx_add() to ensure it only increments for successfully verified transactions
    a_event_item->datum_hash = l_datum_hash;
    a_event_item->ret_code = l_ret;
    // O(1) instead of HASH_COUNT(PVT(a_dag)->events): the full-table walk per
    // event made a 106k-event index replay quadratic (150+ s of pure counting
    // on 0-rpc). The table is only cleared wholesale (purge), never decremented
    // one by one, so a counter that grows with every add stays accurate.
    a_event_item->event_number = ++PVT(a_dag)->events_count;
    unsigned l_hash_item_hashv;
    HASH_VALUE(&l_datum_hash, sizeof(l_datum_hash), l_hash_item_hashv);
    pthread_mutex_lock(&PVT(a_dag)->events_mutex);
    dap_chain_cs_dag_event_item_t *l_datum_present = NULL;
    HASH_FIND_BYHASHVALUE(hh_datums, PVT(a_dag)->datums, &l_datum_hash, sizeof(l_datum_hash),
                          l_hash_item_hashv, l_datum_present);
    // No full-list walks here: counting the datums table per event made every add
    // O(n) and a 52k-event index replay quadratic (150+ s of pure list walking).
    if (!l_datum_present)
        HASH_ADD_BYHASHVALUE(hh_datums, PVT(a_dag)->datums, datum_hash, sizeof(l_datum_hash),
                             l_hash_item_hashv, a_event_item);
    pthread_mutex_unlock(&PVT(a_dag)->events_mutex);
    if (s_debug_more) {
        char l_buf_hash[DAP_CHAIN_HASH_FAST_STR_SIZE] = {'\0'};
        dap_chain_hash_fast_to_str(&a_event_item->hash, l_buf_hash, sizeof(l_buf_hash));
        log_it(L_INFO, "Dag event %s checked, ret code %d : %s", l_buf_hash, l_ret,
               l_ret ? dap_chain_net_verify_datum_err_code_to_str(l_datum, l_ret) : "Ok");
    }
    dap_chain_net_replay_loader_pop();
    return l_ret;
}

static bool s_dap_chain_check_if_event_is_present(dap_chain_cs_dag_event_item_t * a_hash_table, const dap_chain_hash_fast_t * hash) {
    if(!a_hash_table)
        return false;
    dap_chain_cs_dag_event_item_t * l_event_search = NULL;
    HASH_FIND(hh, a_hash_table, hash, sizeof(*hash), l_event_search);
    return (l_event_search != NULL);
}

static int s_sort_event_item(dap_chain_cs_dag_event_item_t* a, dap_chain_cs_dag_event_item_t* b)
{
    return a->ts_created < b->ts_created ? -1 : a->ts_created == b->ts_created ? 0 : 1;
}

/**
 * @brief s_chain_callback_atom_add Accept new event in dag
 * @param a_chain DAG object
 * @param a_atom
 * @param a_atom_size
 * @return 0 if verified and added well, otherwise if not
 */
static dap_chain_atom_verify_res_t s_chain_callback_atom_add(dap_chain_t * a_chain, dap_chain_atom_ptr_t a_atom, size_t a_atom_size, dap_hash_fast_t *a_atom_hash, bool a_atom_new)
{
    dap_chain_cs_dag_t * l_dag = DAP_CHAIN_CS_DAG(a_chain);
    dap_chain_cs_dag_event_t * l_event = (dap_chain_cs_dag_event_t *) a_atom;

    dap_chain_hash_fast_t l_event_hash = *a_atom_hash;
    debug_if(s_debug_more, L_DEBUG, "Processing event: %s ... (size %zd)",  dap_chain_hash_fast_to_str_static(&l_event_hash), a_atom_size);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    // check if we already have this event
    dap_chain_atom_verify_res_t ret = s_dap_chain_check_if_event_is_present(PVT(l_dag)->events, &l_event_hash) ||
            s_dap_chain_check_if_event_is_present(PVT(l_dag)->events_treshold, &l_event_hash) ? ATOM_PASS : ATOM_ACCEPT;

    // verify hashes and consensus
    switch (ret) {
    case ATOM_ACCEPT:
        if (!s_dag_restore_mode)
            ret = s_chain_callback_atom_verify(a_chain, a_atom, a_atom_size, &l_event_hash);
        if (ret == ATOM_MOVE_TO_THRESHOLD) {
            if (!s_threshold_enabled /*&& !dap_chain_net_get_load_mode(dap_chain_net_by_id(a_chain->net_id))*/)
                ret = ATOM_REJECT;
        }
        debug_if(s_debug_more, L_DEBUG, "Verified atom %p: %s", a_atom, dap_chain_atom_verify_res_str[ret]);
        break;
    case ATOM_PASS:
        debug_if(s_debug_more, L_DEBUG, "Atom already present");
        pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
        return ret;
    default:
        break;
    }
    dap_chain_cs_dag_event_item_t *l_event_item = DAP_NEW_Z(dap_chain_cs_dag_event_item_t);
    if ( !l_event_item ) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
        return ATOM_REJECT;
    }
    *l_event_item = (dap_chain_cs_dag_event_item_t) {
        .hash       = l_event_hash,
        .ts_added   = dap_time_now(),
        .event      = a_chain->is_mapped ? l_event : DAP_DUP_SIZE(l_event, a_atom_size),
        .event_size = a_atom_size,
        .ts_created = l_event->header.ts_created
    };

    switch (ret) {
    case ATOM_MOVE_TO_THRESHOLD: {
        dap_chain_cs_dag_blocked_t *el = NULL;
        HASH_FIND(hh, PVT(l_dag)->removed_events_from_treshold, &l_event_hash, sizeof(dap_chain_hash_fast_t), el);
        if (!el) {
            bool l_load_mode = dap_chain_net_get_load_mode(dap_chain_net_by_id(a_chain->net_id));
            if (l_load_mode) {
                // The body already sits in the cell file: remember where, so the
                // promotion can index that position instead of appending a
                // duplicate body (which would also grow the file on every start).
                // The replay knows the exact record offset; the loaders their
                // position. A live event (load_mode off) has no file body yet -
                // the promotion appends it and yields its own offset.
                dap_chain_cell_t *l_cell_th = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
                uint64_t l_body_off = s_dag_current_file_offset;
                if (!l_body_off && a_chain->is_mapped && l_cell_th
                        && (const char *)l_event >= l_cell_th->map && (const char *)l_event < l_cell_th->map_end)
                    l_body_off = (uint64_t)l_cell_th->cur_vol_start
                            + (uint64_t)((const char *)l_event - l_cell_th->map);
                if (!l_body_off)
                    l_body_off = dap_chain_cell_load_offset();
                l_event_item->file_offset = l_body_off;
                if (a_chain->is_mapped && l_body_off)
                    l_event_item->mapped_region = (char*)l_event;
            }
            HASH_ADD(hh, PVT(l_dag)->events_treshold, hash, sizeof(l_event_hash), l_event_item);
            debug_if(s_debug_more, L_DEBUG, "... added to threshold");
        } else {
            ret = ATOM_REJECT;
            debug_if(s_debug_more, L_DEBUG, "... rejected because the atom was removed from the threshold.");
        }
        break;
    }
    case ATOM_ACCEPT: {
        dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, l_event->header.cell_id);
        if (!l_cell) {
            log_it(L_ERROR, "Cell 0x%016" DAP_UINT64_FORMAT_X " not found for accepted event", l_event->header.cell_id.uint64);
            ret = ATOM_REJECT;
            break;
        }
        if ( !dap_chain_net_get_load_mode( dap_chain_net_by_id(a_chain->net_id)) ) {
            if ( dap_chain_atom_save(l_cell, a_atom, a_atom_size, a_atom_new ? &l_event_hash : NULL) < 0 ) {
                log_it(L_ERROR, "Can't save atom to file");
                ret = ATOM_REJECT;
                break;
            } else if (a_chain->is_mapped) {
                // The body position is the append path's, not a hand-stepped
                // cursor: on a fresh cell the mapping starts at the header, and
                // a stale map_pos bound the wrong bytes as the event body.
                const uint8_t *l_body = dap_chain_cell_last_atom_view(l_cell, a_atom_size);
                if (l_body)
                    l_event_item->event = (dap_chain_cs_dag_event_t *)l_body;
            }
        }
        int l_consensus_check = s_dap_chain_add_atom_to_events_table(l_dag, l_event_item);
        switch (l_consensus_check) {
        case 0:
            debug_if(s_debug_more, L_DEBUG, "... added");
            break;
        case DAP_CHAIN_DATUM_CA:
            debug_if(s_debug_more, L_DEBUG, "... DATUM_CA");
            break;
        case DAP_CHAIN_DATUM_CUSTOM:
            debug_if(s_debug_more, L_DEBUG, "... DATUM_CUSTOM");
            break;
        default:
            debug_if(s_debug_more, L_WARNING, "... added with ledger code %d", l_consensus_check);
            break;
        }
        
        dap_chain_cs_dag_event_item_t *l_tail = HASH_LAST(PVT(l_dag)->events);
        if (l_tail && l_tail->ts_created > l_event->header.ts_created) {
            // The live accept path only APPENDS the event: the offsets of the
            // already-indexed events do not move, so the index stays valid and
            // must be kept. Dropping it here (as an earlier build did) left a
            // tail-only index - every start then "restored" a handful of events
            // and the net re-downloaded the whole chain into the same file
            // (live on 0-rpc). The actual rewrite paths (net load reorder, DAG
            // purge, CLI round complete) drop the index themselves.
            DAP_CHAIN_PVT(a_chain)->need_reorder = true;
        
            HASH_ADD_INORDER(hh, PVT(l_dag)->events, hash, sizeof(l_event_item->hash), l_event_item, s_sort_event_item);
            dap_chain_cs_dag_event_item_t *it = PVT(l_dag)->events;
            for (uint64_t i = 0; it; it = it->hh.next)  // renumber chain events
                it->event_number = ++i;
        } else
            HASH_ADD(hh, PVT(l_dag)->events, hash, sizeof(l_event_item->hash), l_event_item);
        uint64_t l_tf = s_dag_restore_mode ? dap_nanotime_now() : 0;
        s_dag_events_lasts_process_new_last_event(l_dag, l_event_item);
        if (l_tf)
            s_restore_t_frontier += (uint64_t)(dap_nanotime_now() - l_tf);
        // Index for the next start (skipped while restoring the index itself).
        // A live append knows the absolute body offset; the pointer is only
        // convertible through the current window, and the body may sit in an
        // earlier volume than the append cursor.
        if (!dap_chain_net_get_load_mode(dap_chain_net_by_id(a_chain->net_id))
                && a_chain->is_mapped && l_cell->last_atom_body_offset)
            s_dag_index_append_at(a_chain, &l_event_hash, l_cell->last_atom_body_offset, l_event_item->event_size);
        else
            s_dag_index_append(a_chain, &l_event_hash, l_event_item->event, l_event_item->event_size);
        // Index replay: the wallet cache and the services are already restored by
        // the ledger snapshot, so per-event notifications would only rebuild the
        // pending queue (they cost ~1 ms per event on a 52k-event zerochain).
        if (!s_dag_restore_mode)
            dap_chain_atom_notify(l_cell, &l_event_item->hash, (const byte_t *)l_event_item->event, l_event_item->event_size, l_event->header.ts_created);
        dap_chain_atom_add_from_threshold(a_chain);
    } break;
    default:
        ret = ATOM_REJECT;
        break;
    }
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    if (ret == ATOM_REJECT) { // Neither added, nor freed
        if (!a_chain->is_mapped)
            DAP_DELETE(l_event_item->event);
        DAP_DELETE(l_event_item);
    }
    return ret;
}

/**
 * @brief s_chain_callback_atom_add_from_treshold Accept new event in dag
 * @param a_chain DAG object
 * @return true if added one item, otherwise false
 */
static int64_t s_dag_restore_index(dap_chain_t *a_chain, uint64_t *a_resume_offset)
{
    if (!a_chain || !a_resume_offset)
        return -1;
    char *l_path = s_dag_index_path(a_chain);
    FILE *l_f = l_path ? fopen(l_path, "rb") : NULL;
    DAP_DELETE(l_path);
    if (!l_f)
        return -2;
    s_dag_idx_hdr_t l_hdr = {};
    if (fread(&l_hdr, sizeof(l_hdr), 1, l_f) != 1 || memcmp(l_hdr.magic, DAG_INDEX_MAGIC, sizeof(l_hdr.magic))
            || l_hdr.version != DAG_INDEX_VERSION || l_hdr.net_id != a_chain->net_id.uint64
            || l_hdr.cell_id != a_chain->active_cell_id.uint64) {
        fclose(l_f);
        return -3;
    }
    if (fseeko(l_f, 0, SEEK_END)) {
        fclose(l_f);
        return -3;
    }
    off_t l_size = ftello(l_f);
    uint64_t l_file_recs = l_size > (off_t)sizeof(l_hdr) ? (uint64_t)(l_size - sizeof(l_hdr)) / sizeof(s_dag_idx_rec_t) : 0;
    // The header count is authoritative: a record appended after the last header
    // flush (crash window) is not validated and stays part of the tail.
    uint64_t l_count = (l_hdr.count && l_hdr.count <= l_file_recs) ? l_hdr.count : l_file_recs;
    dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_chain, a_chain->active_cell_id);
    if (!l_count || !l_cell || !l_cell->file_storage || fseeko(l_f, sizeof(l_hdr), SEEK_SET)) {
        fclose(l_f);
        return -4;
    }
    // Same rule as the blocks index: replaying the events without a COMPLETE
    // ledger snapshot would skip their ledger/service application (the replay
    // feeds only the event cache, the loader resumes past them).
    {
        dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
        dap_ledger_t *l_ledger = l_net ? l_net->pub.ledger : NULL;
        if (!l_ledger || !dap_ledger_snapshot_full_apply_enabled(l_ledger)) {
            fclose(l_f);
            return -9;
        }
    }
    uint64_t l_restored = 0, l_resume = 0;
    // Coverage: the index must describe the cell file from its FIRST atom. An
    // index whose first record sits deeper in the file covers only a tail - the
    // events before it would silently disappear from the cache while the loader
    // resumes past them (live on 0-rpc: `need_reorder` dropped the index, the
    // next appends recreated it as a tail, every start then restored a handful
    // of events, the net saw an empty chain and re-downloaded the whole
    // zerochain INTO THE SAME FILE, 3.3 GB per cycle until OOM).
    {
        s_dag_idx_rec_t l_first = {};
        if (fseeko(l_f, sizeof(l_hdr), SEEK_SET) || fread(&l_first, sizeof(l_first), 1, l_f) != 1
                || !l_first.size || l_first.offset != dap_chain_cell_first_atom_offset()) {
            log_it(L_WARNING, "DAG index: the first record (offset %" DAP_UINT64_FORMAT_U
                   ") does not start at the beginning of the cell file (%zu) - the index covers a tail only, rescanning",
                   l_first.offset, dap_chain_cell_first_atom_offset());
            fclose(l_f);
            return -15;
        }
    }
    // Continuity: the cell file must still be the one the index was built on.
    // A purge/reorder rewrites it with different offsets, and a stale index would
    // otherwise feed wrong bodies (the add path trusts the indexed hash).
    if (l_cell->file_storage && !fseeko(l_cell->file_storage, 0, SEEK_END)) {
        off_t l_cell_size = ftello(l_cell->file_storage);
        s_dag_idx_rec_t l_last = {};
        if (l_hdr.file_size && (off_t)l_hdr.file_size > l_cell_size)
            { fclose(l_f); return -6; }
        if (fseeko(l_f, sizeof(l_hdr) + (off_t)((l_count - 1) * sizeof(l_last)), SEEK_SET)
                || fread(&l_last, sizeof(l_last), 1, l_f) != 1 || !l_last.size
                || l_last.offset + l_last.size > (uint64_t)l_cell_size)
            { fclose(l_f); return -6; }
        dap_chain_hash_fast_t l_last_hash = {};
        bool l_have_body = false;
        if (a_chain->is_mapped) {
            if (!dap_chain_cell_map_window_force(l_cell, (size_t)l_last.offset)
                    && l_last.offset >= l_cell->cur_vol_start) {
                size_t l_off = (size_t)(l_last.offset - l_cell->cur_vol_start);
                if (l_cell->map + l_off + l_last.size <= l_cell->map_end) {
                    dap_hash_fast(l_cell->map + l_off, l_last.size, &l_last_hash);
                    l_have_body = true;
                }
            }
        } else {
            uint8_t *l_buf = DAP_NEW_SIZE(uint8_t, l_last.size);
            if (l_buf && !fseeko(l_cell->file_storage, (off_t)l_last.offset, SEEK_SET)
                    && fread(l_buf, 1, l_last.size, l_cell->file_storage) == l_last.size) {
                dap_hash_fast(l_buf, l_last.size, &l_last_hash);
                l_have_body = true;
            }
            DAP_DEL_Z(l_buf);
        }
        if (!l_have_body || !dap_hash_fast_compare(&l_last_hash, (dap_chain_hash_fast_t *)l_hdr.last_hash)) {
            log_it(L_WARNING, "DAG index: the cell file does not match the index (rewritten?), rescanning");
            fclose(l_f);
            return -6;
        }
    }
    // The continuity check above moved the stream to the last record; the replay
    // below starts from the first one.
    if (fseeko(l_f, sizeof(l_hdr), SEEK_SET)) {
        fclose(l_f);
        return -4;
    }
    s_dag_restore_mode = true;
    // Records the ledger snapshot already covers: their ledger application is
    // skipped, the event/datum tables are still rebuilt.
    uint64_t l_watermark = s_dag_watermark_get(a_chain->net_id.uint64, a_chain->id.uint64);
    if (l_watermark > l_count)
        l_watermark = l_count;
    log_it(L_INFO, "DAG index: replaying %" DAP_UINT64_FORMAT_U " record(s), %" DAP_UINT64_FORMAT_U
           " of them already covered by the ledger snapshot", l_count, l_watermark);
    const char *l_why = "done";
    uint64_t l_read = 0, l_stop_at = 0;
    for (uint64_t i = 0; i < l_count; ++i) {
        s_dag_idx_rec_t l_rec = {};
        if (fread(&l_rec, sizeof(l_rec), 1, l_f) != 1 || !l_rec.size) {
            l_why = "record read";
            l_stop_at = i;
            break;
        }
        ++l_read;
        dap_chain_hash_fast_t l_hash = {};
        memcpy(&l_hash, l_rec.hash, sizeof(l_hash));
        dap_chain_cs_dag_event_t *l_event = NULL;
        uint8_t *l_heap = NULL;
        if (a_chain->is_mapped) {
            if (l_cell->map && l_rec.offset >= l_cell->cur_vol_start
                    && l_cell->map + (size_t)(l_rec.offset - l_cell->cur_vol_start) + l_rec.size <= l_cell->map_end) {
                l_event = (dap_chain_cs_dag_event_t *)(l_cell->map + (size_t)(l_rec.offset - l_cell->cur_vol_start));
            } else {
                // The event crosses the current window end: remap so it starts
                // inside the new window (the in-place check above cannot cover it).
                if (dap_chain_cell_map_window_force(l_cell, (size_t)l_rec.offset)
                        || l_rec.offset < l_cell->cur_vol_start) {
                    l_why = "window remap";
                    l_stop_at = i;
                    break;
                }
                size_t l_off = (size_t)(l_rec.offset - l_cell->cur_vol_start);
                if (l_cell->map + l_off + l_rec.size > l_cell->map_end) {
                    l_why = "window bounds";
                    l_stop_at = i;
                    break;
                }
                l_event = (dap_chain_cs_dag_event_t *)(l_cell->map + l_off);
            }
        } else {
            l_heap = DAP_NEW_SIZE(uint8_t, l_rec.size);
            if (!l_heap || fseeko(l_cell->file_storage, (off_t)l_rec.offset, SEEK_SET)
                    || fread(l_heap, 1, l_rec.size, l_cell->file_storage) != l_rec.size) {
                DAP_DEL_Z(l_heap);
                l_why = "heap read";
                l_stop_at = i;
                break;
            }
            l_event = (dap_chain_cs_dag_event_t *)l_heap;
        }
        uint64_t l_tb0 = dap_nanotime_now();
        s_dag_restore_skip_apply = (i < l_watermark);
        s_dag_current_file_offset = l_rec.offset;
        dap_chain_atom_verify_res_t l_res = s_chain_callback_atom_add(a_chain,
                (dap_chain_atom_ptr_t)l_event, l_rec.size, &l_hash, false);
        s_dag_current_file_offset = 0;
        s_dag_restore_skip_apply = false;
        s_restore_t_body += (uint64_t)(dap_nanotime_now() - l_tb0);
        if (l_res == ATOM_ACCEPT || l_res == ATOM_PASS)
            ++l_restored;
        DAP_DEL_Z(l_heap);   // the add path duplicates the body for non-mapped chains
        // Max, not last: a promotion from the threshold indexes a body that was
        // written earlier in the file, so record order need not follow offsets.
        // Resuming at the highest covered end keeps every un-indexed body in the
        // tail for the loader to pick up.
        if (l_rec.offset + l_rec.size > l_resume)
            l_resume = l_rec.offset + l_rec.size;
    }
    s_dag_restore_mode = false;
    fclose(l_f);
    if (!l_restored) {
        log_it(L_WARNING, "DAG index: replay restored nothing (of %" DAP_UINT64_FORMAT_U
               ", read %" DAP_UINT64_FORMAT_U ", stopped at %" DAP_UINT64_FORMAT_U " by '%s', mapped %d, "
               "map %p..%p, volume start %" DAP_UINT64_FORMAT_U ")",
               l_count, l_read, l_stop_at, l_why, (int)a_chain->is_mapped,
               (void *)l_cell->map, (void *)l_cell->map_end, (uint64_t)l_cell->cur_vol_start);
        return -5;
    }
    if (l_read < l_count)
        log_it(L_WARNING, "DAG index: replay stopped early at record %" DAP_UINT64_FORMAT_U " of %"
               DAP_UINT64_FORMAT_U " (%s, %" DAP_UINT64_FORMAT_U " records read); the rest of the cell will be "
               "scanned from the resume offset",
               l_stop_at, l_count, l_why, l_read);
    // Only the header-count records were validated; anything appended after the
    // last header flush (a crash window) is not covered by the replay. Trim it so
    // the loader's tail does not append duplicate records for the same events.
    char *l_idx_path = s_dag_index_path(a_chain);
    FILE *l_idx = l_idx_path ? fopen(l_idx_path, "r+b") : NULL;
    if (l_idx) {
        uint64_t l_keep = sizeof(s_dag_idx_hdr_t) + l_count * sizeof(s_dag_idx_rec_t);
        if (!fseeko(l_idx, 0, SEEK_END) && (uint64_t)ftello(l_idx) > l_keep)
            if (ftruncate(fileno(l_idx), (off_t)l_keep))
                log_it(L_WARNING, "DAG index: can't trim the unvalidated tail: %s", dap_strerror(errno));
        fclose(l_idx);
    }
    DAP_DELETE(l_idx_path);
    dap_chain_cs_dag_pvt_t *l_pvt = s_dag_index_pvt(a_chain);
    if (l_pvt) {
        pthread_mutex_lock(&l_pvt->index_mutex);
        if (l_pvt->index_file) {
            // The next append reopens the adopted file at EOF and recomputes the
            // record count; a stream left open by an earlier append must not be reused.
            fclose(l_pvt->index_file);
            l_pvt->index_file = NULL;
        }
        l_pvt->index_adopted = true;
        pthread_mutex_unlock(&l_pvt->index_mutex);
    }
    *a_resume_offset = l_resume;
    s_dag_index_records_store(a_chain, l_count);
    // The chain's atom position must reflect the restored content: without it the
    // net sync FSM sees "0 known atoms", requests the chain from scratch and the
    // peer answers MISS for every atom the index already covers - the node then
    // spins on "reached MISS count limit, will sync from zero" forever (live on
    // 0-rpc: 2026-10-22). The blocks layer does the same in its own restore.
    if (a_chain->atom_num_last < l_restored)
        a_chain->atom_num_last = l_restored;
    log_it(L_NOTICE, "DAG index: restored %" DAP_UINT64_FORMAT_U " of %" DAP_UINT64_FORMAT_U
           " events, resuming the cell at %" DAP_UINT64_FORMAT_U " (add %" DAP_UINT64_FORMAT_U
           " ms, of it datum %" DAP_UINT64_FORMAT_U " ms for %" DAP_UINT64_FORMAT_U " snapshot-covered,"
           " frontier %" DAP_UINT64_FORMAT_U " ms)",
           l_restored, l_count, l_resume,
           s_restore_t_body / 1000000, s_restore_t_datum / 1000000, s_restore_n_skipped,
           s_restore_t_frontier / 1000000);
    s_restore_t_body = s_restore_t_datum = s_restore_t_frontier = s_restore_n_skipped = 0;
    return (int64_t)l_restored;
}

static dap_chain_atom_ptr_t s_chain_callback_atom_add_from_treshold(dap_chain_t * a_chain, size_t *a_event_size_out)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_chain);
    dap_chain_cs_dag_event_item_t *l_item = s_dag_proc_treshold(l_dag);
    if (l_item) {
        if(a_event_size_out)
            *a_event_size_out = l_item->event_size;
        return l_item->event;
    }
    return NULL;
}

/**
 * @brief s_chain_callback_datums_add
 * @param a_chain
 * @param a_datums
 * @param a_datums_size
 */
static size_t s_callback_add_datums(dap_chain_t *a_chain, dap_chain_datum_t **a_datums, size_t a_datums_count)
{
    size_t l_datum_processed = 0;
    for (size_t i = 0; i < a_datums_count; i++) {
        dap_chain_datum_t *l_datum = *(a_datums + i);
        size_t l_datum_size = dap_chain_datum_size(l_datum);
        if (!l_datum_size || !l_datum)
            continue;
        if (s_chain_callback_datums_pool_proc(a_chain, l_datum))
            ++l_datum_processed;
    }
    return l_datum_processed;
}

static bool s_chain_callback_datums_pool_proc(dap_chain_t *a_chain, dap_chain_datum_t *a_datum)
{
    log_it(L_DEBUG, "Start mempool proc");
    dap_return_val_if_fail(a_datum && a_chain, false);
    dap_chain_cs_dag_t * l_dag = DAP_CHAIN_CS_DAG(a_chain);
    /* If datum passes thru rounds, let's check if it wasn't added before */
    dap_chain_hash_fast_t l_datum_hash;
    dap_chain_datum_calc_hash(a_datum, &l_datum_hash);
    if (!l_dag->is_add_directly) {
        bool l_dup_found = false;
        size_t l_objs_count = 0;
        dap_global_db_obj_t * l_objs = dap_global_db_get_all_sync(l_dag->gdb_group_events_round_new, &l_objs_count);
        for (size_t i = 0; i < l_objs_count; ++i) {
            if (!strcmp(DAG_ROUND_CURRENT_KEY, l_objs[i].key))
                continue;
            dap_chain_cs_dag_event_round_item_t *l_round_item = (dap_chain_cs_dag_event_round_item_t*)l_objs[i].value;
            if (!memcmp(&l_datum_hash, &(l_round_item->round_info.datum_hash), sizeof(dap_chain_hash_fast_t))) {
                l_dup_found = true;
                break;
            }
        }
        dap_global_db_objs_delete(l_objs, l_objs_count);
        if (l_dup_found) {
            char l_datum_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(&l_datum_hash, l_datum_hash_str, sizeof(l_datum_hash_str));
            log_it(L_ERROR, "Datum %s was already added to round, drop it", l_datum_hash_str);
            return false;
        }
    }

    size_t  l_hashes_size   = l_dag->is_single_line ? 1 : l_dag->datum_add_hashes_count,
            l_hashes_linked = 0;
    if (!l_hashes_size) {
        log_it(L_ERROR, "Configuration mismatch, no hashed to be linked");
        return false;
    }
    dap_chain_hash_fast_t *l_hashes = l_hashes_size
            ? DAP_NEW_STACK_SIZE(dap_chain_hash_fast_t, l_hashes_size * sizeof(dap_chain_hash_fast_t))
            : NULL;
    if (!l_hashes) {
        log_it(L_CRITICAL, "Stack limit reached");
        return false;
    }

    /* Prepare round */
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    if (!HASH_COUNT(PVT(l_dag)->events_lasts_unlinked)) {
        pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
        log_it(L_INFO, "Nothing to link");
        if (!s_seed_mode)
            return false;
    } else {
        /* We'll use modification-safe iteration thru the additional hashtable thus the chosen events will not repeat */
#define always_true(ev) true
        dap_chain_cs_dag_event_item_t *l_tmp = NULL, *l_cur_ev, *l_tmp_ev;
        HASH_SELECT(hh_select, l_tmp, hh, PVT(l_dag)->events_lasts_unlinked, always_true); /* Always true predicate */
        while ((l_hashes_linked < l_hashes_size) && (HASH_CNT(hh_select, l_tmp) > 0)) {
            int l_random_id = rand() % HASH_CNT(hh_select, l_tmp), l_hash_id = 0;
            HASH_ITER(hh_select, l_tmp, l_cur_ev, l_tmp_ev) {
                if (l_hash_id++ == l_random_id) {
                    l_hashes[l_hashes_linked++] = l_cur_ev->hash;
                    HASH_DELETE(hh_select, l_tmp, l_cur_ev);
                    break;
                }
            }
        }
        HASH_CLEAR(hh_select, l_tmp);
        pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
        if (l_hashes_linked < l_hashes_size) {
            log_it(L_ERROR, "No enough unlinked events present (only %zu of %zu), a dummy round?", l_hashes_linked, l_hashes_size);
            return false;
        }
    }

    /*
     * Either we're in seed mode ==> the new event will be not linked to anything
     * or we have successfully chosen the hash(es) to link with.
     * No additional conditions required.
    */
    size_t l_event_size = 0;
    dap_chain_cs_dag_event_t * l_event = l_dag->callback_cs_event_create
            ? l_dag->callback_cs_event_create(l_dag, a_datum, l_hashes, l_hashes_linked, &l_event_size)
            : NULL;
    if (!l_event || !l_event_size) {
        log_it(L_ERROR,"Can't create new event!");
        return false;
    }
    dap_hash_fast_t l_event_hash;
    dap_hash_fast(l_event, l_event_size, &l_event_hash);
    bool l_res = false;
    if (l_dag->is_add_directly) {
        dap_chain_atom_verify_res_t l_verify_res = s_chain_callback_atom_add(a_chain, l_event, l_event_size, &l_event_hash, true);
        DAP_DELETE(l_event);
        if (l_verify_res != ATOM_ACCEPT) {
            log_it(L_ERROR, "Can't add new event to the file, atom verification result %d", l_verify_res);
            return false;
        } else
            return true;
    }
    dap_chain_cs_dag_event_round_item_t l_round_item = { .round_info.datum_hash = l_datum_hash };
    char l_event_hash_hex_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
    dap_chain_hash_fast_to_str(&l_event_hash, l_event_hash_hex_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
    l_res = dap_chain_cs_dag_event_gdb_set(l_dag, l_event_hash_hex_str, l_event, l_event_size, &l_round_item);
    DAP_DELETE(l_event);
    if (l_res)
        log_it(L_INFO, "Event %s placed into new forming round", l_event_hash_hex_str);
    else
        log_it(L_ERROR, "Can't add new event %s to new events round", l_event_hash_hex_str);
    return l_res;
}

/**
 * @brief dap_chain_cs_dag_find_event_by_hash
 * @param a_dag
 * @param a_hash
 * @return
 */
dap_chain_cs_dag_event_t* dap_chain_cs_dag_find_event_by_hash(dap_chain_cs_dag_t * a_dag, dap_chain_hash_fast_t * a_hash)
{
    dap_chain_cs_dag_event_item_t* l_event_item = NULL;
    pthread_mutex_lock(&PVT(a_dag)->events_mutex);
    HASH_FIND(hh, PVT(a_dag)->events ,a_hash,sizeof(*a_hash), l_event_item);
    pthread_mutex_unlock(&PVT(a_dag)->events_mutex);
    dap_chain_cs_dag_event_t * l_event = l_event_item? l_event_item->event: NULL;
    return l_event;
}

/**
 * @brief s_chain_callback_atom_verify Verify atomic element
 * @param a_chain
 * @param a_atom
 * @return
 */
static dap_chain_atom_verify_res_t s_chain_callback_atom_verify(dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom, size_t a_atom_size, dap_chain_hash_fast_t *a_atom_hash)
{
    dap_chain_cs_dag_t * l_dag = DAP_CHAIN_CS_DAG(a_chain);
    dap_chain_cs_dag_event_t * l_event = (dap_chain_cs_dag_event_t *) a_atom;
    dap_chain_atom_verify_res_t res = ATOM_ACCEPT;
    pthread_mutex_t *l_events_mutex = &PVT(l_dag)->events_mutex;
    if (a_atom_size < sizeof(dap_chain_cs_dag_event_t)) {
        log_it(L_WARNING, "Too small event size %zu, less than event header", a_atom_size);
        return ATOM_REJECT;
    }
    if (l_event->header.version) {
        log_it(L_WARNING, "Unsupported event version, possible corrupted event");
        return ATOM_REJECT;
    }
    if (l_event->header.chain_id.uint64 != a_chain->id.uint64) {
        log_it(L_WARNING, "Event from another chain, possible corrupted event");
        return ATOM_REJECT;
    }
    dap_chain_hash_fast_t l_event_hash = *a_atom_hash;
    // Hard accept list
    if (l_dag->hal) {
        dap_chain_cs_dag_hal_item_t *l_hash_found = NULL;
        pthread_mutex_lock(l_events_mutex);
        HASH_FIND(hh, l_dag->hal, &l_event_hash, sizeof(l_event_hash), l_hash_found);
        pthread_mutex_unlock(l_events_mutex);
        if (l_hash_found) {
            return ATOM_ACCEPT;
        }
    }
    size_t l_atom_size = dap_chain_cs_dag_event_calc_size(l_event, a_atom_size);
    if (l_atom_size != a_atom_size) {
        log_it(L_WARNING, "Event size %zu not equal to expected %zu", l_atom_size, a_atom_size);
        return  ATOM_REJECT;
    }

    // genesis or seed mode
    if (l_event->header.hash_count == 0){
        if(s_seed_mode && !PVT(l_dag)->events){
            log_it(L_NOTICE,"Accepting genesis event");
            return ATOM_ACCEPT;
        }else if(s_seed_mode){
            log_it(L_WARNING,"Cant accept genesis event: already present data in DAG, ->events is not NULL");
            return  ATOM_REJECT;
        }

        if (l_dag->is_static_genesis_event ){
            if ( memcmp( &l_event_hash, &l_dag->static_genesis_event_hash, sizeof(l_event_hash) ) != 0 ){
                char l_event_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE], l_genesis_event_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
                dap_chain_hash_fast_to_str(&l_event_hash, l_event_hash_str, sizeof(l_event_hash_str));
                dap_chain_hash_fast_to_str(&l_dag->static_genesis_event_hash, l_genesis_event_hash_str, sizeof(l_genesis_event_hash_str));
                log_it(L_WARNING, "Wrong genesis event %s (staticly predefined %s)",l_event_hash_str, l_genesis_event_hash_str);
                return ATOM_REJECT;
            } else {
                debug_if(s_debug_more, L_INFO, "Accepting static genesis event");
                return ATOM_ACCEPT;
            }
        }
    }

    //chain coherence
    if (! PVT(l_dag)->events )
        return ATOM_MOVE_TO_THRESHOLD;

    for (size_t i = 0; i< l_event->header.hash_count; i++) {
        dap_chain_hash_fast_t * l_hash =  ((dap_chain_hash_fast_t *) l_event->hashes_n_datum_n_signs) + i;
        dap_chain_cs_dag_event_item_t * l_event_search = NULL;
        pthread_mutex_lock(l_events_mutex);
        HASH_FIND(hh, PVT(l_dag)->events ,l_hash ,sizeof (*l_hash),  l_event_search);
        pthread_mutex_unlock(l_events_mutex);
        if (l_event_search == NULL) {
            debug_if(s_debug_more, L_WARNING, "Hash %s wasn't in hashtable of previously parsed, event %s goes to threshold",
                                              dap_hash_fast_to_str_static(l_hash), dap_hash_fast_to_str_static(a_atom_hash));
            res = ATOM_MOVE_TO_THRESHOLD;
            break;
        }
    }

    //consensus
    if (res == ATOM_ACCEPT && l_dag->callback_cs_verify(l_dag, l_event, a_atom_hash))
        res = ATOM_REJECT;

    return res;
}

/**
 * @brief dap_chain_cs_dag_proc_event_round_new
 * @param a_dag
 */
void dap_chain_cs_dag_proc_event_round_new(dap_chain_cs_dag_t *a_dag)
{
    (void) a_dag;
    log_it(L_WARNING,"No proc event algorythm, use manual commands for round aproving");
}


/**
 * @brief s_dag_events_lasts_delete_linked_with_event
 * @param a_dag
 * @param a_event
 */
void s_dag_events_lasts_delete_linked_with_event(dap_chain_cs_dag_t * a_dag, dap_chain_cs_dag_event_t * a_event)
{
    for (size_t i = 0; i< a_event->header.hash_count; i++) {
        dap_chain_hash_fast_t * l_hash =  ((dap_chain_hash_fast_t *) a_event->hashes_n_datum_n_signs) + i;
        dap_chain_cs_dag_event_item_t * l_event_item = NULL;
        dap_chain_cs_dag_pvt_t * l_dag_pvt =  PVT(a_dag);
        HASH_FIND(hh, l_dag_pvt->events_lasts_unlinked ,l_hash ,sizeof (*l_hash),  l_event_item);
        if ( l_event_item ){
            HASH_DEL(PVT(a_dag)->events_lasts_unlinked,l_event_item);
            DAP_DEL_Z(l_event_item);
        }
    }
}

void s_dag_events_lasts_process_new_last_event(dap_chain_cs_dag_t * a_dag, dap_chain_cs_dag_event_item_t * a_event_item){
    //delete linked with event
    s_dag_events_lasts_delete_linked_with_event(a_dag, a_event_item->event);

    //add self
    dap_chain_cs_dag_event_item_t * l_event_last= DAP_DUP_SIZE_RET_IF_FAIL(a_event_item, sizeof(dap_chain_cs_dag_event_item_t));
    HASH_ADD(hh,PVT(a_dag)->events_lasts_unlinked,hash, sizeof(l_event_last->hash),l_event_last);
}


typedef enum{
  DAP_THRESHOLD_OK = 0,
  DAP_THRESHOLD_NO_HASHES,
  DAP_THRESHOLD_NO_HASHES_IN_MAIN,
  DAP_THRESHOLD_CONFLICTING
} dap_dag_threshold_verification_res_t;

int dap_chain_cs_dag_event_verify_hashes_with_treshold(dap_chain_cs_dag_t * a_dag, dap_chain_cs_dag_event_t * a_event)
{
    bool l_is_events_all_hashes = true;
    bool l_is_events_main_hashes = true;

    if (a_event->header.hash_count == 0) {
        //looks like an alternative genesis event
        return DAP_THRESHOLD_CONFLICTING;
    }
    dap_dag_threshold_verification_res_t ret = DAP_THRESHOLD_OK;
    for (size_t i = 0; i< a_event->header.hash_count; i++) {
        dap_chain_hash_fast_t * l_hash =  ((dap_chain_hash_fast_t *) a_event->hashes_n_datum_n_signs) + i;
        dap_chain_cs_dag_event_item_t * l_event_search = NULL;
        HASH_FIND(hh, PVT(a_dag)->events_treshold_conflicted,l_hash ,sizeof (*l_hash),  l_event_search);
        if ( l_event_search ){
          //event is linked to event we consider conflicting
          ret = DAP_THRESHOLD_CONFLICTING;
          break;
        }
        HASH_FIND(hh, PVT(a_dag)->events ,l_hash ,sizeof (*l_hash),  l_event_search);
        if ( l_event_search == NULL ){ // If not found in events - search in treshhold
            l_is_events_main_hashes = false;
            HASH_FIND(hh, PVT(a_dag)->events_treshold ,l_hash ,sizeof (*l_hash),  l_event_search);
            if( l_event_search == NULL ){ // Hash is not in events or treshold table, keep the current item where it is
                l_is_events_all_hashes = false;
                break;
            }
        }
    }
    if (ret == DAP_THRESHOLD_CONFLICTING)
        return ret;
    return l_is_events_all_hashes ?
                (l_is_events_main_hashes ?
                    DAP_THRESHOLD_OK :
                DAP_THRESHOLD_NO_HASHES_IN_MAIN) :
            DAP_THRESHOLD_NO_HASHES;
}

/**
 * @brief s_dag_proc_treshold
 * @param a_dag
 * @returns true if some atoms were moved from threshold to events
 */
dap_chain_cs_dag_event_item_t* s_dag_proc_treshold(dap_chain_cs_dag_t * a_dag)
{
    bool res = false;
    dap_chain_cs_dag_event_item_t * l_event_item = NULL, * l_event_item_tmp = NULL;
    pthread_mutex_lock(&PVT(a_dag)->events_mutex);
    int l_count = HASH_COUNT(PVT(a_dag)->events_treshold);
    debug_if(s_debug_more, L_DEBUG, "*** %d events in threshold", l_count);
    HASH_ITER(hh, PVT(a_dag)->events_treshold, l_event_item, l_event_item_tmp) {
        dap_dag_threshold_verification_res_t ret = dap_chain_cs_dag_event_verify_hashes_with_treshold(a_dag, l_event_item->event);
        if (ret == DAP_THRESHOLD_OK) {
            debug_if(s_debug_more, L_DEBUG, "Processing event (threshold): %s...",
                    dap_chain_hash_fast_to_str_static(&l_event_item->hash));
            dap_chain_cell_t *l_cell = dap_chain_cell_find_by_id(a_dag->chain, l_event_item->event->header.cell_id);
            // The body may already be in the cell file: the mapped loader and the
            // index replay know its offset, the non-mapped loader read it from
            // there. Saving again would append a duplicate body (and, during the
            // replay, grow the file on every start). Only a live event - whose
            // body exists nowhere but in memory - is appended here.
            if ( !l_event_item->mapped_region && !l_event_item->file_offset ) {
                if ( dap_chain_atom_save(l_cell, (const byte_t*)l_event_item->event, l_event_item->event_size, NULL) < 0 ) {
                    log_it(L_CRITICAL, "Can't move atom from threshold to file");
                    res = false;
                    break;
                } else if (a_dag->chain->is_mapped) {
                    const uint8_t *l_body = dap_chain_cell_last_atom_view(l_cell, l_event_item->event_size);
                    if (l_body)
                        l_event_item->event = (dap_chain_cs_dag_event_t *)l_body;
                    l_event_item->file_offset = l_cell->last_atom_body_offset;
                }
            }
            int l_add_res = s_dap_chain_add_atom_to_events_table(a_dag, l_event_item);
            HASH_DEL(PVT(a_dag)->events_treshold, l_event_item);
            if (!l_add_res) {
                HASH_ADD(hh, PVT(a_dag)->events, hash, sizeof(l_event_item->hash), l_event_item);
                s_dag_events_lasts_process_new_last_event(a_dag, l_event_item);
                // The promotion writes a body into the cell file just like a direct
                // accept, so it must be indexed the same way: a file body without
                // an index record falls out of the cache on the next start (the
                // loader resumes past it). A live non-mapped event is the one
                // exception - it is appended at the file end and stays the tail
                // for the next start, exactly as on the direct-accept path.
                if (l_event_item->file_offset)
                    s_dag_index_append_at(a_dag->chain, &l_event_item->hash, l_event_item->file_offset,
                            l_event_item->event_size);
                else if (a_dag->chain->is_mapped)
                    s_dag_index_append(a_dag->chain, &l_event_item->hash, l_event_item->event,
                            l_event_item->event_size);
                debug_if(s_debug_more, L_INFO, "... moved from threshold to chain");
                if (!s_dag_restore_mode)
                    dap_chain_atom_notify(l_cell, &l_event_item->hash, (byte_t *)l_event_item->event, l_event_item->event_size, l_event_item->event->header.ts_created);
                res = true;
            } else {
                // TODO clear other threshold items linked with this one
                debug_if(s_debug_more, L_WARNING, "... rejected with ledger code %d", l_add_res);
                if (!l_event_item->mapped_region)
                    DAP_DELETE(l_event_item->event);
                DAP_DELETE(l_event_item);
            }
            break;
        } else if (ret == DAP_THRESHOLD_CONFLICTING) {
            HASH_DEL(PVT(a_dag)->events_treshold, l_event_item);
            HASH_ADD(hh, PVT(a_dag)->events_treshold_conflicted, hash, sizeof (l_event_item->hash), l_event_item);
        }
    }
    pthread_mutex_unlock(&PVT(a_dag)->events_mutex);
    return res ? l_event_item : NULL;
}

/**
 * @brief s_chain_callback_atom_get_static_hdr_size
 * @param a_chain
 * @return
 */
static size_t s_chain_callback_atom_get_static_hdr_size()
{
   return sizeof (dap_chain_class_dag_event_hdr_t);
}

/**
 * @brief s_chain_callback_atom_get_datum Get the datum from event
 * @param a_atom_iter
 * @param a_datums_count
 * @return
 */
static dap_chain_datum_t **s_chain_callback_atom_get_datum(dap_chain_atom_ptr_t a_event, size_t a_atom_size, size_t *a_datums_count)
{
    assert(a_datums_count);
    if (!a_event)
        return NULL;
    dap_chain_datum_t *l_datum = dap_chain_cs_dag_event_get_datum((dap_chain_cs_dag_event_t*)a_event, a_atom_size);
    if (!l_datum)
        return NULL;

    dap_chain_datum_t **l_datums = DAP_NEW_Z(dap_chain_datum_t*);
    if (!l_datums) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    if (a_datums_count)
        *a_datums_count = 1;
    l_datums[0] = l_datum;
    return l_datums;
}

/**
 * @brief s_chain_callback_atom_iter_get_links
 * @param a_atom_iter
 * @param a_links_size_ptr
 * @return
 */
static dap_chain_atom_ptr_t* s_chain_callback_atom_iter_get_links( dap_chain_atom_iter_t * a_atom_iter ,size_t* a_links_size,
                                                                  size_t ** a_links_size_array )
{
    if ( a_atom_iter->cur && a_atom_iter->chain){
        dap_chain_cs_dag_t * l_dag = DAP_CHAIN_CS_DAG( a_atom_iter->chain );
        if(!l_dag){
            log_it(L_ERROR,"Chain %s have DAP_CHAIN_CS_DAG() = NULL", a_atom_iter->chain->name);
            return NULL;
        }
        dap_chain_cs_dag_event_t * l_event =(dap_chain_cs_dag_event_t *) a_atom_iter->cur;
        dap_chain_cs_dag_event_item_t * l_event_item = (dap_chain_cs_dag_event_item_t *) a_atom_iter->cur_item;
        if ( l_event->header.hash_count > 0){
            dap_chain_atom_ptr_t * l_ret = DAP_NEW_Z_SIZE(dap_chain_atom_ptr_t,
                                               sizeof (dap_chain_atom_ptr_t) * l_event->header.hash_count );
            if (!l_ret) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                return NULL;
            }
            if( a_links_size)
                *a_links_size = l_event->header.hash_count;
            *a_links_size_array = DAP_NEW_Z_SIZE(size_t, l_event->header.hash_count*sizeof (size_t));
            if (!*a_links_size_array) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                DAP_DEL_Z(l_ret);
                return NULL;
            }
            for (uint16_t i = 0; i < l_event->header.hash_count; i++){
                dap_chain_cs_dag_event_item_t * l_link_item = NULL;
                dap_chain_hash_fast_t * l_link_hash = (dap_chain_hash_fast_t *)
                        (l_event->hashes_n_datum_n_signs +
                        i*sizeof(*l_link_hash));
                pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                HASH_FIND(hh, PVT(l_dag)->events,l_link_hash,sizeof(*l_link_hash),l_link_item);
                pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                if ( l_link_item ){
                    l_ret[i] = l_link_item->event;
                    (*a_links_size_array)[i] = l_link_item->event_size;
                }else {
                    char l_err_str[256];
                    unsigned l_off = snprintf(l_err_str, sizeof(l_err_str), "Can't find %s -> ",
                        dap_chain_hash_fast_to_str_static(l_link_hash));
                    snprintf(l_err_str + l_off, sizeof(l_err_str) - l_off, "%s links",
                        l_event_item ? dap_chain_hash_fast_to_str_static(&l_event_item->hash) : "<null>");
                    log_it(L_ERROR, "%s", l_err_str);
                    (*a_links_size_array)--;
                }
            }
            if(!(*a_links_size_array)) {
                DAP_DEL_Z(l_ret);
            }
            return l_ret;
        }
    }
    return  NULL;
}

/**
 * @brief s_chain_callback_atom_iter_create Create atomic element iterator
 * @param a_chain
 * @return
 */
static dap_chain_atom_iter_t *s_chain_callback_atom_iter_create(dap_chain_t *a_chain, dap_chain_cell_id_t a_cell_id, dap_hash_fast_t *a_hash_from)
{
    dap_chain_atom_iter_t * l_atom_iter = DAP_NEW_Z(dap_chain_atom_iter_t);
    if (!l_atom_iter) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    l_atom_iter->chain = a_chain;
    l_atom_iter->cell_id = a_cell_id;
    if (a_hash_from)
        s_chain_callback_atom_iter_find_by_hash(l_atom_iter, a_hash_from, NULL);
    return l_atom_iter;
}

/**
 * @brief s_chain_callback_atom_iter_get Get pointed dag event
 * @param a_atom_iter
 * @param a_opertaion
 * @param a_atom_size
 * @return
 */
static dap_chain_atom_ptr_t s_chain_callback_atom_iter_get(dap_chain_atom_iter_t *a_atom_iter, dap_chain_iter_op_t a_operation, size_t *a_atom_size)
{
    dap_return_val_if_fail(a_atom_iter, NULL);
    dap_chain_cs_dag_t * l_dag = DAP_CHAIN_CS_DAG(a_atom_iter->chain);
    assert(l_dag);
    dap_chain_cs_dag_pvt_t *l_dag_pvt = PVT(l_dag);
    assert(l_dag_pvt);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    switch (a_operation) {
    case DAP_CHAIN_ITER_OP_FIRST:
        a_atom_iter->cur_item = l_dag_pvt->events;
        break;
    case DAP_CHAIN_ITER_OP_LAST:
        a_atom_iter->cur_item = HASH_LAST(l_dag_pvt->events);
        break;
    case DAP_CHAIN_ITER_OP_NEXT:
        if (a_atom_iter->cur_item)
            a_atom_iter->cur_item = ((dap_chain_cs_dag_event_item_t *)a_atom_iter->cur_item)->hh.next;
        break;
    case DAP_CHAIN_ITER_OP_PREV:
        if (a_atom_iter->cur_item)
            a_atom_iter->cur_item = ((dap_chain_cs_dag_event_item_t *)a_atom_iter->cur_item)->hh.prev;
        break;
    }
    if (a_atom_iter->cur_item) {
        dap_chain_cs_dag_event_item_t *l_item = a_atom_iter->cur_item;
        a_atom_iter->cur = l_item->event;
        a_atom_iter->cur_size = l_item->event_size;
        a_atom_iter->cur_hash = &l_item->hash;
        a_atom_iter->cur_num = l_item->event_number;
        a_atom_iter->cur_ts = l_item->ts_created;
    } else
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    if (a_atom_size)
        *a_atom_size = a_atom_iter->cur_size;
    return a_atom_iter->cur;
}

/**
 * @brief s_chain_callback_atom_iter_find_by_hash
 * @param a_atom_iter
 * @param a_atom_hash
 * @return
 */
static dap_chain_atom_ptr_t s_chain_callback_atom_iter_find_by_hash(dap_chain_atom_iter_t *a_atom_iter ,
                                                                       dap_chain_hash_fast_t * a_atom_hash, size_t *a_atom_size)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_atom_iter->chain);
    dap_chain_cs_dag_event_item_t *l_event_item = NULL;
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    HASH_FIND(hh, PVT(l_dag)->events, a_atom_hash, sizeof(*a_atom_hash), l_event_item);
    if (l_event_item) {
        a_atom_iter->cur_item = l_event_item;
        a_atom_iter->cur = l_event_item->event;
        a_atom_iter->cur_size = l_event_item->event_size;
        a_atom_iter->cur_hash = &l_event_item->hash;
        a_atom_iter->cur_num = l_event_item->event_number;
    } else
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    if (a_atom_size)
        *a_atom_size = a_atom_iter->cur_size;
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return a_atom_iter->cur;
}

static dap_chain_atom_ptr_t s_chain_callback_atom_iter_get_by_num(dap_chain_atom_iter_t *a_atom_iter, uint64_t a_atom_num)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_atom_iter->chain);
    dap_chain_cs_dag_event_item_t *l_event_item = NULL;
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    for (l_event_item = PVT(l_dag)->events; l_event_item; l_event_item = l_event_item->hh.next)
        if (l_event_item->event_number == a_atom_num)
            break;
    if (l_event_item) {
        a_atom_iter->cur_item = l_event_item;
        a_atom_iter->cur = l_event_item->event;
        a_atom_iter->cur_size = l_event_item->event_size;
        a_atom_iter->cur_hash = &l_event_item->hash;
        a_atom_iter->cur_num = l_event_item->event_number;
    } else
        *a_atom_iter = (dap_chain_atom_iter_t) { .chain = a_atom_iter->chain,
                                                 .cell_id = a_atom_iter->cell_id };
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return a_atom_iter->cur;
}

/**
 * @brief s_chain_callback_atom_iter_delete Delete dag event iterator
 * @param a_atom_iter
 */
static void s_chain_callback_atom_iter_delete(dap_chain_atom_iter_t *a_atom_iter)
{
    DAP_DELETE(a_atom_iter);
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
    DAP_DELETE(a_datum_iter);
}

static void s_datum_iter_fill(dap_chain_datum_iter_t *a_datum_iter, dap_chain_cs_dag_event_item_t *a_event_item)
{
    a_datum_iter->cur_item = a_event_item;
    if (a_event_item) {
        a_datum_iter->cur = dap_chain_cs_dag_event_get_datum(a_event_item->event, a_event_item->event_size);
        a_datum_iter->cur_size = dap_chain_datum_size(a_datum_iter->cur);
        a_datum_iter->cur_hash = &a_event_item->datum_hash;
        a_datum_iter->cur_atom_hash = &a_event_item->hash;
        a_datum_iter->ret_code = a_event_item->ret_code;
    } else {
        a_datum_iter->cur = NULL;
        a_datum_iter->cur_hash = NULL;
        a_datum_iter->cur_size = 0;
        a_datum_iter->ret_code = 0;
    }
}

/**
 * @brief s_chain_callback_atom_find_by_datum_hash
 * @param IN a_chain
 * @param IN a_datum_hash
 * @param OUT a_event_hash
 * @param OUT a_ret_code
 * @return
 */
static dap_chain_datum_t *s_chain_callback_atom_find_by_datum_hash(dap_chain_t *a_chain, dap_chain_hash_fast_t *a_datum_hash,
                                                                   dap_chain_hash_fast_t *a_event_hash, int *a_ret_code)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG( a_chain );
    dap_chain_cs_dag_event_item_t *l_event_item = NULL;
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    HASH_FIND(hh_datums, PVT(l_dag)->datums, a_datum_hash, sizeof(*a_datum_hash), l_event_item);
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    if ( l_event_item ){
        dap_chain_datum_t *l_datum = dap_chain_cs_dag_event_get_datum(l_event_item->event, l_event_item->event_size);
        if (l_datum && l_datum->header.data_size) {
            if (a_event_hash)
                *a_event_hash = l_event_item->hash;
            if (a_ret_code)
                *a_ret_code = l_event_item->ret_code;
            return l_datum;
        }
    }
    return NULL;
}


static dap_chain_datum_t *s_chain_callback_datum_iter_get_first(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_datum_iter->chain);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    dap_chain_cs_dag_event_item_t *l_item = PVT(l_dag)->datums;
    s_datum_iter_fill(a_datum_iter, l_item);
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return a_datum_iter->cur;
}

static dap_chain_datum_t *s_chain_callback_datum_iter_get_next(dap_chain_datum_iter_t *a_datum_iter)
{
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_datum_iter->chain);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    dap_chain_cs_dag_event_item_t *l_item = a_datum_iter->cur_item;
    if (l_item)
        l_item = l_item->hh_datums.next;
    s_datum_iter_fill(a_datum_iter, l_item);
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return a_datum_iter->cur;
}

static bool s_json_dag_pack_round(json_object * a_json_out, dap_global_db_obj_t * a_objs, int i, int a_version) {
    if ( !strcmp(DAG_ROUND_CURRENT_KEY, a_objs[i].key) )
        return true;
    json_object * json_obj_event_i = json_object_new_object();
    dap_chain_cs_dag_event_t * l_event = (dap_chain_cs_dag_event_t *)
                    ((dap_chain_cs_dag_event_round_item_t *)a_objs[i].value)->event_n_signs;
    char buf[DAP_TIME_STR_SIZE];
    dap_time_to_str_rfc822(buf, DAP_TIME_STR_SIZE, l_event->header.ts_created);
    json_object_object_add(json_obj_event_i, "event", json_object_new_string(dap_itoa(i-1)));
    json_object_object_add(json_obj_event_i, a_version == 1 ? "obj key" : "obj_key", json_object_new_string(a_objs[i].key));
    json_object_object_add(json_obj_event_i, "ts_create", json_object_new_string(buf));
    json_object_array_add(a_json_out, json_obj_event_i);
    return false;
}

static void s_json_dag_pack_event(json_object * a_json_out, dap_chain_cs_dag_event_item_t * a_event_item, size_t i, int a_version){
    json_object * json_obj_event_i = json_object_new_object();                            
    char buf[DAP_TIME_STR_SIZE];
    dap_time_to_str_rfc822(buf, DAP_TIME_STR_SIZE, a_event_item->event->header.ts_created);
    json_object_object_add(json_obj_event_i, "#", json_object_new_string(dap_itoa(i)));
    json_object_object_add(json_obj_event_i, a_version == 1 ? "event number" : "event_num", json_object_new_uint64(a_event_item->event_number));
    json_object_object_add(json_obj_event_i, a_version == 1 ? "hash" : "event_hash", json_object_new_string(dap_chain_hash_fast_to_str_static(&a_event_item->hash)));
    json_object_object_add(json_obj_event_i, "ts_create", json_object_new_string(buf));
    json_object_array_add(a_json_out, json_obj_event_i);
}

/**
 * @brief s_cli_dag
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 */
static int s_cli_dag(int argc, char ** argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    enum {
        SUBCMD_EVENT_LIST,
        SUBCMD_EVENT_DUMP,
        SUBCMD_EVENT_SIGN,
        SUBCMD_EVENT_COUNT,
        SUBCMD_EVENT_LAST,
        SUBCMD_EVENT_FIND,
        SUBCMD_UNDEFINED
    } l_event_subcmd={0};

    int arg_index = 1;

    const char * l_event_cmd_str = NULL;
    const char * l_round_cmd_str = NULL;

    const char* l_event_hash_str = NULL;
    dap_chain_hash_fast_t l_event_hash = {0};

    const char * l_datum_hash_str = NULL;
    const char * l_cert_str;
    const char * l_from_events_str = NULL;

    dap_chain_t * l_chain = NULL;
    dap_chain_cs_dag_t * l_dag = NULL;
    dap_chain_net_t * l_net = NULL;

    dap_cli_server_cmd_find_option_val(argv, arg_index, arg_index + 1, "event", &l_event_cmd_str);
    dap_cli_server_cmd_find_option_val(argv, arg_index, arg_index + 1, "round", &l_round_cmd_str);

    arg_index++;
    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(argv, 0, argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR,"invalid parameter -H, valid values: -H <hex | base58>");
        return -DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR;
    }

    if(dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index, argc, argv, &l_chain, &l_net,CHAIN_TYPE_TOKEN) < 0)
        return -DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR;

    if ((l_net == NULL) || (l_chain == NULL)){
        return -1;
    }
    l_dag = DAP_CHAIN_CS_DAG(l_chain);

    const char *l_chain_type = dap_chain_get_cs_type(l_chain);

    if (!strstr(l_chain_type, "dag_")){
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CHAIN_TYPE_ERR,"Type of chain %s is not dag. This chain with type %s is not supported by this command",
                        l_chain->name, l_chain_type);
            return -DAP_CHAIN_NODE_CLI_COM_DAG_CHAIN_TYPE_ERR;
    }

    int ret = 0;
    if ( l_round_cmd_str ) {
        json_object * json_obj_round = json_object_new_object();
        char l_buf[150] = {};
        if ( strcmp(l_round_cmd_str,"complete") == 0 ){
            const char * l_cmd_mode_str = NULL;
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-mode", &l_cmd_mode_str);
            bool l_verify_only = false;
            if ( dap_strcmp(l_cmd_mode_str,"verify only") == 0 ){
                l_verify_only = true;
            }
            log_it(L_NOTICE,"Round complete command accepted, forming new events");

            size_t l_objs_size = 0;
            dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_dag->gdb_group_events_round_new, &l_objs_size);
            json_object_object_add(json_obj_round,a_version == 1 ? "round status" : "round_status", l_objs_size ? json_object_new_string("Completing round") : json_object_new_string("Completing round: no data"));

            // list for verifed and added events
            dap_list_t *l_list_to_del = NULL;

            // Check if its ready or not
            for (size_t i = 0; i< l_objs_size; i++ ){
                if (!strcmp(DAG_ROUND_CURRENT_KEY, l_objs[i].key))
                    continue;
                if (!l_objs[i].value || l_objs[i].value_len <= sizeof(dap_chain_cs_dag_event_round_item_t)) {
                    log_it(L_WARNING, "Skipping round item with invalid value (key=%s, len=%zu)", l_objs[i].key, l_objs[i].value_len);
                    continue;
                }
                dap_chain_cs_dag_event_round_item_t *l_round_item = (dap_chain_cs_dag_event_round_item_t *)l_objs[i].value;
                dap_chain_cs_dag_event_t *l_event = (dap_chain_cs_dag_event_t *)l_round_item->event_n_signs;
                dap_hash_fast_t l_event_hash = {};
                size_t l_event_size = l_round_item->event_size;
                dap_hash_fast(l_event, l_event_size, &l_event_hash);
                int l_ret_event_verify;
                if ( ( l_ret_event_verify = l_dag->callback_cs_verify(l_dag, l_event, &l_event_hash) ) !=0 ) {// if consensus accept the event
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_EVENT_ERR,"Error! Event %s is not passing consensus verification, ret code %d\n",
                                              l_objs[i].key, l_ret_event_verify );
                    ret = -DAP_CHAIN_NODE_CLI_COM_DAG_EVENT_ERR;
                    break;
                }else {
                    snprintf(l_buf, 150, "Event %s verification passed", l_objs[i].key);
                    json_object_object_add(json_obj_round,a_version == 1 ? "verification status" : "verification_status", json_object_new_string(l_buf));
                    // If not verify only mode we add
                    if ( ! l_verify_only ){
                        if (s_chain_callback_atom_add(l_chain, l_event, l_event_size, &l_event_hash, true)!= ATOM_ACCEPT) { // Add new atom in chain
                            snprintf(l_buf, 150, "Event %s not added in chain\n", l_objs[i].key);
                            json_object_object_add(json_obj_round,a_version == 1 ? "status add" : "status_add", json_object_new_string(l_buf));
                        } else {
                            // add event to delete
                            l_list_to_del = dap_list_prepend(l_list_to_del, (void *)l_objs[i].key);
                            snprintf(l_buf, 150, "Event %s added in chain successfully\n",
                                    l_objs[i].key);
                            json_object_object_add(json_obj_round,a_version == 1 ? "status add" : "status_add", json_object_new_string(l_buf));
                        }
                    }
                }
            }
            if(l_list_to_del) {
                // s_chain_callback_atom_add() has already appended every accepted
                // event to the cell file and updated the DAG index. Rewriting the
                // cell here (dap_chain_cell_file_update) truncated the mapped file
                // in place while the event table still pointed into its mmap,
                // crashing the node on round completion. Nothing was compacted
                // here: the appended events are already in the canonical file.
                dap_list_t *l_el;
                DL_FOREACH(l_list_to_del, l_el) {
                    dap_global_db_del_sync(l_dag->gdb_group_events_round_new, (char*)l_el->data);
                }
                dap_list_free(l_list_to_del);
            }

            // Cleaning up
            dap_global_db_objs_delete(l_objs, l_objs_size);
            json_object_array_add(*a_json_arr_reply, json_obj_round);

            // Spread new  mempool changes and  dag events in network - going to SYNC_ALL
            // dap_chain_net_sync_all(l_net);
        }
        if (strcmp(l_round_cmd_str, "find") == 0) {
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-datum", &l_datum_hash_str);
            char *l_datum_in_hash = NULL;
            if (l_datum_hash_str) {
                if(!dap_strncmp(l_datum_hash_str, "0x", 2) || !dap_strncmp(l_datum_hash_str, "0X", 2)) {
                    l_datum_in_hash = dap_strdup(l_datum_hash_str);
                } else {
                    l_datum_in_hash = dap_enc_base58_to_hex_str_from_str(l_datum_hash_str);
                }
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR,"The -datum option was not specified, so "
                                          "no datum is known to look for in rounds.\n");
                return 0;
            }
            dap_hash_fast_t l_datum_hash = {0};
            dap_chain_hash_fast_from_str(l_datum_in_hash, &l_datum_hash);
            if (dap_hash_fast_is_blank(&l_datum_hash)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR,"The -datum parameter is not a valid hash.\n");
                return 0;
            }
            size_t l_objs_size = 0;
            dap_global_db_obj_t * l_objs = dap_global_db_get_all_sync(l_dag->gdb_group_events_round_new, &l_objs_size);
            size_t l_search_events = 0;
            json_object_object_add(json_obj_round,a_version == 1 ? "Events" : "events", json_object_new_string("empty"));
            for (size_t i = 0; i < l_objs_size;i++) {
                if (!strcmp(DAG_ROUND_CURRENT_KEY, l_objs[i].key))
                    continue;
                dap_chain_cs_dag_event_round_item_t *l_round_item = (dap_chain_cs_dag_event_round_item_t *)l_objs[i].value;
                if (dap_hash_fast_compare(&l_round_item->round_info.datum_hash, &l_datum_hash)) {
                    dap_chain_cs_dag_event_t *l_event = (dap_chain_cs_dag_event_t *)l_round_item->event_n_signs;
                    size_t l_event_size = l_round_item->event_size;
                    dap_hash_fast_t ll_event_hash = {0};
                    dap_hash_fast(l_event, l_event_size, &ll_event_hash);
                    char *ll_event_hash_str = dap_hash_fast_to_str_new(&ll_event_hash);
                    l_search_events++;
                    json_object_object_add(json_obj_round,a_version == 1 ? "events count" : "events_count", json_object_new_uint64(l_search_events));
                    json_object_object_add(json_obj_round,a_version == 1 ? "event hash" : "event_hash", json_object_new_string(ll_event_hash_str));
                    json_object_object_add(json_obj_round,"cell_id", json_object_new_uint64(l_event->header.cell_id.uint64));
                    DAP_DELETE(ll_event_hash_str);
                }
            }
            dap_global_db_objs_delete(l_objs, l_objs_size);
            DAP_DELETE(l_datum_in_hash);
            if (!l_search_events) {
                snprintf(l_buf, 150, "Datum hash %s not found in round event.\n", l_datum_hash_str);
                json_object_object_add(json_obj_round,a_version == 1 ? "find result" : "find_result", json_object_new_string(l_buf));
            }
            return 0;
        }
    }else if ( l_event_cmd_str  ) {
        char *l_datum_hash_hex_str = NULL;
        char *l_datum_hash_base58_str = NULL;
        if ( strcmp( l_event_cmd_str, "list" ) == 0 ) {
            l_event_subcmd = SUBCMD_EVENT_LIST;
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-from", &l_from_events_str);
        } else if ( strcmp( l_event_cmd_str,"dump") == 0 ) {
            l_event_subcmd = SUBCMD_EVENT_DUMP;
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-from", &l_from_events_str);
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-event", &l_event_hash_str);
        } else if (  strcmp( l_event_cmd_str, "sign" ) == 0  ) {
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-event", &l_event_hash_str);
            dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-cert", &l_cert_str);
            l_event_subcmd = SUBCMD_EVENT_SIGN;
        } else if (strcmp(l_event_cmd_str, "count") == 0) {
            l_event_subcmd = SUBCMD_EVENT_COUNT;
        } else if (strcmp(l_event_cmd_str, "last") == 0) {
            l_event_subcmd = SUBCMD_EVENT_LAST;
        } else if (strcmp(l_event_cmd_str, "find") == 0) {
            l_event_subcmd = SUBCMD_EVENT_FIND;
        } else {
            l_event_subcmd = SUBCMD_UNDEFINED;
        }

        char *l_event_hash_hex_str = NULL, *l_event_hash_base58_str = NULL;
        // datum hash may be in hex or base58 format
        if(l_event_hash_str) {
            if(!dap_strncmp(l_event_hash_str, "0x", 2) || !dap_strncmp(l_event_hash_str, "0X", 2)) {
                l_event_hash_hex_str = dap_strdup(l_event_hash_str);
                l_event_hash_base58_str = dap_enc_base58_from_hex_str_to_str(l_event_hash_str);
            }
            else {
                l_event_hash_hex_str = dap_enc_base58_to_hex_str_from_str(l_event_hash_str);
                l_event_hash_base58_str = dap_strdup(l_event_hash_str);
            }
        }

        if (l_event_hash_hex_str)
            dap_chain_hash_fast_from_str(l_event_hash_hex_str, &l_event_hash);

        switch (l_event_subcmd) {

        case SUBCMD_EVENT_DUMP: {
            json_object * json_obj_event = json_object_new_object();
            char l_buf[150] = {};
            dap_chain_cs_dag_event_round_item_t *l_round_item = NULL;
            dap_chain_cs_dag_event_t *l_event = NULL;
            size_t l_event_size = 0;
                if (l_from_events_str && strcmp(l_from_events_str,"round.new") == 0) {
                    const char * l_gdb_group_events = l_dag->gdb_group_events_round_new;
                    size_t l_round_item_size = 0;
                    l_round_item = (dap_chain_cs_dag_event_round_item_t *)dap_global_db_get_sync(l_gdb_group_events,
                                                    l_event_hash_str, &l_round_item_size, NULL, NULL);
                    if (l_round_item) {
                        l_event_size = l_round_item->event_size;
                        l_event = (dap_chain_cs_dag_event_t *)l_round_item->event_n_signs;
                    }
                } else if (l_from_events_str && strcmp(l_from_events_str,"events_lasts") == 0) {
                    dap_chain_cs_dag_event_item_t * l_event_item = NULL;
                    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                    HASH_FIND(hh,PVT(l_dag)->events_lasts_unlinked,&l_event_hash,sizeof(l_event_hash),l_event_item);
                    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                    if ( l_event_item )
                        l_event = l_event_item->event;
                    else {
                        ret = -DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR;
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,"Can't find event %s in events_last table\n", l_event_hash_str);
                        break;
                    }
                } else if (!l_from_events_str || strcmp(l_from_events_str,"events") == 0) {
                    dap_chain_cs_dag_event_item_t * l_event_item = NULL;
                    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                    HASH_FIND(hh,PVT(l_dag)->events,&l_event_hash,sizeof(l_event_hash),l_event_item);
                    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                    if ( l_event_item ) {
                        l_event = l_event_item->event;
                        l_event_size = l_event_item->event_size;
                    } else {
                        ret = -DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR;
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,"Can't find event %s in events table\n", l_event_hash_str);
                        break;
                    }
                } else if (l_from_events_str && strcmp(l_from_events_str,"threshold") == 0) {
                    dap_chain_cs_dag_event_item_t * l_event_item = NULL;
                    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                    HASH_FIND(hh,PVT(l_dag)->events_treshold,&l_event_hash,sizeof(l_event_hash),l_event_item);
                    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                    if (l_event_item)
                        l_event = l_event_item->event;
                    else {
                        ret = -DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR;
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,"Can't find event %s in threshold table\n", l_event_hash_str);
                        break;
                    }
                } else {
                    ret = -DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR;
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR,
                            "Wrong events_from option \"%s\", need one of variant: events, round.new, events_lasts, threshold", l_from_events_str);
                    break;

                }
                if ( l_event ) {
                    char buf[DAP_TIME_STR_SIZE];
                    json_object_object_add(json_obj_event,a_version == 1 ? "Event hash" : "event_hash", json_object_new_string(l_event_hash_str));

                    // Round info
                    if ((l_from_events_str && strcmp(l_from_events_str,"round.new") == 0) && l_round_item) {
                        json_object_object_add(json_obj_event,a_version == 1 ? "Round info" : "round_info", json_object_new_string(" "));
                        if (l_round_item->round_info.reject_count)
                            json_object_object_add(json_obj_event,a_version == 1 ? "signs rejects" : "sig_reject_count", json_object_new_uint64(l_round_item->round_info.reject_count));
                        dap_nanotime_to_str_rfc822(buf, DAP_TIME_STR_SIZE, l_round_item->round_info.ts_update);
                        json_object_object_add(json_obj_event,"datum_hash", json_object_new_string(dap_chain_hash_fast_to_str_static(&l_round_item->round_info.datum_hash)));
                        json_object_object_add(json_obj_event,"ts_update", json_object_new_string(buf));
                    }

                    // Header
                    json_object_object_add(json_obj_event,a_version == 1 ? "Header" : "header", json_object_new_string("empty"));
                    snprintf(l_buf, sizeof(l_buf), "%hu",l_event->header.version);
                    json_object_object_add(json_obj_event,"version", json_object_new_string(l_buf));
                    json_object_object_add(json_obj_event,a_version == 1 ? "round ID" : "round_id", json_object_new_uint64(l_event->header.round_id));
                    snprintf(l_buf, sizeof(l_buf), "0x%016"DAP_UINT64_FORMAT_x"",l_event->header.cell_id.uint64);
                    json_object_object_add(json_obj_event,"cell_id", json_object_new_string(l_buf));
                    snprintf(l_buf, sizeof(l_buf), "0x%016"DAP_UINT64_FORMAT_x"",l_event->header.chain_id.uint64);
                    json_object_object_add(json_obj_event,"chain_id", json_object_new_string(l_buf));
                    dap_time_to_str_rfc822(l_buf, DAP_TIME_STR_SIZE, l_event->header.ts_created);
                    json_object_object_add(json_obj_event,"ts_created", json_object_new_string(l_buf));

                    // Hash links
                    json_object_object_add(json_obj_event,a_version == 1 ? "hashes count" : "hashes_count", json_object_new_uint64(l_event->header.hash_count));
                    for (uint16_t i=0; i < l_event->header.hash_count; i++){
                        dap_chain_hash_fast_t * l_hash = (dap_chain_hash_fast_t *) (l_event->hashes_n_datum_n_signs +
                                i*sizeof (dap_chain_hash_fast_t));
                        json_object_object_add(json_obj_event, a_version == 1 ? "hash" : "event_hash", json_object_new_string(dap_chain_hash_fast_to_str_static(l_hash)));
                    }
                    size_t l_offset =  l_event->header.hash_count*sizeof (dap_chain_hash_fast_t);
                    dap_chain_datum_t * l_datum = (dap_chain_datum_t*) (l_event->hashes_n_datum_n_signs + l_offset);
                    size_t l_datum_size =  dap_chain_datum_size(l_datum);

                    // Nested datum
                    const char *l_datum_type = NULL;
                    DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_datum_type)
                    json_object_object_add(json_obj_event,a_version == 1 ? "Datum" : "datum", json_object_new_string("empty"));
                    json_object_object_add(json_obj_event,"datum_size", json_object_new_uint64(l_datum_size));
                    snprintf(l_buf, sizeof(l_buf), "0x%02hhX",l_datum->header.version_id);
                    json_object_object_add(json_obj_event,"version", json_object_new_string(l_buf));
                    json_object_object_add(json_obj_event,"type_id", json_object_new_string(l_datum_type));
                    dap_time_to_str_rfc822(buf, DAP_TIME_STR_SIZE, l_datum->header.ts_create);
                    json_object_object_add(json_obj_event,"ts_create", json_object_new_string(buf));
                    json_object_object_add(json_obj_event,"data_size", json_object_new_uint64(l_datum->header.data_size));

                    // Signatures
                    json_object_object_add(json_obj_event,a_version == 1 ? "signs count" : "sig_count", json_object_new_uint64(l_event->header.signs_count));
                    l_offset += l_datum_size;
                    while (l_offset + sizeof (l_event->header) < l_event_size ){
                        dap_sign_t * l_sign =(dap_sign_t *) (l_event->hashes_n_datum_n_signs +l_offset);
                        size_t l_sign_size = dap_sign_get_size(l_sign);
                        if (l_sign_size == 0 ){
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR," wrong sign size 0, stop parsing headers");
                            break;
                        }
                        dap_chain_hash_fast_t l_pkey_hash;
                        dap_sign_get_pkey_hash(l_sign, &l_pkey_hash);

                        json_object_object_add(json_obj_event, a_version ? "type" : "sig_type", json_object_new_string(dap_sign_type_to_str( l_sign->header.type )));
                        json_object_object_add(json_obj_event,"sig_pkey_hash", json_object_new_string(dap_strcmp(l_hash_out_type, "hex")
                            ? dap_enc_base58_encode_hash_to_str_static(&l_pkey_hash)
                            : dap_chain_hash_fast_to_str_static(&l_pkey_hash)));

                        l_offset += l_sign_size;
                    }
                    dap_chain_datum_dump_json(*a_json_arr_reply, json_obj_event, l_datum, l_hash_out_type, l_net->pub.id, true, a_version);
                    json_object_array_add(*a_json_arr_reply, json_obj_event);

                    ret=0;
                }else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,"Can't find event 0x%s in the new forming round ",
                                                      l_event_hash_str);
                    ret=-10;
                }
                DAP_DEL_Z(l_round_item);
            } break;

            case SUBCMD_EVENT_LIST: {
                json_object * json_obj_event_list = json_object_new_object();
                json_object * json_arr_obj_event = json_object_new_array();
                const char *l_limit_str = NULL, *l_offset_str = NULL, *l_head_str = NULL, *l_from_date_str = NULL, *l_to_date_str = NULL,
                            *l_from_hash_str = NULL, *l_to_hash_str = NULL;
                bool l_hash_flag = false;
                dap_hash_fast_t l_from_hash = {}, l_to_hash = {};
                dap_time_t l_from_time = 0, l_to_time = 0;
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-limit", &l_limit_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-offset", &l_offset_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-from_date", &l_from_date_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-to_date", &l_to_date_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-from_hash", &l_from_hash_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-to_hash", &l_to_hash_str);
                bool l_head = dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-head", &l_head_str) ? true : false;
                char *ptr;
                size_t l_limit = l_limit_str ? strtoull(l_limit_str, &ptr, 10) : 1000;
                size_t l_offset = l_offset_str ? strtoull(l_offset_str, &ptr, 10) : 0; 
                bool l_has_dates = (l_from_date_str != NULL) || (l_to_date_str != NULL);
                bool l_has_hashes = (l_from_hash_str != NULL) || (l_to_hash_str != NULL);
                if (l_has_dates && l_has_hashes) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR,
                        "Invalid flags combination: cannot mix {-from_date/-to_date} with {-from_hash/-to_hash}");
                    return DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR;
                }
                
                if (l_from_hash_str) {
                    if (dap_chain_hash_fast_from_str(l_from_hash_str, &l_from_hash)) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR, "Can't convert \"%s\" to hash", l_from_hash_str);
                        return DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR;
                    }
                }
                if (l_to_hash_str) {
                    if (dap_chain_hash_fast_from_str(l_to_hash_str, &l_to_hash)) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR, "Can't convert \"%s\" to hash", l_to_hash_str);
                        return DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR;
                    }
                }

                if (l_from_date_str) {
                    l_from_time = dap_time_from_str_simplified(l_from_date_str);
                    if (!l_from_time) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR, "Can't convert \"%s\" to date", l_from_date_str);
                        return DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR;
                    }
                }
                if (l_to_date_str) {
                    l_to_time = dap_time_from_str_simplified(l_to_date_str);
                    if (!l_to_time) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR, "Can't convert \"%s\" to date", l_to_date_str);
                        return DAP_CHAIN_NODE_CLI_COM_DAG_CONVERT_ERR;
                    }
                    if (!l_from_date_str) {
                        struct tm *l_localtime = localtime((time_t *)&l_to_time);
                        l_localtime->tm_mday += 1;  // + 1 day to end date, got it inclusive
                        l_to_time = mktime(l_localtime);
                    } else {
                        if (l_from_time > l_to_time) {
                            struct tm *l_localtime = localtime((time_t *)&l_from_time);
                            l_localtime->tm_mday += 1;  // + 1 day to end date, got it inclusive
                            l_from_time = mktime(l_localtime);
                            l_head = true;
                        } else {
                            struct tm *l_localtime = localtime((time_t *)&l_to_time);
                            l_localtime->tm_mday += 1;  // + 1 day to end date, got it inclusive
                            l_to_time = mktime(l_localtime);                        
                        }
                    }
                    
                } 
                if (l_to_hash_str && l_from_hash_str) {
                    dap_chain_cs_dag_event_item_t * l_event_item_to = NULL;
                    HASH_FIND(hh,PVT(l_dag)->events,&l_to_hash,sizeof(l_to_hash),l_event_item_to);
                    if (!l_event_item_to) {
                        HASH_FIND(hh,PVT(l_dag)->events_treshold,&l_to_hash,sizeof(l_to_hash),l_event_item_to);
                        if (!l_event_item_to) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,
                                "Hash %s not found in events_treshold", dap_hash_fast_to_str_static(&l_to_hash));
                            return DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR;
                        }
                    }
                    dap_chain_cs_dag_event_item_t * l_event_item_from = NULL;
                    HASH_FIND(hh,PVT(l_dag)->events,&l_from_hash,sizeof(l_from_hash),l_event_item_from);
                    if (!l_event_item_from) {
                        HASH_FIND(hh,PVT(l_dag)->events_treshold,&l_from_hash,sizeof(l_from_hash),l_event_item_from);
                        if (!l_event_item_from) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR,
                                "Hash %s not found in events_treshold", dap_hash_fast_to_str_static(&l_from_hash));
                            return DAP_CHAIN_NODE_CLI_COM_DAG_FIND_ERR;
                        }
                    }
                    if (l_event_item_from->ts_created > l_event_item_to->ts_created) {
                        l_head = true;
                    }

                }

                if (l_from_events_str && strcmp(l_from_events_str,"round.new") == 0) {
                    char * l_gdb_group_events = DAP_CHAIN_CS_DAG(l_chain)->gdb_group_events_round_new;
                    if ( l_gdb_group_events ){
                        dap_global_db_obj_t * l_objs;
                        size_t l_objs_count = 0;
                        l_objs = dap_global_db_get_all_sync(l_gdb_group_events,&l_objs_count);
                        size_t l_arr_start = 0;
                        size_t l_arr_end = 0;
                        dap_chain_set_offset_limit_json(json_arr_obj_event, &l_arr_start, &l_arr_end, l_limit, l_offset, l_objs_count, false);
                        
                        json_object_object_add(json_obj_event_list,a_version == 1 ? "net name" : "net_name", json_object_new_string(l_net->pub.name));
                        json_object_object_add(json_obj_event_list,"chain", json_object_new_string(l_chain->name));
                        json_object_object_add(json_obj_event_list,a_version == 1 ? "obj count" : "obj_count", json_object_new_uint64(l_objs_count));

                        if (l_head)
                            for (size_t i = l_arr_start; i < l_arr_end; i++)
                                s_json_dag_pack_round(json_arr_obj_event, l_objs, i, a_version);
                        else
                            for (size_t i = l_objs_count - l_arr_start; i > l_objs_count - l_arr_end; i--)
                                s_json_dag_pack_round(json_arr_obj_event, l_objs, i, a_version);
                        json_object_object_add(json_obj_event_list, a_version == 1 ? "OBJ" : "obj", json_arr_obj_event);
                        if (l_objs && l_objs_count )
                            dap_global_db_objs_delete(l_objs, l_objs_count);
                        ret = 0;
                    } else {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_GLOBALDB_ERR, "%s.%s: Error! No GlobalDB group!\n", l_net->pub.name, l_chain->name);
                        ret = -2;
                    }
                    json_object_array_add(*a_json_arr_reply, json_obj_event_list);
                } else if (!l_from_events_str || (strcmp(l_from_events_str,"events") == 0)) {
                    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                    size_t l_arr_start = 0;
                    size_t l_arr_end = 0;
                    dap_chain_set_offset_limit_json(json_arr_obj_event, &l_arr_start, &l_arr_end, l_limit, l_offset, HASH_COUNT(PVT(l_dag)->events), false);
                    
                    size_t i_tmp = 0;
                    dap_chain_cs_dag_event_item_t * l_event_item = NULL,*l_event_item_tmp = NULL;
                    if (l_head){
                        HASH_ITER(hh, PVT(l_dag)->events, l_event_item, l_event_item_tmp) {
                            dap_time_t l_ts = l_event_item->event->header.ts_created;

                            if (l_to_time && l_ts < l_to_time)
                                continue;
                            if (l_from_time && l_ts > l_from_time)
                                break;
                            if (!l_hash_flag && l_to_hash_str) {
                               if (!dap_hash_fast_compare(&l_to_hash, &l_event_item->hash))
                                   continue;
                               l_hash_flag = true;
                            }
                            if (i_tmp >= l_arr_end)
                                break;
                            if (i_tmp < l_arr_start) {
                                i_tmp++;
                                continue;
                            }
                            i_tmp++;
                            s_json_dag_pack_event(json_arr_obj_event, l_event_item, i_tmp, a_version);
                            if (l_from_hash_str && dap_hash_fast_compare(&l_from_hash, &l_event_item->hash))
                                break;
                        }
                    }
                    else {
                        l_event_item = HASH_LAST(PVT(l_dag)->events);
                        for(; l_event_item; l_event_item = l_event_item->hh.prev){
                            dap_time_t l_ts = l_event_item->event->header.ts_created;

                            if (l_to_time && l_ts > l_to_time)
                                continue;
                            if (l_from_time && l_ts < l_from_time)
                                break;
                            if (!l_hash_flag && l_to_hash_str) {
                               if (!dap_hash_fast_compare(&l_to_hash, &l_event_item->hash))
                                   continue;
                               l_hash_flag = true;
                            }
                            if (i_tmp >= l_arr_end)
                                break;
                            if (i_tmp < l_arr_start) {
                                i_tmp++;
                                continue;
                            }
                            i_tmp++;
                            s_json_dag_pack_event(json_arr_obj_event, l_event_item, i_tmp, a_version);
                            if (l_from_hash_str && dap_hash_fast_compare(&l_from_hash, &l_event_item->hash))
                                break;
                        }
                    }
                    
                    json_object_object_add(json_obj_event_list, a_version == 1 ? "EVENTS" : "events", json_arr_obj_event);
                    size_t l_events_count = HASH_COUNT(PVT(l_dag)->events);
                    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);

                    json_object_object_add(json_obj_event_list,a_version == 1 ? "net name" : "net_name", json_object_new_string(l_net->pub.name));
                    json_object_object_add(json_obj_event_list,"chain", json_object_new_string(l_chain->name));
                    json_object_object_add(json_obj_event_list,a_version == 1 ? "total events" : "total_events", json_object_new_uint64(l_events_count));

                    json_object_array_add(*a_json_arr_reply, json_obj_event_list);
                }else if (l_from_events_str && (strcmp(l_from_events_str,"threshold") == 0) ){
                    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                    dap_chain_cs_dag_event_item_t * l_event_item = NULL,*l_event_item_tmp = NULL;
                    size_t l_arr_start = 0;
                    size_t l_arr_end = 0;
                    dap_chain_set_offset_limit_json(json_arr_obj_event, &l_arr_start, &l_arr_end, l_limit, l_offset, HASH_COUNT(PVT(l_dag)->events_treshold), false);

                    size_t i_tmp = 0;
                    if (l_head){
                        HASH_ITER(hh, PVT(l_dag)->events_treshold, l_event_item, l_event_item_tmp) {
                            dap_time_t l_ts = l_event_item->event->header.ts_created;
                            if (i_tmp < l_arr_start || i_tmp >= l_arr_end ||
                                (l_from_time && l_ts > l_from_time) || (l_to_time && l_ts < l_to_time)) {
                                i_tmp++;
                            } else {
                                if (l_from_hash_str && !l_hash_flag) {
                                   if (!dap_hash_fast_compare(&l_from_hash, &l_event_item->hash))
                                       continue;
                                   l_hash_flag = true;
                                }
                                i_tmp++;
                                s_json_dag_pack_event(json_arr_obj_event, l_event_item, i_tmp, a_version);
                                if (l_to_hash_str && dap_hash_fast_compare(&l_to_hash, &l_event_item->hash))
                                    break;
                            }
                        }
                    }
                    else {
                        l_event_item = HASH_LAST(PVT(l_dag)->events_treshold);
                        for(; l_event_item; l_event_item = l_event_item->hh.prev){
                            dap_time_t l_ts = l_event_item->event->header.ts_created;
                            if (i_tmp < l_arr_start || i_tmp >= l_arr_end ||
                                (l_from_time && l_ts < l_from_time) || (l_to_time && l_ts > l_to_time)) {
                                i_tmp++;
                            } else {
                                if (l_from_hash_str && !l_hash_flag) {
                                   if (!dap_hash_fast_compare(&l_from_hash, &l_event_item->hash))
                                       continue;
                                   l_hash_flag = true;
                                }
                                i_tmp++;
                                s_json_dag_pack_event(json_arr_obj_event, l_event_item, i_tmp, a_version);
                                if (l_to_hash_str && dap_hash_fast_compare(&l_to_hash, &l_event_item->hash))
                                    break;
                            }
                        }
                    }
                    json_object_object_add(json_obj_event_list, a_version == 1 ? "TRESHOLD" : "threshold", json_arr_obj_event);
                    size_t l_events_count = HASH_COUNT(PVT(l_dag)->events_treshold);
                    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                    json_object_object_add(json_obj_event_list,a_version == 1 ? "net name" : "net_name", json_object_new_string(l_net->pub.name));
                    json_object_object_add(json_obj_event_list,"chain", json_object_new_string(l_chain->name));
                    json_object_object_add(json_obj_event_list,a_version == 1 ? "total events" : "total_events", json_object_new_uint64(l_events_count));

                    json_object_array_add(*a_json_arr_reply, json_obj_event_list);

                }else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_UNDEF_ERR, "Undefined events source for listing ");
                    ret=-14;

                }
            } break;

            case SUBCMD_EVENT_COUNT: {
                json_object * json_obj_event_count = json_object_new_object();
                json_object_object_add(json_obj_event_count,a_version == 1 ? "net name" : "net_name", json_object_new_string(l_net->pub.name));
                json_object_object_add(json_obj_event_count,"chain", json_object_new_string(l_chain->name));
                const char * l_gdb_group_events = DAP_CHAIN_CS_DAG(l_chain)->gdb_group_events_round_new;
                if (l_gdb_group_events) {
                    size_t l_objs_count = dap_global_db_driver_count(l_gdb_group_events, c_dap_global_db_driver_hash_blank, false);
                    json_object_object_add(json_obj_event_count, a_version == 1 ? "event count in round new" : "event_count_in_round_new", json_object_new_int(l_objs_count));
                }
                size_t l_event_count = HASH_COUNT(PVT(l_dag)->events);
                size_t l_event_treshold_count = HASH_COUNT(PVT(l_dag)->events_treshold);
                json_object_object_add(json_obj_event_count,a_version == 1 ? "atom in events" : "atom_in_events", json_object_new_uint64(l_event_count));
                json_object_object_add(json_obj_event_count,a_version == 1 ? "atom in threshold" : "atom_in_threshold", json_object_new_uint64(l_event_treshold_count));
                json_object_array_add(*a_json_arr_reply, json_obj_event_count);
            } break;
            case SUBCMD_EVENT_LAST:{
                json_object * json_obj_out = json_object_new_object();
                char l_tmp_buff[128] = {0};
                pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                dap_chain_cs_dag_event_item_t *l_last_item = HASH_LAST(PVT(l_dag)->events);
                pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                char l_buf[DAP_TIME_STR_SIZE];
                if (l_last_item)
                    dap_time_to_str_rfc822(l_buf, DAP_TIME_STR_SIZE, l_last_item->ts_created);
                json_object_object_add(json_obj_out, a_version == 1 ? "Last event num" : "last_event_num", json_object_new_uint64(l_last_item ? l_last_item->event_number : 0));
                json_object_object_add(json_obj_out, a_version == 1 ? "Last event hash" : "last_event_hash", json_object_new_string(l_last_item ?
                                                                                dap_hash_fast_to_str_static(&l_last_item->hash) : "empty"));
                json_object_object_add(json_obj_out, "ts_created", json_object_new_string(l_last_item ? l_buf : "never"));

                size_t l_event_count = HASH_COUNT(PVT(l_dag)->events);
                snprintf(l_tmp_buff, sizeof(l_tmp_buff), "%s.%s has events", l_net->pub.name, l_chain->name);
                json_object_object_add(json_obj_out, l_tmp_buff, json_object_new_uint64(l_event_count));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
            } break;
            case SUBCMD_EVENT_FIND:{
                const char* l_datum_hash_str = NULL;
                json_object* json_obj_out = json_object_new_object();
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-datum", &l_datum_hash_str);
                if (!l_datum_hash_str) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR, "Command 'event find' requires parameter '-datum'");
                    ret = DAP_CHAIN_NODE_CLI_COM_DAG_PARAM_ERR;
                }
                dap_hash_fast_t l_datum_hash = {};
                int ret_code = 0;
                int l_atoms_cnt = 0;
                dap_chain_hash_fast_from_str(l_datum_hash_str, &l_datum_hash);
                pthread_mutex_lock(&PVT(l_dag)->events_mutex);
                // dap_chain_cs_dag_event_item_t *l_curr_event = PVT(l_dag)->events;
                dap_chain_cs_dag_event_item_t *l_curr_event = NULL, *l_temp;
                json_object* json_arr_bl_cache_out = json_object_new_array();
                json_object* json_obj_event = NULL;
                // for (;l_curr_event;l_curr_event = l_curr_event->hh.next)
                HASH_ITER(hh, PVT(l_dag)->events, l_curr_event, l_temp){                                        
                    if (l_curr_event && dap_hash_fast_compare(&l_datum_hash, &l_curr_event->datum_hash)){
                        json_obj_event = json_object_new_object();
                        json_object_object_add(json_obj_event, a_version == 1 ? "event hash" : "event_hash", json_object_new_string(dap_hash_fast_to_str_static(&l_curr_event->hash)));
                        json_object_array_add(json_arr_bl_cache_out, json_obj_event);
                        l_atoms_cnt++;
                    }
                }
                pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
                json_object_object_add(json_obj_out, a_version == 1 ? "Events" : "events", json_arr_bl_cache_out);
                json_object_object_add(json_obj_out, a_version == 1 ? "Total" : "total",json_object_new_int(l_atoms_cnt));
                json_object_array_add(*a_json_arr_reply, json_obj_out);
            } break;
            case SUBCMD_EVENT_SIGN: { // Sign event command
                json_object * json_obj_event_count = json_object_new_object();
                json_object * json_arr_obj_event = json_object_new_array();
                char * l_gdb_group_events = l_dag->gdb_group_events_round_new;
                size_t l_round_item_size = 0;
                dap_chain_cs_dag_event_round_item_t *l_round_item =
                                    (dap_chain_cs_dag_event_round_item_t *)dap_global_db_get_sync(l_gdb_group_events,
                                                        l_event_hash_hex_str, &l_round_item_size, NULL, NULL);
                if (l_round_item) {
                    dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_str);
                    if (l_cert && l_cert->enc_key->priv_key_data) {
                        size_t l_event_size = l_round_item->event_size;
                        dap_chain_cs_dag_event_t *l_event = DAP_DUP_SIZE((dap_chain_cs_dag_event_t*)l_round_item->event_n_signs, l_event_size);
                        size_t l_event_size_new = dap_chain_cs_dag_event_sign_add(&l_event, l_event_size, l_cert->enc_key);
                        if ( l_event_size_new ) {
                            dap_chain_hash_fast_t l_event_new_hash;
                            dap_chain_cs_dag_event_calc_hash(l_event, l_event_size_new, &l_event_new_hash);
                            char *l_event_new_hash_hex_str = strdup(dap_chain_hash_fast_to_str_static(&l_event_new_hash));
                            char *l_event_new_hash_base58_str = NULL;
                            if (dap_strcmp(l_hash_out_type, "hex"))
                                l_event_new_hash_base58_str = strdup(dap_enc_base58_encode_hash_to_str_static(&l_event_new_hash));

                            if (dap_chain_cs_dag_event_gdb_set(l_dag, l_event_new_hash_hex_str, l_event,
                                                               l_event_size_new, l_round_item)) {
                                json_object * json_obj_sign = json_object_new_object();

                                json_object_object_add(json_obj_sign,"cert", json_object_new_string(l_cert_str));
                                json_object_object_add(json_obj_sign,"event", l_event_new_hash_base58_str ?
                                                           json_object_new_string(l_event_new_hash_base58_str) :
                                                           json_object_new_string(l_event_new_hash_hex_str));
                                json_object_array_add(json_arr_obj_event, json_obj_sign);

                                json_object_object_add(json_obj_event_count,a_version == 1 ? "Added new sign with cert, event placed back in round.new" : "added_new_sign", json_arr_obj_event);
                                json_object_array_add(*a_json_arr_reply, json_obj_event_count);

                            } else {
                                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR,"GDB Error: Can't place event %s with new sign back in round.new\n",
                                                       l_event_new_hash_base58_str ? l_event_new_hash_base58_str : l_event_new_hash_hex_str);
                                ret = -DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR;
                            }
                            DAP_DEL_MULTY(l_event, l_event_new_hash_hex_str, l_event_new_hash_base58_str);
                        } else {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR,"Can't sign event %s in round.new\n",
                                                   l_event_hash_str);
                            ret=-DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR;
                        }
                    } else {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_CERT_ERR,"No valid certificate provided for event %s signing\n",
                                               l_event_hash_str);
                        ret = -DAP_CHAIN_NODE_CLI_COM_DAG_CERT_ERR;
                    }
                    DAP_DELETE(l_round_item);
                } else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_FIND_EVENT_ERR,"Can't find event %s in round.new - only place where could be signed the new event\n",
                                           l_event_hash_str);
                    ret = -DAP_CHAIN_NODE_CLI_COM_DAG_FIND_EVENT_ERR;
                }
            } break;
            case SUBCMD_UNDEFINED: {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_UNKNOWN,"Undefined event subcommand \"%s\" ",
                                       l_event_cmd_str);
                ret=-DAP_CHAIN_NODE_CLI_COM_DAG_UNKNOWN;
            }
        }
        DAP_DEL_Z(l_datum_hash_hex_str);
        DAP_DEL_Z(l_datum_hash_base58_str);
        DAP_DEL_Z(l_event_hash_hex_str);
        DAP_DEL_Z(l_event_hash_base58_str);
    } else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_DAG_UNDEF_SUB_ERR,"Undefined subcommand");
        ret = -DAP_CHAIN_NODE_CLI_COM_DAG_UNDEF_SUB_ERR;
    }
    return ret;
}

static uint64_t s_dap_chain_callback_get_count_tx(dap_chain_t *a_chain)
{
    return PVT(DAP_CHAIN_CS_DAG(a_chain))->tx_count;
}

static uint64_t s_dap_chain_callback_get_count_tx_increase(dap_chain_t *a_chain)
{
    return PVT(DAP_CHAIN_CS_DAG(a_chain))->tx_count++;
}

static uint64_t s_dap_chain_callback_get_count_tx_decrease(dap_chain_t *a_chain)
{
    return PVT(DAP_CHAIN_CS_DAG(a_chain))->tx_count--;
}

static dap_list_t *s_dap_chain_callback_get_txs(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse)
{
    UNUSED(a_reverse);
    dap_chain_cs_dag_t *l_dag = DAP_CHAIN_CS_DAG(a_chain);
    size_t l_count = s_dap_chain_callback_get_count_tx(a_chain);
    size_t l_offset = a_count * a_page;
    if (a_page < 2)
        l_offset = 0;
    if (l_offset > l_count){
        return NULL;
    }
    dap_list_t *l_list = NULL;
    size_t l_counter = 0;
    size_t l_end = l_offset + a_count;
    // datums is mutated (HASH_ADD_BYHASHVALUE) under events_mutex from
    // dap_chain_datum_add() callers, so walking it here must take the same
    // lock, same as every other reader (s_chain_callback_atom_find_by_datum_hash() etc.)
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    for (dap_chain_cs_dag_event_item_t *ptr = PVT(l_dag)->datums; ptr != NULL && l_counter < l_end; ptr = ptr->hh_datums.next){
        dap_chain_datum_t *l_datum = dap_chain_cs_dag_event_get_datum(ptr->event, ptr->event_size);
        if (l_datum->header.type_id == DAP_CHAIN_DATUM_TX && l_counter++ >= l_offset) {
            dap_chain_datum_tx_t  *l_tx = (dap_chain_datum_tx_t*)l_datum->data;
            l_list = dap_list_append(l_list, l_tx);
        }
    }
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return l_list;
}

static uint64_t s_dap_chain_callback_get_count_atom(dap_chain_t *a_chain)
{
    dap_chain_cs_dag_t  *l_dag = DAP_CHAIN_CS_DAG(a_chain);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    uint64_t l_count = HASH_COUNT(PVT(l_dag)->events);
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return l_count;
}

static dap_list_t *s_callback_get_atoms(dap_chain_t *a_chain, size_t a_count, size_t a_page, bool a_reverse)
{
    UNUSED(a_reverse);
    dap_chain_cs_dag_t  *l_dag = DAP_CHAIN_CS_DAG(a_chain);
    dap_chain_cs_dag_pvt_t *l_dag_pvt = PVT(l_dag);
    if (!l_dag_pvt->events) {
        return NULL;
    }
    size_t l_offset = a_count * (a_page - 1);
    pthread_mutex_lock(&PVT(l_dag)->events_mutex);
    size_t l_count = HASH_COUNT(l_dag_pvt->events);
    if (a_page < 2)
        l_offset = 0;
    if (l_offset > l_count){
        pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
        return NULL;
    }
    dap_list_t *l_list = NULL;
    size_t l_counter = 0;
    size_t l_end = l_offset + a_count;

    dap_chain_cs_dag_event_item_t *l_ptr = HASH_LAST(l_dag_pvt->events);
    for (dap_chain_cs_dag_event_item_t *ptr = l_ptr; ptr != NULL && l_counter < l_end; ptr = ptr->hh.prev){
        if (l_counter >= l_offset){
            dap_chain_cs_dag_event_t *l_event = ptr->event;
            l_list = dap_list_append(l_list, l_event);
            l_list = dap_list_append(l_list, &ptr->event_size);
        }
        l_counter++;
    }
    pthread_mutex_unlock(&PVT(l_dag)->events_mutex);
    return l_list;
}


static json_object *s_dap_chain_callback_atom_to_json(json_object **a_arr_out, dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom, size_t a_atom_size, const char *a_hash_out_type, int a_version){
    json_object *l_jobj = json_object_new_object();
    dap_chain_cs_dag_event_t *l_event = (dap_chain_cs_dag_event_t*)a_atom;
    char l_buf[150] = {'\0'};
    // Header
    snprintf(l_buf, sizeof(l_buf), "%hu",l_event->header.version);
    json_object_object_add(l_jobj,"version", json_object_new_string(l_buf));
    json_object_object_add(l_jobj,a_version == 1 ? "round ID" : "round_id", json_object_new_uint64(l_event->header.round_id));
    snprintf(l_buf, sizeof(l_buf), "0x%016"DAP_UINT64_FORMAT_x"",l_event->header.cell_id.uint64);
    json_object_object_add(l_jobj,"cell_id", json_object_new_string(l_buf));
    snprintf(l_buf, sizeof(l_buf), "0x%016"DAP_UINT64_FORMAT_x"",l_event->header.chain_id.uint64);
    json_object_object_add(l_jobj,"chain_id", json_object_new_string(l_buf));
    dap_time_to_str_rfc822(l_buf, DAP_TIME_STR_SIZE, l_event->header.ts_created);
    json_object_object_add(l_jobj,"ts_created", json_object_new_string(l_buf));
    // Hash links
    json_object *l_jobj_hash_links = json_object_new_array();
    for (uint16_t i=0; i < l_event->header.hash_count; i++){
        dap_chain_hash_fast_t * l_hash = (dap_chain_hash_fast_t *) (l_event->hashes_n_datum_n_signs + i*sizeof (dap_chain_hash_fast_t));
        json_object_array_add(l_jobj_hash_links, json_object_new_string(!dap_strcmp(a_hash_out_type, "base58")
            ? dap_enc_base58_encode_hash_to_str_static(l_hash)
            : dap_hash_fast_to_str_static(l_hash)));
    }
    json_object_object_add(l_jobj, "hash_links", l_jobj_hash_links);
    size_t l_offset =  l_event->header.hash_count*sizeof (dap_chain_hash_fast_t);
    // Nested datum
    dap_chain_datum_t * l_datum = (dap_chain_datum_t*) (l_event->hashes_n_datum_n_signs + l_offset);
    const char *l_datum_type = NULL;
    DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_datum_type)
    json_object_object_add(l_jobj, "datum_type", json_object_new_string(l_datum_type));
    dap_chain_datum_dump_json(*a_arr_out, l_jobj, l_datum, a_hash_out_type, a_chain->net_id, true, a_version);
    json_object *l_jobj_signatures = json_object_new_array();
    l_offset += dap_chain_datum_size(l_datum);
    // Signatures
    while (l_offset + sizeof (l_event->header) < a_atom_size ){
        json_object *l_jobj_signature = json_object_new_object();
        dap_sign_t * l_sign =(dap_sign_t *) (l_event->hashes_n_datum_n_signs +l_offset);
        size_t l_sign_size = dap_sign_get_size(l_sign);
        if (l_sign_size == 0 ){
            dap_json_rpc_error_add(*a_arr_out, DAP_CHAIN_NODE_CLI_COM_DAG_SIGN_ERR," wrong sign size 0, stop parsing headers");
            break;
        }
        dap_chain_hash_fast_t l_pkey_hash;
        dap_sign_get_pkey_hash(l_sign, &l_pkey_hash);
        json_object_object_add(l_jobj_signature, a_version == 1 ? "type" : "pkey_type", json_object_new_string(dap_sign_type_to_str( l_sign->header.type )));
        json_object_object_add(l_jobj_signature,"pkey_hash", json_object_new_string(dap_strcmp(a_hash_out_type, "hex")
            ? dap_enc_base58_encode_hash_to_str_static(&l_pkey_hash)
            : dap_chain_hash_fast_to_str_static(&l_pkey_hash)));
        json_object_array_add(l_jobj_signatures, l_jobj_signature);
        l_offset += l_sign_size;
    }
    json_object_object_add(l_jobj, "signatures", l_jobj_signatures);
    return  l_jobj;
}
