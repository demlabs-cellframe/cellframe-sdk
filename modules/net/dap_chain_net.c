/*
 * Authors:
 * Dmitriy A. Gearasimov <gerasimov.dmitriy@demlabs.net>
 * Alexander Lysikov <alexander.lysikov@demlabs.net>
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef  _XOPEN_SOURCE
#define _XOPEN_SOURCE       /* See feature_test_macros(7) */
#endif
#ifndef __USE_XOPEN
#define __USE_XOPEN
#endif
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>


#ifdef DAP_OS_UNIX
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif

#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#include <io.h>
#endif


#include "uthash.h"
#include "utlist.h"
#include "dap_chain.h"
#include "dap_list.h"
#include "dap_time.h"
#include "dap_common.h"
#include "dap_string.h"
#include "dap_strfuncs.h"
#include "dap_file_utils.h"
#include "dap_enc_base58.h"
#include "dap_config.h"
#include "dap_hash.h"
#include "dap_cert.h"
#include "dap_chain_datum_tx.h"
#include "dap_worker.h"
#include "dap_proc_thread.h"
#include "dap_enc_http.h"
#include "dap_chain_common.h"
#include "dap_chain_cell.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_datum_decree.h"
#include "dap_chain_datum_anchor.h"
#include "dap_chain_net.h"
#include "dap_rpc_cache.h"
#include "dap_chain_net_node_list.h"
#include "dap_chain_net_tx.h"
#include "dap_chain_net_anchor.h"
#include "dap_chain_net_decree.h"
#include "dap_chain_net_balancer.h"
#include "dap_chain_node.h"
#include "dap_chain_node_client.h"
#include "dap_chain_node_cli_cmd.h"
#include "dap_notify_srv.h"
#include "dap_chain_ledger.h"
#include "dap_chain_ledger_snapshot.h"
#include "dap_chain_arbitrage.h"
#include "dap_global_db.h"
#include "dap_chain_wallet_cache.h"
#include "dap_stream_ch_chain_net_pkt.h"
#include "dap_stream_ch_chain_net.h"
#include "dap_chain_ch.h"
#include "dap_stream_ch.h"
#include "dap_stream.h"
#include "dap_stream_ch_pkt.h"
#include "rand/dap_rand.h"
#include "json_object.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_net_srv_xchange.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_chain_net_srv_voting.h"
#include "dap_chain_net_srv_dex.h"
#include "dap_global_db_cluster.h"
#include "dap_link_manager.h"
#include "dap_stream_cluster.h"
#include "dap_http_ban_list_client.h"
#include "dap_net.h"
#include "dap_context.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_chain_policy.h"
#include "dap_chain_state_cache.h"   // dap_chain_state_cache_set_net_names (snapshot scoping)

#include <stdio.h>
#include <sys/types.h>
#include <dirent.h>

#define LOG_TAG "chain_net"

#define F_DAP_CHAIN_NET_SYNC_FROM_ZERO   ( 1 << 8 )

static bool s_debug_more = false;
static const int c_sync_timer_period = 5000;  // msec
static bool s_server_enabled = false;

struct request_link_info {
    char addr[DAP_HOSTADDR_STRLEN + 1];
    uint16_t port;
};

struct block_reward {
    uint64_t block_number;
    uint256_t reward;
    struct block_reward *prev, *next;
};

typedef struct sync_notifier_arg {
    dap_chain_net_t *net;
    _Atomic uint64_t session_id;
    _Atomic uint32_t in_flight;
    _Atomic bool closing;
} sync_notifier_arg_t;

typedef struct sync_heavy_ops_arg {
    dap_chain_net_id_t net_id;
    bool do_ledger_load_end;
    bool do_wallet_cache_load;
} sync_heavy_ops_arg_t;

typedef struct sync_miss_rewind_arg {
    dap_chain_net_id_t net_id;
    uint64_t session_id;
    dap_chain_id_t chain_id;
    dap_chain_cell_id_t cell_id;
    dap_hash_fast_t requested_atom_hash;
    uint64_t requested_atom_num;
    dap_hash_fast_t last_hash;
    uint64_t last_num;
    dap_chain_ch_sync_request_t request;
    uint8_t prepare_status;
} sync_miss_rewind_arg_t;

typedef struct sync_start_req_arg {
    dap_chain_net_id_t net_id;
    uint64_t session_id;
    dap_chain_id_t chain_id;
    dap_chain_cell_id_t cell_id;
    bool sync_from_zero;
    dap_chain_ch_sync_request_t request;
    uint64_t last_num;
    uint8_t prepare_status;
} sync_start_req_arg_t;

typedef struct sync_owner_rebind_arg {
    dap_chain_net_id_t net_id;
    dap_worker_t *owner_worker;
} sync_owner_rebind_arg_t;

typedef struct sync_notifier_barrier_arg {
    _Atomic bool done;
} sync_notifier_barrier_arg_t;

typedef enum dap_chain_net_control_event {
    DAP_CHAIN_NET_CONTROL_EVENT_LINK_CONNECTED = 0,
    DAP_CHAIN_NET_CONTROL_EVENT_LINKS_COUNT_CHANGED,
    DAP_CHAIN_NET_CONTROL_EVENT_LINKS_CONNECTING,
    DAP_CHAIN_NET_CONTROL_EVENT_SYNC_CONTEXT_RESET
} dap_chain_net_control_event_t;

typedef struct sync_control_event_arg {
    dap_chain_net_id_t net_id;
    dap_chain_net_control_event_t event;
    int links_count;
} sync_control_event_arg_t;

typedef enum sync_miss_rewind_prepare_status {
    SYNC_MISS_REWIND_PREPARE_STALE = 0,
    SYNC_MISS_REWIND_PREPARE_ERROR,
    SYNC_MISS_REWIND_PREPARE_SYNCED,
    SYNC_MISS_REWIND_PREPARE_READY
} sync_miss_rewind_prepare_status_t;

typedef enum sync_start_req_prepare_status {
    SYNC_START_REQ_PREPARE_STALE = 0,
    SYNC_START_REQ_PREPARE_ERROR,
    SYNC_START_REQ_PREPARE_READY
} sync_start_req_prepare_status_t;

typedef enum dap_chain_net_sync_restart_reason {
    DAP_CHAIN_NET_SYNC_RESTART_REASON_UNSPECIFIED = 0,
    DAP_CHAIN_NET_SYNC_RESTART_REASON_ACTIVITY_TIMEOUT,
    DAP_CHAIN_NET_SYNC_RESTART_REASON_PROGRESS_TIMEOUT,
    DAP_CHAIN_NET_SYNC_RESTART_REASON_IDLE_RESYNC,   // periodic resync while ONLINE (cur_chain == NULL)
    DAP_CHAIN_NET_SYNC_RESTART_REASON_MAX
} dap_chain_net_sync_restart_reason_t;


struct chain_sync_context {
    dap_time_t              stage_last_activity,
                            sync_idle_time,
                            last_rx_activity,
                            last_progress_activity,
                            sync_activity_timeout,
                            sync_progress_timeout;
    dap_stream_node_addr_t  current_link;
    dap_chain_t             *cur_chain;
    dap_chain_cell_t        *cur_cell;
    dap_hash_fast_t         requested_atom_hash;
    uint64_t                requested_atom_num;
    uint32_t                miss_count;             // Counter for consecutive MISS packets
    _Atomic bool            miss_rewind_in_progress;// Flag for asynchronous MISS rewind processing
    _Atomic bool            start_req_in_progress;  // Flag for asynchronous start request processing
    _Atomic bool            owner_rebind_in_progress;// Flag for asynchronous owner worker rebind
    _Atomic bool            heavy_ops_pending_ledger_load_end; // Deferred ledger finalization request
    _Atomic bool            heavy_ops_pending_wallet_cache_load; // Deferred wallet cache load request
    uint8_t                 req_send_retry_count;   // Counter for consecutive CHAIN_REQ send failures
    bool                    sync_from_zero;         // Flag to start sync from zero (blank hash, num 0)
    _Atomic uint64_t        session_id;             // Current sync session ID
    sync_notifier_arg_t     *in_notifier_arg;       // Input notifier context for current link
    sync_notifier_arg_t     *out_notifier_arg;      // Output notifier context for current link
    dap_stream_node_addr_t  notifier_link;          // Link where current sync notifiers are installed
    dap_timerfd_t           *sync_timer;            // Sync FSM timer bound to owner worker
    dap_worker_t            *owner_worker;          // Current sync FSM owner worker
    _Atomic uint64_t        diag_restart_count;     // Total sync session restarts
    _Atomic uint64_t        diag_send_fail_count;   // Total CHAIN_REQ send failures
    _Atomic uint64_t        diag_stale_drop_count;  // Total stale packets from non-current link
    _Atomic uint64_t        diag_invalid_pkt_count; // Total malformed/irrelevant sync packets
    _Atomic uint64_t        diag_timeout_liveness_count; // Total liveness timeouts
    _Atomic uint64_t        diag_timeout_progress_count; // Total progress timeouts
    _Atomic uint64_t        diag_sync_from_zero_count;   // Total sync-from-zero activations
    _Atomic uint8_t         diag_restart_reason_last; // Last sync restart reason
    _Atomic uint64_t        diag_restart_reason_count[DAP_CHAIN_NET_SYNC_RESTART_REASON_MAX]; // Restart counters by reason
};

#define DAP_CHAIN_NET_SYNC_MISS_COUNT_MAX 200        // Max MISS packets before sync from zero
#define DAP_CHAIN_NET_SYNC_SEND_RETRY_MAX 2          // Max CHAIN_REQ send retries before restart
#define DAP_CHAIN_NET_STATE_REPEAT_GUARD 64          // Max immediate FSM repeats in one run
#define DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_ATTEMPTS 5000 // Max notifier drain poll iterations on net delete
#define DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_NS 1000000 // Notifier drain poll interval in nanoseconds

/**
  * @struct dap_chain_net_pvt
  * @details Private part of chain_net dap object
  */
typedef struct s_net_seed_health {
    _Atomic uint32_t fail_count;
    _Atomic dap_time_t retry_after;
} s_net_seed_health_t;

typedef struct dap_chain_net_pvt{
    pthread_t proc_tid;
    dap_chain_node_role_t node_role;
    uint32_t  flags;

    dap_chain_node_info_t *node_info;  // Current node's info

    dap_balancer_type_t balancer_type;

    uint16_t permanent_links_addrs_count;
    dap_stream_node_addr_t *permanent_links_addrs;

    uint16_t permanent_links_hosts_count;
    struct request_link_info **permanent_links_hosts;
    
    uint16_t seed_nodes_count;
    struct request_link_info **seed_nodes_hosts;
    s_net_seed_health_t *seed_nodes_health;   // per-seed balancer failure cooldown
    dap_time_t root_nonroot_request_time;     // last time a root node asked for one non-root peer

    struct chain_sync_context sync_context;
    bool sync_strict_packet_validation;// true: strict net/chain/cell sync packet checks
    bool sync_split_timeouts;         // true: split liveness/progress timeouts, false: legacy single timeout

    _Atomic(dap_chain_net_state_t) state, state_target;
    bool was_online;                                        // Flag: network has reached ONLINE state at least once
    uint16_t acl_idx;

    //Global DB clusters for different access groups. Notification with cluster contents changing
    dap_global_db_cluster_t *mempool_clusters; // List of chains mempools
    dap_global_db_cluster_t *orders_cluster;
    dap_global_db_cluster_t *nodes_cluster;
    dap_global_db_cluster_t *nodes_states;
    dap_global_db_cluster_t *common_orders;

    // Block sign rewards history
    struct block_reward *rewards;
    dap_chain_net_decree_t *decree;
    decree_table_t *decrees;
    anchor_table_t *anchors;
    // A reload is stop + purge + start; two of them overlapping means the second purge wipes the
    // ledger while the first one's chain load is still reading it (SIGSEGV reproduced with two
    // `ledger reload` commands in a row), so only one may be in flight per network.
    bool reload_scheduled;
} dap_chain_net_pvt_t;

#define PVT(a) ((dap_chain_net_pvt_t *)a->pvt)
#define PVT_S(a) ((dap_chain_net_pvt_t *)a.pvt)
// The private block carries 64-bit atomics; armhf raises SIGBUS in ldrexd if
// the flexible array is not 8-byte aligned.
_Static_assert(offsetof(dap_chain_net_t, pvt) % _Alignof(uint64_t) == 0,
               "dap_chain_net_t::pvt must stay 8-byte aligned for atomic counters");

static dap_chain_net_t *s_nets_by_name = NULL, *s_nets_by_id = NULL;
static size_t s_node_list_ttl = 3600 * 2;
static char s_net_config_overlay_dir[MAX_PATH + 1] = { '\0' };

void dap_chain_net_set_config_overlay_dir(const char *a_dir)
{
    if (a_dir && *a_dir)
        dap_strncpy(s_net_config_overlay_dir, a_dir, sizeof(s_net_config_overlay_dir));
    else
        s_net_config_overlay_dir[0] = '\0';
}

static const char *c_net_states[] = {
    [NET_STATE_LOADING]             = "NET_STATE_LOADING",
    [NET_STATE_OFFLINE]             = "NET_STATE_OFFLINE",
    [NET_STATE_LINKS_PREPARE ]      = "NET_STATE_LINKS_PREPARE",
    [NET_STATE_LINKS_CONNECTING]    = "NET_STATE_LINKS_CONNECTING",
    [NET_STATE_LINKS_ESTABLISHED]   = "NET_STATE_LINKS_ESTABLISHED",
    [NET_STATE_SYNC_CHAINS]         = "NET_STATE_SYNC_CHAINS",
    [NET_STATE_ONLINE]              = "NET_STATE_ONLINE"
};

static inline const char * dap_chain_net_state_to_str(dap_chain_net_state_t a_state) {
    return a_state < NET_STATE_LOADING || a_state > NET_STATE_ONLINE ? "NET_STATE_INVALID" : c_net_states[a_state];
}

/**
 * @brief Get user-visible state string.
 *        Before reaching ONLINE for the first time - show actual states as is.
 *        After reaching ONLINE - show simplified: ONLINE, OFFLINE, or RESYNC_CHAINS for all other states.
 *        When target is OFFLINE - show actual states as is (reset to normal behavior).
 * @param a_net Network object
 * @return State string for user display
 */
static inline const char *dap_chain_net_state_to_str_user(dap_chain_net_t *a_net)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    dap_chain_net_state_t l_state = l_net_pvt->state;
    // Before first ONLINE or when target is OFFLINE, show actual states as is
    if (!l_net_pvt->was_online || l_net_pvt->state_target == NET_STATE_OFFLINE)
        return c_net_states[l_state];
    // After reaching ONLINE, show simplified states
    switch (l_state) {
    case NET_STATE_ONLINE:
        return c_net_states[NET_STATE_ONLINE];
    case NET_STATE_OFFLINE:
        return c_net_states[NET_STATE_OFFLINE];
    default:
        return "NET_STATE_RESYNC_CHAINS";
    }
}

// Node link callbacks
static void s_link_manager_callback_connected(dap_link_t *a_link, uint64_t a_net_id);
static void s_link_manager_callback_error(dap_link_t *a_link, uint64_t a_net_id, int a_error);
static bool s_link_manager_callback_disconnected(dap_link_t *a_link, uint64_t a_net_id, int a_links_count);
static int s_link_manager_fill_net_info(dap_link_t *a_link);
static int s_link_manager_link_request(uint64_t a_net_id);
static int s_link_manager_link_count_changed();

static const dap_link_manager_callbacks_t s_link_manager_callbacks = {
    .connected      = s_link_manager_callback_connected,
    .disconnected   = s_link_manager_callback_disconnected,
    .error          = s_link_manager_callback_error,
    .fill_net_info  = s_link_manager_fill_net_info,
    .link_request   = s_link_manager_link_request,
    .link_count_changed = s_link_manager_link_count_changed,
};

// State machine switchs here
static bool s_net_states_proc(void *a_arg);
static void s_net_states_notify(dap_chain_net_t * l_net);
static void s_nodelist_change_notify(dap_store_obj_t *a_obj, void *a_arg);
//static void s_net_proc_kill( dap_chain_net_t * a_net );
static int s_net_init(const char *a_net_name, const char *a_path, uint16_t a_acl_idx);
static void *s_net_load(void *a_arg);
static int s_net_try_online(dap_chain_net_t *a_net);
static int s_net_states_proc_schedule(dap_chain_net_t *a_net);
static void s_net_states_proc_owner_cb(void *a_arg);
static void s_net_control_event_emit_async(dap_chain_net_t *a_net, dap_chain_net_control_event_t a_event, int a_links_count);
static int s_cli_net(int argc, char ** argv, void **a_str_reply, int a_version);
static uint8_t *s_net_set_acl(dap_chain_hash_fast_t *a_pkey_hash, size_t *a_len_out);
static void s_sync_timer_callback(void *a_arg);
static bool s_sync_timer_worker_callback(void *a_arg);
static void s_sync_timer_stop(dap_chain_net_t *a_net);
static DAP_INLINE uint64_t s_sync_session_advance(dap_chain_net_pvt_t *a_net_pvt);
static DAP_INLINE void s_sync_notifier_activate(sync_notifier_arg_t *a_notifier_arg, dap_chain_net_t *a_net, uint64_t a_session_id);
static DAP_INLINE void s_sync_notifier_close(sync_notifier_arg_t *a_notifier_arg);
static DAP_INLINE bool s_sync_notifier_try_enter(sync_notifier_arg_t *a_notifier_arg, dap_chain_net_t **a_net);
static DAP_INLINE void s_sync_notifier_leave(sync_notifier_arg_t *a_notifier_arg);
static void s_sync_notifier_barrier_cb(void *a_arg);
static bool s_sync_notifier_wait_stream_barrier(dap_stream_node_addr_t *a_stream_addr, const char *a_net_name);
static bool s_sync_notifier_wait_drain(sync_notifier_arg_t *a_notifier_arg, const char *a_net_name, const char *a_dir_name);
static DAP_INLINE dap_worker_t *s_sync_resolve_owner_worker(dap_chain_net_pvt_t *a_net_pvt);
static DAP_INLINE void s_net_control_event_apply(dap_chain_net_t *a_net, dap_chain_net_pvt_t *a_net_pvt,
                                                 dap_chain_net_control_event_t a_event, int a_links_count, bool a_owner_context);
static DAP_INLINE int s_sync_dispatch_to_owner(dap_chain_net_t *a_net, void *a_arg, dap_worker_callback_t a_owner_cb,
                                               dap_proc_queue_callback_t a_proc_cb);
static int s_sync_timer_rebind_owner(dap_chain_net_t *a_net);
static void s_ch_in_pkt_callback(dap_stream_ch_t *a_ch, uint8_t a_type, const void *a_data, size_t a_data_size, void *a_arg);
static void s_ch_out_pkt_callback(dap_stream_ch_t *a_ch, uint8_t a_type, const void *a_data, size_t a_data_size, void *a_arg);
static void s_set_reply_text_node_status_json(dap_chain_net_t *a_net, json_object *a_json_out, int a_version);

// Readiness for the CLI port's "GET /health": every net must be ONLINE (not
// loading, not resyncing) and, in wallets_cache=all mode, its address index
// warm - otherwise address queries are answered with 503 and the node must
// not receive public traffic. Reads only already-maintained state.
static bool s_net_rpc_ready(char *a_reason, size_t a_reason_size)
{
    bool l_any = false;
    for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next) {
        l_any = true;
        dap_chain_net_state_t l_state = PVT(l_net)->state;
        if (l_state != NET_STATE_ONLINE) {
            snprintf(a_reason, a_reason_size, "net %s %s", l_net->pub.name, dap_chain_net_state_to_str(l_state));
            return false;
        }
        char l_cache_reason[96] = "";
        if (dap_chain_wallet_cache_mode_all() &&
                !dap_chain_wallet_cache_is_warm(l_net->pub.id, l_cache_reason, sizeof(l_cache_reason))) {
            snprintf(a_reason, a_reason_size, "net %s %s", l_net->pub.name, l_cache_reason);
            return false;
        }
    }
    if (!l_any) {
        snprintf(a_reason, a_reason_size, "no networks loaded");
        return false;
    }
    return true;
}

/**
 * @brief
 * init network settings from cellrame-node.cfg file
 * register net* commands in cellframe-node-cli interface
 * @return
 */
// Token datum registry section (see the dump/load pair below): declared here because
// the section is registered from dap_chain_net_init(), far above the definition.
#define DAP_NET_TOKEN_DATUM_REG_SECTION "token_registry"
static int s_token_datum_reg_snapshot_dump(void *a_ctx, uint64_t a_net_id, dap_string_t *a_out);
static int s_token_datum_reg_snapshot_load(void *a_ctx, const uint8_t *a_data, size_t a_size);

int dap_chain_net_init()
{
    dap_ledger_init();
    dap_rpc_cache_init();
    dap_chain_ch_init();
    dap_chain_net_anchor_init();
    // The decree datums themselves, replayed on a snapshot-based start. Registered
    // after the anchor section: sections run in registration order, and the anchors
    // resolve their decree by hash, so the journal must be replayed first.
    dap_chain_net_decree_journal_init();
    // The token datum registry is a load-built index with no other persistence;
    // as a state it is carried by its own snapshot section.
    dap_ledger_add_snapshot_section(DAP_NET_TOKEN_DATUM_REG_SECTION, 0,
            s_token_datum_reg_snapshot_dump, s_token_datum_reg_snapshot_load, NULL);
    dap_stream_ch_chain_net_init();
    dap_chain_node_client_init();
    dap_chain_net_srv_voting_init();
    dap_http_ban_list_client_init();
    dap_link_manager_init(&s_link_manager_callbacks);
    dap_chain_node_init();
    dap_cli_server_cmd_add ("net", s_cli_net, NULL, "Network commands",
        "net list [chains -net <net_name>]\n"
            "\tList all networks or list all chains in selected network\n"
        "net -net <net_name> [-mode {update | all}] go {online | offline | sync}\n"
            "\tFind and establish links and stay online. \n"
            "\tMode \"update\" is by default when only new chains and gdb are updated. Mode \"all\" updates everything from zero\n"
        "net -net <net_name> get {status | fee | id}\n"
            "\tDisplays the current current status, current fee or net id.\n"
        "net -net <net_name> stats {tx | tps} [-from <from_time>] [-to <to_time>] [-prev_sec <seconds>] \n"
            "\tTransactions statistics. Time format is <Year>-<Month>-<Day>_<Hours>:<Minutes>:<Seconds> or just <Seconds> \n"
        "net -net <net_name> [-mode {update | all}] sync {all | gdb | chains}\n"
            "\tSyncronyze gdb, chains or everything\n"
            "\tMode \"update\" is by default when only new chains and gdb are updated. Mode \"all\" updates everything from zero\n"
        "net -net <net_name> link {list | add | del | info [-addr]| disconnect_all}\n"
            "\tList, add, del, dump or establish links\n"
        "net -net <net_name> ca add {-cert <cert_name> | -hash <cert_hash>}\n"
            "\tAdd certificate to list of authority cetificates in GDB group\n"
        "net -net <net_name> ca list\n"
            "\tPrint list of authority cetificates from GDB group\n"
        "net -net <net_name> ca del -hash <cert_hash> [-H {hex | base58(default)}]\n"
            "\tDelete certificate from list of authority cetificates in GDB group by it's hash\n"
        "net -net <net_name> ledger reload\n"
            "\tPurge the cache of chain net ledger and recalculate it from chain file\n"
        "net -net <net_name> poa_certs list\n"
            "\tPrint list of PoA cerificates for this network\n");
    dap_cli_server_ready_callback_set(s_net_rpc_ready);

    s_debug_more = dap_config_get_item_bool_default(g_config,"chain_net","debug_more", s_debug_more);
    s_node_list_ttl = dap_config_get_item_int32_default(g_config, "global_db", "node_list_ttl", s_node_list_ttl);
    char l_path[MAX_PATH + 1], *l_end = NULL;
    int l_pos = snprintf(l_path, MAX_PATH, "%s/network/", dap_config_path());
    if (l_pos >= MAX_PATH - 4)
        return log_it(L_ERROR, "Invalid path to net configs, fix it!"), -1;
    DIR *l_dir = opendir(l_path);
    if ( l_dir ){
        struct dirent *l_dir_entry = NULL;
        uint16_t l_acl_idx = 0;
        while ( (l_dir_entry = readdir(l_dir)) ) {
            if (*l_dir_entry->d_name =='\0' || *l_dir_entry->d_name =='.')
                continue;
            // don't search in directories
            l_end = dap_strncpy(l_path + l_pos, l_dir_entry->d_name, MAX_PATH - l_pos);
            if ( dap_dir_test(l_path) )
                continue;
            // search only ".cfg" files
            if ( (int)(l_end - l_path) + l_pos > 4 && strncmp(l_end - 4, ".cfg", 4) )
                continue;

            log_it(L_DEBUG, "Loading net config \"%s\"", l_dir_entry->d_name);
            *(l_end - 4) = '\0';
            if ( !dap_dir_test(l_path) ) {
                log_it(L_ERROR, "Path \"%s\" not found, skipping it", l_path);
                continue;
            }
            s_net_init(l_path + l_pos, l_path, l_acl_idx++);
        }
        closedir(l_dir);
    } else
        log_it(L_WARNING, "Can't open entries on path %s, error %d: \"%s\"", l_path, errno, dap_strerror(errno));

    dap_enc_http_set_acl_callback(s_net_set_acl);
    log_it(L_NOTICE,"Chain networks initialized");
    return 0;
}

/**
 * @brief get certificate hash from chain config [acl_accept_ca_gdb] param
 *
 * @param a_net dap_chain_net_t chain object
 * @return char*
 */
char *dap_chain_net_get_gdb_group_acl(dap_chain_net_t *a_net)
{
    if (a_net) {
        const char *l_auth_gdb = dap_config_get_item_str(a_net->pub.config, "auth", "acl_accept_ca_gdb");
        if (l_auth_gdb) {
            return dap_strdup_printf("%s.%s", a_net->pub.gdb_groups_prefix, l_auth_gdb);
        }
    }
    return NULL;
}

DAP_STATIC_INLINE struct request_link_info *s_net_resolve_host(const char *a_addr) {
    char l_host[DAP_HOSTADDR_STRLEN + 1] = { '\0' }; uint16_t l_port = 0;
    struct sockaddr_storage l_saddr;
    if ( dap_net_parse_config_address(a_addr, l_host, &l_port, NULL, NULL) < 0
        || dap_net_resolve_host(l_host, dap_itoa(l_port), false, &l_saddr, NULL) < 0 )
        return NULL;
    struct request_link_info *l_ret = DAP_NEW_Z(struct request_link_info);
    l_ret->port = l_port;
    dap_strncpy(l_ret->addr, l_host, DAP_HOSTADDR_STRLEN);
    return l_ret;
}

static const char *s_net_seed_host_str(dap_chain_net_t *a_net, uint16_t a_idx, uint16_t a_count)
{
    uint16_t l_count = 0;
    const char **l_hosts = dap_config_get_array_str(a_net->pub.config, "general", "seed_nodes_hosts", &l_count);
    if (!l_hosts || l_count != a_count) {
        // s_nodes_hosts_init() falls back to bootstrap_hosts when seed_nodes_hosts is absent.
        l_hosts = dap_config_get_array_str(a_net->pub.config, "general", "bootstrap_hosts", &l_count);
    }
    return (l_hosts && a_idx < l_count) ? l_hosts[a_idx] : NULL;
}

static void s_net_seed_health_fail(s_net_seed_health_t *a_health)
{
    if (!a_health)
        return;
    uint32_t l_fail = atomic_load_explicit(&a_health->fail_count, memory_order_relaxed) + 1;
    atomic_store_explicit(&a_health->fail_count, l_fail, memory_order_relaxed);
    uint32_t l_shift = l_fail > 1 ? l_fail - 1 : 0;
    if (l_shift > 5)
        l_shift = 5;
    uint64_t l_delay = 60ULL << l_shift;   // 60s, 120s, 240s, 480s, 960s, 1800s cap
    if (l_delay > 1800)
        l_delay = 1800;
    atomic_store_explicit(&a_health->retry_after, dap_time_now() + (dap_time_t)l_delay,
                          memory_order_release);
}

int dap_chain_net_balancer_seed_pick(dap_chain_net_t *a_net, uint16_t *a_index,
                                     const char **a_host, uint16_t *a_port)
{
    if (!a_net)
        return -1;
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    uint16_t l_count = l_net_pvt->seed_nodes_count;
    if (!l_count || !l_net_pvt->seed_nodes_hosts)
        return -1;
    dap_time_t l_now = dap_time_now();
    uint16_t l_start = l_count > 1 ? (uint16_t)(dap_random_uint16() % l_count) : 0;
    for (uint16_t l_off = 0; l_off < l_count; ++l_off) {
        uint16_t l_idx = (l_start + l_off) % l_count;
        if (l_net_pvt->seed_nodes_health) {
            dap_time_t l_retry = atomic_load_explicit(&l_net_pvt->seed_nodes_health[l_idx].retry_after,
                                                      memory_order_acquire);
            if (l_retry > l_now)
                continue;   // recently failed/blocked seed: try another one first
        }
        if (!l_net_pvt->seed_nodes_hosts[l_idx]) {
            const char *l_seed_str = s_net_seed_host_str(a_net, l_idx, l_count);
            if (l_seed_str)
                l_net_pvt->seed_nodes_hosts[l_idx] = s_net_resolve_host(l_seed_str);
        }
        struct request_link_info *l_info = l_net_pvt->seed_nodes_hosts[l_idx];
        if (l_info && l_info->addr[0] && l_info->port) {
            if (a_index)
                *a_index = l_idx;
            if (a_host)
                *a_host = l_info->addr;
            if (a_port)
                *a_port = l_info->port;
            return 0;
        }
        if (l_net_pvt->seed_nodes_health) {
            s_net_seed_health_fail(&l_net_pvt->seed_nodes_health[l_idx]);
            log_it(L_DEBUG, "Balancer seed #%u cannot be resolved in net %s; cooling it down",
                   l_idx, a_net->pub.name);
        }
    }
    return -2; // every configured seed is cooling down or unresolvable right now
}

void dap_chain_net_balancer_seed_report(dap_chain_net_t *a_net, uint16_t a_index, bool a_success)
{
    if (!a_net)
        return;
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (!l_net_pvt->seed_nodes_health || a_index >= l_net_pvt->seed_nodes_count)
        return;
    s_net_seed_health_t *l_health = &l_net_pvt->seed_nodes_health[a_index];
    if (a_success) {
        atomic_store_explicit(&l_health->fail_count, 0, memory_order_relaxed);
        atomic_store_explicit(&l_health->retry_after, 0, memory_order_release);
        return;
    }
    s_net_seed_health_fail(l_health);
    log_it(L_DEBUG, "Balancer seed #%u failed in net %s; cooling down (%u failure(s))",
           a_index, a_net->pub.name,
           atomic_load_explicit(&l_health->fail_count, memory_order_relaxed));
}

dap_chain_node_info_t *dap_chain_net_get_my_node_info(dap_chain_net_t *a_net)
{
    dap_return_val_if_fail(a_net, NULL);
    return PVT(a_net)->node_info;
}

bool dap_chain_net_is_my_node_authorized(dap_chain_net_t *a_net)
{
    dap_return_val_if_fail(a_net, false);
    return dap_cluster_member_find_role(PVT(a_net)->nodes_cluster->role_cluster, &g_node_addr) == DAP_GDB_MEMBER_ROLE_ROOT;
}

dap_stream_node_addr_t *dap_chain_net_get_authorized_nodes(dap_chain_net_t *a_net, size_t *a_nodes_count)
{
    dap_return_val_if_fail(a_net, false);
    return dap_cluster_get_all_members_addrs(PVT(a_net)->nodes_cluster->role_cluster, a_nodes_count, DAP_GDB_MEMBER_ROLE_ROOT);
}

// Is the address listed as an authorized root in any chain config? Zerochain's
// authorized_nodes_addrs is the canonical root list; other chains are checked
// too so a network with a root list on another chain is still filtered.
static bool s_net_addr_is_authorized_root(dap_chain_net_t *a_net, const dap_stream_node_addr_t *a_addr)
{
    if (!a_net || !a_addr)
        return false;
    for (dap_chain_t *l_chain = a_net->pub.chains; l_chain; l_chain = l_chain->next) {
        for (uint16_t i = 0; i < l_chain->authorized_nodes_count; ++i) {
            if (l_chain->authorized_nodes_addrs[i].uint64 == a_addr->uint64)
                return true;
        }
    }
    return false;
}

int dap_chain_net_link_add(dap_chain_net_t *a_net, dap_stream_node_addr_t *a_addr, const char *a_host, uint16_t a_port)
{
    bool l_is_link_present = dap_link_manager_link_find(a_addr, a_net->pub.id.uint64);
    if (l_is_link_present || a_addr->uint64 == g_node_addr.uint64) {
        debug_if(l_is_link_present, L_DEBUG, "Link to addr "NODE_ADDR_FP_STR" is already persent in net %s", NODE_ADDR_FP_ARGS(a_addr), a_net->pub.name);
        return -3; // Link is already found for this net or link is to yourself
    }
    if (dap_link_manager_link_create(a_addr, a_net->pub.id.uint64)) {
        log_it(L_ERROR, "Can't create link to addr " NODE_ADDR_FP_STR, NODE_ADDR_FP_ARGS(a_addr));
        return -1;
    }
    int rc = dap_link_manager_link_update(a_addr, a_host, a_port);
    if (rc)
        log_it(L_ERROR, "Can't update link to addr " NODE_ADDR_FP_STR, NODE_ADDR_FP_ARGS(a_addr));
    log_it(L_DEBUG, "Link "NODE_ADDR_FP_STR" successfully added", NODE_ADDR_FP_ARGS(a_addr));
    return rc;
}

/**
 * @brief s_link_manager_callback_connected
 * @param a_node_client
 * @param a_arg
 */
static void s_link_manager_callback_connected(dap_link_t *a_link, uint64_t a_net_id)
{
// sanity check
    dap_return_if_pass(!a_link || !a_net_id);
// func work
    dap_chain_net_t * l_net = dap_chain_net_by_id((dap_chain_net_id_t){.uint64 = a_net_id});
    dap_return_if_pass(!l_net);

    debug_if(s_debug_more, L_NOTICE, "Established connection with %s."NODE_ADDR_FP_STR,l_net->pub.name,
           NODE_ADDR_FP_ARGS_S(a_link->addr));

    s_net_control_event_emit_async(l_net, DAP_CHAIN_NET_CONTROL_EVENT_LINK_CONNECTED, 0);
    dap_stream_ch_chain_net_pkt_hdr_t l_announce = { .version = DAP_STREAM_CH_CHAIN_NET_PKT_VERSION,
                                                     .net_id  = l_net->pub.id };
    if(dap_stream_ch_pkt_send_by_addr(&a_link->addr, DAP_STREAM_CH_CHAIN_NET_ID, DAP_STREAM_CH_CHAIN_NET_PKT_TYPE_ANNOUNCE,
                                   &l_announce, sizeof(l_announce))) {
                                   dap_link_manager_accounting_link_in_net(l_net->pub.id.uint64, &a_link->addr, false);
                                   }
}

static bool s_net_check_link_is_permanent(dap_chain_net_t *a_net, dap_stream_node_addr_t a_addr)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    for (uint16_t i = 0; i < l_net_pvt->permanent_links_addrs_count; i++) {
        if (l_net_pvt->permanent_links_addrs[i].uint64 == a_addr.uint64)
            return true;
    }
    return false;
}

/**
 * @brief s_link_manager_callback_disconnected
 * @param a_node_client
 * @param a_arg
 */

static bool s_link_manager_callback_disconnected(dap_link_t *a_link, uint64_t a_net_id, int a_links_count)
{
// sanity check
    dap_return_val_if_pass(!a_link, false);
// func work
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){.uint64 = a_net_id});
    dap_return_val_if_pass(!l_net, false);
    bool l_link_is_permanent = s_net_check_link_is_permanent(l_net, a_link->addr);
    log_it(L_INFO, "%s."NODE_ADDR_FP_STR" can't connect for now. %s", l_net->pub.name,
            NODE_ADDR_FP_ARGS_S(a_link->addr),
            l_link_is_permanent ? "Setting reconnection pause for it." : "Dropping it.");
    s_net_control_event_emit_async(l_net, DAP_CHAIN_NET_CONTROL_EVENT_LINKS_COUNT_CHANGED, a_links_count);
    return l_link_is_permanent;
}

/**
 * @brief s_link_manager_callback_error
 * @param a_node_client
 * @param a_error
 * @param a_arg
 */
static void s_link_manager_callback_error(dap_link_t *a_link, uint64_t a_net_id, int a_error)
{
// sanity check
    dap_return_if_pass(!a_link);
// func work
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){.uint64 = a_net_id});
    log_it(L_WARNING, "Can't establish link with %s."NODE_ADDR_FP_STR,
           l_net ? l_net->pub.name : "(unknown)", NODE_ADDR_FP_ARGS_S(a_link->addr));
    if (l_net){
        struct json_object *l_json = dap_chain_net_states_json_collect(l_net, dap_config_get_item_int32_default(g_config, "cli-server", "version", 1));
        char l_err_str[DAP_HOSTADDR_STRLEN + 80];
        snprintf(l_err_str, sizeof(l_err_str)
                     , "Link " NODE_ADDR_FP_STR " [%s] can't be established, errno %d"
                     , NODE_ADDR_FP_ARGS_S(a_link->addr), a_link->uplink.client->link_info.uplink_addr, a_error);
        json_object_object_add(l_json, dap_cli_server_get_version() == 1 ? "errorMessage" : "error_message", json_object_new_string(l_err_str));
        dap_notify_server_send_mt(json_object_get_string(l_json));
        json_object_put(l_json);
    }
}

/**
 * @brief Launch a connect with a link
 * @param a_net
 * @param a_link_node_info node parameters
 * @return list of dap_chain_node_info_t
 */
static int s_net_schedule_balancer_request(dap_chain_net_t *a_net, bool a_force_extra)
{
    uint16_t l_seed_index = UINT16_MAX;
    const char *l_seed_host = NULL;
    uint16_t l_seed_port = 0;
    int l_pick = dap_chain_net_balancer_seed_pick(a_net, &l_seed_index, &l_seed_host, &l_seed_port);
    if (l_pick) {
        if (l_pick == -1)
            log_it(L_ERROR, "No available links in net %s! Add them in net config", a_net->pub.name);
        else
            log_it(L_DEBUG, "All balancer seeds are cooling down in net %s, skipping request", a_net->pub.name);
        return l_pick == -1 ? -5 : 0;
    }
    dap_balancer_link_request_t *l_arg = DAP_NEW_Z(dap_balancer_link_request_t);
    if (!l_arg)
        return -4;
    l_arg->net = a_net;
    l_arg->host_addr = l_seed_host;
    l_arg->host_port = l_seed_port;
    l_arg->seed_index = l_seed_index;
    l_arg->force_extra = a_force_extra;
    l_arg->type = PVT(a_net)->balancer_type;
    dap_worker_t *l_worker = dap_worker_get_auto();
    if (!l_worker) {
        DAP_DELETE(l_arg);
        return -5;
    }
    dap_worker_exec_callback_on(l_worker, dap_chain_net_balancer_request, l_arg);
    return 0;
}

int s_link_manager_link_request(uint64_t a_net_id)
{
// sanity check
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){.uint64 = a_net_id});
    dap_return_val_if_pass(!l_net, -1);
// func work
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    if (l_net_pvt->state_target == NET_STATE_OFFLINE)
        return -2;
    if (l_net_pvt->state == NET_STATE_LINKS_PREPARE)
        s_net_control_event_emit_async(l_net, DAP_CHAIN_NET_CONTROL_EVENT_LINKS_CONNECTING, 0);
    return s_net_schedule_balancer_request(l_net, false);
}

static int s_link_manager_link_count_changed()
{
    int l_version = dap_cli_server_get_version();
    struct json_object *l_json = dap_chain_nets_info_json_collect(l_version);
    json_object_object_add(l_json, l_version == 1 ? "errorMessage" : "error_message", json_object_new_string(" ")); // regular notify has no error
    dap_notify_server_send_mt(json_object_get_string(l_json));
    json_object_put(l_json);
    return 0;
}

struct request_link_info *s_get_permanent_link_info(dap_chain_net_t *a_net, dap_chain_node_addr_t *a_address)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    for (uint16_t i = 0; i < l_net_pvt->permanent_links_addrs_count; ++i) {
        if (l_net_pvt->permanent_links_addrs[i].uint64 == a_address->uint64 &&
            i < l_net_pvt->permanent_links_hosts_count &&
            l_net_pvt->permanent_links_hosts[i] && l_net_pvt->permanent_links_hosts[i]->addr[0] &&
            l_net_pvt->permanent_links_hosts[i]->port)
            return l_net_pvt->permanent_links_hosts[i];
    }
    return NULL;
}

int s_link_manager_fill_net_info(dap_link_t *a_link)
{
// sanity check
    dap_return_val_if_pass(!a_link, -1);
// func work
    const char *l_host = NULL;
    uint16_t l_port = 0;
    struct request_link_info *l_permanent_link = NULL;
    for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next) {
        if ( dap_chain_net_get_state(l_net) > NET_STATE_OFFLINE && ( l_permanent_link = s_get_permanent_link_info(l_net, &a_link->addr) )) {
            l_host = l_permanent_link->addr;
            l_port = l_permanent_link->port;
            break;
        }
    }
    dap_chain_node_info_t *l_node_info = NULL;
    if (!l_host || !l_host[0] || !l_port) {
        for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next) {
            if (( l_node_info = dap_chain_node_info_read(net, &a_link->addr) ))
                break;
        }
        if (!l_node_info)
            return -3;
        l_host = l_node_info->ext_host;
        l_port = l_node_info->ext_port;
    }
    a_link->uplink.ready = !dap_link_manager_link_update(&a_link->addr, l_host, l_port);
    return DAP_DELETE(l_node_info), 0;
}

json_object *s_net_sync_status(dap_chain_net_t *a_net, int a_version)
{
    // sanity check
    dap_return_val_if_pass(!a_net, NULL);

    json_object *l_jobj_chains_array = json_object_new_object();
    dap_chain_t *l_chain = NULL;
    DL_FOREACH(a_net->pub.chains, l_chain) {
        json_object *l_jobj_chain = json_object_new_object();
        json_object *l_jobj_chain_status = NULL;
        json_object *l_jobj_percent = NULL;
        
        switch (l_chain->state) {
            case CHAIN_SYNC_STATE_ERROR:
                l_jobj_chain_status = json_object_new_string("error");
                break;
            case CHAIN_SYNC_STATE_IDLE:
                l_jobj_chain_status = json_object_new_string("idle");
                break;
            case CHAIN_SYNC_STATE_WAITING:
                l_jobj_chain_status = json_object_new_string("sync in process");
                break;
            case CHAIN_SYNC_STATE_SYNCED:
                l_jobj_chain_status = json_object_new_string("synced");
                break;
            default:
                l_jobj_chain_status = json_object_new_string("unknown");
                break;
        }
        // callback_count_atom takes the chain's counters lock (the DAG variant
        // takes events_mutex) - call it once per chain: 'percent' and
        // 'current' used to snapshot it twice and could even disagree.
        uint64_t l_atom_count = l_chain->callback_count_atom(l_chain);
        if (dap_chain_net_get_load_mode(a_net)) {
            char *l_percent_str = dap_strdup_printf("%d %c", l_chain->load_progress, '%');
            l_jobj_percent = json_object_new_string(l_percent_str);
            DAP_DELETE(l_percent_str);
        } else if (!l_chain->atom_num_last) {
            l_jobj_percent = json_object_new_string(" - %");
        } else {
            double l_percent = dap_min((double)l_atom_count * 100 / l_chain->atom_num_last, 100.0);
            char *l_percent_str = dap_strdup_printf("%.3f %c", l_percent, '%');
            l_jobj_percent = json_object_new_string(l_percent_str);
            DAP_DELETE(l_percent_str);
        }
        json_object *l_jobj_current = json_object_new_uint64(l_atom_count);
        json_object *l_jobj_total = json_object_new_uint64(l_chain->atom_num_last);
        json_object_object_add(l_jobj_chain, "status", l_jobj_chain_status);
        json_object_object_add(l_jobj_chain, "current", l_jobj_current);
        json_object_object_add(l_jobj_chain, a_version == 1 ? "in network" : "in_network", l_jobj_total);
        json_object_object_add(l_jobj_chain, "percent", l_jobj_percent);
        json_object_object_add(l_jobj_chains_array, l_chain->name, l_jobj_chain);

    }
    return l_jobj_chains_array;
}

void s_chain_net_states_to_json(dap_chain_net_t *a_net, json_object *a_json_out, int a_version) {
    json_object_object_add(a_json_out, "name", json_object_new_string((const char *) a_net->pub.name));
    json_object_object_add(a_json_out, a_version == 1 ? "networkState" : "network_state",
                           json_object_new_string(dap_chain_net_state_to_str_user(a_net)));
    json_object_object_add(a_json_out, a_version == 1 ? "targetState" : "target_state",
                           json_object_new_string(dap_chain_net_state_to_str(PVT(a_net)->state_target)));
    json_object_object_add(a_json_out, a_version == 1 ? "linksCount" : "links_count", json_object_new_int(0));
    json_object_object_add(a_json_out, a_version == 1 ? "activeLinksCount" : "active_links_count",
                           json_object_new_int(dap_link_manager_links_count(a_net->pub.id.uint64)));
    char l_node_addr_str[24] = {'\0'};
    int l_tmp = snprintf(l_node_addr_str, sizeof(l_node_addr_str), NODE_ADDR_FP_STR, NODE_ADDR_FP_ARGS_S(g_node_addr));
    json_object_object_add(a_json_out, a_version == 1 ? "nodeAddress" : "node_addr", json_object_new_string(l_tmp ? l_node_addr_str : "0000::0000::0000::0000"));
    if (PVT(a_net)->state == NET_STATE_SYNC_CHAINS) {
        json_object *l_json_sync_status = s_net_sync_status(a_net, a_version);
        json_object_object_add(a_json_out, "processed", l_json_sync_status);
    }
}

struct json_object *dap_chain_net_states_json_collect(dap_chain_net_t *a_net, int a_version) {
    json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string(a_version == 1 ? "NetInfo" : "net_info"));
    s_set_reply_text_node_status_json(a_net, l_json, a_version);
    s_chain_net_states_to_json(a_net, l_json, a_version);
    return l_json;
}

struct json_object *dap_chain_net_list_json_collect(int a_version){
    json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string(a_version == 1 ? "NetList" : "net_list"));
    json_object *l_json_networks = json_object_new_array();
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        json_object_array_add(l_json_networks, json_object_new_string(l_net->pub.name));
    }
    json_object_object_add(l_json, "networks", l_json_networks);
    return l_json;
}

struct json_object *dap_chain_nets_info_json_collect(int a_version){
    json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string(a_version == 1 ? "NetsInfo" : "nets_info"));
    json_object *l_json_networks = json_object_new_object();
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        json_object *l_jobj_net_info = json_object_new_object();
        s_set_reply_text_node_status_json(l_net, l_jobj_net_info, a_version);
        json_object_object_add(l_json_networks, l_net->pub.name, l_jobj_net_info);
    }
    json_object_object_add(l_json, "networks", l_json_networks);
    return l_json;
}

/**
 * @brief s_net_states_notify
 * @param l_net
 */
static void s_net_states_notify(dap_chain_net_t *a_net)
{
    int l_version = dap_cli_server_get_version();
    struct json_object *l_json = dap_chain_net_states_json_collect(a_net, l_version);
    json_object_object_add(l_json, l_version == 1 ? "errorMessage" : "error_message", json_object_new_string(" ")); // regular notify has no error
    dap_notify_server_send_mt(json_object_get_string(l_json));
    json_object_put(l_json);
}

/**
 * @brief s_net_states_notify
 * @param l_net
 */
static bool s_net_states_notify_timer_callback(UNUSED_ARG void *a_arg)
{
    int l_version = dap_cli_server_get_version();
    for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next) {
        struct json_object *l_json = dap_chain_net_states_json_collect(net, l_version);
        json_object_object_add(l_json, l_version == 1 ? "errorMessage" : "error_message", json_object_new_string(" ")); // regular notify has no error
        dap_notify_server_send_mt(json_object_get_string(l_json));
        json_object_put(l_json);
    }

    return true;
}

/**
 * @brief dap_chain_net_get_role
 * @param a_net
 * @return
 */
dap_chain_node_role_t dap_chain_net_get_role(dap_chain_net_t * a_net)
{
    return PVT(a_net)->node_role;
}

/**
 * @brief set node role
 * [root_master, root, archive, cell_master, master, full, light]
 * @param a_id
 * @param a_name
 * @param a_node_role
 * @return dap_chain_net_t*
 */
static dap_chain_net_t *s_net_new(const char *a_net_name, dap_config_t *a_cfg)
{
    dap_return_val_if_fail(a_cfg, NULL);
    const char  *l_net_name_str = dap_config_get_item_str_default(a_cfg, "general", "name", a_net_name),
                *l_net_id_str   = dap_config_get_item_str(a_cfg, "general", "id"),
                *a_node_role    = dap_config_get_item_str(a_cfg, "general", "node-role" ),
                *a_native_ticker= dap_config_get_item_str(a_cfg, "general", "native_ticker");
    dap_chain_net_id_t l_net_id;

    if(!a_node_role)
        return log_it(L_ERROR, "Can't create l_net, can't read node role config"), NULL;

    if(!l_net_name_str || !l_net_id_str || dap_chain_net_id_parse(l_net_id_str, &l_net_id))
        return log_it(L_ERROR, "Can't create l_net, can't read name or ID config"), NULL;

    dap_chain_net_t *l_net_sought = NULL;
    HASH_FIND_STR(s_nets_by_name, l_net_name_str, l_net_sought);
    if (!l_net_sought)
        HASH_FIND(hh2, s_nets_by_id, &l_net_id, sizeof(l_net_id), l_net_sought);
    if (l_net_sought) {
        log_it(L_ERROR, "Can't create net %s ID %"DAP_UINT64_FORMAT_U", an already existent net "
                        "%s ID %"DAP_UINT64_FORMAT_U" has the same name or ID.\n"\
                        "Please, fix your configs and restart node",
                        l_net_name_str, l_net_id.uint64, l_net_sought->pub.name,
                        l_net_sought->pub.id.uint64);
        return NULL;
    }
    dap_chain_net_t *l_ret = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(dap_chain_net_t, sizeof(dap_chain_net_t) + sizeof(dap_chain_net_pvt_t), NULL);
    PVT(l_ret)->node_info = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(dap_chain_node_info_t, sizeof(dap_chain_node_info_t) + DAP_HOSTADDR_STRLEN + 1, NULL, l_ret);

    l_ret->pub.id = l_net_id;
    if (strcmp (a_node_role, "root_master")==0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_ROOT_MASTER;
    } else if (strcmp( a_node_role,"root") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_ROOT;
    } else if (strcmp( a_node_role,"archive") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_ARCHIVE;
    } else if (strcmp( a_node_role,"cell_master") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_CELL_MASTER;
    }else if (strcmp( a_node_role,"master") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_MASTER;
    }else if (strcmp( a_node_role,"full") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_FULL;
    }else if (strcmp( a_node_role,"light") == 0){
        PVT(l_ret)->node_role.enums = NODE_ROLE_LIGHT;
    }else{
        log_it(L_ERROR,"Unknown node role \"%s\" for network '%s'", a_node_role, l_net_name_str);
        DAP_DELETE(l_ret);
        return NULL;
    }
    if (!( l_net_name_str ))
        return DAP_DELETE(l_ret), log_it(L_ERROR, "Invalid net name, check [general] \"name\" in netconfig"), NULL;
    dap_strncpy(l_ret->pub.name, l_net_name_str, sizeof(l_ret->pub.name));
    if (!( l_ret->pub.native_ticker = a_native_ticker )) {
        DAP_DELETE(l_ret);
        log_it(L_ERROR, "Invalid native ticker, check [general] \"native_ticker\" in %s.cfg",
                        l_net_name_str);
        return NULL;
    }
    log_it (L_NOTICE, "Node role \"%s\" selected for network '%s'", a_node_role, l_net_name_str);
    
    if ( dap_chain_policy_net_add(l_ret->pub.id, a_cfg) ) {
        log_it(L_ERROR, "Can't add net %s to policy module", l_ret->pub.name);
        DAP_DELETE(l_ret);
        return NULL;
    }
    
    l_ret->pub.config = a_cfg;
    l_ret->pub.gdb_groups_prefix
        = dap_config_get_item_str_default( a_cfg, "general", "gdb_groups_prefix", dap_config_get_item_str(a_cfg, "general", "name") );
    HASH_ADD_STR(s_nets_by_name, pub.name, l_ret);
    HASH_ADD(hh2, s_nets_by_id, pub.id, sizeof(dap_chain_net_id_t), l_ret);
    return l_ret;
}

bool s_net_disk_load_notify_callback(UNUSED_ARG void *a_arg) {
    json_object *json_obj = json_object_new_object();
    json_object_object_add(json_obj, "class", json_object_new_string("nets_init"));
    json_object *l_jobj_nets = json_object_new_object();
    for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next) {
        json_object *json_chains = json_object_new_object();
        for (dap_chain_t *l_chain = net->pub.chains; l_chain; l_chain = l_chain->next) {
            json_object *l_jobj_chain_info = json_object_new_object();
            json_object_object_add(l_jobj_chain_info, "count_atoms", json_object_new_int(l_chain->callback_count_atom(l_chain)));
            json_object_object_add(l_jobj_chain_info, "load_process", json_object_new_int(l_chain->load_progress));
            json_object_object_add(json_chains, l_chain->name, l_jobj_chain_info);
            log_it(L_DEBUG, "Loading net \"%s\", chain \"%s\", ID 0x%016"DAP_UINT64_FORMAT_x " [%d%%]",
                            net->pub.name, l_chain->name, l_chain->id.uint64, l_chain->load_progress);
        }
        json_object_object_add(l_jobj_nets, net->pub.name, json_chains);
    }
    json_object_object_add(json_obj, "nets", l_jobj_nets);
    dap_notify_server_send_mt(json_object_get_string(json_obj));
    json_object_put(json_obj);
    s_net_states_notify_timer_callback(NULL);
    return true;
}

/**
 * @brief
 * load network config settings
 */
int dap_chain_net_load_all(void)
{
    if ( dap_config_get_item_bool_default(g_config, "server", "enabled", false) ) {
        char l_local_ip[INET6_ADDRSTRLEN] = { '\0' };
        uint16_t l_in_port = 0;
        const char **l_listening = dap_config_get_array_str(g_config, "server", DAP_CFG_PARAM_LISTEN_ADDRS, NULL);
        if ( l_listening ) {
            if ( dap_net_parse_config_address(*l_listening, l_local_ip, &l_in_port, NULL, NULL) < 0 )
                log_it(L_ERROR, "Invalid server IP address, check [server] section in cellframe-node.cfg");
            else {
                // power of short-circuit
                if ( l_in_port || ( l_in_port = dap_config_get_item_int16_default(g_config, "server", DAP_CFG_PARAM_LEGACY_PORT, 8079 ))) {
                    s_server_enabled = true;
                    log_it(L_INFO, "Server is enabled on [%s : %u]", l_local_ip, l_in_port);
                }
            }
        }
    }
    uint16_t l_nets_count = HASH_COUNT(s_nets_by_name);
    if (!l_nets_count)
        return log_it(L_ERROR, "No networks initialized!"), -1;
    // Every network exists now, so the state cache can be told which names are
    // networks: its scoped snapshot dump uses them to keep one network's
    // registries out of another network's file.
    {
        const char *l_net_names[l_nets_count];
        size_t l_n = 0;
        for (dap_chain_net_t *l_it = s_nets_by_name; l_it && l_n < l_nets_count; l_it = l_it->hh.next)
            l_net_names[l_n++] = l_it->pub.name;
        dap_chain_state_cache_set_net_names(l_net_names, l_n);
    }
    // Fork compaction request ('block compact' left a compact.request next to the
    // cell): run it here, before any loader thread exists - every chain object is
    // built and its cell file is quiescent, so the rewrite cannot race the load.
    // The rewrite drops the chain state and the ledger snapshot, and this very
    // start rebuilds both from the compacted file.
    for (dap_chain_net_t *l_cnet = s_nets_by_name; l_cnet; l_cnet = l_cnet->hh.next)
        for (dap_chain_t *l_cchain = l_cnet->pub.chains; l_cchain; l_cchain = l_cchain->next)
            dap_chain_cs_blocks_compact_on_request(l_cchain);
    pthread_t l_tids[l_nets_count];
    size_t l_started = 0;
    int l_ret = 0;
    dap_timerfd_t *l_load_notify_timer = dap_timerfd_start(5000, (dap_timerfd_callback_t)s_net_disk_load_notify_callback, NULL);
    for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next) {
        int l_rc = pthread_create(&l_tids[l_started], NULL, s_net_load, l_net);
        if (l_rc) {
            log_it(L_ERROR, "Can't start loading network %s: %s", l_net->pub.name, dap_strerror(l_rc));
            l_ret = -l_rc;
            break;
        }
        ++l_started;
    }
    for (size_t i = 0; i < l_started; ++i) {
        void *l_result = NULL;
        int l_rc = pthread_join(l_tids[i], &l_result);
        if (l_rc) {
            log_it(L_ERROR, "Can't join network loader: %s", dap_strerror(l_rc));
            if (!l_ret)
                l_ret = -l_rc;
        } else if (l_result && !l_ret) {
            l_ret = (int)(intptr_t)l_result;
        }
    }
    if (l_load_notify_timer)
        dap_timerfd_delete_mt(l_load_notify_timer->worker, l_load_notify_timer->esocket_uuid);
    return l_ret;
}

dap_string_t* dap_cli_list_net()
{
    dap_string_t *l_string_ret = dap_string_new("");
    dap_string_append(l_string_ret, "Available networks and chains:\n");
    for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next) {
        dap_string_append_printf(l_string_ret, "\t%s:\n", net->pub.name);
        dap_chain_t *l_chain = net->pub.chains;
        while (l_chain) {
            dap_string_append_printf( l_string_ret, "\t\t%s\n", l_chain->name );
            l_chain = l_chain->next;
        }
    }
    return l_string_ret;
}

static void s_set_reply_text_node_status_json(dap_chain_net_t *a_net, json_object *a_json_out, int a_version) {
    if (!a_net || !a_json_out)
        return;
    json_object *l_jobj_net_name  = json_object_new_string(a_net->pub.name);
    json_object_object_add(a_json_out, "net", l_jobj_net_name);
    const char *l_role_str = dap_chain_node_role_to_str(dap_chain_net_get_role(a_net));
    if (l_role_str)
        json_object_object_add(a_json_out, "node_role", json_object_new_string(l_role_str));
    dap_chain_node_addr_t l_cur_node_addr = { 0 };
    l_cur_node_addr.uint64 = dap_chain_net_get_cur_addr_int(a_net);
    json_object *l_jobj_cur_node_addr;
    if(!l_cur_node_addr.uint64) {
        l_jobj_cur_node_addr = json_object_new_string("not defined");
    } else {
        char *l_cur_node_addr_str = dap_strdup_printf(NODE_ADDR_FP_STR,NODE_ADDR_FP_ARGS_S(l_cur_node_addr));
        l_jobj_cur_node_addr = json_object_new_string(l_cur_node_addr_str);
        DAP_DELETE(l_cur_node_addr_str);
    }
    if (!l_jobj_cur_node_addr) {
        return ;
    }
    json_object_object_add(a_json_out, "current_addr", l_jobj_cur_node_addr);
    if (PVT(a_net)->state != NET_STATE_OFFLINE) {
        json_object *l_jobj_links = json_object_new_object();
        json_object *l_jobj_active_links = json_object_new_uint64(dap_link_manager_links_count(a_net->pub.id.uint64));
        json_object *l_jobj_required_links = json_object_new_uint64(dap_link_manager_required_links_count(a_net->pub.id.uint64));
        json_object_object_add(l_jobj_links, "active", l_jobj_active_links);
        json_object_object_add(l_jobj_links, "required", l_jobj_required_links);
        json_object_object_add(a_json_out, "links", l_jobj_links);
    }

    json_object *l_json_sync_status = s_net_sync_status(a_net, a_version);
    json_object_object_add(a_json_out, "processed", l_json_sync_status);

    json_object *l_jobj_states = json_object_new_object();
    json_object *l_jobj_current_states = json_object_new_string(dap_chain_net_state_to_str_user(a_net));
    json_object *l_jobj_target_states = json_object_new_string(c_net_states[PVT(a_net)->state_target]);
    json_object_object_add(l_jobj_states, "current", l_jobj_current_states);
    json_object_object_add(l_jobj_states, "target", l_jobj_target_states);
    json_object_object_add(a_json_out, "states", l_jobj_states);
}

void s_set_reply_text_node_status(void **a_str_reply, dap_chain_net_t * a_net){
    char* l_node_address_text_block = NULL;
    dap_chain_node_addr_t l_cur_node_addr = { 0 };
    l_cur_node_addr.uint64 = dap_chain_net_get_cur_addr_int(a_net);
    if(!l_cur_node_addr.uint64)
        l_node_address_text_block = dap_strdup_printf(", cur node address not defined");
    else
        l_node_address_text_block = dap_strdup_printf(", cur node address " NODE_ADDR_FP_STR,NODE_ADDR_FP_ARGS_S(l_cur_node_addr));

    char* l_sync_current_link_text_block = NULL;
    if (PVT(a_net)->state != NET_STATE_OFFLINE)
        l_sync_current_link_text_block = dap_strdup_printf(", active links %zu from %u",
                                                           dap_link_manager_links_count(a_net->pub.id.uint64), 0);
    dap_cli_server_cmd_set_reply_text(a_str_reply,
                                      "Network \"%s\" has state %s (target state %s)%s%s",
                                      a_net->pub.name, c_net_states[PVT(a_net)->state],
                                      c_net_states[PVT(a_net)->state_target],
                                      (l_sync_current_link_text_block)? l_sync_current_link_text_block: "",
                                      l_node_address_text_block
                                      );
    DAP_DELETE(l_sync_current_link_text_block);
    DAP_DELETE(l_node_address_text_block);
}
/**
 * @brief reload ledger
 * command cellframe-node-cli net -net <network_name> ledger reload
 * @param l_net
 * @return true
 * @return false
 */
static void s_token_datum_reg_purge_chain(dap_chain_t *a_chain);

void dap_chain_net_purge(dap_chain_net_t *l_net)
{
    dap_chain_net_srv_stake_purge(l_net);
    dap_chain_net_decree_deinit(l_net);
    dap_ledger_purge(l_net->pub.ledger, false);
    dap_chain_wallet_cache_invalidate_net(l_net->pub.id);
    // dap_ledger_purge fires no tx notifiers: poll state and the token datum
    // registry would survive the wipe and desync (duplicate polls, stale tokens)
    dap_chain_net_srv_voting_purge_net(l_net->pub.id);
    dap_chain_net_srv_dex_purge_net(l_net);
    {   // per-chain registry purge (same hook dap_chain_net_delete already has)
        dap_chain_t *l_c = NULL;
        DL_FOREACH(l_net->pub.chains, l_c)
            s_token_datum_reg_purge_chain(l_c);
    }
    // The chains loaded below carry anchor datums, and an anchor is verified against the signer
    // keys of the network decree - so the decree has to exist again before the reload, not after
    // it: creating it only at the end of this function made the first anchor datum dereference a
    // NULL decree and kill the node (reproduced with `net -net <net> ledger reload`).
    dap_chain_net_decree_init(l_net);
    dap_chain_t *l_chain = NULL;
    DL_FOREACH(l_net->pub.chains, l_chain) {
        if (l_chain->callback_purge) {
            l_chain->callback_purge(l_chain);
        }
        if (!dap_strcmp(dap_chain_get_cs_type(l_chain), "esbocs")) {
            dap_chain_esbocs_set_min_validators_count(l_chain, 0);
        }
        dap_chain_load_all(l_chain);
        l_net->pub.fee_value = uint256_0;
        l_net->pub.fee_addr = c_dap_chain_addr_blank;
    }
    DL_FOREACH(l_net->pub.chains, l_chain) {
        if (l_chain->callback_atom_add_from_treshold) {
            while (l_chain->callback_atom_add_from_treshold(l_chain, NULL))
                debug_if(s_debug_more, L_DEBUG, "Added atom from treshold");
        }
    }
}

/**
 * @brief update ledger cache at once
 * if you node build need ledger cache one time reload, uncomment this function
 * iat the end of s_net_init
 * @param l_net network object
 * @return true
 * @return false
 */
static bool s_chain_net_reload_ledger_cache_once(dap_chain_net_t *l_net)
{
    if (!l_net)
        return false;
    // create directory for cache checking file (cellframe-node/cache)
    char *l_cache_dir = dap_strdup_printf( "%s/%s", g_sys_dir_path, "cache");
    if (dap_mkdir_with_parents(l_cache_dir) != 0) {
        log_it(L_WARNING,"Error during disposable cache check file creation");
        DAP_DELETE(l_cache_dir);
        return false;
    }
    // Check the file with provided UUID. Change this UUID to automatically reload cache on next node startup
    char *l_cache_file = dap_strdup_printf( "%s/%s.cache", l_cache_dir, DAP_LEDGER_CACHE_RELOAD_ONCE_UUID);
    DAP_DELETE(l_cache_dir);
    // create file, if it not presented. If file exists, ledger cache operation is stopped
    if (dap_file_simple_test(l_cache_file)) {
        log_it(L_NOTICE, "Cache file '%s' already exists", l_cache_file);
        DAP_DELETE(l_cache_file);
        return false;
    }

    static FILE *s_cache_file = NULL;
    s_cache_file = fopen(l_cache_file, "a");
    if(!s_cache_file) {
        s_cache_file = fopen(l_cache_file, "w");
        if (!s_cache_file) {
            log_it(L_ERROR, "Can't open cache file %s for one time ledger cache reloading."
                "Please, do it manually using command"
                "'cellframe-node-cli net -net <network_name>> ledger reload'", l_cache_file);
            return -1;
        }
    }
    fclose(s_cache_file);
    DAP_DELETE(l_cache_file);
    return true;
}


/**
 * @brief
 * register net* command in cellframe-node-cli interface
 * @param argc arguments count
 * @param argv arguments value
 * @param arg_func
 * @param str_reply
 * @return
 */
// Owns the reload request until the timer fires: the network may be gone by then, so the
// callback looks it up by id instead of keeping a pointer.
static void s_chain_net_reload_timer(void *a_arg)
{
    dap_return_if_fail(a_arg);
    dap_chain_net_id_t l_net_id = *(dap_chain_net_id_t *)a_arg;
    DAP_DELETE(a_arg);
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_net_id);
    if (!l_net) {
        log_it(L_WARNING, "Network to reload is no longer there");
        return;
    }
    if (!PVT(l_net)->reload_scheduled)   // a second request would overlap with this one
        return;
    int l_state = dap_chain_net_stop(l_net);
    dap_usleep(1000 * 1000);        // let the network go offline before the ledger is purged
    dap_chain_net_purge(l_net);
    if (l_state)
        dap_chain_net_start(l_net);
    PVT(l_net)->reload_scheduled = false;
}

/**
 * @brief Reloads a network (stop, purge the ledger, start) on a timer instead of in place.
 *
 * The reload tears the network - and the answer to the command that asked for it - down, so a
 * CLI handler answers first and the reload follows a second later.
 */
bool dap_chain_net_reload_async(dap_chain_net_t *a_net)
{
    dap_return_val_if_fail(a_net, false);
    if (PVT(a_net)->reload_scheduled) {
        log_it(L_WARNING, "Network %s is already being reloaded, request ignored", a_net->pub.name);
        return false;
    }
    dap_chain_net_id_t *l_net_id = DAP_NEW_Z(dap_chain_net_id_t);
    dap_return_val_if_fail(l_net_id, false);
    *l_net_id = a_net->pub.id;
    PVT(a_net)->reload_scheduled = true;
    if (dap_proc_thread_timer_add_pri(NULL, s_chain_net_reload_timer, l_net_id, 1000, true,
                                      DAP_QUEUE_MSG_PRIORITY_NORMAL)) {
        PVT(a_net)->reload_scheduled = false;
        DAP_DELETE(l_net_id);
        return false;
    }
    return true;
}

static int s_cli_net(int argc, char **argv, void **reply, int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) reply;
    json_object *l_jobj_return = json_object_new_object();
    if (!l_jobj_return) {
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    int arg_index = 1;
    dap_chain_net_t * l_net = NULL;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        json_object_put(l_jobj_return);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_HASH, "%s", "invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_HASH;

    }

    // command 'list'
    const char * l_list_cmd = NULL;

    if(dap_cli_server_cmd_find_option_val(argv, arg_index, dap_min(argc, arg_index + 1), "list", &l_list_cmd) != 0 ) {
        if (dap_strcmp(l_list_cmd,"chains")==0){
            const char * l_net_str = NULL;
            dap_chain_net_t* l_net = NULL;
            if (dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-net", &l_net_str) && !l_net_str) {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_PARAMETER_NET_REQUIRE, "%s", "Parameter '-net' require <net name>");
                return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_PARAMETER_NET_REQUIRE;
            }

            l_net = dap_chain_net_by_name(l_net_str);
            if (l_net_str && !l_net) {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_WRONG_NET, "%s", "Wrong <net name>, use 'net list' "
                                                                         "command to display a list of available networks");
                return DAP_CHAIN_NET_JSON_RPC_WRONG_NET;
            }

            if (l_net){
                json_object *l_jobj_net_name = json_object_new_string(l_net->pub.name);
                json_object *l_jobj_chains = json_object_new_array();
                if (!l_jobj_net_name || !l_jobj_chains) {
                    json_object_put(l_jobj_return);
                    json_object_put(l_jobj_net_name);
                    json_object_put(l_jobj_chains);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                dap_chain_t * l_chain = l_net->pub.chains;
                while (l_chain) {
                    json_object *l_jobj_chain_name = json_object_new_string(l_chain->name);
                    if (!l_jobj_chain_name) {
                        json_object_put(l_jobj_return);
                        json_object_put(l_jobj_net_name);
                        json_object_put(l_jobj_chains);
                        json_object_put(l_jobj_chain_name);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_array_add(l_jobj_chains, l_jobj_chain_name);
                    l_chain = l_chain->next;
                }
                json_object_object_add(l_jobj_return, "net", l_jobj_net_name);
                json_object_object_add(l_jobj_return, "chains", l_jobj_chains);
            }else{
                json_object *l_jobj_networks = json_object_new_array();
                for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next) {
                    json_object *l_jobj_network = json_object_new_object();
                    json_object *l_jobj_chains = json_object_new_array();
                    json_object *l_jobj_network_name = json_object_new_string(l_net->pub.name);
                    if (!l_jobj_network || !l_jobj_chains || !l_jobj_network_name) {
                        json_object_put(l_jobj_return);
                        json_object_put(l_jobj_network);
                        json_object_put(l_jobj_chains);
                        json_object_put(l_jobj_network_name);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_object_add(l_jobj_network, "name", l_jobj_network_name);

                    dap_chain_t * l_chain = l_net->pub.chains;
                    while (l_chain) {
                        json_object *l_jobj_chain = json_object_new_object();
                        json_object *l_jobj_chain_name = json_object_new_string(l_chain->name);
                        if (!l_jobj_chain || !l_jobj_chain_name) {
                            json_object_put(l_jobj_return);
                            json_object_put(l_jobj_network);
                            json_object_put(l_jobj_chains);
                            json_object_put(l_jobj_chain);
                            json_object_put(l_jobj_chain_name);
                            dap_json_rpc_allocation_error(*a_json_arr_reply);
                            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                        }
                        json_object_object_add(l_jobj_chain, "name", l_jobj_chain_name);
                        if (l_chain->default_datum_types_count) {
                            json_object *l_jobj_default_types = json_object_new_array();
                            if (!l_jobj_default_types) {
                                json_object_put(l_jobj_return);
                                json_object_put(l_jobj_chain);
                                json_object_put(l_jobj_chains);
                                json_object_put(l_jobj_network);
                                json_object_put(l_jobj_networks);
                                dap_json_rpc_allocation_error(*a_json_arr_reply);
                                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                            }
                            for (uint16_t i = 0; i < l_chain->default_datum_types_count; i++) {
                                json_object *l_jobj_type_str = json_object_new_string(dap_chain_type_to_str(l_chain->default_datum_types[i]));
                                if (!l_jobj_type_str) {
                                    json_object_put(l_jobj_return);
                                    json_object_put(l_jobj_default_types);
                                    json_object_put(l_jobj_chain);
                                    json_object_put(l_jobj_chains);
                                    json_object_put(l_jobj_network);
                                    json_object_put(l_jobj_networks);
                                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                                }
                                json_object_array_add(l_jobj_default_types, l_jobj_type_str);
                            }
                            json_object_object_add(l_jobj_chain, "default_types", l_jobj_default_types);
                        }
                        json_object_array_add(l_jobj_chains, l_jobj_chain);
                        l_chain = l_chain->next;
                    }
                    json_object_object_add(l_jobj_network, "chain", l_jobj_chains);
                    json_object_array_add(l_jobj_networks, l_jobj_network);
                }
                json_object_object_add(l_jobj_return, "networks", l_jobj_networks);
            }
        }else{
            // plug for wrong command arguments
            if (argc > 2) {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_MANY_ARGUMENT_FOR_COMMAND_NET_LIST, "%s",
                                       "To many arguments for 'net list' command see help");
                return DAP_CHAIN_NET_JSON_RPC_MANY_ARGUMENT_FOR_COMMAND_NET_LIST;
            }

            json_object *l_jobj_networks = json_object_new_array();
            // show list of nets
            for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next) {
                json_object *l_jobj_network_name = json_object_new_string(l_net->pub.name);
                json_object_array_add(l_jobj_networks, l_jobj_network_name);
            }
            json_object_object_add(l_jobj_return, "networks", l_jobj_networks);
        }
        json_object_array_add(*reply, l_jobj_return);
        return 0;
    }

    int l_ret = dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index, argc, argv, NULL, &l_net,
                                                                       CHAIN_TYPE_INVALID);

    if ( l_net ) {
        const char *l_sync_str = NULL;
        const char *l_links_str = NULL;
        const char *l_go_str = NULL;
        const char *l_get_str = NULL;
        const char *l_stats_str = NULL;
        const char *l_ca_str = NULL;
        const char *l_ledger_str = NULL;
        const char *l_list_str = NULL;
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "sync", &l_sync_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "link", &l_links_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "go", &l_go_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "get", &l_get_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "stats", &l_stats_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "ca", &l_ca_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "ledger", &l_ledger_str);
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "poa_certs", &l_list_str);

        const char * l_sync_mode_str = "updates";
        dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-mode", &l_sync_mode_str);
        if (l_stats_str) {
            char l_from_str_new[50], l_to_str_new[50];
            const char c_time_fmt[]="%Y-%m-%d_%H:%M:%S";
            struct tm l_from_tm = {}, l_to_tm = {};
            if (strcmp(l_stats_str,"tx") == 0) {
                const char *l_to_str = NULL;
                const char *l_from_str = NULL;
                const char *l_prev_day_str = NULL;
                // Read from/to time
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-from", &l_from_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-to", &l_to_str);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-prev_day", &l_prev_day_str);
                time_t l_ts_now = time(NULL);
                if (l_from_str) {
                    strptime( (char *)l_from_str, c_time_fmt, &l_from_tm );
                    if (l_to_str) {
                        strptime( (char *)l_to_str, c_time_fmt, &l_to_tm );
                    } else { // If not set '-to' - we set up current time
                        localtime_r(&l_ts_now, &l_to_tm);
                    }
                } else if (l_prev_day_str) {
                    localtime_r(&l_ts_now, &l_to_tm);
                    double l_days = strtod(l_prev_day_str, NULL);
                    l_ts_now -= (time_t)(l_days * 86400);
                    localtime_r(&l_ts_now, &l_from_tm );
                } else if ( l_from_str == NULL ) { // If not set '-from' we set up current time minus 60 seconds
                    localtime_r(&l_ts_now, &l_to_tm);
                    l_ts_now -= 86400;
                    localtime_r(&l_ts_now, &l_from_tm );
                }
                // Form timestamps from/to
                time_t l_from_ts = mktime(&l_from_tm);
                time_t l_to_ts = mktime(&l_to_tm);
                // Produce strings
                strftime(l_from_str_new, sizeof(l_from_str_new), c_time_fmt,&l_from_tm );
                strftime(l_to_str_new, sizeof(l_to_str_new), c_time_fmt,&l_to_tm );
                json_object *l_jobj_stats = json_object_new_object();
                if (!l_jobj_stats) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object *l_jobj_from = json_object_new_string(l_from_str_new);
                json_object *l_jobj_to = json_object_new_string(l_to_str_new);
                if (!l_jobj_from || !l_jobj_to) {
                    json_object_put(l_jobj_return);
                    json_object_put(l_jobj_stats);
                    json_object_put(l_jobj_from);
                    json_object_put(l_jobj_to);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_stats, "from", l_jobj_from);
                json_object_object_add(l_jobj_stats, "to", l_jobj_to);
                log_it(L_INFO, "Calc TPS from %s to %s", l_from_str_new, l_to_str_new);
                uint64_t l_tx_count = dap_ledger_count_from_to ( l_net->pub.ledger, l_from_ts * 1000000000, l_to_ts * 1000000000);
                long double l_tpd = l_to_ts == l_from_ts ? 0 :
                                                     (long double) l_tx_count / (long double) ((long double)(l_to_ts - l_from_ts) / 86400);
                char *l_tpd_str = dap_strdup_printf("%.3Lf", l_tpd);
                json_object *l_jobj_tpd = json_object_new_string(l_tpd_str);
                DAP_DELETE(l_tpd_str);
                json_object *l_jobj_total = json_object_new_uint64(l_tx_count);
#ifdef DAP_TPS_TEST
                long double l_tps = l_to_ts == l_from_ts ? 0 :
                                                     (long double) l_tx_count / (long double) (long double)(l_to_ts - l_from_ts);
                char *l_tps_str = dap_strdup_printf("%.3Lf", l_tps);
                json_object *l_jobj_tps = json_object_new_string(l_tps_str);
                DAP_DELETE(l_tps_str);
                if (!l_jobj_tpd || !l_jobj_total || !l_jobj_tps) {
                    json_object_put(l_jobj_tps);
#else
                if (!l_jobj_tpd || !l_jobj_total) {
#endif
                    
                    json_object_put(l_jobj_return);
                    json_object_put(l_jobj_stats);
                    json_object_put(l_jobj_from);
                    json_object_put(l_jobj_to);
                    json_object_put(l_jobj_tpd);
                    json_object_put(l_jobj_total);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
#ifdef DAP_TPS_TEST
                json_object_object_add(l_jobj_stats, "transaction_per_sec", l_jobj_tps);
#endif
                json_object_object_add(l_jobj_stats, "transaction_per_day", l_jobj_tpd);
                json_object_object_add(l_jobj_stats, "total", l_jobj_total);
                json_object_object_add(l_jobj_return, "transaction_statistics", l_jobj_stats);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_STATS, "%s",
                 "Subcommand 'stats' requires one of parameter: tx");
                return DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_STATS;
            }
        } else if ( l_go_str){
            json_object *l_jobj_net = json_object_new_string(l_net->pub.name);
            json_object *l_jobj_current_status = json_object_new_string(c_net_states[PVT(l_net)->state]);
            if (!l_jobj_net || !l_jobj_current_status) {
                json_object_put(l_jobj_return);
                json_object_put(l_jobj_net);
                json_object_put(l_jobj_current_status);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            json_object_object_add(l_jobj_return, "net", l_jobj_net);
            json_object_object_add(l_jobj_return, "current", l_jobj_current_status);
            if ( strcmp(l_go_str,"online") == 0 ) {
                dap_chain_net_set_flag_sync_from_zero(l_net, !dap_strcmp(l_sync_mode_str, "all"));
                json_object *l_jobj_to = json_object_new_string(c_net_states[NET_STATE_ONLINE]);
                if (!l_jobj_to) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "to", l_jobj_to);
                if (dap_chain_net_state_go_to(l_net, NET_STATE_ONLINE)) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START, "%s",
                                            "Can't change state of loading network\n");
                    return DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START;
                }
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if ( strcmp(l_go_str,"offline") == 0 ) {
                json_object *l_jobj_to = json_object_new_string(c_net_states[NET_STATE_OFFLINE]);
                if (!l_jobj_to) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "to", l_jobj_to);
                if ( dap_chain_net_state_go_to(l_net, NET_STATE_OFFLINE) ) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START, "%s",
                                            "Can't change state of loading network\n");
                    return DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START;
                }
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if (strcmp(l_go_str, "sync") == 0) {
                dap_chain_net_set_flag_sync_from_zero(l_net, !dap_strcmp(l_sync_mode_str, "all"));
                json_object *l_jobj_to = json_object_new_string("resynchronizing");
                if (!l_jobj_to) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "start", l_jobj_to);
                if (PVT(l_net)->state_target == NET_STATE_ONLINE)
                    l_ret = dap_chain_net_state_go_to(l_net, NET_STATE_ONLINE);
                else
                    l_ret = dap_chain_net_state_go_to(l_net, NET_STATE_SYNC_CHAINS);
                if (l_ret) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START, "%s",
                                            "Can't change state of loading network\n");
                    return DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START;
                }
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_GO, "%s",
                                       "Subcommand 'go' requires one of parameters: online, offline, sync\n");
                return DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETER_COMMAND_GO;
            }
        } else if ( l_get_str){
            if ( strcmp(l_get_str,"status") == 0 ) {
                json_object *l_jobj = json_object_new_object();
                s_set_reply_text_node_status_json(l_net, l_jobj, a_version);
                if (!l_jobj) {
                    json_object_put(l_jobj_return);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "status", l_jobj);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if ( strcmp(l_get_str, "fee") == 0) {
                json_object *l_jobj_fees = json_object_new_object();
                json_object *l_jobj_network_name = json_object_new_string(l_net->pub.name);
                if (!l_jobj_fees || !l_jobj_network_name) {
                    json_object_put(l_jobj_return);
                    json_object_put(l_jobj_fees);
                    json_object_put(l_jobj_network_name);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_fees, "network", l_jobj_network_name);
                // Network fee
                uint256_t l_network_fee = {};
                dap_chain_addr_t l_network_fee_addr = {};
                dap_chain_net_tx_get_fee(l_net->pub.id, &l_network_fee, &l_network_fee_addr);
                const char *l_network_fee_coins_str, *l_network_fee_balance_str =
                    dap_uint256_to_char(l_network_fee, &l_network_fee_coins_str);
                json_object *l_jobj_network =  json_object_new_object();
                json_object *l_jobj_fee_coins = json_object_new_string(l_network_fee_coins_str);
                json_object *l_jobj_fee_balance = json_object_new_string(l_network_fee_balance_str);
                json_object *l_jobj_native_ticker = json_object_new_string(l_net->pub.native_ticker);
                json_object *l_jobj_fee_addr = json_object_new_string(dap_chain_addr_to_str_static(&l_network_fee_addr));
                if (!l_jobj_network || !l_jobj_fee_coins || !l_jobj_fee_balance || !l_jobj_native_ticker || !l_jobj_fee_addr) {
                    json_object_put(l_jobj_fees);
                    json_object_put(l_jobj_network);
                    json_object_put(l_jobj_fee_coins);
                    json_object_put(l_jobj_fee_balance);
                    json_object_put(l_jobj_native_ticker);
                    json_object_put(l_jobj_fee_addr);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_network, "coins", l_jobj_fee_coins);
                json_object_object_add(l_jobj_network, "balance", l_jobj_fee_balance);
                json_object_object_add(l_jobj_network, "ticker", l_jobj_native_ticker);
                json_object_object_add(l_jobj_network, "addr", l_jobj_fee_addr);
                json_object_object_add(l_jobj_fees, "network", l_jobj_network);
                //Get validators fee
                json_object *l_jobj_validators = dap_chain_net_srv_stake_get_fee_validators_json(l_net);
                if (!l_jobj_validators) {
                    json_object_put(l_jobj_fees);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                //Get services fee
                json_object *l_jobj_xchange = dap_chain_net_srv_xchange_print_fee_json(l_net); //Xchaneg fee
                if (!l_jobj_xchange) {
                    json_object_put(l_jobj_validators);
                    json_object_put(l_jobj_fees);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_fees, "validators", l_jobj_validators);
                json_object_object_add(l_jobj_fees, "xchange", l_jobj_xchange);
                json_object_object_add(l_jobj_return, "fees", l_jobj_fees);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if (strcmp(l_get_str,"id") == 0 ){
                json_object *l_jobj_net_name = json_object_new_string(l_net->pub.name);
                char *l_id_str = dap_strdup_printf("0x%016"DAP_UINT64_FORMAT_X, l_net->pub.id.uint64);
                json_object *l_jobj_id = json_object_new_string(l_id_str);
                DAP_DELETE(l_id_str);
                if (!l_jobj_net_name || !l_jobj_id) {
                    json_object_put(l_jobj_net_name);
                    json_object_put(l_jobj_id);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "network", l_jobj_net_name);
                json_object_object_add(l_jobj_return, "id", l_jobj_id);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS,
                                       "Unknown \"%s\" subcommand, net get commands.", l_get_str);
                return DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS;
            }
        } else if ( l_links_str ){
            if ( strcmp(l_links_str,"list") == 0 ) {
                dap_cluster_t *l_net_cluster = dap_cluster_by_mnemonim(l_net->pub.name);
                if (!l_net_cluster) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_GET_CLUSTER, "%s", "Failed to obtain a cluster for "
                                                                                       "the specified network.");
                    return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_GET_CLUSTER;
                }
                json_object *l_jobj_links = dap_cluster_get_links_info_json(l_net_cluster);
                if (!l_jobj_links) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "links", l_jobj_links);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if ( strcmp(l_links_str,"add") == 0 ) {
                json_object *l_jobj_not_implemented = json_object_new_string("Not implemented");
                if (!l_jobj_not_implemented) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "add", l_jobj_not_implemented);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if ( strcmp(l_links_str,"del") == 0 ) {
                json_object *l_jobj_not_implemented = json_object_new_string("Not implemented");
                if (!l_jobj_not_implemented) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "del", l_jobj_not_implemented);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            }  else if ( strcmp(l_links_str,"info") == 0 ) {
                json_object *l_jobj_not_implemented = json_object_new_string("Not implemented");
                if (!l_jobj_not_implemented) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "info", l_jobj_not_implemented);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if ( strcmp (l_links_str,"disconnect_all") == 0 ){
                dap_chain_net_stop(l_net);
                json_object *l_jobj_ret = json_object_new_string("Stopped network");
                if (!l_jobj_ret) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_return, "message", l_jobj_ret);
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            }else {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_COMMAND_LINK, "%s",
                                       "Subcommand 'link' requires one of parameters: list, add, del, info, disconnect_all");
                return DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_COMMAND_LINK;
            }

        } else if( l_sync_str) {
            json_object *l_jobj_state_machine = json_object_new_object();
            json_object *l_jobj_requested = json_object_new_string("SYNC_ALL");
            json_object *l_jobj_current = json_object_new_string(c_net_states[PVT(l_net)->state]);
            if (!l_jobj_state_machine || !l_jobj_current) {
                json_object_put(l_jobj_state_machine);
                json_object_put(l_jobj_current);
                json_object_put(l_jobj_return);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            dap_chain_net_sync(l_net);
            if (!l_jobj_requested) {
                json_object_put(l_jobj_state_machine);
                json_object_put(l_jobj_current);
                json_object_put(l_jobj_return);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            json_object_object_add(l_jobj_state_machine, "current", l_jobj_current);
            json_object_object_add(l_jobj_state_machine, "requested", l_jobj_requested);
            json_object_object_add(l_jobj_return, "state_machine", l_jobj_state_machine);
            l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
        } else if (l_ca_str) {
            if (strcmp(l_ca_str, "add") == 0 ) {
                const char *l_cert_string = NULL, *l_hash_string = NULL;

                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-cert", &l_cert_string);
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-hash", &l_hash_string);

                if (!l_cert_string && !l_hash_string) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_CA_ADD, "%s",
                                           "One of -cert or -hash parameters is mandatory");
                    return DAP_CHAIN_NET_JSON_RPC_UNDEFINED_PARAMETERS_CA_ADD;
                }
                
                char *l_hash_hex_str = NULL;

                if (l_cert_string) {
                    dap_cert_t * l_cert = dap_cert_find_by_name(l_cert_string);
                    if (l_cert == NULL) {
                        json_object_put(l_jobj_return);
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_ADD,
                                               "Can't find \"%s\" certificate", l_cert_string);
                        return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_ADD;
                    }
                    if (l_cert->enc_key == NULL) {
                        json_object_put(l_jobj_return);
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_KEY_IN_CERT_CA_ADD,
                                               "No key found in \"%s\" certificate", l_cert_string);
                        return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_KEY_IN_CERT_CA_ADD;
                    }
                    // Get publivc key hash
                    size_t l_pub_key_size = 0;
                    uint8_t *l_pub_key = dap_enc_key_serialize_pub_key(l_cert->enc_key, &l_pub_key_size);;
                    if (l_pub_key == NULL) {
                        json_object_put(l_jobj_return);
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_SERIALIZE_PUBLIC_KEY_CERT_CA_ADD,
                                               "Can't serialize public key of certificate \"%s\"", l_cert_string);
                        return DAP_CHAIN_NET_JSON_RPC_CAN_SERIALIZE_PUBLIC_KEY_CERT_CA_ADD;
                    }
                    dap_chain_hash_fast_t l_pkey_hash;
                    dap_hash_fast(l_pub_key, l_pub_key_size, &l_pkey_hash);
                    DAP_DELETE(l_pub_key);
                    l_hash_hex_str = dap_chain_hash_fast_to_str_new(&l_pkey_hash);
                    //l_hash_base58_str = dap_enc_base58_encode_hash_to_str(&l_pkey_hash);
                } else {
                    l_hash_hex_str = !dap_strncmp(l_hash_string, "0x", 2) || !dap_strncmp(l_hash_string, "0X", 2)
                        ? dap_strdup(l_hash_string)
                        : dap_enc_base58_to_hex_str_from_str(l_hash_string);
                }
                const char c = '1';
                char *l_gdb_group_str = dap_chain_net_get_gdb_group_acl(l_net);
                if (!l_gdb_group_str) {
                    DAP_DELETE(l_hash_hex_str);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_ADD, "%s",
                                           "Database ACL group not defined for this network");
                    return DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_ADD;
                }
                if( l_hash_hex_str ){
                    l_ret = dap_global_db_set_sync(l_gdb_group_str, l_hash_hex_str, &c, sizeof(c), false );
                    DAP_DELETE(l_gdb_group_str);
                    if (l_ret) {
                        json_object_put(l_jobj_return);
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_SAVE_PUBLIC_KEY_IN_DATABASE,
                                               "Can't save public key hash %s in database", l_hash_hex_str);
                        DAP_DELETE(l_hash_hex_str);
                        return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_SAVE_PUBLIC_KEY_IN_DATABASE;
                    } else
                        DAP_DELETE(l_hash_hex_str);
                } else{
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_SAVE_PUBLIC_KEY_IN_DATABASE, "%s",
                                           "Can't save NULL public key hash in database");
                    return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_SAVE_PUBLIC_KEY_IN_DATABASE;
                }
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if (strcmp(l_ca_str, "list") == 0 ) {
                char *l_gdb_group_str = dap_chain_net_get_gdb_group_acl(l_net);
                if (!l_gdb_group_str) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_LIST, "%s",
                                           "Database ACL group not defined for this network");
                    return DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_LIST;
                }
                size_t l_objs_count;
                dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_gdb_group_str, &l_objs_count);
                DAP_DELETE(l_gdb_group_str);
                json_object *l_jobj_list_ca = json_object_new_array();
                if (!l_jobj_list_ca) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                for (size_t i = 0; i < l_objs_count; i++) {
                    json_object *l_jobj_key = json_object_new_string(l_objs[i].key);
                    if (!l_jobj_key) {
                        json_object_put(l_jobj_list_ca);
                        json_object_put(l_jobj_return);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                }
                dap_global_db_objs_delete(l_objs, l_objs_count);
                if (json_object_array_length(l_jobj_list_ca) > 0) {
                    json_object_object_add(l_jobj_return, "ca_list", l_jobj_list_ca);
                } else {
                    json_object_put(l_jobj_list_ca);
                    json_object *l_jobj_str_ret = json_object_new_string("No entries found");
                    if (!l_jobj_list_ca) {
                        json_object_put(l_jobj_return);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_object_add(l_jobj_return, "ca_list", l_jobj_str_ret);
                }
                l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
            } else if (strcmp(l_ca_str, "del") == 0 ) {
                const char *l_hash_string = NULL;
                dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-hash", &l_hash_string);
                if (!l_hash_string) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNKNOWN_HASH_CA_DEL, "%s",
                                           "Format should be 'net ca del -hash <hash string>");
                    return DAP_CHAIN_NET_JSON_RPC_UNKNOWN_HASH_CA_DEL;
                }
                char *l_gdb_group_str = dap_chain_net_get_gdb_group_acl(l_net);
                if (!l_gdb_group_str) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_DEL, "%s",
                                           "Database ACL group not defined for this network");
                    return DAP_CHAIN_NET_JSON_RPC_DATABASE_ACL_GROUP_NOT_DEFINED_FOR_THIS_NETWORK_CA_DEL;
                }
                char *l_ret_msg_str = dap_strdup_printf("Certificate %s has been deleted.", l_hash_string);
                json_object *l_jobj_ret = json_object_new_string(l_ret_msg_str);
                DAP_DELETE(l_ret_msg_str);
                if (l_jobj_ret) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                l_ret = dap_global_db_del_sync(l_gdb_group_str, l_hash_string);
                DAP_DELETE(l_gdb_group_str);
                if (l_ret) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_DEL, "%s",
                                           "Can't find certificate public key hash in database");
                    return DAP_CHAIN_NET_JSON_RPC_CAN_NOT_FIND_CERT_CA_DEL;
                }
                json_object_put(l_jobj_return);
                json_object_array_add(*reply, l_jobj_ret);
                return DAP_CHAIN_NET_JSON_RPC_OK;
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_COMMAND_CA, "%s",
                                       "Subcommand 'ca' requires one of parameter: add, list, del");
                return DAP_CHAIN_NET_JSON_RPC_INVALID_PARAMETER_COMMAND_CA;
            }
        } else if (l_ledger_str && !strcmp(l_ledger_str, "reload")) {
            // Answered first, reloaded a second later: the restart would drop the answer.
            if (!dap_chain_net_reload_async(l_net)) {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS,
                                       "Can't schedule the reload of network %s", l_net->pub.name);
                return DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS;
            }
        } else if (l_list_str && !strcmp(l_list_str, "list")) {
            if (!l_net->pub.keys) {
                json_object_put(l_jobj_return);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_NO_POA_CERTS_FOUND_POA_CERTS, "%s",
                                       "No PoA certs found for this network");
                return DAP_CHAIN_NET_JSON_RPC_NO_POA_CERTS_FOUND_POA_CERTS;
            }
            json_object *l_jobj_pkeys = json_object_new_array();
            if (!l_jobj_pkeys) {
                json_object_put(l_jobj_return);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            for (dap_list_t *it = l_net->pub.keys; it; it = it->next) {
                dap_hash_fast_t l_pkey_hash;
                char l_pkey_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
                dap_pkey_get_hash(it->data, &l_pkey_hash);
                dap_chain_hash_fast_to_str(&l_pkey_hash, l_pkey_hash_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
                json_object *l_jobj_hash_key = json_object_new_string(l_pkey_hash_str);
                if (!l_jobj_hash_key) {
                    json_object_put(l_jobj_pkeys);
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_array_add(l_jobj_pkeys, l_jobj_hash_key);
            }
            if (json_object_array_length(l_jobj_pkeys) > 0) {
                json_object_object_add(l_jobj_return, "poa_certs", l_jobj_pkeys);
            } else {
                json_object_put(l_jobj_pkeys);
                json_object *l_jobj_info = json_object_new_string("empty");
                if (!l_jobj_info) {
                    json_object_put(l_jobj_return);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_pkeys, "poa_certs", l_jobj_info);
            }
            l_ret = DAP_CHAIN_NET_JSON_RPC_OK;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS, "%s",
                                   "Command 'net' requires one of subcomands: sync, link, go, get, stats, ca, ledger");
            l_ret = DAP_CHAIN_NET_JSON_RPC_UNKNOWN_SUBCOMMANDS;
        }
    } else {
        json_object_put(l_jobj_return);
        l_jobj_return = NULL;
    }
    if (l_jobj_return) {
        json_object_array_add(*a_json_arr_reply, l_jobj_return);
    }
    return  l_ret;
}

static int s_cmp_cfg_pri(dap_config_t *cfg1, dap_config_t *cfg2) {
    uint16_t l_pri1 = dap_config_get_item_uint16_default(cfg1, "chain", "load_priority", 100),
             l_pri2 = dap_config_get_item_uint16_default(cfg2, "chain", "load_priority", 100);
    return l_pri1 == l_pri2 ? 0 : l_pri1 > l_pri2 ? 1 : -1;
}

/**
 * @brief dap_chain_net_deinit
 */
void dap_chain_net_snapshot_save_all(void)
{
    dap_chain_net_t *l_net = NULL, *l_tmp = NULL;
    HASH_ITER(hh2, s_nets_by_id, l_net, l_tmp) {
        if (!l_net->pub.ledger)
            continue;
        // A ledger still in load mode (a rebuild or a first scan in progress)
        // holds a fraction of the state; anchoring it at the chain tip would
        // claim coverage the file does not carry and the next start would
        // trust it.
        if (dap_chain_net_get_load_mode(l_net)) {
            log_it(L_NOTICE, "Ledger snapshot: %s is still loading - shutdown save skipped",
                   l_net->pub.name);
            continue;
        }
        dap_ledger_snapshot_save(l_net->pub.ledger, true);
    }
}

void dap_chain_net_deinit()
{
    dap_rpc_cache_deinit();
    dap_link_manager_deinit();
    dap_chain_net_balancer_deinit();
    dap_chain_net_t *l_net, *l_tmp;
    HASH_ITER(hh2, s_nets_by_id, l_net, l_tmp) {
        // Note: the ledger snapshots are saved by the caller before the deinit
        // chain runs (main() after dap_events_wait / the SIGTERM handler). Saving
        // here as well would rewrite every snapshot twice on a graceful exit.
        dap_chain_net_delete(l_net);
    }
    dap_http_ban_list_client_deinit();
    dap_chain_policy_deinit();
}

// Token datum registry cleanup for a chain that is going away (defined next to
// dap_chain_datum_add below, where the registry lives).
static void s_token_datum_reg_purge_chain(dap_chain_t *a_chain);

/**
 * @brief dap_chain_net_delete
 * free dap_chain_net_t * a_net object
 * @param a_net
 */
void dap_chain_net_delete(dap_chain_net_t *a_net)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    sync_notifier_arg_t *l_in_notifier_arg = l_net_pvt->sync_context.in_notifier_arg;
    sync_notifier_arg_t *l_out_notifier_arg = l_net_pvt->sync_context.out_notifier_arg;
    s_sync_timer_stop(a_net);
    if (l_in_notifier_arg)
        s_sync_notifier_close(l_in_notifier_arg);
    if (l_out_notifier_arg)
        s_sync_notifier_close(l_out_notifier_arg);
    s_sync_session_advance(l_net_pvt);
    atomic_store_explicit(&l_net_pvt->sync_context.owner_rebind_in_progress, false, memory_order_release);
    if (!dap_stream_node_addr_is_blank(&l_net_pvt->sync_context.notifier_link)) {
        if (l_in_notifier_arg)
            dap_stream_ch_del_notifier(&l_net_pvt->sync_context.notifier_link, DAP_CHAIN_CH_ID,
                                        DAP_STREAM_PKT_DIR_IN, s_ch_in_pkt_callback,
                                        l_in_notifier_arg);
        if (l_out_notifier_arg)
            dap_stream_ch_del_notifier(&l_net_pvt->sync_context.notifier_link, DAP_CHAIN_CH_ID,
                                        DAP_STREAM_PKT_DIR_OUT, s_ch_out_pkt_callback,
                                        l_out_notifier_arg);
    }
    bool l_barrier_done = s_sync_notifier_wait_stream_barrier(&l_net_pvt->sync_context.notifier_link, a_net->pub.name);
    bool l_in_drained = l_in_notifier_arg ? s_sync_notifier_wait_drain(l_in_notifier_arg, a_net->pub.name, "IN") : true;
    bool l_out_drained = l_out_notifier_arg ? s_sync_notifier_wait_drain(l_out_notifier_arg, a_net->pub.name, "OUT") : true;
    if (l_in_notifier_arg) {
        l_in_notifier_arg->net = NULL;
        if (l_barrier_done && l_in_drained)
            DAP_DELETE(l_in_notifier_arg);
    }
    if (l_out_notifier_arg) {
        l_out_notifier_arg->net = NULL;
        if (l_barrier_done && l_out_drained)
            DAP_DELETE(l_out_notifier_arg);
    }
    l_net_pvt->sync_context.in_notifier_arg = NULL;
    l_net_pvt->sync_context.out_notifier_arg = NULL;
    l_net_pvt->sync_context.notifier_link.uint64 = 0;
    // Synchronously going to offline state
    l_net_pvt->state = l_net_pvt->state_target = NET_STATE_OFFLINE;
    s_net_states_proc(a_net);
    dap_global_db_cluster_t *l_mempool = l_net_pvt->mempool_clusters;
    while (l_mempool) {
        dap_global_db_cluster_t *l_next = l_mempool->next;
        dap_global_db_cluster_delete(l_mempool);
        l_mempool = l_next;
    }
    dap_global_db_cluster_delete(l_net_pvt->orders_cluster);
    dap_global_db_cluster_delete(l_net_pvt->nodes_cluster);
    dap_global_db_cluster_delete(l_net_pvt->nodes_states);
    dap_global_db_cluster_delete(l_net_pvt->common_orders);

    DAP_DEL_Z(l_net_pvt->seed_nodes_health);
    DAP_DELETE(l_net_pvt->node_info);
    if (a_net->pub.ledger) {
        dap_ledger_purge(a_net->pub.ledger, true);
        dap_chain_wallet_cache_invalidate_net(a_net->pub.id);
        dap_ledger_handle_free(a_net->pub.ledger);
    }
    if (a_net->pub.chains) {
        dap_chain_t
            *l_cur = NULL,
            *l_tmp = NULL;
        DL_FOREACH_SAFE(a_net->pub.chains, l_cur, l_tmp) {
            DL_DELETE(a_net->pub.chains, l_cur);
            s_token_datum_reg_purge_chain(l_cur);
            dap_chain_delete(l_cur);
        }
    }
    dap_chain_policy_net_remove(a_net->pub.id);
    // Deferred recheck: if barrier passed but drain timed out, stragglers may have finished during cleanup above
    if (l_in_notifier_arg && l_barrier_done && !l_in_drained &&
            !atomic_load_explicit(&l_in_notifier_arg->in_flight, memory_order_acquire))
        DAP_DELETE(l_in_notifier_arg);
    if (l_out_notifier_arg && l_barrier_done && !l_out_drained &&
            !atomic_load_explicit(&l_out_notifier_arg->in_flight, memory_order_acquire))
        DAP_DELETE(l_out_notifier_arg);
    HASH_DEL(s_nets_by_name, a_net);
    HASH_DELETE(hh2, s_nets_by_id, a_net);
    DAP_DELETE(a_net);
}

#ifdef DAP_LEDGER_TEST
int dap_chain_net_test_init()
{
    dap_chain_net_t *l_net = DAP_NEW_Z_SIZE( dap_chain_net_t, sizeof(dap_chain_net_t) + sizeof(dap_chain_net_pvt_t) );
    PVT(l_net)->node_info = DAP_NEW_Z_SIZE(dap_chain_node_info_t, sizeof(dap_chain_node_info_t) + DAP_HOSTADDR_STRLEN + 1 );
    l_net->pub.id.uint64 = 0xFA0;
    strcpy(l_net->pub.name, "Snet");
    l_net->pub.gdb_groups_prefix = (const char*)l_net->pub.name;
    l_net->pub.native_ticker = "TestCoin";
    PVT(l_net)->node_role.enums = NODE_ROLE_ROOT;
    PVT(l_net)->state = NET_STATE_OFFLINE;
    HASH_ADD(hh2, s_nets_by_id, pub.id, sizeof(dap_chain_net_id_t), l_net);
    HASH_ADD_STR(s_nets_by_name, pub.name, l_net);
    return 0;
}

// See the doc comment on the declaration (dap_chain_net.h) for why this
// exists: mirrors the DL_APPEND-by-position logic dap_chain_net_init() uses
// internally (mempool_clusters only ever stores the head; every subsequent
// chain's cluster is linked via the cluster's own ->next, so
// dap_chain_net_get_mempool_cluster()'s DL_FOREACH-and-step still works as
// long as clusters are registered in the same order as a_net->pub.chains).
void dap_chain_net_test_set_mempool_cluster(dap_chain_net_t *a_net, dap_global_db_cluster_t *a_cluster)
{
    if (!a_net || !a_cluster)
        return;
    if (!PVT(a_net)->mempool_clusters)
        PVT(a_net)->mempool_clusters = a_cluster;
}

void dap_chain_net_test_set_load_mode(dap_chain_net_t *a_net, bool a_load_mode)
{
    if (!a_net)
        return;
    PVT(a_net)->state = a_load_mode ? NET_STATE_LOADING : NET_STATE_OFFLINE;
}

void dap_chain_net_test_set_state(dap_chain_net_t *a_net, dap_chain_net_state_t a_state)
{
    if (!a_net)
        return;
    PVT(a_net)->state = a_state;
}
#endif


static int s_nodes_hosts_init(dap_chain_net_t *a_net, dap_config_t *a_cfg, const char *a_hosts_type, struct request_link_info ***a_hosts, uint16_t *a_hosts_count)
{
    dap_return_val_if_pass(!a_cfg || !a_hosts_type || !a_hosts || !a_hosts_count, -1);
    const char **l_nodes_addrs = dap_config_get_array_str(a_cfg, "general", a_hosts_type, a_hosts_count);
    if (*a_hosts_count) {
        *a_hosts = DAP_NEW_Z_COUNT(struct request_link_info *, *a_hosts_count);
        if (!*a_hosts) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return -1;
        }
        uint16_t i = 0, e = 0;
        for (; i < *a_hosts_count; ++i) {
            if (!( (*a_hosts)[i] = s_net_resolve_host(l_nodes_addrs[i]) )) {
                log_it(L_ERROR, "Incorrect address %s, fix \"%s\" network config "
                                "or check internet connection and restart node",
                                l_nodes_addrs[i],  a_net->pub.name);
                ++e;
                continue;
            }
        }
        debug_if(e, L_ERROR, "%d / %d %s links are invalid or can't be accessed, fix \"%s\""
                        "network config or check internet connection and restart node",
                        e, i, a_hosts_type, a_net->pub.name);

    }
    return 0;
}

/**
 * @brief load network config settings from cellframe-node.cfg file
 *
 * @param a_net_name const char *: network name, for example "home21-network"
 * @param a_acl_idx currently 0
 * @return int
 */
int s_net_init(const char *a_net_name, const char *a_path, uint16_t a_acl_idx)
{
    dap_config_t *l_cfg = dap_config_open(a_path);
    if (!l_cfg)
        return log_it(L_ERROR,"Can't open default network config %s", a_path), -1;

    if (s_net_config_overlay_dir[0]) {
        char l_overlay_path[MAX_PATH + 1] = { '\0' };
        int l_overlay_len = snprintf(l_overlay_path, sizeof(l_overlay_path), "%s/%s.cfg",
                                     s_net_config_overlay_dir, a_net_name);
        if (l_overlay_len > 0 && l_overlay_len < (int)sizeof(l_overlay_path) &&
                dap_file_test(l_overlay_path)) {
            if (dap_config_load_overlay(l_cfg, l_overlay_path) == 0)
                log_it(L_NOTICE, "Applied network config overlay for \"%s\": %s", a_net_name, l_overlay_path);
            else
                log_it(L_WARNING, "Can't apply network config overlay: %s", l_overlay_path);
        }
    }

    dap_chain_net_t *l_net = s_net_new(a_net_name, l_cfg);
    if ( !l_net )
        return log_it(L_ERROR,"Can't create net \"%s\"", a_net_name), dap_config_close(l_cfg), -1;

    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    l_net_pvt->acl_idx = a_acl_idx;
    // Transaction can be sent to bridged networks
    uint16_t l_net_ids_count = 0;
    const char **l_bridged_net_ids = dap_config_get_array_str(l_cfg, "general", "bridged_network_ids", &l_net_ids_count);
    if (l_net_ids_count) {
        l_net->pub.bridged_networks = DAP_NEW_Z_COUNT(dap_chain_net_id_t, l_net_ids_count);
        unsigned i, j;
        for (i = 0, j = 0; i < l_net_ids_count; ++i) {
            if (dap_chain_net_id_parse(l_bridged_net_ids[i], &l_net->pub.bridged_networks[j]) != 0) {
                log_it(L_ERROR, "Can't add invalid net id \"%s\" to bridged net list of \"%s\"",
                                l_bridged_net_ids[i], a_net_name);
                continue;
            }
            ++j;
        }
        l_net->pub.bridged_networks_count = j;
        if (j < i)
            l_net->pub.bridged_networks = DAP_REALLOC_COUNT(l_net->pub.bridged_networks, j); // Can be NULL, it's ok
    }

    // read nodes addrs and hosts
    if (
        dap_config_stream_addrs_parse(l_cfg, "general", "permanent_nodes_addrs", &l_net_pvt->permanent_links_addrs, &l_net_pvt->permanent_links_addrs_count) ||
        s_nodes_hosts_init(l_net, l_cfg, "permanent_nodes_hosts", &l_net_pvt->permanent_links_hosts, &l_net_pvt->permanent_links_hosts_count) ||
        s_nodes_hosts_init(l_net, l_cfg, "seed_nodes_hosts", &l_net_pvt->seed_nodes_hosts, &l_net_pvt->seed_nodes_count) || 
        (!l_net_pvt->seed_nodes_count && s_nodes_hosts_init(l_net, l_cfg, "bootstrap_hosts", &l_net_pvt->seed_nodes_hosts, &l_net_pvt->seed_nodes_count) )
    ) {
        dap_chain_net_delete(l_net);
        dap_config_close(l_cfg);
        return -4;
    }
    if (!l_net_pvt->seed_nodes_count)
        log_it(L_WARNING, "Can't read seed nodes addresses, work with local balancer only");
    if (l_net_pvt->seed_nodes_count) {
        l_net_pvt->seed_nodes_health = DAP_NEW_Z_COUNT(s_net_seed_health_t, l_net_pvt->seed_nodes_count);
        if (!l_net_pvt->seed_nodes_health) {
            dap_chain_net_delete(l_net);
            dap_config_close(l_cfg);
            return -4;
        }
    }

    // Get list chains name for enabled debug mode
    bool is_esbocs_debug = dap_config_get_item_bool_default(l_cfg, "esbocs", "consensus_debug", false);

    /* *** Chains init by configs *** */
    DIR *l_chains_dir = opendir(a_path);
    if (!l_chains_dir)
        return log_it(L_ERROR, "Can't find any chains for network %s", l_net->pub.name), dap_chain_net_delete(l_net), -7;

    struct dirent *l_dir_entry;
    dap_config_t *l_chain_config, *l_all_chain_configs = NULL, *l_tmp_cfg;
    char l_chain_cfg_path[MAX_PATH + 1] = { '\0' };
    int l_pos = snprintf(l_chain_cfg_path, MAX_PATH, "network/%s/", a_net_name);
    while (( l_dir_entry = readdir(l_chains_dir) )) {
        unsigned short l_len = strlen(l_dir_entry->d_name);
        if ( l_len > 4 && !dap_strncmp(l_dir_entry->d_name + l_len - 4, ".cfg", 4) ) {
            *(l_dir_entry->d_name + l_len - 4) = '\0';
            log_it(L_DEBUG, "Opening chain config \"%s.%s\"", a_net_name, l_dir_entry->d_name);
            dap_strncpy(l_chain_cfg_path + l_pos, l_dir_entry->d_name, MAX_PATH - l_pos);
            if (!( l_chain_config = dap_config_open(l_chain_cfg_path) )) {
                log_it(L_ERROR, "Can't open chain config %s, skip it", l_dir_entry->d_name);
                continue;
            }
            HASH_ADD_KEYPTR(hh, l_all_chain_configs, l_chain_config->path, strlen(l_chain_config->path), l_chain_config);
        }
    }
    closedir(l_chains_dir);
    if (!l_all_chain_configs)
        return log_it(L_ERROR, "Can't find any chains for network %s", l_net->pub.name), dap_chain_net_delete(l_net), -8;

    HASH_SORT(l_all_chain_configs, s_cmp_cfg_pri);
    dap_chain_t *l_chain;
    dap_chain_type_t *l_types_arr;
    char l_occupied_default_types[CHAIN_TYPE_MAX] = { 0 };
    HASH_ITER(hh, l_all_chain_configs, l_chain_config, l_tmp_cfg) {
        if (( l_chain = dap_chain_load_from_cfg(l_net->pub.name, l_net->pub.id, l_chain_config) )) {
            DL_APPEND(l_net->pub.chains, l_chain);
            l_types_arr = l_chain->default_datum_types;
            uint16_t
                i = 0,
                k = l_chain->default_datum_types_count;
            for ( ; i < k; ++i) {
                if ( l_occupied_default_types[l_types_arr[i]] ) {
                    if ( i < k - 1 )
                        l_types_arr[i] =
                            l_types_arr[k - 1];
                    --i;
                    --k;
                } else
                    l_occupied_default_types[l_types_arr[i]] = 1;
            }
            if ( k < l_chain->default_datum_types_count ) {
                l_chain->default_datum_types_count = k;
                l_chain->default_datum_types = DAP_REALLOC_COUNT(l_chain->default_datum_types, k);
            }
            if (!dap_strcmp(DAP_CHAIN_PVT(l_chain)->cs_name, "esbocs") && is_esbocs_debug) {
                dap_chain_esbocs_change_debug_mode(l_chain, true);
            }
        } else {
            HASH_DEL(l_all_chain_configs, l_chain_config);
            dap_config_close(l_chain_config);
            dap_chain_net_delete(l_net);
            return -5;
        }
    }
    HASH_CLEAR(hh, l_all_chain_configs);
    // LEDGER model
    uint16_t l_ledger_flags = 0;
    switch ( PVT( l_net )->node_role.enums ) {
    case NODE_ROLE_LIGHT:
        //break;
        PVT( l_net )->node_role.enums = NODE_ROLE_FULL; // TODO: implement light mode
    case NODE_ROLE_FULL:
        l_ledger_flags |= DAP_LEDGER_CHECK_LOCAL_DS;
        /* fallthrough */
    default:
        l_ledger_flags |= DAP_LEDGER_CHECK_CELLS_DS | DAP_LEDGER_CHECK_TOKEN_EMISSION;
    }
    // On by default, for EVERY role: masters and roots keep the whole chain just
    // like full nodes, and the cache turns their restart from "re-process every
    // transaction of every chain" into "read the cached state, continue from the
    // last written point". Wiring this flag to NODE_ROLE_FULL alone left every
    // master/root node without a ledger snapshot - dap_ledger_snapshot_save()
    // failed its snapshot_mode sanity check on every tick, no ledger-snapshot.bin
    // was ever written, and each restart re-walked the whole cell (with the
    // consensus side's state-index restore refused downstream: no full snapshot,
    // no scan skip). The light role is remapped to full above, so no role that
    // reaches this point lacks the full chain.
    if (dap_config_get_item_bool_default(g_config, "ledger", "cache_enabled", true))
        l_ledger_flags |= DAP_LEDGER_CACHE_ENABLED;
    if (dap_config_get_item_bool_default(g_config, "ledger", "mapped", true))
        l_ledger_flags |= DAP_LEDGER_MAPPED;

    bool l_ledger_cell_chain = false;
    for (dap_chain_t *l_chain = l_net->pub.chains; l_chain; l_chain = l_chain->next) {
        if (l_chain->callback_load_from_gdb) {
            l_ledger_flags |= DAP_LEDGER_THRESHOLD_ENABLED;
            continue;
        }
        // A cell-backed chain exists: the ledger's transaction datums come from a
        // memory-mapped cell and can be kept by pointer. A chain that loads from
        // GDB (zerochain/DAG) must NOT drag the whole ledger into copy mode - its
        // datums are not ledger transactions, and copying every tx body kept the
        // entire chain in the heap (a fresh resync: 15.8 GB anon-rss, OOM-killed;
        // seen again as ~32 KB of heap growth per applied block).
        l_ledger_cell_chain = true;
        if (!l_chain->callback_get_poa_certs)
            continue;
        if (!l_net->pub.keys)
            l_net->pub.keys = l_chain->callback_get_poa_certs(l_chain, NULL, NULL);
    }
    if (!l_ledger_cell_chain)
        l_ledger_flags &= ~DAP_LEDGER_MAPPED;
    if (!l_net->pub.keys)
        log_it(L_WARNING, "PoA certificates for net %s not found", l_net->pub.name);

    // init LEDGER model
    l_net->pub.ledger = dap_ledger_create(l_net, l_ledger_flags);
    log_it(L_NOTICE, "Ledger for net %s: mapped=%d cached=%d threshold=%d", l_net->pub.name,
           !!(l_ledger_flags & DAP_LEDGER_MAPPED), !!(l_ledger_flags & DAP_LEDGER_CACHE_ENABLED),
           !!(l_ledger_flags & DAP_LEDGER_THRESHOLD_ENABLED));
    // Decrees initializing
    dap_chain_net_decree_init(l_net);
    return 0;
}

static void *s_net_load(void *a_arg)
{
    dap_chain_net_t *l_net = a_arg;
    int l_err_code = 0;

    if (!l_net->pub.config) {
        log_it(L_ERROR,"Can't open default network config");
        l_err_code = -1;
        goto ret;
    }

    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    
    // CRITICAL: Ensure network is in LOADING state during chain file loading
    // This ensures dap_ledger_tx_load uses HASH_ADD instead of HASH_ADD_INORDER
    log_it(L_INFO, "[NET_LOAD] Starting chain file loading for net %s, current state: %d (%s), setting to NET_STATE_LOADING",
           l_net->pub.name, l_net_pvt->state, 
           l_net_pvt->state == NET_STATE_LOADING ? "NET_STATE_LOADING" : 
           l_net_pvt->state == NET_STATE_OFFLINE ? "NET_STATE_OFFLINE" : "OTHER");
    l_net_pvt->state = NET_STATE_LOADING;
    // NOTE: no wallet-cache bulk_reset here - the wallet cache is invalidated by the purge/reload
    // paths themselves (dap_chain_wallet_cache_invalidate_net), and a v2 ledger
    // snapshot restores the unspent index across restarts: resetting the completion
    // marker at every start forced a full history walk even though the index was ready.

    // Load stake cache if ledger cache is enabled
    // This sets up cache_tx_check_callback which is used in dap_ledger_tx_load
    // Note: One-time cache reload (with purge) is disabled - uncomment if needed
    if (dap_ledger_cache_enabled(l_net->pub.ledger)) {
        dap_chain_net_srv_stake_load_cache(l_net);
    }
    
    // One-time ledger cache reload (disabled by default)
    // Uncomment if you need to force cache reload on next startup:
    /*if (s_chain_net_reload_ledger_cache_once(l_net)) {
        log_it(L_WARNING,"Start one time ledger cache reloading");
        dap_ledger_purge(l_net->pub.ledger, false);
        dap_chain_net_srv_stake_purge(l_net);
    }*/

    // load chains
    dap_chain_t *l_chain = l_net->pub.chains;
    clock_t l_chain_load_start_time; 
    l_chain_load_start_time = clock(); 
    // Replay order merge: on a from-scratch load the zerochain token/emission datums
    // are deferred and released at main's block time (dap_chain_net_replay_defer_try).
    // No-op unless [ledger] replay_merged_order is set.
    bool l_replay_ordered = dap_chain_net_get_load_mode(l_net);
    if (l_replay_ordered)
        dap_chain_net_replay_defer_begin(l_net);
    while (l_chain) {
        l_net->pub.fee_value = uint256_0;
        l_net->pub.fee_addr = c_dap_chain_addr_blank;
        l_err_code = dap_chain_load_all(l_chain);
        if (l_err_code < 0)
            break;
        if (!l_err_code) {
            log_it(L_NOTICE, "Loaded chain files");
            if ( DAP_CHAIN_PVT(l_chain)->need_reorder ) 
            {
                log_it(L_DAP, "Reordering chain files for chain %s", l_chain->name);
                if (l_chain->callback_atom_add_from_treshold) {
                    while (l_chain->callback_atom_add_from_treshold(l_chain, NULL))
                        log_it(L_DEBUG, "Added atom from treshold");
                }
                dap_chain_save_all(l_chain);
                
                DAP_CHAIN_PVT(l_chain)->need_reorder = false;
                if (l_chain->callback_purge) {
                    dap_chain_net_decree_purge(l_net);
                    l_chain->callback_purge(l_chain);
                    dap_ledger_purge(l_net->pub.ledger, false);
                    dap_chain_wallet_cache_invalidate_net(l_net->pub.id);
                    l_net->pub.fee_value = uint256_0;
                    l_net->pub.fee_addr = c_dap_chain_addr_blank;
                    l_err_code = dap_chain_load_all(l_chain);
                    if (l_err_code < 0)
                        break;
                } else
                    log_it(L_WARNING, "No purge callback for chain %s, can't reload it with correct order", l_chain->name);
            }
            if (l_chain->callback_atom_add_from_treshold) {
                while (l_chain->callback_atom_add_from_treshold(l_chain, NULL))
                    log_it(L_DEBUG, "Added atom from treshold");
            }
        } else {
            //dap_chain_save_all( l_chain );
            log_it (L_NOTICE, "Initialized chain files");
        }
        l_chain->atom_num_last = 0;
        time_t l_chain_load_time_taken = clock() - l_chain_load_start_time; 
        double time_taken = ((double)l_chain_load_time_taken)/CLOCKS_PER_SEC; // in seconds 
        log_it(L_NOTICE, "[%s] Chain [%s] processing took %f seconds", l_chain->net_name, l_chain->name, time_taken);
        l_chain = l_chain->next;
    }
    if (l_err_code < 0)
        goto ret;
    l_err_code = 0;
    if (l_replay_ordered)
        dap_chain_net_replay_defer_end(l_net);
    // Deferred replay of [ledger] replay_retry_list: the chain file keeps atoms in
    // arrival order, so the walk can meet a child before its parent and reject it
    // with "previous not found" even though the rest of the network applied it.
    // Every chain is in the ledger now - apply those datums before the net leaves
    // load mode, so the state matches the legacy fleet's.
    if (l_replay_ordered)
        for (dap_chain_t *l_retry_chain = l_net->pub.chains; l_retry_chain; l_retry_chain = l_retry_chain->next)
            dap_chain_cs_blocks_replay_retry(l_retry_chain);
    l_err_code = dap_ledger_load_end(l_net->pub.ledger);
    if (l_err_code)
        goto ret;

    // Load fee_addr from main.cfg configuration
    // This ensures fee_addr persists across node restarts and is available for arbitrage transactions
    char l_main_cfg_path[MAX_PATH + 1] = { '\0' };
    snprintf(l_main_cfg_path, MAX_PATH, "network/%s/main", l_net->pub.name);
    dap_config_t *l_main_cfg = dap_config_open(l_main_cfg_path);
    if (l_main_cfg) {
        const char *l_fee_addr_str = dap_config_get_item_str(l_main_cfg, "esbocs", "fee_addr");
        if (l_fee_addr_str && strlen(l_fee_addr_str) > 0) {
            dap_chain_addr_t *l_fee_addr_parsed = dap_chain_addr_from_str(l_fee_addr_str);
            if (l_fee_addr_parsed) {
                l_net->pub.fee_addr = *l_fee_addr_parsed;
                DAP_DELETE(l_fee_addr_parsed);
                log_it(L_INFO, "Loaded fee_addr from config for network %s: %s", 
                       l_net->pub.name, dap_chain_addr_to_str_static(&l_net->pub.fee_addr));
            } else {
                log_it(L_WARNING, "Failed to parse fee_addr from config for network %s: %s", 
                       l_net->pub.name, l_fee_addr_str);
            }
        } else {
            log_it(L_DEBUG, "No fee_addr configured in main.cfg for network %s", l_net->pub.name);
        }
        dap_config_close(l_main_cfg);
    } else {
        log_it(L_DEBUG, "Cannot open main.cfg for network %s, fee_addr will not be loaded from config", l_net->pub.name);
    }
    
    // CRITICAL: Log final state before transitioning to OFFLINE
    // Note: Detailed ledger_items count logging is done in dap_ledger_tx_load and dap_ledger_tx_add
    // with [LEDGER_TX_LOAD] and [LEDGER_TX_ADD] prefixes
    log_it(L_INFO, "[NET_LOAD] Chain file loading completed for net %s, transitioning from NET_STATE_LOADING to NET_STATE_OFFLINE",
           l_net->pub.name);

    // Do specific role actions post-chain created
    l_net_pvt->state_target = NET_STATE_OFFLINE;
    // CRITICAL: Change state to OFFLINE before loading wallet cache
    // dap_chain_wallet_cache_load_for_net() checks dap_chain_net_get_load_mode() which returns true
    // if state == NET_STATE_LOADING, so we must change state first
    l_net_pvt->state = NET_STATE_OFFLINE;
    
    // Load wallet cache immediately after chain loading completes
    // This ensures UTXO is available even if network remains in OFFLINE state
    dap_chain_wallet_cache_load_for_net(l_net);
    switch ( l_net_pvt->node_role.enums ) {
        case NODE_ROLE_ROOT_MASTER:{
            // Set to process everything in datum pool
            dap_chain_t * l_chain = NULL;
            DL_FOREACH(l_net->pub.chains, l_chain)
                l_chain->is_datum_pool_proc = true;
            log_it(L_INFO,"Root master node role established");
        } // Master root includes root
        case NODE_ROLE_ROOT:{
            // Set to process only zerochain
            dap_chain_id_t l_chain_id = {{0}};
            dap_chain_t *l_chain = dap_chain_find_by_id(l_net->pub.id, l_chain_id);
            if (l_chain)
                l_chain->is_datum_pool_proc = true;
            log_it(L_INFO,"Root node role established");
        } break;
        case NODE_ROLE_CELL_MASTER:
        case NODE_ROLE_MASTER:{
            uint16_t l_proc_chains_count=0;
            const char **l_proc_chains = dap_config_get_array_str(l_net->pub.config, "role-master", "proc_chains", &l_proc_chains_count);
            for (size_t i = 0; i< l_proc_chains_count ; i++) {
                dap_chain_id_t l_chain_id = {};
                if (dap_chain_id_parse(l_proc_chains[i], &l_chain_id) == 0) {
                    dap_chain_t *l_chain = dap_chain_find_by_id(l_net->pub.id, l_chain_id );
                    if (l_chain)
                        l_chain->is_datum_pool_proc = true;
                    else
                        log_it(L_WARNING, "Can't find chain id 0x%016" DAP_UINT64_FORMAT_X, l_chain_id.uint64);
                }
            }
            log_it(L_INFO,"Master node role established");
        } break;
        case NODE_ROLE_FULL:{
            log_it(L_INFO,"Full node role established");
        } break;
        case NODE_ROLE_LIGHT:
        default:
            log_it(L_INFO,"Light node role established");

    }

    l_net_pvt->balancer_type = dap_config_get_item_bool_default(l_net->pub.config, "general", "use_dns_links", false);

    // Init GlobalDB clusters for mempool, service and nodes (with aliases)
    char *l_gdb_groups_mask = NULL;
    DL_FOREACH(l_net->pub.chains, l_chain) {
        // Personal chain mempool cluster for each chain
        l_gdb_groups_mask = dap_strdup_printf("%s.chain-%s.mempool", l_net->pub.gdb_groups_prefix, l_chain->name);
        dap_global_db_cluster_t *l_cluster = dap_global_db_cluster_add(
                                                dap_global_db_instance_get_default(), l_net->pub.name,
                                                dap_guuid_compose(l_net->pub.id.uint64, 0), l_gdb_groups_mask,
                                                dap_config_get_item_int32_default(l_net->pub.config, "global_db", "mempool_ttl", DAP_CHAIN_NET_MEMPOOL_TTL),
                                                true, DAP_GDB_MEMBER_ROLE_USER, DAP_CLUSTER_TYPE_EMBEDDED);
        if (!l_cluster) {
            log_it(L_ERROR, "Can't initialize mempool cluster for network %s", l_net->pub.name);
            l_err_code = -2;
            goto ret;
        }
        dap_chain_net_add_auth_nodes_to_cluster(l_net, l_cluster);
        DAP_DELETE(l_gdb_groups_mask);
        if (l_net->pub.chains == l_chain)   // Pointer for first mempool cluster in global double-linked list of clusters
            l_net_pvt->mempool_clusters = l_cluster;
    }
    // Service orders cluster
    l_gdb_groups_mask = dap_strdup_printf("%s.service.orders", l_net->pub.gdb_groups_prefix);
    l_net_pvt->orders_cluster = dap_global_db_cluster_add(dap_global_db_instance_get_default(),
                                                          l_net->pub.name, dap_guuid_compose(l_net->pub.id.uint64, 0),
                                                          l_gdb_groups_mask, 0, true,
                                                          DAP_GDB_MEMBER_ROLE_GUEST,
                                                          DAP_CLUSTER_TYPE_EMBEDDED);
    if (!l_net_pvt->orders_cluster) {
        log_it(L_ERROR, "Can't initialize orders cluster for network %s", l_net->pub.name);
        goto ret;
    }
    dap_chain_net_add_auth_nodes_to_cluster(l_net, l_net_pvt->orders_cluster);
    DAP_DELETE(l_gdb_groups_mask);
    // Common orders cluster
    l_gdb_groups_mask = dap_strdup_printf("%s.orders", l_net->pub.gdb_groups_prefix);
    l_net_pvt->common_orders = dap_global_db_cluster_add(dap_global_db_instance_get_default(),
                                                          l_net->pub.name, dap_guuid_compose(l_net->pub.id.uint64, 0),
                                                          l_gdb_groups_mask, 0, true,
                                                          DAP_GDB_MEMBER_ROLE_USER,
                                                          DAP_CLUSTER_TYPE_EMBEDDED);
    if (!l_net_pvt->common_orders) {
        log_it(L_ERROR, "Can't initialize orders cluster for network %s", l_net->pub.name);
        goto ret;
    }
    dap_chain_net_add_auth_nodes_to_cluster(l_net, l_net_pvt->common_orders);
    DAP_DELETE(l_gdb_groups_mask);
    // Node states cluster
    l_gdb_groups_mask = dap_strdup_printf("%s.nodes.states", l_net->pub.gdb_groups_prefix);
    l_net_pvt->nodes_states = dap_global_db_cluster_add(dap_global_db_instance_get_default(),
                                                        l_net->pub.name, dap_guuid_compose(l_net->pub.id.uint64, 0),
                                                        l_gdb_groups_mask, DAP_CHAIN_NET_NODES_TTL, true,
                                                        DAP_GDB_MEMBER_ROLE_USER,
                                                        DAP_CLUSTER_TYPE_EMBEDDED);
    DAP_DELETE(l_gdb_groups_mask);
    // Nodes and its aliases cluster
    snprintf(l_net->pub.gdb_nodes, sizeof(l_net->pub.gdb_nodes), "%s.%s", l_net->pub.gdb_groups_prefix, s_gdb_nodes_postfix);
    l_net_pvt->nodes_cluster = dap_global_db_cluster_add(dap_global_db_instance_get_default(),
                                                         l_net->pub.name, dap_guuid_compose(l_net->pub.id.uint64, 0),
                                                         l_net->pub.gdb_nodes, s_node_list_ttl, true,
                                                         DAP_GDB_MEMBER_ROLE_GUEST,
                                                         DAP_CLUSTER_TYPE_EMBEDDED);
    if (!l_net_pvt->nodes_cluster) {
        log_it(L_ERROR, "Can't initialize nodes cluster for network %s", l_net->pub.name);
        l_err_code = -3;
        goto ret;
    }
    dap_chain_net_add_auth_nodes_to_cluster(l_net, l_net_pvt->nodes_cluster);
    dap_chain_net_add_nodelist_notify_callback(l_net, s_nodelist_change_notify, l_net);

    if (dap_link_manager_add_net(l_net->pub.id.uint64, l_net_pvt->nodes_cluster->links_cluster,
                                dap_config_get_item_uint16_default(l_net->pub.config,
                                                                   "general", "links_required", 3))) {
        log_it(L_WARNING, "Can't add net %s to link manager", l_net->pub.name);
    }

    DL_FOREACH(l_net->pub.chains, l_chain)
        if (l_chain->callback_created)
            l_chain->callback_created(l_chain, l_net->pub.config);

    if ( s_server_enabled ) {
        if (( l_net_pvt->node_info->ext_port = dap_config_get_item_uint16(g_config, "server", "ext_port") ))
            log_it(L_INFO, "Set external port %u for adding in node list", l_net_pvt->node_info->ext_port);
    }

    l_net_pvt->node_info->address.uint64 = g_node_addr.uint64;

    log_it(L_NOTICE, "Net load information: node_addr " NODE_ADDR_FP_STR ", seed links %u, cell_id 0x%016"DAP_UINT64_FORMAT_X,
           NODE_ADDR_FP_ARGS_S(g_node_addr),
           l_net_pvt->seed_nodes_count,
           l_net_pvt->node_info->cell_id.uint64);

    // TODO rework alias concept
    const char * l_node_addr_type = dap_config_get_item_str_default(l_net->pub.config ,
                                                                    "general", "node_addr_type", "auto");
    if (!dap_strcmp(l_node_addr_type, "static")) {
        const char *l_node_alias_str = dap_config_get_item_str_default(l_net->pub.config, "general", "node-addr",
                                                                       dap_config_get_item_str(l_net->pub.config,
                                                                                               "general", "node-alias"));
        if (l_node_alias_str) {
            dap_stream_node_addr_t *l_alias_addr = dap_chain_node_alias_find(l_net, l_node_alias_str);
            if (!l_alias_addr)
                dap_chain_node_alias_register(l_net, l_node_alias_str, &g_node_addr);
        } else
            log_it(L_ERROR, "Can't read alias for node address from config");

    } else if (dap_strcmp(l_node_addr_type, "auto"))
        log_it(L_WARNING, "Unknown node address type will be defalted to 'auto'");

    l_net_pvt->sync_strict_packet_validation = dap_config_get_item_bool_default(g_config, "chain", "sync_strict_packet_validation", true);
    l_net_pvt->sync_split_timeouts = dap_config_get_item_bool_default(g_config, "chain", "sync_split_timeouts", true);
    l_net_pvt->sync_context.sync_idle_time = dap_config_get_item_uint32_default(g_config, "chain", "sync_idle_time", 60);
    l_net_pvt->sync_context.sync_activity_timeout = dap_config_get_item_uint32_default(g_config, "chain", "sync_activity_timeout", DAP_CHAIN_NET_SYNC_ACTIVITY_TIMEOUT);
    l_net_pvt->sync_context.sync_progress_timeout = dap_config_get_item_uint32_default(g_config, "chain", "sync_progress_timeout", DAP_CHAIN_NET_SYNC_PROGRESS_TIMEOUT);
    if (!l_net_pvt->sync_context.sync_progress_timeout)
        l_net_pvt->sync_context.sync_progress_timeout = l_net_pvt->sync_context.sync_activity_timeout;
    dap_time_t l_now = dap_time_now();
    l_net_pvt->sync_context.stage_last_activity = l_now;
    l_net_pvt->sync_context.last_rx_activity = l_now;
    l_net_pvt->sync_context.last_progress_activity = l_now;
    if (s_sync_timer_rebind_owner(l_net))
        log_it(L_WARNING, "Can't bind sync timer owner worker for net %s, will retry on next sync restart", l_net->pub.name);

    log_it(L_INFO, "Chain network \"%s\" initialized", l_net->pub.name);
    l_net_pvt->state = NET_STATE_OFFLINE;
ret:
    if (l_err_code)
        log_it(L_ERROR, "Loading chains of net %s finished with (%d) error code.", l_net->pub.name, l_err_code);
    return (void *)(intptr_t)l_err_code;
}

dap_global_db_cluster_t *dap_chain_net_get_mempool_cluster(dap_chain_t *a_chain)
{
    dap_return_val_if_fail(a_chain, NULL);
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    if (!l_net) {
        log_it(L_ERROR, "Invalid chain specified for mempool cluster search");
        return NULL;
    }
    dap_global_db_cluster_t *l_mempool = PVT(l_net)->mempool_clusters;
    if (!l_mempool) {
        log_it(L_ERROR, "No mempool cluster found for network %s", l_net->pub.name);
        return NULL;
    }
    dap_chain_t *l_chain;
    DL_FOREACH(l_net->pub.chains, l_chain) {
        if (l_chain == a_chain)
            return l_mempool;
        assert(l_mempool);
        l_mempool = l_mempool->next;
    }
    log_it(L_ERROR, "No mempool cluster found for chain specified");
    return NULL;
}

void dap_chain_add_mempool_notify_callback(dap_chain_t *a_chain, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg)
{
    dap_global_db_cluster_add_notify_callback(dap_chain_net_get_mempool_cluster(a_chain), a_callback, a_cb_arg);
}

static void s_nodelist_change_notify(dap_store_obj_t *a_obj, void *a_arg)
{
    dap_chain_net_t *l_net = a_arg;
    dap_return_if_fail(a_obj->key && !dap_strcmp(l_net->pub.gdb_nodes, a_obj->group));
    char l_ts[DAP_TIME_STR_SIZE] = { '\0' };
    dap_nanotime_to_str_rfc822(l_ts, sizeof(l_ts), a_obj->timestamp);
    if (dap_store_obj_get_type(a_obj) == DAP_GLOBAL_DB_OPTYPE_DEL) {
        debug_if(s_debug_more, L_NOTICE, "Removed node %s from network %s at %s",
                                 a_obj->key, l_net->pub.name, l_ts);
        return;
    }
    dap_chain_node_info_t *l_node_info = (dap_chain_node_info_t *)a_obj->value;
    assert(dap_chain_node_info_get_size(l_node_info) == a_obj->value_len);
    debug_if(s_debug_more, L_NOTICE, "Added node "NODE_ADDR_FP_STR" [%s : %u] to network %s at %s",
                             NODE_ADDR_FP_ARGS_S(l_node_info->address),
                             l_node_info->ext_host, l_node_info->ext_port,
                             l_net->pub.name, l_ts);
}

void dap_chain_net_add_nodelist_notify_callback(dap_chain_net_t *a_net, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg)
{
    dap_global_db_cluster_add_notify_callback(PVT(a_net)->nodes_cluster, a_callback, a_cb_arg);
}

void dap_chain_net_srv_order_add_notify_callback(dap_chain_net_t *a_net, dap_store_obj_callback_notify_t a_callback, void *a_cb_arg)
{
    dap_global_db_cluster_add_notify_callback(PVT(a_net)->orders_cluster, a_callback, a_cb_arg);
}

int dap_chain_net_add_auth_nodes_to_cluster(dap_chain_net_t *a_net, dap_global_db_cluster_t *a_cluster)
{
    dap_return_val_if_fail(a_net && a_cluster, -1);
    bool l_contains_self = false;
    for (dap_chain_t *l_chain = a_net->pub.chains; l_chain; l_chain = l_chain->next){
        for (uint16_t i = 0; i < l_chain->authorized_nodes_count; i++) {
            dap_global_db_cluster_member_add(a_cluster, l_chain->authorized_nodes_addrs + i, DAP_GDB_MEMBER_ROLE_ROOT);
            if (l_chain->authorized_nodes_addrs[i].uint64 == g_node_addr.uint64)
                l_contains_self = true;
        }
    }
    // CRITICAL FIX: For AUTONOMIC clusters, members_register needs to be called AFTER all members are added
    // Otherwise only g_node_addr gets registered to links_cluster, and other nodes are rejected
    // with "Node with addr ... is not a member of cluster" error
    // This call is idempotent - dap_link_manager_add_static_links_cluster skips g_node_addr
    if (l_contains_self && a_cluster->links_cluster && a_cluster->links_cluster->type == DAP_CLUSTER_TYPE_AUTONOMIC) {
        // Re-register all members to ensure they are in links_cluster
        // This is safe because callback was already set when g_node_addr was added
        dap_cluster_members_register(a_cluster->role_cluster);
        log_it(L_DEBUG, "Re-registered %zu members to cluster %s for proper links_cluster sync",
               dap_cluster_members_count(a_cluster->role_cluster),
               a_cluster->groups_mask ? a_cluster->groups_mask : "unnamed");
    }
    return 0;
}

bool dap_chain_net_add_validator_to_clusters(dap_chain_t *a_chain, dap_stream_node_addr_t *a_addr)
{
    bool l_ret = dap_global_db_cluster_member_add(dap_chain_net_get_mempool_cluster(a_chain), a_addr, DAP_GDB_MEMBER_ROLE_ROOT);
    l_ret &= (bool)dap_global_db_cluster_member_add(PVT(dap_chain_net_by_id(a_chain->net_id))->orders_cluster, a_addr, DAP_GDB_MEMBER_ROLE_USER);
    return l_ret;
}

bool dap_chain_net_remove_validator_from_clusters(dap_chain_t *a_chain, dap_stream_node_addr_t *a_addr)
{
    bool l_ret = !dap_global_db_cluster_member_delete(dap_chain_net_get_mempool_cluster(a_chain), a_addr);
    l_ret &= !dap_global_db_cluster_member_delete(PVT(dap_chain_net_by_id(a_chain->net_id))->orders_cluster, a_addr);
    return l_ret;
}

size_t dap_chain_net_count() {
    return HASH_COUNT(s_nets_by_name);
}

dap_chain_net_t *dap_chain_net_iter_start() {
    return s_nets_by_name;
}

dap_chain_net_t *dap_chain_net_iter_next(dap_chain_net_t *a_it) {
    return a_it ? a_it->hh.next : NULL;
}

/**
 * @brief dap_chain_net_by_name
 * @param a_name
 * @return
 */
dap_chain_net_t *dap_chain_net_by_name(const char *a_name)
{
    dap_chain_net_t *l_net = NULL;
    if (a_name)
        HASH_FIND_STR(s_nets_by_name, a_name, l_net);
    return l_net;
}

/**
 * @brief dap_ledger_by_net_name
 * @param a_net_name
 * @return
 */
dap_ledger_t * dap_ledger_by_net_name( const char * a_net_name)
{
    dap_chain_net_t *l_net = dap_chain_net_by_name(a_net_name);
    return l_net ? l_net->pub.ledger : NULL;
}

/**
 * @brief dap_chain_net_by_id
 * @param a_id
 * @return
 */
dap_chain_net_t *dap_chain_net_by_id(dap_chain_net_id_t a_id)
{
    dap_chain_net_t *l_net = NULL;
    HASH_FIND(hh2, s_nets_by_id, &a_id, sizeof(a_id), l_net);
    return l_net;
}

/**
 * @brief dap_chain_net_by_id
 * @param a_id
 * @return
 */
uint16_t dap_chain_net_get_acl_idx(dap_chain_net_t *a_net)
{
    return a_net ? PVT(a_net)->acl_idx : (uint16_t)-1;
}

/**
 * @brief dap_chain_net_id_by_name
 * @param a_name
 * @return
 */
dap_chain_net_id_t dap_chain_net_id_by_name( const char * a_name)
{
    dap_chain_net_t *l_net = dap_chain_net_by_name( a_name );
    dap_chain_net_id_t l_ret = {0};
    if (l_net)
        l_ret.uint64 = l_net->pub.id.uint64;
    return l_ret;
}

/**
 * @brief dap_chain_net_get_chain_by_name
 * @param l_net
 * @param a_name
 * @return
 */
dap_chain_t * dap_chain_net_get_chain_by_name( dap_chain_net_t * l_net, const char * a_name)
{
   dap_chain_t * l_chain;
   DL_FOREACH(l_net->pub.chains, l_chain){
        if(dap_strcmp(l_chain->name, a_name) == 0)
            return  l_chain;
   }
   return NULL;
}

/**
 * @brief dap_chain_net_get_chain_by_id
 * @param l_net
 * @param a_name
 * @return
 */
dap_chain_t *dap_chain_net_get_chain_by_id(dap_chain_net_t *l_net, dap_chain_id_t a_chain_id)
{
   dap_chain_t *l_chain;
   DL_FOREACH(l_net->pub.chains, l_chain)
        if (l_chain->id.uint64 == a_chain_id.uint64)
            return l_chain;
   return NULL;
}

/**
 * @brief dap_chain_net_get_chain_by_chain_type
 * @param a_datum_type
 * @return
 */
dap_chain_t *dap_chain_net_get_chain_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type)
{
    if (!a_net)
        return NULL;

    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, a_datum_type);
    if (l_chain)
        return l_chain;

    DL_FOREACH(a_net->pub.chains, l_chain) {
        for(int i = 0; i < l_chain->datum_types_count; i++) {
            dap_chain_type_t l_datum_type = l_chain->datum_types[i];
            if(l_datum_type == a_datum_type)
                return l_chain;
        }
    }
    return NULL;
}

/**
 * @brief dap_chain_net_get_default_chain_by_chain_type
 * @param a_datum_type
 * @return
 */
dap_chain_t * dap_chain_net_get_default_chain_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type)
{
    dap_chain_t * l_chain;

    if (!a_net)
        return NULL;

    DL_FOREACH(a_net->pub.chains, l_chain)
    {
        for(int i = 0; i < l_chain->default_datum_types_count; i++) {
            if(l_chain->default_datum_types[i] == a_datum_type)
                return l_chain;
        }
    }
    return NULL;
}

/**
 * @brief dap_chain_net_get_gdb_group_mempool_by_chain_type
 * @param a_datum_type
 * @return
 */
char * dap_chain_net_get_gdb_group_mempool_by_chain_type(dap_chain_net_t *a_net, dap_chain_type_t a_datum_type)
{
    dap_chain_t *l_chain;
    if (!a_net)
        return NULL;
    DL_FOREACH(a_net->pub.chains, l_chain)
    {
        for(int i = 0; i < l_chain->datum_types_count; i++) {
            if(l_chain->datum_types[i] == a_datum_type)
                return dap_chain_net_get_gdb_group_mempool_new(l_chain);
        }
    }
    return NULL;
}

/**
 * @brief dap_chain_net_get_state
 * @param l_net
 * @return
 */
DAP_INLINE dap_chain_net_state_t dap_chain_net_get_state (dap_chain_net_t *a_net)
{
    return PVT(a_net)->state;
}

dap_chain_cell_id_t *dap_chain_net_get_cur_cell( dap_chain_net_t *a_net)
{
    return  PVT(a_net)->node_info ? &PVT(a_net)->node_info->cell_id: 0;
}

/**
 * @brief dap_chain_net_set_flag_sync_from_zero
 * @param a_net
 * @param a_flag_sync_from_zero
 */
void dap_chain_net_set_flag_sync_from_zero(dap_chain_net_t * a_net, bool a_flag_sync_from_zero)
{
    if( a_flag_sync_from_zero)
        PVT(a_net)->flags |= F_DAP_CHAIN_NET_SYNC_FROM_ZERO;
    else
        PVT(a_net)->flags &= ~F_DAP_CHAIN_NET_SYNC_FROM_ZERO;
}

/**
 * @brief dap_chain_net_get_flag_sync_from_zero
 * @param a_net
 * @return
 */
bool dap_chain_net_get_flag_sync_from_zero( dap_chain_net_t * a_net)
{
    return PVT(a_net)->flags &F_DAP_CHAIN_NET_SYNC_FROM_ZERO ;
}

void dap_chain_net_proc_mempool(dap_chain_net_t *a_net)
{
    dap_chain_t *l_chain;
    DL_FOREACH(a_net->pub.chains, l_chain)
        dap_chain_node_mempool_process_all(l_chain, true);
}

/**
 * @brief dap_chain_net_verify_datum_for_add
 * process datum verification process. Can be:
 *   if DAP_CHAIN_DATUM_TX, called dap_ledger_tx_add_check
 *   if DAP_CHAIN_DATUM_TOKEN, called dap_ledger_token_add_check
 *   if DAP_CHAIN_DATUM_TOKEN_EMISSION, called dap_ledger_token_emission_add_check
 *   if DAP_CHAIN_DATUM_DECREE
 * @param a_net
 * @param a_datum
 * @return
 */
int dap_chain_net_verify_datum_for_add(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, dap_hash_fast_t *a_datum_hash)
{
    if (!a_datum)
        return -10;
    if (!a_chain)
        return -11;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    switch (a_datum->header.type_id) {
    case DAP_CHAIN_DATUM_TX: {
        dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *)a_datum->data;
        // Check if transaction is arbitrage before calling dap_ledger_tx_add_check
        bool l_is_arbitrage = dap_chain_arbitrage_tx_is_arbitrage(l_tx);
        if (l_is_arbitrage) {
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(a_datum_hash, l_hash_str, sizeof(l_hash_str));
            log_it(L_DEBUG, "Verifying arbitrage TX %s from mempool", l_hash_str);
        }
        return dap_ledger_tx_add_check(l_net->pub.ledger, l_tx, a_datum->header.data_size, a_datum_hash);
    }
    case DAP_CHAIN_DATUM_TOKEN:
        return dap_ledger_token_add_check(l_net->pub.ledger, a_datum->data, a_datum->header.data_size);
    case DAP_CHAIN_DATUM_TOKEN_EMISSION:
        return dap_ledger_token_emission_add_check(l_net->pub.ledger, a_datum->data, a_datum->header.data_size, a_datum_hash);
    case DAP_CHAIN_DATUM_DECREE:
        return dap_chain_net_decree_verify(l_net, (dap_chain_datum_decree_t *)a_datum->data, a_datum->header.data_size, a_datum_hash);
    case DAP_CHAIN_DATUM_ANCHOR: {
        int l_result = dap_chain_net_anchor_verify(l_net, (dap_chain_datum_anchor_t *)a_datum->data, a_datum->header.data_size);
        if (l_result)
            return l_result;
    }
    default:
        if (a_chain->callback_datum_find_by_hash &&
                a_chain->callback_datum_find_by_hash(a_chain, a_datum_hash, NULL, NULL))
            return -1;
    }
    return 0;
}

const char *dap_chain_net_verify_datum_err_code_to_str(dap_chain_datum_t *a_datum, int a_code){
    switch (a_datum->header.type_id) {
    case DAP_CHAIN_DATUM_TX:
    case DAP_CHAIN_DATUM_TOKEN:
    case DAP_CHAIN_DATUM_TOKEN_EMISSION:
        return dap_ledger_check_error_str(a_code);
    default:
        return !a_code ? "DAP_CHAIN_DATUM_VERIFY_OK" : "UNKNOWN_ERROR";

    }
}

/**
 * @brief check certificate access list, written in chain config
 *
 * @param a_net - network object
 * @param a_pkey_hash - certificate hash
 * @return true
 * @return false
 */
static bool s_net_check_acl(dap_chain_net_t *a_net, dap_chain_hash_fast_t *a_pkey_hash)
{
    const char *l_auth_type = dap_config_get_item_str(a_net->pub.config, "auth", "type");
    bool l_authorized = true;
    if (l_auth_type && !strcmp(l_auth_type, "ca")) {
        if (dap_hash_fast_is_blank(a_pkey_hash)) {
            return false;
        }
        l_authorized = false;
        char l_auth_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
        dap_chain_hash_fast_to_str(a_pkey_hash, l_auth_hash_str, sizeof(l_auth_hash_str));
        uint16_t l_acl_list_len = 0;
        const char **l_acl_list = dap_config_get_array_str(a_net->pub.config, "auth", "acl_accept_ca_list", &l_acl_list_len);
        for (uint16_t i = 0; i < l_acl_list_len; i++) {
            if (!strcmp(l_acl_list[i], l_auth_hash_str)) {
                l_authorized = true;
                break;
            }
        }
        if (!l_authorized) {
            const char *l_acl_gdb = dap_config_get_item_str(a_net->pub.config, "auth", "acl_accept_ca_gdb");
            if (l_acl_gdb) {
                size_t l_objs_count;
                dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_acl_gdb, &l_objs_count);
                for (size_t i = 0; i < l_objs_count; i++) {
                    if (!strcmp(l_objs[i].key, l_auth_hash_str)) {
                        l_authorized = true;
                        break;
                    }
                }
                dap_global_db_objs_delete(l_objs, l_objs_count);
            }
        }
        if (!l_authorized) {
            const char *l_acl_chains = dap_config_get_item_str(a_net->pub.config, "auth", "acl_accept_ca_chains");
            if (l_acl_chains && !strcmp(l_acl_chains, "all")) {
                dap_list_t *l_certs = dap_cert_get_all_mem();
                for (dap_list_t *l_tmp = l_certs; l_tmp && !l_authorized; l_tmp = dap_list_next(l_tmp)) {
                    dap_cert_t *l_cert = (dap_cert_t *)l_tmp->data;
                    size_t l_pkey_size;
                    uint8_t *l_pkey_ser = dap_enc_key_serialize_pub_key(l_cert->enc_key, &l_pkey_size);
                    dap_chain_hash_fast_t l_cert_hash;
                    dap_hash_fast(l_pkey_ser, l_pkey_size, &l_cert_hash);
                    if (!memcmp(&l_cert_hash, a_pkey_hash, sizeof(dap_chain_hash_fast_t))) {
                        l_authorized = true;
                    }
                    DAP_DELETE(l_pkey_ser);
                }
            }
        }
    }
    return l_authorized;
}

/**
 * @brief s_acl_callback function. Usually called from enc_http_proc
 * set acl (l_enc_key_ks->acl_list) from acl_accept_ca_list, acl_accept_ca_gdb chain config parameters in [auth] section
 * @param a_pkey_hash dap_chain_hash_fast_t hash object
 * @return uint8_t*
 */
static uint8_t *s_net_set_acl(dap_chain_hash_fast_t *a_pkey_hash, size_t *a_len_out)
{
    if (a_len_out)
        *a_len_out = 0;
    uint16_t l_cnt = HASH_COUNT(s_nets_by_name);
    if ( !l_cnt )
        return NULL;
    uint8_t *l_ret = DAP_NEW_Z_COUNT(uint8_t, l_cnt);
    if (!l_ret)
        return NULL;
    unsigned i = 0;
    for (dap_chain_net_t *l_net = s_nets_by_name; l_net; l_net = l_net->hh.next)
        l_ret[i++] = s_net_check_acl(l_net, a_pkey_hash);
    if (a_len_out)
        *a_len_out = i;
    return l_ret;
}

/**
 * @brief dap_chain_datum_list
 * Get datum list by filter
 * @param a_net
 * @param a_chain  if NULL, then for all chains
 * @param a_filter_func
 * @param a_filter_func_param
 */
dap_list_t* dap_chain_datum_list(dap_chain_net_t *a_net, dap_chain_t *a_chain, dap_chain_datum_filter_func_t *a_filter_func, void *a_filter_func_param)
{
    dap_list_t *l_list = NULL;
    if (!a_net)
        return NULL;
    dap_chain_t *l_chain_cur = a_chain ? a_chain : a_net->pub.chains;
    size_t l_sz;

    while(l_chain_cur) {
        // Use chain only for selected net and with callback_atom_get_datums
        if (l_chain_cur->callback_atom_get_datums)
        {
            dap_chain_cell_t *l_cell = l_chain_cur->cells;
            size_t l_atom_size = 0;
            dap_chain_atom_iter_t *l_atom_iter = l_chain_cur->callback_atom_iter_create(l_chain_cur, l_cell->id, NULL);
            dap_chain_atom_ptr_t l_atom = l_chain_cur->callback_atom_iter_get(l_atom_iter, DAP_CHAIN_ITER_OP_FIRST, &l_atom_size);
            while(l_atom && l_atom_size)
            {
                size_t l_datums_count = 0;
                dap_chain_datum_t **l_datums = l_chain_cur->callback_atom_get_datums(l_atom, l_atom_size, &l_datums_count);
                dap_chain_datum_t *l_datum, *l_datum2;
                for(size_t l_datum_n = 0; l_datum_n < l_datums_count; l_datum_n++) {
                    if ( ! (l_datum = l_datums[l_datum_n]) )
                        continue;

                    if (a_filter_func && !a_filter_func(l_datum, l_chain_cur, a_filter_func_param))
                        continue;
                    /*
                    * Make a copy of the datum, copy is placed into the list,
                    * so don't forget to free whole list
                    */
                    l_sz = sizeof(dap_chain_datum_t) + l_datum->header.data_size + 16;
                    l_datum2 = DAP_NEW_Z_SIZE(dap_chain_datum_t, l_sz);
                    if (!l_datum2) {
                        log_it(L_ERROR, "Memory allocation in dap_chain_datum_list");
                        DAP_DEL_Z(l_datums);
                        dap_list_free(l_list);
                        return NULL;
                    }
                    memcpy(l_datum2, l_datum, l_sz);

                    /* Add new entry into the list */
                    l_list = dap_list_append(l_list, l_datum2);

                }
                DAP_DEL_Z(l_datums);
                // go to next transaction
                l_atom = l_chain_cur->callback_atom_iter_get(l_atom_iter, DAP_CHAIN_ITER_OP_NEXT, &l_atom_size);
            }
            l_chain_cur->callback_atom_iter_delete(l_atom_iter);
        }
        // Only for one chain
        if(a_chain)
            break;
        // go to next chain
        l_chain_cur = l_chain_cur->next;
    }
    return l_list;
}

/**
 * @brief Add datum to the ledger or smth else
 * @param a_chain
 * @param a_datum
 * @param a_datum_size
 * @return
 */
// Per-chain registry of token datums ({hash, ticker, type, ts, ledger ret
// code}), maintained at the datum add/remove entry points below. 'token list'
// and 'token info' used to walk every datum of every chain to find the (rare)
// token declarations and updates; with the registry they iterate a handful of
// records. Keyed by datum hash (globally unique), filtered by chain on read.
typedef struct dap_chain_token_datum_reg {
    dap_chain_t *chain;
    dap_hash_fast_t hash;
    uint64_t ts_create;
    int ret_code;
    uint16_t token_type;
    char ticker[DAP_CHAIN_TICKER_SIZE_MAX];
    UT_hash_handle hh;
} dap_chain_token_datum_reg_t;

static dap_chain_token_datum_reg_t *s_token_datum_reg = NULL;
static pthread_mutex_t s_token_datum_reg_lock = PTHREAD_MUTEX_INITIALIZER;

static void s_token_datum_reg_add(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, dap_hash_fast_t *a_hash, int a_ret_code)
{
    if (!a_chain || !a_datum || !a_hash)
        return;
    size_t l_token_size = a_datum->header.data_size;
    dap_chain_datum_token_t *l_token = dap_chain_datum_token_read(a_datum->data, &l_token_size);
    if (!l_token) {
        log_it(L_WARNING, "[%s] Corrupted token datum, not indexed for token listings", dap_chain_hash_fast_to_str_static(a_hash));
        return;
    }
    pthread_mutex_lock(&s_token_datum_reg_lock);
    dap_chain_token_datum_reg_t *l_entry = NULL;
    HASH_FIND(hh, s_token_datum_reg, a_hash, sizeof(*a_hash), l_entry);
    if (!l_entry) {
        l_entry = DAP_NEW_Z(dap_chain_token_datum_reg_t);
        if (!l_entry) {
            pthread_mutex_unlock(&s_token_datum_reg_lock);
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return;
        }
        l_entry->hash = *a_hash;
        HASH_ADD(hh, s_token_datum_reg, hash, sizeof(*a_hash), l_entry);
    }
    l_entry->chain = a_chain;
    l_entry->ts_create = a_datum->header.ts_create;
    l_entry->ret_code = a_ret_code;
    l_entry->token_type = l_token->type;
    dap_strncpy(l_entry->ticker, l_token->ticker, sizeof(l_entry->ticker) - 1);
    pthread_mutex_unlock(&s_token_datum_reg_lock);
    DAP_DELETE(l_token);
}

// Has this token declaration/update datum already been processed? The registry is
// the exact by-hash record (see dap_chain_token_datum_list), so it answers the same
// "already decided" question the ledger item table answers for transactions.
static bool s_token_datum_is_known(const dap_hash_fast_t *a_hash)
{
    if (!a_hash)
        return false;
    pthread_mutex_lock(&s_token_datum_reg_lock);
    dap_chain_token_datum_reg_t *l_entry = NULL;
    HASH_FIND(hh, s_token_datum_reg, a_hash, sizeof(*a_hash), l_entry);
    pthread_mutex_unlock(&s_token_datum_reg_lock);
    return l_entry != NULL;
}

static void s_token_datum_reg_remove(dap_hash_fast_t *a_hash)
{
    if (!a_hash)
        return;
    pthread_mutex_lock(&s_token_datum_reg_lock);
    dap_chain_token_datum_reg_t *l_entry = NULL;
    HASH_FIND(hh, s_token_datum_reg, a_hash, sizeof(*a_hash), l_entry);
    if (l_entry) {
        HASH_DEL(s_token_datum_reg, l_entry);
        DAP_DELETE(l_entry);
    }
    pthread_mutex_unlock(&s_token_datum_reg_lock);
}

// A chain pointer must not outlive its chain: the registry is also consulted
// through bare pointer comparison, so a stale entry could otherwise be served
// for a chain object that reused the address.
static void s_token_datum_reg_purge_chain(dap_chain_t *a_chain)
{
    pthread_mutex_lock(&s_token_datum_reg_lock);
    dap_chain_token_datum_reg_t *l_entry, *l_tmp;
    HASH_ITER(hh, s_token_datum_reg, l_entry, l_tmp) {
        if (l_entry->chain == a_chain) {
            HASH_DEL(s_token_datum_reg, l_entry);
            DAP_DELETE(l_entry);
        }
    }
    pthread_mutex_unlock(&s_token_datum_reg_lock);
}

static int s_token_datum_info_cmp(const void *a, const void *b)
{
    const dap_chain_token_datum_info_t *l_a = a, *l_b = b;
    return l_a->ts_create == l_b->ts_create ? 0 : (l_a->ts_create > l_b->ts_create ? 1 : -1);
}

// Copy every token datum of a_chain (optionally only for a ticker) into a
// freshly allocated array, ordered by creation time like the datum iterator
// used to yield them. Caller frees *a_out with DAP_DELETE.
// The token datum registry (which datums declare/update tokens, for `token list`)
// is built by the datum walk and had no persistence: a snapshot-based start came up
// with an empty registry and the token listing silently lost its declarations.
// Per the state-not-replay rule it is stored as a section and loaded verbatim.
static int s_token_datum_reg_snapshot_dump(void *a_ctx, uint64_t a_net_id, dap_string_t *a_out)
{
    (void)a_ctx;
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){ .uint64 = a_net_id });
    if (!l_net)
        return 0;
    uint64_t l_count = 0;
    pthread_mutex_lock(&s_token_datum_reg_lock);
    for (dap_chain_token_datum_reg_t *l_e = s_token_datum_reg; l_e; l_e = l_e->hh.next)
        if (l_e->chain && l_e->chain->net_id.uint64 == a_net_id)
            ++l_count;
    uint64_t l_hdr[2] = { a_net_id, l_count };
    bool l_ok = dap_string_append_len(a_out, (const char *)l_hdr, sizeof(l_hdr)) != NULL;
    for (dap_chain_token_datum_reg_t *l_e = s_token_datum_reg; l_ok && l_e; l_e = l_e->hh.next) {
        if (!l_e->chain || l_e->chain->net_id.uint64 != a_net_id)
            continue;
        struct DAP_PACKED {
            uint64_t chain_id;
            uint8_t hash[sizeof(dap_chain_hash_fast_t)];
            uint64_t ts_create;
            int32_t ret_code;
            uint16_t token_type;
            char ticker[DAP_CHAIN_TICKER_SIZE_MAX];
        } l_rec = { .chain_id = l_e->chain->id.uint64, .ts_create = l_e->ts_create,
                .ret_code = l_e->ret_code, .token_type = l_e->token_type };
        memcpy(l_rec.hash, &l_e->hash, sizeof(l_rec.hash));
        dap_strncpy(l_rec.ticker, l_e->ticker, sizeof(l_rec.ticker) - 1);
        l_ok = dap_string_append_len(a_out, (const char *)&l_rec, sizeof(l_rec)) != NULL;
    }
    pthread_mutex_unlock(&s_token_datum_reg_lock);
    return l_ok ? 0 : -2;
}

static int s_token_datum_reg_snapshot_load(void *a_ctx, const uint8_t *a_data, size_t a_size)
{
    (void)a_ctx;
    // The section carries the net id before the record count: the registry's records
    // name their chain by id, and the net must be resolved to look them up.
    if (!a_data || a_size < 2 * sizeof(uint64_t))
        return -1;
    uint64_t l_net_id = 0, l_count = 0;
    memcpy(&l_net_id, a_data, sizeof(l_net_id));
    memcpy(&l_count, a_data + sizeof(l_net_id), sizeof(l_count));
    dap_chain_net_t *l_net = dap_chain_net_by_id((dap_chain_net_id_t){ .uint64 = l_net_id });
    if (!l_net)
        return -2;
    const uint8_t *l_ptr = a_data + 2 * sizeof(uint64_t), *l_end = a_data + a_size;
    struct DAP_PACKED {
        uint64_t chain_id;
        uint8_t hash[sizeof(dap_chain_hash_fast_t)];
        uint64_t ts_create;
        int32_t ret_code;
        uint16_t token_type;
        char ticker[DAP_CHAIN_TICKER_SIZE_MAX];
    } l_rec;
    size_t l_loaded = 0;
    for (uint64_t i = 0; i < l_count; ++i) {
        if ((size_t)(l_end - l_ptr) < sizeof(l_rec))
            return -2;
        memcpy(&l_rec, l_ptr, sizeof(l_rec));
        l_ptr += sizeof(l_rec);
        dap_chain_hash_fast_t l_hash = {};
        memcpy(&l_hash, l_rec.hash, sizeof(l_hash));
        // The chain is resolved by its id through the chain registry: a restored
        // entry must not hold a pointer that predates the chain objects.
        dap_chain_t *l_chain = dap_chain_find_by_id(l_net->pub.id, (dap_chain_id_t){ .uint64 = l_rec.chain_id });
        if (!l_chain)
            continue;
        pthread_mutex_lock(&s_token_datum_reg_lock);
        dap_chain_token_datum_reg_t *l_entry = NULL;
        HASH_FIND(hh, s_token_datum_reg, &l_hash, sizeof(l_hash), l_entry);
        if (!l_entry) {
            l_entry = DAP_NEW_Z(dap_chain_token_datum_reg_t);
            if (l_entry) {
                l_entry->hash = l_hash;
                HASH_ADD(hh, s_token_datum_reg, hash, sizeof(l_hash), l_entry);
            }
        }
        if (l_entry) {
            l_entry->chain = l_chain;
            l_entry->ts_create = l_rec.ts_create;
            l_entry->ret_code = l_rec.ret_code;
            l_entry->token_type = l_rec.token_type;
            dap_strncpy(l_entry->ticker, l_rec.ticker, sizeof(l_entry->ticker) - 1);
            ++l_loaded;
        }
        pthread_mutex_unlock(&s_token_datum_reg_lock);
    }
    log_it(L_NOTICE, "Token registry: %zu token datum(s) restored", l_loaded);
    return 0;
}

// Chains whose registry rebuild was already attempted. A pointer set is enough:
// it is only a guard against walking the chain again when the walk legitimately
// finds no token datums at all (an empty answer must not re-walk on every CLI
// call); the chain objects live for the process's lifetime.
static bool s_token_datum_reg_rebuild_tried(dap_chain_t *a_chain)
{
    static dap_chain_t *s_tried[8];
    static size_t s_n_tried;
    for (size_t i = 0; i < s_n_tried; ++i)
        if (s_tried[i] == a_chain)
            return true;
    if (s_n_tried < 8)
        s_tried[s_n_tried++] = a_chain;
    return false;
}

// A no-scan start never walks datums, so the registry `token list` reads comes
// up empty - and the snapshot section, dumped from that registry, is written a
// header only. That is self-sustaining (live on cf-mm-0, 5.7-79: `token list`
// answered "tokens: 0" while the restored ledger held every declaration).
// Rebuild on demand by walking the chain's datum iterator: it reads block
// bodies transiently (dap_chain_block_cache_transient), so the whole-chain walk
// keeps one body in the heap at most. The walk FILLS the registry, so the next
// snapshot carries it and later starts need no walk at all.
static bool s_token_datum_reg_rebuild_walk(dap_chain_t *a_chain)
{
    if (!a_chain || !a_chain->callback_datum_iter_create)
        return false;
    dap_chain_datum_iter_t *l_iter = a_chain->callback_datum_iter_create(a_chain);
    if (!l_iter)
        return false;
    size_t l_found = 0;
    for (dap_chain_datum_t *l_datum = a_chain->callback_datum_iter_get_first(l_iter);
            l_datum; l_datum = a_chain->callback_datum_iter_get_next(l_iter)) {
        if (l_datum->header.type_id != DAP_CHAIN_DATUM_TOKEN)
            continue;
        dap_hash_fast_t l_hash = {};
        if (l_iter->cur_hash)
            l_hash = *l_iter->cur_hash;
        else
            dap_chain_datum_calc_hash(l_datum, &l_hash);
        s_token_datum_reg_add(a_chain, l_datum, &l_hash, l_iter->ret_code);
        ++l_found;
    }
    a_chain->callback_datum_iter_delete(l_iter);
    if (l_found)
        log_it(L_NOTICE, "Token registry: %zu token datum(s) rebuilt by a chain walk", l_found);
    return l_found > 0;
}

size_t dap_chain_token_datum_list(dap_chain_t *a_chain, dap_chain_token_datum_info_t **a_out)
{
    if (a_out)
        *a_out = NULL;
    if (!a_chain || !a_out)
        return 0;
    // Lazy once-per-chain rebuild for a no-scan start (see the helper): only the
    // chain that actually answers the listing pays for the walk, and only once.
    if (!s_token_datum_reg_rebuild_tried(a_chain))
        s_token_datum_reg_rebuild_walk(a_chain);
    size_t l_count = 0;
    pthread_mutex_lock(&s_token_datum_reg_lock);
    dap_chain_token_datum_reg_t *l_entry = NULL;
    for (l_entry = s_token_datum_reg; l_entry; l_entry = l_entry->hh.next)
        if (l_entry->chain == a_chain)
            ++l_count;
    dap_chain_token_datum_info_t *l_arr = l_count ? DAP_NEW_Z_COUNT(dap_chain_token_datum_info_t, l_count) : NULL;
    if (l_count && !l_arr) {
        pthread_mutex_unlock(&s_token_datum_reg_lock);
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return 0;
    }
    size_t l_i = 0;
    for (l_entry = s_token_datum_reg; l_entry && l_i < l_count; l_entry = l_entry->hh.next) {
        if (l_entry->chain != a_chain)
            continue;
        l_arr[l_i].hash = l_entry->hash;
        l_arr[l_i].ts_create = l_entry->ts_create;
        l_arr[l_i].ret_code = l_entry->ret_code;
        l_arr[l_i].token_type = l_entry->token_type;
        dap_strncpy(l_arr[l_i].ticker, l_entry->ticker, sizeof(l_arr[l_i].ticker) - 1);
        ++l_i;
    }
    pthread_mutex_unlock(&s_token_datum_reg_lock);
    if (l_i > 1)
        qsort(l_arr, l_i, sizeof(*l_arr), s_token_datum_info_cmp);
    *a_out = l_arr;
    return l_i;
}

/* *** Transaction replay tally ***
 * Every TX datum of a chain goes through dap_ledger_tx_load() during the load pass.
 * A snapshot-based start applies none of them (the items are restored), so the
 * distribution of results is the only direct evidence of what a from-scratch replay
 * would do with the same chain: how many transactions it applies, how many it finds
 * already cached and how many it rejects, by code.
 */
#define DAP_NET_TX_TALLY_CODES 24
typedef struct s_net_tx_tally {
    _Atomic int64_t code;
    _Atomic uint64_t count;
} s_net_tx_tally_t;
static s_net_tx_tally_t s_tx_tally[DAP_NET_TX_TALLY_CODES];
static _Atomic uint64_t s_tx_tally_ok, s_tx_tally_cached;
static _Atomic uint32_t s_tx_tally_logged;

// Block attribution for replay diagnostics. The load pass runs one thread per net
// and applies a block's datums sequentially, so a thread-local position is exact.
static _Thread_local uint64_t t_replay_block_num;

// Loader context: this thread is applying datums that came out of an accepted chain
// - a block being loaded from the cell, a DAG event, a deferred merged-order datum,
// or a chain-cache rebuild. Trusted replay keys on it (see s_check_hal_or_replay):
// it is what separates "the network's verdict, rebuild from it" from "an operator
// is submitting this datum now" (mempool/live RPC), where full validation stays.
// A depth, not a bool: the drain runs inside the block loop and the DAG applies
// inside its own nested paths; mismatched push/pop must not silently lift the gate.
static _Thread_local unsigned t_replay_loader_depth;

void dap_chain_net_replay_loader_push(void)
{
    ++t_replay_loader_depth;
}

void dap_chain_net_replay_loader_pop(void)
{
    if (t_replay_loader_depth)
        --t_replay_loader_depth;
}

bool dap_chain_net_replay_in_loader(void)
{
    return t_replay_loader_depth != 0;
}

void dap_chain_net_replay_note_block(uint64_t a_block_num)
{
    t_replay_block_num = a_block_num;
}

uint64_t dap_chain_net_replay_block_num(void)
{
    return t_replay_block_num;
}

void dap_chain_net_tx_replay_tally(int a_result, const dap_hash_fast_t *a_tx_hash)
{
    if (a_result == 0) {
        atomic_fetch_add(&s_tx_tally_ok, 1);
        return;
    }
    if (a_result == DAP_LEDGER_CHECK_ALREADY_CACHED) {
        atomic_fetch_add(&s_tx_tally_cached, 1);
        return;
    }
    // Rejections: a fixed table keyed by code, plus the first few hashes for a
    // post-mortem. Bounded work per datum, no allocation.
    for (int i = 0; i < DAP_NET_TX_TALLY_CODES; ++i) {
        int64_t l_code = atomic_load(&s_tx_tally[i].code);
        if (l_code == a_result) {
            atomic_fetch_add(&s_tx_tally[i].count, 1);
            break;
        }
        if (l_code == 0) {
            int64_t l_expected = 0;
            if (atomic_compare_exchange_strong(&s_tx_tally[i].code, &l_expected, a_result)) {
                atomic_fetch_add(&s_tx_tally[i].count, 1);
                break;
            }
            if (atomic_load(&s_tx_tally[i].code) == a_result) {
                atomic_fetch_add(&s_tx_tally[i].count, 1);
                break;
            }
        }
    }
    if (atomic_fetch_add(&s_tx_tally_logged, 1) < 20)
        log_it(L_WARNING, "Ledger replay: tx %s rejected with code %d",
               a_tx_hash ? dap_hash_fast_to_str_static(a_tx_hash) : "-", a_result);
}

void dap_chain_net_tx_replay_summary(void)
{
    uint64_t l_ok = atomic_exchange(&s_tx_tally_ok, 0);
    uint64_t l_cached = atomic_exchange(&s_tx_tally_cached, 0);
    atomic_store(&s_tx_tally_logged, 0);
    if (!l_ok && !l_cached) {
        for (int i = 0; i < DAP_NET_TX_TALLY_CODES; ++i)
            if (atomic_load(&s_tx_tally[i].code))
                goto l_have_rejects;
        return;   // nothing was replayed (pure snapshot start)
    }
l_have_rejects:;
    char l_rej[512] = {0};
    size_t l_off = 0;
    uint64_t l_total = l_ok + l_cached;
    for (int i = 0; i < DAP_NET_TX_TALLY_CODES; ++i) {
        int64_t l_code = atomic_exchange(&s_tx_tally[i].code, 0);
        uint64_t l_count = atomic_exchange(&s_tx_tally[i].count, 0);
        if (!l_code)
            continue;
        if (l_off < sizeof(l_rej))
            l_off += snprintf(l_rej + l_off, sizeof(l_rej) - l_off, "%s%d=%" DAP_UINT64_FORMAT_U,
                              l_off ? ", " : " ", (int)l_code, l_count);
        l_total += l_count;
    }
    log_it(L_NOTICE, "Ledger replay tally: %" DAP_UINT64_FORMAT_U " tx datum(s) processed "
           "(applied %" DAP_UINT64_FORMAT_U ", already cached %" DAP_UINT64_FORMAT_U
           ", rejected%" DAP_UINT64_FORMAT_U " of %" DAP_UINT64_FORMAT_U ")%s",
           l_total, l_ok, l_cached, l_total - l_ok - l_cached, l_total, l_rej[0] ? l_rej : " none");
    // Rule 0xB impact measurement: how often an input verificator suppressed the
    // DEX/XCHANGE order-creation check on this history. Zero means the rule changes
    // nothing for the blocks already on chain; non-zero names exactly how many
    // creations ran unvalidated, which is what the decree has to weigh.
    log_it(L_NOTICE, "Policy 0xB measurement: DEX/XCHANGE order-creation check suppressed "
           "%" DAP_UINT64_FORMAT_U " time(s), restored by the rule %" DAP_UINT64_FORMAT_U " time(s)",
           dap_ledger_dex_gate_suppressed_count(), dap_ledger_dex_gate_unlocked_count());
}

/* *** Replay order merge: era-correct token state during a from-scratch load ***
 * A replay applies the whole zerochain (all token permission updates up to the
 * present) before main, so main datums of 2022-2023 are checked against today's
 * token permissions and get ADDR_FORBIDDEN; their outputs never exist and every
 * spender fails with PREV_TX_NOT_FOUND (~646k tx cascade). Live nodes
 * interleave the chains by wall clock, so the deferred token UPDATE datums are
 * released at main's own block time instead. Declarations and emissions stay
 * eager: they carry the initial state and the value a main transaction spends.
 * Entries hold file positions only: the DAG keeps event pointers inside the
 * cell mapping window, which is dropped when the zerochain load ends.
 * Off by default: [ledger] replay_merged_order=true. */
#include <fcntl.h>
#include <unistd.h>
#include "dap_chain_cs_dag_event.h"

#define DAP_REPLAY_DEFER_CONTEXTS 4

typedef struct s_replay_defer_item {
    dap_time_t ts;
    uint64_t file_offset;
    uint32_t event_size;
    dap_hash_fast_t datum_hash;
} s_replay_defer_item_t;

typedef struct s_replay_defer_ctx {
    uint64_t net_id;
    dap_chain_t *chain;
    int fd;
    bool active, sorted;
    size_t count, cap, head;
    s_replay_defer_item_t *items;
} s_replay_defer_ctx_t;

static s_replay_defer_ctx_t s_replay_defer[DAP_REPLAY_DEFER_CONTEXTS];
static _Atomic uint64_t s_replay_defer_applied, s_replay_defer_failed;
static _Atomic uint32_t s_replay_defer_fail_logged;

static bool s_replay_defer_enabled(void)
{
    static int l_enabled = -1;
    if (l_enabled < 0)
        l_enabled = dap_config_get_item_bool_default(g_config, "ledger", "replay_merged_order", false) ? 1 : 0;
    return l_enabled == 1;
}

static s_replay_defer_ctx_t *s_replay_defer_ctx(uint64_t a_net_id)
{
    s_replay_defer_ctx_t *l_free = NULL;
    for (size_t i = 0; i < DAP_REPLAY_DEFER_CONTEXTS; ++i) {
        if (s_replay_defer[i].net_id == a_net_id)
            return &s_replay_defer[i];
        if (!s_replay_defer[i].net_id && !l_free)
            l_free = &s_replay_defer[i];
    }
    if (l_free) {
        l_free->net_id = a_net_id;
        l_free->fd = -1;
    }
    return l_free;
}

void dap_chain_net_replay_defer_begin(dap_chain_net_t *a_net)
{
    if (!a_net || !s_replay_defer_enabled())
        return;
    log_it(L_NOTICE, "Replay order merge: armed for net %s", a_net->pub.name);
    s_replay_defer_ctx_t *l_ctx = s_replay_defer_ctx(a_net->pub.id.uint64);
    if (!l_ctx)
        return;
    DAP_DEL_Z(l_ctx->items);
    l_ctx->chain = NULL;
    l_ctx->count = l_ctx->cap = l_ctx->head = 0;
    l_ctx->sorted = false;
    l_ctx->active = true;
}

bool dap_chain_net_replay_defer_try(dap_chain_t *a_chain, dap_time_t a_ts, uint64_t a_file_offset,
                                    uint32_t a_event_size, const dap_hash_fast_t *a_datum_hash)
{
    static int s_dbg;
    if (s_dbg < 3) {
        dap_chain_net_t *l_net_dbg = a_chain ? dap_chain_net_by_id(a_chain->net_id) : NULL;
        s_replay_defer_ctx_t *l_ctx_dbg = l_net_dbg ? s_replay_defer_ctx(l_net_dbg->pub.id.uint64) : NULL;
        log_it(L_NOTICE, "Replay order merge: try ts=%" DAP_UINT64_FORMAT_U " off=%" DAP_UINT64_FORMAT_U
               " size=%u enabled=%d active=%d", (uint64_t)a_ts, a_file_offset, a_event_size,
               s_replay_defer_enabled(), l_ctx_dbg ? (int)l_ctx_dbg->active : -1);
        ++s_dbg;
    }
    if (!a_chain || !a_file_offset || !a_event_size || !a_datum_hash || !s_replay_defer_enabled())
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(a_chain->net_id);
    s_replay_defer_ctx_t *l_ctx = l_net ? s_replay_defer_ctx(l_net->pub.id.uint64) : NULL;
    if (!l_ctx || !l_ctx->active)
        return false;
    if (l_ctx->count == l_ctx->cap) {
        size_t l_new_cap = l_ctx->cap ? l_ctx->cap * 2 : 4096;
        s_replay_defer_item_t *l_new = DAP_REALLOC_COUNT(l_ctx->items, l_new_cap);
        if (!l_new) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return false;
        }
        l_ctx->items = l_new;
        l_ctx->cap = l_new_cap;
    }
    s_replay_defer_item_t *l_it = &l_ctx->items[l_ctx->count++];
    l_it->ts = a_ts;
    l_it->file_offset = a_file_offset;
    l_it->event_size = a_event_size;
    l_it->datum_hash = *a_datum_hash;
    l_ctx->chain = a_chain;
    l_ctx->sorted = false;
    return true;
}

static int s_replay_defer_item_cmp(const void *a_a, const void *a_b)
{
    const s_replay_defer_item_t *l_a = a_a, *l_b = a_b;
    if (l_a->ts != l_b->ts)
        return l_a->ts < l_b->ts ? -1 : 1;
    return l_a->file_offset < l_b->file_offset ? -1 : (l_a->file_offset > l_b->file_offset ? 1 : 0);
}

// Applies deferred datums with ts <= a_until; a_until == 0 drains everything.
static void s_replay_defer_drain(s_replay_defer_ctx_t *a_ctx, dap_time_t a_until)
{
    if (!a_ctx || !a_ctx->active || !a_ctx->count)
        return;
    if (!a_ctx->sorted) {
        qsort(a_ctx->items, a_ctx->count, sizeof(s_replay_defer_item_t), s_replay_defer_item_cmp);
        a_ctx->sorted = true;
    }
    if (a_ctx->fd < 0) {
        dap_chain_cell_t *l_cell = a_ctx->chain
                ? dap_chain_cell_find_by_id(a_ctx->chain, a_ctx->chain->active_cell_id) : NULL;
        if (!l_cell || !l_cell->file_storage_path[0])
            return;
        a_ctx->fd = open(l_cell->file_storage_path, O_RDONLY | O_CLOEXEC);
        if (a_ctx->fd < 0) {
            log_it(L_ERROR, "Replay order merge: can't open %s, deferred datums stay inline",
                   l_cell->file_storage_path);
            a_ctx->active = false;
            return;
        }
    }
    // Loader context: a deferred datum being released is still a datum of an accepted
    // chain, applied here instead of in its zerochain pass. The drain also runs from
    // defer_end() outside any block loop, so the context cannot be inherited from the
    // caller - pushed here for the apply loop only (a depth; nesting is fine).
    dap_chain_net_replay_loader_push();
    while (a_ctx->head < a_ctx->count) {
        s_replay_defer_item_t *l_it = &a_ctx->items[a_ctx->head];
        if (a_until && l_it->ts > a_until)
            break;
        uint8_t *l_buf = DAP_NEW_Z_SIZE(uint8_t, l_it->event_size);
        if (!l_buf) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            break;
        }
        ssize_t l_rd = pread(a_ctx->fd, l_buf, l_it->event_size, (off_t)l_it->file_offset);
        if (l_rd == (ssize_t)l_it->event_size) {
            dap_chain_datum_t *l_datum = dap_chain_cs_dag_event_get_datum(
                    (dap_chain_cs_dag_event_t *)l_buf, l_it->event_size);
            if (l_datum) {
                size_t l_datum_size = sizeof(l_datum->header) + l_datum->header.data_size;
                dap_hash_fast_t l_hash = l_it->datum_hash;
                int l_rc = dap_chain_datum_add(a_ctx->chain, l_datum, l_datum_size, &l_hash, NULL);
                // Drain tally: a deferred datum that fails here is lost for the era it
                // was meant to serve, and every main tx relying on it cascades - the
                // distribution tells whether the merged order itself is at fault.
                if (l_rc == 0)
                    ++s_replay_defer_applied;
                else {
                    ++s_replay_defer_failed;
                    if (s_replay_defer_fail_logged < 5) {
                        log_it(L_WARNING, "Replay order merge: deferred datum %s failed with code %d"
                               " (ts=%" DAP_UINT64_FORMAT_U ")", dap_hash_fast_to_str_static(&l_hash),
                               l_rc, (uint64_t)l_it->ts);
                        ++s_replay_defer_fail_logged;
                    }
                }
            }
        } else {
            log_it(L_WARNING, "Replay order merge: short read at %" DAP_UINT64_FORMAT_U " (%zd of %u)",
                   l_it->file_offset, l_rd, l_it->event_size);
        }
        DAP_DELETE(l_buf);
        ++a_ctx->head;
    }
    if (a_ctx->head == a_ctx->count) {
        DAP_DEL_Z(a_ctx->items);
        a_ctx->count = a_ctx->cap = a_ctx->head = 0;
    }
    dap_chain_net_replay_loader_pop();
}

void dap_chain_net_replay_drain_until(dap_chain_net_t *a_net, dap_time_t a_ts)
{
    if (!a_net || !s_replay_defer_enabled())
        return;
    s_replay_defer_drain(s_replay_defer_ctx(a_net->pub.id.uint64), a_ts);
}

void dap_chain_net_replay_defer_end(dap_chain_net_t *a_net)
{
    s_replay_defer_ctx_t *l_ctx = a_net ? s_replay_defer_ctx(a_net->pub.id.uint64) : NULL;
    if (!l_ctx || !l_ctx->active)
        return;
    s_replay_defer_drain(l_ctx, 0);
    log_it(L_NOTICE, "Replay order merge: net %s drained %" DAP_UINT64_FORMAT_U
           " datum(s) applied, %" DAP_UINT64_FORMAT_U " failed", a_net->pub.name,
           (uint64_t)atomic_load(&s_replay_defer_applied), (uint64_t)atomic_load(&s_replay_defer_failed));
    if (l_ctx->fd >= 0) {
        close(l_ctx->fd);
        l_ctx->fd = -1;
    }
    DAP_DEL_Z(l_ctx->items);
    l_ctx->count = l_ctx->cap = l_ctx->head = 0;
    l_ctx->active = false;
    l_ctx->chain = NULL;
}

static int s_datum_add_scoped(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size,
                              dap_hash_fast_t *a_datum_hash, void *a_datum_index_data);

/* The hard accept/reject lists are read from the chain's own config, so every
 * lookup they drive has to know which chain is asking. The body returns from a
 * dozen places; the scope is set here, around it, and restored once. */
int dap_chain_datum_add(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size,
                        dap_hash_fast_t *a_datum_hash, void *a_datum_index_data)
{
    if (!a_chain)
        return -1;
    uint64_t l_prev_scope = dap_ledger_hal_scope_get();
    dap_ledger_hal_scope_set(a_chain->id.uint64);
    int l_ret = s_datum_add_scoped(a_chain, a_datum, a_datum_size, a_datum_hash, a_datum_index_data);
    dap_ledger_hal_scope_set(l_prev_scope);
    return l_ret;
}

static int s_datum_add_scoped(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size,
                              dap_hash_fast_t *a_datum_hash, void *a_datum_index_data)
{
    size_t l_datum_data_size = a_datum->header.data_size;
    if (a_datum_size < l_datum_data_size + sizeof(a_datum->header)) {
        log_it(L_INFO,"Corrupted datum rejected: wrong size %zd not equal or less than datum size %zd",a_datum->header.data_size+ sizeof (a_datum->header),
               a_datum_size );
        return -101;
    }
    dap_chain_net_t *l_datum_net = dap_chain_net_by_id(a_chain->net_id);
    dap_ledger_t *l_ledger = l_datum_net->pub.ledger;
    // The hard reject list is configured PER CHAIN - the files live in the chain's
    // own config directory (chain-0.cfg.d for the zerochain, main.cfg.d for the main
    // chain) and say "this datum does not belong to THAT chain". The ledger keeps
    // both lists in one net-wide table, and losing that scope was expensive: an
    // entry written for the zerochain vetoed the same transaction inside a main-chain
    // block, which left 636449 spenders unapplied and cost the ledger 2676 balance
    // keys against the reference node - every holder of CPUNK/QEVM among them. The
    // scope is passed in for the duration of this call (dap_chain_datum_add wraps its
    // body with dap_ledger_hal_scope_set), so the zerochain entry keeps blocking the
    // zerochain copy while the main-chain copy is history the network already applied.
    //
    // The list must also not re-judge a datum the ledger already holds (the cache load
    // re-walks the snapshot zone and would report a false -100 for an effect that is
    // already there).
    int l_datum_type = a_datum->header.type_id;
    bool l_datum_already_known =
            (l_datum_type == DAP_CHAIN_DATUM_TX && dap_ledger_tx_is_known(l_ledger, a_datum_hash))
            || (l_datum_type == DAP_CHAIN_DATUM_TOKEN && s_token_datum_is_known(a_datum_hash));
    if ( !l_datum_already_known && dap_ledger_datum_is_blacklisted(l_ledger, *a_datum_hash) ) {
        // The reject list is configuration every node runs: a datum it blocks is
        // absent for the whole network, so the transactions spending its outputs
        // inherit a shared verdict - not a loss of this ledger. Recorded here so the
        // snapshot anchor is not held back at the first blacklisted transaction.
        dap_ledger_replay_mark_intrinsic(a_datum_hash);
        return log_it(L_INFO, "[%s] Datum is blackilsted", dap_chain_hash_fast_to_str_static(a_datum_hash)), -100;
    }
    switch (a_datum->header.type_id) {
        case DAP_CHAIN_DATUM_DECREE: {
            dap_chain_datum_decree_t *l_decree = (dap_chain_datum_decree_t *)a_datum->data;
            size_t l_decree_size = dap_chain_datum_decree_get_size(l_decree);
            if (l_decree_size != l_datum_data_size) {
                log_it(L_WARNING, "[%s] Corrupted decree, datum size %zd is not equal to size of decree %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), l_datum_data_size, l_decree_size);
                return -102;
            }
            return dap_chain_net_decree_load(l_decree, a_chain, a_datum_hash);
        }
        case DAP_CHAIN_DATUM_ANCHOR: {
            dap_chain_datum_anchor_t *l_anchor = (dap_chain_datum_anchor_t *)a_datum->data;
            size_t l_anchor_size = dap_chain_datum_anchor_get_size(l_anchor);
            if (l_anchor_size != l_datum_data_size) {
                log_it(L_WARNING, "[%s] Corrupted anchor, datum size %zd is not equal to size of anchor %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), l_datum_data_size, l_anchor_size);
                return -102;
            }
            return dap_chain_net_anchor_load(l_anchor, a_chain, a_datum_hash);
        }
        case DAP_CHAIN_DATUM_TOKEN: {
            int l_ret = dap_ledger_token_load(l_ledger, a_datum->data, a_datum->header.data_size, a_datum->header.ts_create);
            s_token_datum_reg_add(a_chain, a_datum, a_datum_hash, l_ret);
            return l_ret;
        }

        case DAP_CHAIN_DATUM_TOKEN_EMISSION:
            return dap_ledger_token_emission_load(l_ledger, a_datum->data, a_datum->header.data_size, a_datum_hash);

        case DAP_CHAIN_DATUM_TX: {
            dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *)a_datum->data;
            size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
            if (l_tx_size != l_datum_data_size) {
                log_it(L_WARNING, "[%s] Corrupted transaction, datum size %zd is not equal to size of TX %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), l_datum_data_size, l_tx_size);
                return -102;
            }
            dap_sign_t *l_sig = dap_chain_datum_tx_get_sign(l_tx, 0);
            if (l_sig && dap_sign_type_is_deprecated(l_sig->header.type)){
                dap_chain_addr_t l_addr = {};
                dap_chain_addr_fill_from_sign(&l_addr, l_sig, a_chain->net_id);
                log_it(L_WARNING, "Depricated\nsign type: %s\naddress: %s\nnet: %s\ndatum: %s", dap_sign_type_to_str(l_sig->header.type), dap_chain_addr_to_str_static(&l_addr), a_chain->net_name, dap_chain_hash_fast_to_str_static(a_datum_hash));
            }
            int l_result = dap_ledger_tx_load(l_ledger, l_tx, a_datum_hash, (dap_ledger_datum_iter_data_t*)a_datum_index_data);

            // Replay tally: how many TX datums the chain passes through the ledger and
            // with which result. A snapshot-based start applies nothing (restored
            // items), so this is what tells a restored ledger apart from a rebuilt one.
            dap_chain_net_tx_replay_tally(l_result, a_datum_hash);
            
            // ALREADY_CACHED means the transaction is already in the ledger
            // (snapshot-restored or re-applied) - it is still a transaction of the
            // chain and must be counted. Without this the chain-wide counter starts
            // from zero after a snapshot load (17 instead of ~650k on Backbone) and
            // every '-all' history page is misclassified as a tail page.
            // Count a transaction that is new to the ledger, and - only during a
            // load pass - one restored from the snapshot (ALREADY_CACHED). A live
            // merge re-applying blocks must not count the same tx twice.
            bool l_count_tx = (l_result == 0)
                    || (l_result == DAP_LEDGER_CHECK_ALREADY_CACHED
                        && l_ledger->net && dap_chain_net_get_load_mode(l_ledger->net));
            if (l_count_tx && a_chain && a_chain->callback_count_tx_increase)
                a_chain->callback_count_tx_increase(a_chain);
            return l_result;
        }
        case DAP_CHAIN_DATUM_CA:
            return dap_cert_chain_file_save(a_datum, a_chain->net_name);

        case DAP_CHAIN_DATUM_SIGNER:
        case DAP_CHAIN_DATUM_CUSTOM:
            break;
        default:
            return -666;
    }
    return 0;
}

/**
 * @brief Add datum to the ledger or smth else
 * @param a_chain
 * @param a_datum
 * @param a_datum_size
 * @return
 */
int dap_chain_datum_remove(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, size_t a_datum_size, dap_hash_fast_t *a_datum_hash)
{
    size_t l_datum_data_size = a_datum->header.data_size;
    if (a_datum_size < l_datum_data_size + sizeof(a_datum->header)) {
        log_it(L_INFO,"[%s] Corrupted datum rejected: wrong size %zd not equal or less than datum size %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), a_datum->header.data_size+ sizeof (a_datum->header),
               a_datum_size );
        return -101;
    }
    dap_ledger_t *l_ledger = dap_chain_net_by_id(a_chain->net_id)->pub.ledger;
    switch (a_datum->header.type_id) {
        case DAP_CHAIN_DATUM_DECREE: {
            return 0; 
        }
        case DAP_CHAIN_DATUM_ANCHOR: {
            dap_chain_datum_anchor_t *l_anchor = (dap_chain_datum_anchor_t *)a_datum->data;
            size_t l_anchor_size = dap_chain_datum_anchor_get_size(l_anchor);
            if (l_anchor_size != l_datum_data_size) {
                log_it(L_WARNING, "[%s] Corrupted anchor, datum size %zd is not equal to size of anchor %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), l_datum_data_size, l_anchor_size);
                return -102;
            }
            return dap_chain_net_anchor_unload(l_anchor, a_chain, a_datum_hash);
        }
        case DAP_CHAIN_DATUM_TOKEN:
            s_token_datum_reg_remove(a_datum_hash);
            return 0;

        case DAP_CHAIN_DATUM_TOKEN_EMISSION:
            return 0;
        case DAP_CHAIN_DATUM_TX: {
            dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *)a_datum->data;
            size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
            if (l_tx_size != l_datum_data_size) {
                log_it(L_WARNING, "[%s] Corrupted trnsaction, datum size %zd is not equal to size of TX %zd", dap_chain_hash_fast_to_str_static(a_datum_hash), l_datum_data_size, l_tx_size);
                return -102;
            }
            int l_result = dap_ledger_tx_remove(l_ledger, l_tx, a_datum_hash);
            
            if (l_result == 0 && a_chain) {
                a_chain->callback_count_tx_decrease(a_chain);
            }
            return l_result;
        }
        case DAP_CHAIN_DATUM_CA:
            return 0;//dap_cert_chain_file_save(a_datum, a_chain->net_name);

        case DAP_CHAIN_DATUM_SIGNER:
        case DAP_CHAIN_DATUM_CUSTOM:
            break;
        default:
            return -666;
    }
    return 0;
}

DAP_INLINE bool dap_chain_net_get_load_mode(dap_chain_net_t * a_net)
{
    return PVT(a_net)->state == NET_STATE_LOADING;
}

// The net's consensus chain: the ESBOCS one. A net without ESBOCS has no
// consensus-version history, so the corrected rules apply unconditionally.
static dap_chain_t *s_net_esbocs_chain(dap_chain_net_t *a_net)
{
    if (!a_net)
        return NULL;
    for (dap_chain_t *l_chain = a_net->pub.chains; l_chain; l_chain = l_chain->next) {
        const char *l_cs = dap_chain_get_cs_type(l_chain);
        if (l_cs && !dap_strcmp(l_cs, "esbocs"))
            return l_chain;
    }
    return NULL;
}

uint64_t dap_chain_net_protocol_version_in_force_at(dap_chain_net_t *a_net, uint64_t a_block_num)
{
    if (!a_net)
        return 0; // no network context: no versioned rules are known to be in force
    dap_chain_t *l_chain = s_net_esbocs_chain(a_net);
    if (!l_chain)
        return UINT64_MAX; // no versioned consensus: all versioned rules apply
    return dap_chain_esbocs_version_in_force_at(l_chain, a_block_num);
}

bool dap_chain_net_protocol_rule_in_force_at(dap_chain_net_t *a_net,
        dap_chain_protocol_rule_t a_rule, uint64_t a_block_num)
{
    const dap_chain_protocol_rule_info_t *l_info = dap_chain_protocol_rule_info(a_rule);
    if (!a_net || !l_info)
        return false;
    return dap_chain_net_protocol_version_in_force_at(a_net, a_block_num) >= l_info->version;
}

uint64_t dap_chain_net_consensus_version(dap_chain_net_t *a_net)
{
    dap_chain_t *l_chain = s_net_esbocs_chain(a_net);
    return l_chain ? dap_chain_esbocs_get_consensus_version(l_chain) : 0;
}

bool dap_chain_net_is_replay(dap_chain_net_t * a_net)
{
    if (!a_net)
        return false;
    dap_chain_net_state_t l_state = PVT(a_net)->state;
    return l_state == NET_STATE_LOADING || l_state == NET_STATE_SYNC_CHAINS;
}

int dap_chain_net_add_reward(dap_chain_net_t *a_net, uint256_t a_reward, uint64_t a_block_num)
{
    dap_return_val_if_fail(a_net, -1);
    if (PVT(a_net)->rewards && PVT(a_net)->rewards->block_number >= a_block_num) {
        log_it(L_ERROR, "Can't add retrospective reward for block");
        return -2;
    }
    struct block_reward *l_new_reward = DAP_NEW_Z(struct block_reward);
    if (!l_new_reward) {
        log_it(L_CRITICAL, "Out of memory");
        return -3;
    }
    l_new_reward->block_number = a_block_num;
    l_new_reward->reward = a_reward;
    // Place new reward at begining
    DL_PREPEND(PVT(a_net)->rewards, l_new_reward);
    return 0;
}

void dap_chain_net_remove_last_reward(dap_chain_net_t *a_net)
{
    DL_DELETE(PVT(a_net)->rewards, PVT(a_net)->rewards);
}

void dap_chain_net_enum_rewards(dap_chain_net_t *a_net,
        void (*a_cb)(uint64_t a_block_num, uint256_t a_reward, void *a_arg), void *a_arg)
{
    dap_return_if_fail(a_net && a_cb);
    // The list is kept newest-first; report in the natural (ascending block) order.
    dap_list_t *l_rev = NULL;
    for (struct block_reward *l_r = PVT(a_net)->rewards; l_r; l_r = l_r->next)
        l_rev = dap_list_prepend(l_rev, l_r);
    for (dap_list_t *l_it = l_rev; l_it; l_it = l_it->next) {
        struct block_reward *l_r = (struct block_reward *)l_it->data;
        a_cb(l_r->block_number, l_r->reward, a_arg);
    }
    dap_list_free(l_rev);
}

uint256_t dap_chain_net_get_reward(dap_chain_net_t *a_net, uint64_t a_block_num)
{
    struct block_reward *l_reward;
    DL_FOREACH(PVT(a_net)->rewards, l_reward) {
        if (l_reward->block_number <= a_block_num)
            return l_reward->reward;
    }
    return uint256_0;
}


void dap_chain_net_announce_addr_all()
{
    for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next)
        dap_chain_net_announce_addr(net);
}

void dap_chain_net_announce_addr(dap_chain_net_t *a_net)
{
    dap_return_if_fail(a_net);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if ( l_net_pvt->node_info->ext_port && l_net_pvt->node_role.enums >= NODE_ROLE_MASTER ) {
        log_it(L_INFO, "Announce our node address "NODE_ADDR_FP_STR" [ %s : %u ] in net %s",
               NODE_ADDR_FP_ARGS_S(g_node_addr),
               l_net_pvt->node_info->ext_host,
               l_net_pvt->node_info->ext_port, a_net->pub.name);
        dap_chain_net_node_list_request(a_net, l_net_pvt->node_info->ext_port, true, 'a');
    }
}

dap_chain_net_decree_t *dap_chain_net_get_net_decree(dap_chain_net_t *a_net) {
    return a_net ? PVT(a_net)->decree : NULL;
}

void dap_chain_net_set_net_decree(dap_chain_net_t *a_net, dap_chain_net_decree_t *a_decree) {
    if (!a_net) {
        log_it(L_ERROR, "Net is not initialized");
        return;
    }
    PVT(a_net)->decree = a_decree;
}

decree_table_t **dap_chain_net_get_decrees(dap_chain_net_t *a_net) {
    return a_net ? &(PVT(a_net)->decrees) : NULL;
}

anchor_table_t **dap_chain_net_get_anchors(dap_chain_net_t *a_net) {
    return a_net ? &(PVT(a_net)->anchors) : NULL;
}

/*------------------------------------State machine block------------------------------------*/

/**
 * @brief try net to go online
 * @param a_net dap_chain_net_t *: network 
 * @return 0 if ok
 **/
static int s_net_try_online(dap_chain_net_t *a_net)
{
// sanity check
    dap_return_val_if_pass(!a_net, -1);
// func work
    log_it(L_INFO, "Network \"%s\" goes online",a_net->pub.name);
    return dap_chain_net_state_go_to(a_net, NET_STATE_ONLINE);
}

/**
 * @brief
 * change all network states according to auto-online settings
 */
void dap_chain_net_try_online_all() {
    int32_t l_ret = 0;

    if( !HASH_COUNT(s_nets_by_name) )
        return log_it(L_ERROR, "Can't find any nets");

    if ( !dap_config_get_item_bool_default(g_config ,"general", "auto_online", false) )
        return log_it(L_DEBUG, "Auto online is off in config");

    for (dap_chain_net_t *net = s_nets_by_name; net; net = net->hh.next) {
        if (( l_ret = s_net_try_online(net) ))
            log_it(L_ERROR, "Can't try online state for net %s.  Finished with (%d) error code.", net->pub.name, l_ret);
    }
}

static const uint64_t s_fork_sync_step = 20; // TODO get it from config

static DAP_INLINE uint64_t s_sync_session_get(dap_chain_net_pvt_t *a_net_pvt)
{
    return atomic_load_explicit(&a_net_pvt->sync_context.session_id, memory_order_acquire);
}

static DAP_INLINE uint64_t s_sync_session_advance(dap_chain_net_pvt_t *a_net_pvt)
{
    return atomic_fetch_add_explicit(&a_net_pvt->sync_context.session_id, 1, memory_order_acq_rel) + 1;
}

static DAP_INLINE uint64_t s_sync_notifier_session_get(sync_notifier_arg_t *a_notifier_arg)
{
    return atomic_load_explicit(&a_notifier_arg->session_id, memory_order_acquire);
}

static DAP_INLINE void s_sync_notifier_session_set(sync_notifier_arg_t *a_notifier_arg, uint64_t a_session_id)
{
    atomic_store_explicit(&a_notifier_arg->session_id, a_session_id, memory_order_release);
}

static DAP_INLINE void s_sync_notifier_activate(sync_notifier_arg_t *a_notifier_arg, dap_chain_net_t *a_net, uint64_t a_session_id)
{
    dap_return_if_pass(!a_notifier_arg || !a_net);
    a_notifier_arg->net = a_net;
    s_sync_notifier_session_set(a_notifier_arg, a_session_id);
    atomic_store_explicit(&a_notifier_arg->closing, false, memory_order_release);
}

static DAP_INLINE void s_sync_notifier_close(sync_notifier_arg_t *a_notifier_arg)
{
    dap_return_if_pass(!a_notifier_arg);
    atomic_store_explicit(&a_notifier_arg->closing, true, memory_order_release);
}

static DAP_INLINE bool s_sync_notifier_try_enter(sync_notifier_arg_t *a_notifier_arg, dap_chain_net_t **a_net)
{
    dap_return_val_if_pass(!a_notifier_arg || !a_net, false);
    atomic_fetch_add_explicit(&a_notifier_arg->in_flight, 1, memory_order_acq_rel);
    dap_chain_net_t *l_net = a_notifier_arg->net;
    if (atomic_load_explicit(&a_notifier_arg->closing, memory_order_acquire) || !l_net) {
        atomic_fetch_sub_explicit(&a_notifier_arg->in_flight, 1, memory_order_acq_rel);
        return false;
    }
    *a_net = l_net;
    return true;
}

static DAP_INLINE void s_sync_notifier_leave(sync_notifier_arg_t *a_notifier_arg)
{
    dap_return_if_pass(!a_notifier_arg);
    atomic_fetch_sub_explicit(&a_notifier_arg->in_flight, 1, memory_order_acq_rel);
}

static void s_sync_notifier_barrier_cb(void *a_arg)
{
    sync_notifier_barrier_arg_t *l_arg = a_arg;
    if (!l_arg)
        return;
    atomic_store_explicit(&l_arg->done, true, memory_order_release);
}

static bool s_sync_notifier_wait_stream_barrier(dap_stream_node_addr_t *a_stream_addr, const char *a_net_name)
{
    dap_return_val_if_pass(!a_stream_addr || !a_net_name, false);
    if (dap_stream_node_addr_is_blank(a_stream_addr))
        return true;
    dap_worker_t *l_worker = NULL;
    if (!dap_stream_find_by_addr(a_stream_addr, &l_worker) || !l_worker) {
        log_it(L_WARNING, "Can't resolve stream worker for sync notifier barrier in net %s", a_net_name);
        return false;
    }
    sync_notifier_barrier_arg_t *l_barrier_arg = DAP_NEW_Z(sync_notifier_barrier_arg_t);
    if (!l_barrier_arg) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return false;
    }
    dap_worker_exec_callback_on(l_worker, s_sync_notifier_barrier_cb, l_barrier_arg);
    struct timespec l_wait_interval = { .tv_sec = 0, .tv_nsec = DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_NS };
    uint32_t l_attempt = 0;
    while (!atomic_load_explicit(&l_barrier_arg->done, memory_order_acquire) &&
            l_attempt++ < DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_ATTEMPTS)
        nanosleep(&l_wait_interval, NULL);
    bool l_done = atomic_load_explicit(&l_barrier_arg->done, memory_order_acquire);
    if (!l_done)
        log_it(L_WARNING, "Timeout waiting stream barrier for sync notifier cleanup in net %s, keep barrier arg allocated", a_net_name);
    else
        DAP_DELETE(l_barrier_arg);
    return l_done;
}

static bool s_sync_notifier_wait_drain(sync_notifier_arg_t *a_notifier_arg, const char *a_net_name, const char *a_dir_name)
{
    dap_return_val_if_pass(!a_notifier_arg || !a_net_name || !a_dir_name, false);
    struct timespec l_wait_interval = { .tv_sec = 0, .tv_nsec = DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_NS };
    uint32_t l_attempt = 0;
    while (atomic_load_explicit(&a_notifier_arg->in_flight, memory_order_acquire) &&
            l_attempt++ < DAP_CHAIN_NET_NOTIFIER_DRAIN_WAIT_ATTEMPTS)
        nanosleep(&l_wait_interval, NULL);
    uint32_t l_in_flight = atomic_load_explicit(&a_notifier_arg->in_flight, memory_order_acquire);
    if (l_in_flight) {
        log_it(L_WARNING, "Timeout waiting %s sync notifier callbacks drain for net %s, keep arg allocated (in_flight=%u)",
                          a_dir_name, a_net_name, l_in_flight);
        return false;
    }
    return true;
}

static DAP_INLINE dap_chain_net_sync_restart_reason_t s_sync_restart_reason_norm(dap_chain_net_sync_restart_reason_t a_reason)
{
    return a_reason < DAP_CHAIN_NET_SYNC_RESTART_REASON_MAX ? a_reason : DAP_CHAIN_NET_SYNC_RESTART_REASON_UNSPECIFIED;
}

static DAP_INLINE const char *s_sync_restart_reason_to_str(dap_chain_net_sync_restart_reason_t a_reason)
{
    switch (s_sync_restart_reason_norm(a_reason)) {
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_ACTIVITY_TIMEOUT:
        return "activity_timeout";
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_PROGRESS_TIMEOUT:
        return "progress_timeout";
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_IDLE_RESYNC:
        return "idle_resync";
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_UNSPECIFIED:
    default:
        return "unspecified";
    }
}

/** Rotate sync peer when the current source may be stale or failed. */
static DAP_INLINE bool s_sync_restart_should_rotate_peer(dap_chain_net_sync_restart_reason_t a_reason)
{
    switch (s_sync_restart_reason_norm(a_reason)) {
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_ACTIVITY_TIMEOUT:
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_PROGRESS_TIMEOUT:
    case DAP_CHAIN_NET_SYNC_RESTART_REASON_IDLE_RESYNC:
        return true;
    default:
        return false;
    }
}

static DAP_INLINE bool s_sync_chain_known_ahead(dap_chain_t *a_chain)
{
    if (!a_chain || !a_chain->callback_count_atom || a_chain->callback_load_from_gdb)
        return false;
    return a_chain->atom_num_last > a_chain->callback_count_atom(a_chain);
}

static DAP_INLINE void s_sync_diag_counter_inc(_Atomic uint64_t *a_counter)
{
    atomic_fetch_add_explicit(a_counter, 1, memory_order_relaxed);
}

static DAP_INLINE uint64_t s_sync_diag_counter_get(_Atomic uint64_t *a_counter)
{
    return atomic_load_explicit(a_counter, memory_order_relaxed);
}

static bool s_sync_timer_worker_callback(void *a_arg)
{
    s_sync_timer_callback(a_arg);
    return true;
}

static void s_sync_timer_stop(dap_chain_net_t *a_net)
{
    dap_return_if_pass(!a_net);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (l_net_pvt->sync_context.sync_timer) {
        dap_timerfd_delete_mt(l_net_pvt->sync_context.sync_timer->worker, l_net_pvt->sync_context.sync_timer->esocket_uuid);
        l_net_pvt->sync_context.sync_timer = NULL;
    }
    l_net_pvt->sync_context.owner_worker = NULL;
}

static int s_sync_timer_start_on_worker(dap_chain_net_t *a_net, dap_worker_t *a_worker)
{
    dap_return_val_if_pass(!a_net || !a_worker, -1);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (l_net_pvt->sync_context.sync_timer && l_net_pvt->sync_context.owner_worker == a_worker)
        return 0;
    s_sync_timer_stop(a_net);
    l_net_pvt->sync_context.sync_timer = dap_timerfd_start_on_worker(a_worker, c_sync_timer_period, s_sync_timer_worker_callback, a_net);
    if (!l_net_pvt->sync_context.sync_timer) {
        log_it(L_ERROR, "Can't start sync timer on owner worker for net %s", a_net->pub.name);
        return -2;
    }
    l_net_pvt->sync_context.owner_worker = a_worker;
    debug_if(s_debug_more, L_DEBUG, "Sync owner worker rebind for net %s to worker %u",
                                   a_net->pub.name, a_worker->id);
    return 0;
}

static DAP_INLINE dap_worker_t *s_sync_resolve_owner_worker(dap_chain_net_pvt_t *a_net_pvt)
{
    dap_return_val_if_pass(!a_net_pvt, NULL);
    dap_worker_t *l_owner_worker = NULL;
    if (!dap_stream_node_addr_is_blank(&a_net_pvt->sync_context.current_link))
        dap_stream_find_by_addr(&a_net_pvt->sync_context.current_link, &l_owner_worker);
    if (!l_owner_worker)
        l_owner_worker = a_net_pvt->sync_context.owner_worker ? a_net_pvt->sync_context.owner_worker : dap_worker_get_auto();
    return l_owner_worker;
}

static int s_sync_timer_rebind_owner(dap_chain_net_t *a_net)
{
    dap_return_val_if_pass(!a_net, -1);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    dap_worker_t *l_owner_worker = s_sync_resolve_owner_worker(l_net_pvt);
    return l_owner_worker ? s_sync_timer_start_on_worker(a_net, l_owner_worker) : -2;
}

static DAP_INLINE bool s_sync_owner_rebind_try_set_in_progress(dap_chain_net_pvt_t *a_net_pvt)
{
    bool l_expected = false;
    return atomic_compare_exchange_strong_explicit(&a_net_pvt->sync_context.owner_rebind_in_progress,
                                                   &l_expected, true,
                                                   memory_order_acq_rel, memory_order_relaxed);
}

static DAP_INLINE void s_sync_owner_rebind_clear(dap_chain_net_pvt_t *a_net_pvt)
{
    atomic_store_explicit(&a_net_pvt->sync_context.owner_rebind_in_progress, false, memory_order_release);
}

static void s_sync_timer_rebind_owner_on_owner_cb(void *a_arg)
{
    sync_owner_rebind_arg_t *l_arg = a_arg;
    if (!l_arg)
        return;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net) {
        if (PVT(l_net)->state_target != NET_STATE_OFFLINE) {
            if (s_sync_timer_start_on_worker(l_net, l_arg->owner_worker))
                debug_if(s_debug_more, L_WARNING, "Can't asynchronously rebind sync timer owner worker for net %s", l_net->pub.name);
        }
        s_sync_owner_rebind_clear(PVT(l_net));
    }
    DAP_DELETE(l_arg);
}

static void s_sync_timer_rebind_owner_drop(void *a_arg)
{
    sync_owner_rebind_arg_t *l_arg = a_arg;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net)
        s_sync_owner_rebind_clear(PVT(l_net));
    DAP_DELETE(l_arg);
}

static bool s_sync_timer_rebind_owner_cb(void *a_arg)
{
    sync_owner_rebind_arg_t *l_arg = a_arg;
    if (!l_arg)
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (!l_net) {
        DAP_DELETE(l_arg);
        return false;
    }
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    if (l_net_pvt->state_target == NET_STATE_OFFLINE) {
        s_sync_owner_rebind_clear(l_net_pvt);
        DAP_DELETE(l_arg);
        return false;
    }
    dap_worker_t *l_owner_worker = s_sync_resolve_owner_worker(l_net_pvt);
    if (!l_owner_worker) {
        s_sync_owner_rebind_clear(l_net_pvt);
        DAP_DELETE(l_arg);
        return false;
    }
    l_arg->owner_worker = l_owner_worker;
    if (dap_worker_exec_callback_on_ex(l_owner_worker, s_sync_timer_rebind_owner_on_owner_cb, l_arg,
                                       s_sync_timer_rebind_owner_drop))
        s_sync_timer_rebind_owner_drop(l_arg);
    return false;
}

static void s_sync_timer_rebind_owner_async(dap_chain_net_t *a_net)
{
    dap_return_if_pass(!a_net);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (!s_sync_owner_rebind_try_set_in_progress(l_net_pvt))
        return;
    sync_owner_rebind_arg_t *l_arg = DAP_NEW_Z(sync_owner_rebind_arg_t);
    if (!l_arg) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        s_sync_owner_rebind_clear(l_net_pvt);
        return;
    }
    l_arg->net_id = a_net->pub.id;
    if (dap_proc_thread_callback_add(NULL, s_sync_timer_rebind_owner_cb, l_arg)) {
        DAP_DELETE(l_arg);
        s_sync_owner_rebind_clear(l_net_pvt);
    }
}

static void s_net_states_proc_run_inline(dap_chain_net_t *a_net)
{
    uint16_t l_repeat_guard = 0;
    while (s_net_states_proc(a_net) && ++l_repeat_guard < DAP_CHAIN_NET_STATE_REPEAT_GUARD) {}
    if (l_repeat_guard >= DAP_CHAIN_NET_STATE_REPEAT_GUARD)
        log_it(L_WARNING, "Too many net state repeats in one run for net %s", a_net->pub.name);
}

static void s_net_states_proc_owner_cb(void *a_arg)
{
    dap_chain_net_t *l_net = a_arg;
    if (l_net)
        s_net_states_proc_run_inline(l_net);
}

static int s_net_states_proc_schedule(dap_chain_net_t *a_net)
{
    dap_return_val_if_pass(!a_net, -1);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    dap_worker_t *l_owner_worker = l_net_pvt->sync_context.owner_worker;
    if (l_owner_worker) {
        if (dap_worker_get_current() != l_owner_worker)
            return dap_worker_exec_callback_on_ex(l_owner_worker, s_net_states_proc_owner_cb, a_net, NULL);
        s_net_states_proc_run_inline(a_net);
        return 0;
    }
    return dap_proc_thread_callback_add(NULL, s_net_states_proc, a_net);
}

static DAP_INLINE void s_net_control_event_apply(dap_chain_net_t *a_net, dap_chain_net_pvt_t *a_net_pvt,
                                                 dap_chain_net_control_event_t a_event, int a_links_count, bool a_owner_context)
{
    dap_return_if_pass(!a_net || !a_net_pvt);
    switch (a_event) {
    case DAP_CHAIN_NET_CONTROL_EVENT_LINK_CONNECTED:
        if (a_net_pvt->state == NET_STATE_LINKS_CONNECTING &&
                dap_link_manager_established_links_count(a_net->pub.id.uint64) >= dap_link_manager_required_links_count(a_net->pub.id.uint64))
            a_net_pvt->state = NET_STATE_LINKS_ESTABLISHED;
        break;
    case DAP_CHAIN_NET_CONTROL_EVENT_LINKS_COUNT_CHANGED:
        UNUSED(a_links_count);
        if (dap_link_manager_established_links_count(a_net->pub.id.uint64) < dap_link_manager_required_links_count(a_net->pub.id.uint64) &&
                a_net_pvt->state != NET_STATE_OFFLINE) {
            a_net_pvt->state = NET_STATE_LINKS_PREPARE;
            if (a_owner_context)
                s_net_states_proc_run_inline(a_net);
            else
                s_net_states_proc_schedule(a_net);
        }
        break;
    case DAP_CHAIN_NET_CONTROL_EVENT_LINKS_CONNECTING:
        a_net_pvt->state = NET_STATE_LINKS_CONNECTING;
        break;
    case DAP_CHAIN_NET_CONTROL_EVENT_SYNC_CONTEXT_RESET:
        s_sync_session_advance(a_net_pvt);
        a_net_pvt->sync_context.current_link.uint64 = 0;
        a_net_pvt->sync_context.cur_chain = NULL;
        a_net_pvt->sync_context.cur_cell = NULL;
        break;
    default:
        break;
    }
}

static void s_net_control_event_owner_cb(void *a_arg)
{
    sync_control_event_arg_t *l_arg = a_arg;
    if (!l_arg)
        return;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net)
        s_net_control_event_apply(l_net, PVT(l_net), l_arg->event, l_arg->links_count, true);
    DAP_DELETE(l_arg);
}

static bool s_net_control_event_proc_cb(void *a_arg)
{
    s_net_control_event_owner_cb(a_arg);
    return false;
}

static void s_net_control_event_emit_async(dap_chain_net_t *a_net, dap_chain_net_control_event_t a_event, int a_links_count)
{
    dap_return_if_pass(!a_net);
    sync_control_event_arg_t *l_arg = DAP_NEW_Z(sync_control_event_arg_t);
    if (!l_arg) {
        log_it(L_CRITICAL, "%s; drop control event %d for net %s", c_error_memory_alloc, a_event, a_net->pub.name);
        if (a_event == DAP_CHAIN_NET_CONTROL_EVENT_SYNC_CONTEXT_RESET)
            s_sync_session_advance(PVT(a_net));
        return;
    }
    l_arg->net_id = a_net->pub.id;
    l_arg->event = a_event;
    l_arg->links_count = a_links_count;
    if (s_sync_dispatch_to_owner(a_net, l_arg, s_net_control_event_owner_cb, s_net_control_event_proc_cb)) {
        log_it(L_CRITICAL, "Can't schedule net control event %d for net %s", a_event, a_net->pub.name);
        if (a_event == DAP_CHAIN_NET_CONTROL_EVENT_SYNC_CONTEXT_RESET)
            s_sync_session_advance(PVT(a_net));
        DAP_DELETE(l_arg);
    }
}

static bool s_sync_heavy_ops_exec_cb(void *a_arg)
{
    sync_heavy_ops_arg_t *l_arg = a_arg;
    if (!l_arg)
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net) {
        if (l_arg->do_ledger_load_end && l_net->pub.ledger)
            dap_ledger_load_end(l_net->pub.ledger);
        if (l_arg->do_wallet_cache_load)
            dap_chain_wallet_cache_load_for_net(l_net);
    }
    DAP_DELETE(l_arg);
    return false;
}

static DAP_INLINE void s_sync_heavy_ops_mark_pending(dap_chain_net_pvt_t *a_net_pvt, bool a_do_ledger_load_end, bool a_do_wallet_cache_load)
{
    if (!a_net_pvt)
        return;
    if (a_do_ledger_load_end)
        atomic_store_explicit(&a_net_pvt->sync_context.heavy_ops_pending_ledger_load_end, true, memory_order_release);
    if (a_do_wallet_cache_load)
        atomic_store_explicit(&a_net_pvt->sync_context.heavy_ops_pending_wallet_cache_load, true, memory_order_release);
}

static DAP_INLINE void s_sync_heavy_ops_exec_async(dap_chain_net_t *a_net, bool a_do_ledger_load_end, bool a_do_wallet_cache_load)
{
    dap_return_if_fail(a_net);
    if (!a_do_ledger_load_end && !a_do_wallet_cache_load)
        return;
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    sync_heavy_ops_arg_t *l_arg = DAP_NEW_Z(sync_heavy_ops_arg_t);
    if (!l_arg) {
        log_it(L_CRITICAL, "%s; queue heavy sync operations retry for net %s", c_error_memory_alloc, a_net->pub.name);
        s_sync_heavy_ops_mark_pending(l_net_pvt, a_do_ledger_load_end, a_do_wallet_cache_load);
        return;
    }
    l_arg->net_id = a_net->pub.id;
    l_arg->do_ledger_load_end = a_do_ledger_load_end;
    l_arg->do_wallet_cache_load = a_do_wallet_cache_load;
    if (dap_proc_thread_callback_add(NULL, s_sync_heavy_ops_exec_cb, l_arg)) {
        log_it(L_WARNING, "Can't offload sync heavy operations for net %s, queue retry", a_net->pub.name);
        s_sync_heavy_ops_mark_pending(l_net_pvt, a_do_ledger_load_end, a_do_wallet_cache_load);
        DAP_DELETE(l_arg);
    }
}

static DAP_INLINE void s_sync_heavy_ops_retry_pending(dap_chain_net_t *a_net)
{
    dap_return_if_pass(!a_net);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    bool l_do_ledger_load_end = atomic_exchange_explicit(&l_net_pvt->sync_context.heavy_ops_pending_ledger_load_end, false,
                                                          memory_order_acq_rel);
    bool l_do_wallet_cache_load = atomic_exchange_explicit(&l_net_pvt->sync_context.heavy_ops_pending_wallet_cache_load, false,
                                                            memory_order_acq_rel);
    if (l_do_ledger_load_end || l_do_wallet_cache_load)
        s_sync_heavy_ops_exec_async(a_net, l_do_ledger_load_end, l_do_wallet_cache_load);
}

static DAP_INLINE bool s_sync_miss_rewind_try_set_in_progress(dap_chain_net_pvt_t *a_net_pvt)
{
    bool l_expected = false;
    return atomic_compare_exchange_strong_explicit(&a_net_pvt->sync_context.miss_rewind_in_progress,
                                                   &l_expected, true,
                                                   memory_order_acq_rel, memory_order_relaxed);
}

static DAP_INLINE void s_sync_miss_rewind_clear_if_session(dap_chain_net_pvt_t *a_net_pvt, uint64_t a_session_id)
{
    if (s_sync_session_get(a_net_pvt) == a_session_id)
        atomic_store_explicit(&a_net_pvt->sync_context.miss_rewind_in_progress, false, memory_order_release);
}

static void s_sync_process_chain_miss_rewind_prepare(dap_chain_net_t *a_net, sync_miss_rewind_arg_t *a_arg)
{
    dap_return_if_pass(!a_net || !a_arg);
    a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_STALE;
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_id(a_net, a_arg->chain_id);
    if (!l_chain) {
        a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_ERROR;
        return;
    }
    dap_chain_atom_iter_t *l_iter = l_chain->callback_atom_iter_create(l_chain, a_arg->cell_id, NULL);
    if (!l_iter) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_ERROR;
        return;
    }
    dap_chain_atom_ptr_t l_atom = l_chain->callback_atom_find_by_hash(l_iter, &a_arg->last_hash, NULL);
    if (l_atom && l_iter->cur_num == a_arg->last_num) {       // We already have this subchain in our chain
        a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_SYNCED;
        l_chain->callback_atom_iter_delete(l_iter);
        return;
    }
    a_arg->request = (dap_chain_ch_sync_request_t){};
    a_arg->request.num_from = a_arg->requested_atom_num > s_fork_sync_step ? a_arg->requested_atom_num - s_fork_sync_step : 0;
    if (a_arg->request.num_from) {
        l_atom = l_chain->callback_atom_get_by_num(l_iter, a_arg->request.num_from);
        if (!l_atom || !l_iter->cur_hash) {
            log_it(L_WARNING, "Can't prepare rewind request num %" DAP_UINT64_FORMAT_U " for net %s chain %s",
                              a_arg->request.num_from, a_net->pub.name, l_chain->name);
            l_chain->callback_atom_iter_delete(l_iter);
            a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_ERROR;
            return;
        }
        a_arg->request.hash_from = *l_iter->cur_hash;
    }
    l_chain->callback_atom_iter_delete(l_iter);
    a_arg->prepare_status = SYNC_MISS_REWIND_PREPARE_READY;
}

/**
 * @brief Build, send CHAIN_REQ packet and update sync context on success.
 * @return 0 on success, -1 on alloc failure, -2 on send failure
 */
static int s_sync_send_chain_req(dap_chain_net_t *a_net, dap_chain_net_pvt_t *a_net_pvt,
                                 dap_chain_t *a_chain, dap_chain_cell_id_t a_cell_id,
                                 dap_chain_ch_sync_request_t *a_request, const char *a_label)
{
    dap_chain_ch_pkt_t *l_chain_pkt = dap_chain_ch_pkt_new(a_net->pub.id, a_chain->id, a_cell_id,
                                                            a_request, sizeof(*a_request), DAP_CHAIN_CH_PKT_VERSION_CURRENT);
    if (!l_chain_pkt) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        a_chain->state = CHAIN_SYNC_STATE_ERROR;
        return -1;
    }
    if (dap_stream_ch_pkt_send_by_addr(&a_net_pvt->sync_context.current_link, DAP_CHAIN_CH_ID,
                                       DAP_CHAIN_CH_PKT_TYPE_CHAIN_REQ, l_chain_pkt,
                                       dap_chain_ch_pkt_get_size(l_chain_pkt))) {
        s_sync_diag_counter_inc(&a_net_pvt->sync_context.diag_send_fail_count);
        if (++a_net_pvt->sync_context.req_send_retry_count <= DAP_CHAIN_NET_SYNC_SEND_RETRY_MAX) {
            log_it(L_WARNING, "Can't send %s to " NODE_ADDR_FP_STR " for net %s chain %s, retry %hhu/%d",
                              a_label, NODE_ADDR_FP_ARGS_S(a_net_pvt->sync_context.current_link),
                              a_net->pub.name, a_chain->name,
                              a_net_pvt->sync_context.req_send_retry_count, DAP_CHAIN_NET_SYNC_SEND_RETRY_MAX);
            a_chain->state = CHAIN_SYNC_STATE_IDLE;
        } else {
            log_it(L_ERROR, "Can't send %s to " NODE_ADDR_FP_STR " for net %s chain %s after %d retries",
                            a_label, NODE_ADDR_FP_ARGS_S(a_net_pvt->sync_context.current_link),
                            a_net->pub.name, a_chain->name, DAP_CHAIN_NET_SYNC_SEND_RETRY_MAX);
            a_net_pvt->sync_context.req_send_retry_count = 0;
            a_chain->state = CHAIN_SYNC_STATE_ERROR;
        }
        DAP_DELETE(l_chain_pkt);
        return -2;
    }
    a_net_pvt->sync_context.req_send_retry_count = 0;
    a_net_pvt->sync_context.requested_atom_hash = a_request->hash_from;
    a_net_pvt->sync_context.requested_atom_num = a_request->num_from;
    dap_time_t l_now = dap_time_now();
    a_net_pvt->sync_context.stage_last_activity = l_now;
    a_net_pvt->sync_context.last_progress_activity = l_now;
    DAP_DELETE(l_chain_pkt);
    return 0;
}

static void s_sync_process_chain_miss_rewind_owner_cb(void *a_arg)
{
    sync_miss_rewind_arg_t *l_arg = a_arg;
    if (!l_arg)
        return;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net) {
        dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
        dap_chain_cell_id_t l_cell_id = l_net_pvt->sync_context.cur_cell
                                        ? l_net_pvt->sync_context.cur_cell->id
                                        : c_dap_chain_cell_id_null;
        if (l_arg->session_id != s_sync_session_get(l_net_pvt) || !l_net_pvt->sync_context.cur_chain ||
                l_net_pvt->sync_context.cur_chain->id.uint64 != l_arg->chain_id.uint64 ||
                l_net_pvt->sync_context.cur_chain->state != CHAIN_SYNC_STATE_WAITING ||
                l_cell_id.uint64 != l_arg->cell_id.uint64 ||
                !dap_hash_fast_compare(&l_net_pvt->sync_context.requested_atom_hash, &l_arg->requested_atom_hash) ||
                l_net_pvt->sync_context.requested_atom_num != l_arg->requested_atom_num) {
            s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        } else {
            dap_chain_t *l_chain = l_net_pvt->sync_context.cur_chain;
            switch ((sync_miss_rewind_prepare_status_t)l_arg->prepare_status) {
            case SYNC_MISS_REWIND_PREPARE_SYNCED:
                l_chain->state = CHAIN_SYNC_STATE_SYNCED;
                if (l_chain->atom_num_last < l_arg->last_num)
                    l_chain->atom_num_last = l_arg->last_num;
                l_net_pvt->sync_context.last_progress_activity = dap_time_now();
                break;
            case SYNC_MISS_REWIND_PREPARE_READY: {
                debug_if(s_debug_more, L_INFO, "Send sync request to node " NODE_ADDR_FP_STR
                                               " for net %s and chain %s, hash from %s, num from %" DAP_UINT64_FORMAT_U,
                                               NODE_ADDR_FP_ARGS_S(l_net_pvt->sync_context.current_link),
                                               l_net->pub.name, l_chain->name,
                                               dap_hash_fast_to_str_static(&l_arg->request.hash_from), l_arg->request.num_from);
                s_sync_send_chain_req(l_net, l_net_pvt, l_chain, l_cell_id, &l_arg->request, "rewind request");
                break;
            }
            case SYNC_MISS_REWIND_PREPARE_ERROR:
                l_chain->state = CHAIN_SYNC_STATE_ERROR;
                break;
            case SYNC_MISS_REWIND_PREPARE_STALE:
            default:
                break;
            }
        }
        s_sync_miss_rewind_clear_if_session(l_net_pvt, l_arg->session_id);
    }
    DAP_DELETE(l_arg);
}

static bool s_sync_process_chain_miss_rewind_owner_proc_cb(void *a_arg)
{
    s_sync_process_chain_miss_rewind_owner_cb(a_arg);
    return false;
}

static DAP_INLINE int s_sync_dispatch_to_owner(dap_chain_net_t *a_net, void *a_arg, dap_worker_callback_t a_owner_cb,
                                               dap_proc_queue_callback_t a_proc_cb)
{
    dap_return_val_if_pass(!a_net || !a_arg || !a_owner_cb || !a_proc_cb, -1);
    dap_worker_t *l_owner_worker = PVT(a_net)->sync_context.owner_worker;
    if (l_owner_worker)
        return dap_worker_exec_callback_on_ex(l_owner_worker, a_owner_cb, a_arg, free);
    return dap_proc_thread_callback_add(NULL, a_proc_cb, a_arg);
}

static void s_sync_process_chain_miss_rewind_dispatch(dap_chain_net_t *a_net, sync_miss_rewind_arg_t *a_arg)
{
    if (!s_sync_dispatch_to_owner(a_net, a_arg, s_sync_process_chain_miss_rewind_owner_cb, s_sync_process_chain_miss_rewind_owner_proc_cb))
        return;
    log_it(L_CRITICAL, "Can't schedule MISS rewind owner phase for net %s", a_net->pub.name);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    s_sync_miss_rewind_clear_if_session(l_net_pvt, a_arg->session_id);
    if (s_sync_session_get(l_net_pvt) == a_arg->session_id &&
            l_net_pvt->sync_context.cur_chain &&
            l_net_pvt->sync_context.cur_chain->id.uint64 == a_arg->chain_id.uint64)
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
    DAP_DELETE(a_arg);
}

static bool s_sync_process_chain_miss_rewind_cb(void *a_arg)
{
    sync_miss_rewind_arg_t *l_arg = a_arg;
    if (!l_arg)
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (!l_net) {
        DAP_DELETE(l_arg);
        return false;
    }
    s_sync_process_chain_miss_rewind_prepare(l_net, l_arg);
    s_sync_process_chain_miss_rewind_dispatch(l_net, l_arg);
    return false;
}

static DAP_INLINE bool s_sync_start_req_try_set_in_progress(dap_chain_net_pvt_t *a_net_pvt)
{
    bool l_expected = false;
    return atomic_compare_exchange_strong_explicit(&a_net_pvt->sync_context.start_req_in_progress,
                                                   &l_expected, true,
                                                   memory_order_acq_rel, memory_order_relaxed);
}

static DAP_INLINE void s_sync_start_req_clear_if_session(dap_chain_net_pvt_t *a_net_pvt, uint64_t a_session_id)
{
    if (s_sync_session_get(a_net_pvt) == a_session_id)
        atomic_store_explicit(&a_net_pvt->sync_context.start_req_in_progress, false, memory_order_release);
}

static void s_sync_process_start_request_prepare(dap_chain_net_t *a_net, sync_start_req_arg_t *a_arg)
{
    dap_return_if_pass(!a_net || !a_arg);
    a_arg->prepare_status = SYNC_START_REQ_PREPARE_STALE;
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_id(a_net, a_arg->chain_id);
    if (!l_chain) {
        a_arg->prepare_status = SYNC_START_REQ_PREPARE_ERROR;
        return;
    }
    a_arg->request = (dap_chain_ch_sync_request_t){};
    a_arg->last_num = 0;
    if (!a_arg->sync_from_zero) {
        if (!dap_chain_get_atom_last_hash_num(l_chain, a_arg->cell_id, &a_arg->request.hash_from, &a_arg->last_num)) {
            log_it(L_ERROR, "Can't get last atom hash and number for chain %s with net %s", l_chain->name, a_net->pub.name);
            a_arg->prepare_status = SYNC_START_REQ_PREPARE_ERROR;
            return;
        }
        a_arg->request.num_from = a_arg->last_num;
    }
    a_arg->prepare_status = SYNC_START_REQ_PREPARE_READY;
}

static void s_sync_process_start_request_owner_cb(void *a_arg)
{
    sync_start_req_arg_t *l_arg = a_arg;
    if (!l_arg)
        return;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (l_net) {
        dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
        dap_chain_cell_id_t l_cell_id = l_net_pvt->sync_context.cur_cell
                                        ? l_net_pvt->sync_context.cur_cell->id
                                        : c_dap_chain_cell_id_null;
        if (l_arg->session_id != s_sync_session_get(l_net_pvt) || !l_net_pvt->sync_context.cur_chain ||
                l_net_pvt->sync_context.cur_chain->id.uint64 != l_arg->chain_id.uint64 ||
                l_net_pvt->sync_context.cur_chain->state != CHAIN_SYNC_STATE_WAITING ||
                l_cell_id.uint64 != l_arg->cell_id.uint64) {
            s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        } else {
            dap_chain_t *l_chain = l_net_pvt->sync_context.cur_chain;
            switch ((sync_start_req_prepare_status_t)l_arg->prepare_status) {
            case SYNC_START_REQ_PREPARE_READY: {
                if (l_arg->sync_from_zero)
                    log_it(L_INFO, "Sync from zero requested for chain %s net %s", l_chain->name, l_net->pub.name);
                log_it(L_INFO, "Start synchronization process with " NODE_ADDR_FP_STR
                                " for net %s and chain %s, last hash %s, last num %" DAP_UINT64_FORMAT_U,
                                NODE_ADDR_FP_ARGS_S(l_net_pvt->sync_context.current_link),
                                l_net->pub.name, l_chain->name,
                                dap_hash_fast_to_str_static(&l_arg->request.hash_from), l_arg->last_num);
                if (!s_sync_send_chain_req(l_net, l_net_pvt, l_chain, l_cell_id, &l_arg->request, "CHAIN_REQ")
                        && l_arg->sync_from_zero) {
                    l_net_pvt->sync_context.sync_from_zero = false;
                    s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_sync_from_zero_count);
                }
                break;
            }
            case SYNC_START_REQ_PREPARE_ERROR:
                l_chain->state = CHAIN_SYNC_STATE_ERROR;
                break;
            case SYNC_START_REQ_PREPARE_STALE:
            default:
                break;
            }
        }
        s_sync_start_req_clear_if_session(l_net_pvt, l_arg->session_id);
    }
    DAP_DELETE(l_arg);
}

static bool s_sync_process_start_request_owner_proc_cb(void *a_arg)
{
    s_sync_process_start_request_owner_cb(a_arg);
    return false;
}

static void s_sync_process_start_request_dispatch(dap_chain_net_t *a_net, sync_start_req_arg_t *a_arg)
{
    if (!s_sync_dispatch_to_owner(a_net, a_arg, s_sync_process_start_request_owner_cb, s_sync_process_start_request_owner_proc_cb))
        return;
    log_it(L_CRITICAL, "Can't schedule start-request owner phase for net %s", a_net->pub.name);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    s_sync_start_req_clear_if_session(l_net_pvt, a_arg->session_id);
    if (s_sync_session_get(l_net_pvt) == a_arg->session_id &&
            l_net_pvt->sync_context.cur_chain &&
            l_net_pvt->sync_context.cur_chain->id.uint64 == a_arg->chain_id.uint64)
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
    DAP_DELETE(a_arg);
}

static bool s_sync_process_start_request_cb(void *a_arg)
{
    sync_start_req_arg_t *l_arg = a_arg;
    if (!l_arg)
        return false;
    dap_chain_net_t *l_net = dap_chain_net_by_id(l_arg->net_id);
    if (!l_net) {
        DAP_DELETE(l_arg);
        return false;
    }
    s_sync_process_start_request_prepare(l_net, l_arg);
    s_sync_process_start_request_dispatch(l_net, l_arg);
    return false;
}

static DAP_INLINE bool s_sync_pkt_validate_context(dap_chain_net_t *a_net, dap_stream_ch_t *a_ch, uint8_t a_type,
                                                   const void *a_data, size_t a_data_size, const dap_chain_ch_pkt_t **a_chain_pkt)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (a_ch->stream->node.uint64 != l_net_pvt->sync_context.current_link.uint64) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        debug_if(s_debug_more, L_DEBUG, "Ignoring sync packet type %hhu from non-current link " NODE_ADDR_FP_STR
                                        ", current link is " NODE_ADDR_FP_STR ". Net %s",
                                        a_type,
                                        NODE_ADDR_FP_ARGS_S(a_ch->stream->node),
                                        NODE_ADDR_FP_ARGS_S(l_net_pvt->sync_context.current_link),
                                        a_net->pub.name);
        return false;
    }
    if (!a_data) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        log_it(L_WARNING, "Ignoring malformed sync packet type %hhu with null payload in net %s",
                          a_type, a_net->pub.name);
        return false;
    }
    if (a_data_size < sizeof(dap_chain_ch_pkt_hdr_t)) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        log_it(L_WARNING, "Ignoring malformed sync packet type %hhu with too small size %zu in net %s",
                          a_type, a_data_size, a_net->pub.name);
        return false;
    }
    const dap_chain_ch_pkt_t *l_chain_pkt = a_data;
    size_t l_chain_pkt_data_size = a_data_size - sizeof(l_chain_pkt->hdr);
    if (l_chain_pkt->hdr.version > DAP_CHAIN_CH_PKT_VERSION_LEGACY &&
            l_chain_pkt_data_size != l_chain_pkt->hdr.data_size) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        log_it(L_WARNING, "Ignoring sync packet type %hhu with inconsistent size in net %s",
                          a_type, a_net->pub.name);
        return false;
    }
    if (!l_net_pvt->sync_context.cur_chain) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        debug_if(s_debug_more, L_DEBUG, "Ignoring sync packet type %hhu with no active chain in net %s",
                                        a_type, a_net->pub.name);
        return false;
    }
    if (!l_net_pvt->sync_strict_packet_validation) {
        if (a_chain_pkt)
            *a_chain_pkt = l_chain_pkt;
        return true;
    }
    if (l_chain_pkt->hdr.net_id.uint64 != a_net->pub.id.uint64) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        debug_if(s_debug_more, L_WARNING, "Ignoring sync packet type %hhu with invalid net id in net %s",
                                        a_type, a_net->pub.name);
        return false;
    }
    if (l_chain_pkt->hdr.chain_id.uint64 != l_net_pvt->sync_context.cur_chain->id.uint64) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        debug_if(s_debug_more, L_WARNING, "Ignoring sync packet type %hhu with invalid chain id in net %s",
                                        a_type, a_net->pub.name);
        return false;
    }
    dap_chain_cell_id_t l_expected_cell_id = l_net_pvt->sync_context.cur_cell
                                             ? l_net_pvt->sync_context.cur_cell->id
                                             : c_dap_chain_cell_id_null;
    if (l_chain_pkt->hdr.cell_id.uint64 != l_expected_cell_id.uint64) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
        debug_if(s_debug_more, L_WARNING, "Ignoring sync packet type %hhu with invalid cell id in net %s",
                                        a_type, a_net->pub.name);
        return false;
    }
    if (a_chain_pkt)
        *a_chain_pkt = l_chain_pkt;
    return true;
}

static void s_ch_in_pkt_callback(dap_stream_ch_t *a_ch, uint8_t a_type, const void *a_data, size_t a_data_size, void *a_arg)
{
    debug_if(s_debug_more, L_DEBUG, "Got IN sync packet type %hhu size %zu from addr " NODE_ADDR_FP_STR,
                                                           a_type, a_data_size, NODE_ADDR_FP_ARGS_S(a_ch->stream->node));
    sync_notifier_arg_t *l_notifier_arg = a_arg;
    dap_chain_net_t *l_net = NULL;
    if (!s_sync_notifier_try_enter(l_notifier_arg, &l_net))
        return;
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    uint64_t l_notifier_session_id = s_sync_notifier_session_get(l_notifier_arg);
    if (l_notifier_session_id != s_sync_session_get(l_net_pvt)) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        debug_if(s_debug_more, L_DEBUG, "Ignoring stale IN sync packet type %hhu for net %s, session %" DAP_UINT64_FORMAT_U
                                        " != %" DAP_UINT64_FORMAT_U,
                                        a_type, l_net->pub.name, l_notifier_session_id, s_sync_session_get(l_net_pvt));
        goto lb_exit;
    }
    const dap_chain_ch_pkt_t *l_chain_pkt = NULL;
    dap_chain_net_state_t l_expected_state = NET_STATE_LINKS_ESTABLISHED;
    atomic_compare_exchange_strong(&l_net_pvt->state, &l_expected_state, NET_STATE_SYNC_CHAINS);

    switch (a_type) {
    case DAP_CHAIN_CH_PKT_TYPE_ERROR:
    case DAP_CHAIN_CH_PKT_TYPE_CHAIN_SUMMARY:
    case DAP_CHAIN_CH_PKT_TYPE_CHAIN_MISS:
    case DAP_CHAIN_CH_PKT_TYPE_CHAIN:
    case DAP_CHAIN_CH_PKT_TYPE_SYNCED_CHAIN:
        if (!s_sync_pkt_validate_context(l_net, a_ch, a_type, a_data, a_data_size, &l_chain_pkt))
            goto lb_exit;
        if (a_type != DAP_CHAIN_CH_PKT_TYPE_CHAIN_MISS)
            l_net_pvt->sync_context.miss_count = 0;
        dap_time_t l_now = dap_time_now();
        l_net_pvt->sync_context.stage_last_activity = l_now;
        l_net_pvt->sync_context.last_rx_activity = l_now;
        break;
    default:
        break;
    }
    if (s_sync_notifier_session_get(l_notifier_arg) != s_sync_session_get(l_net_pvt)) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        debug_if(s_debug_more, L_DEBUG, "Ignoring stale IN sync packet type %hhu after pre-check for net %s",
                                        a_type, l_net->pub.name);
        goto lb_exit;
    }

    switch (a_type) {
    case DAP_CHAIN_CH_PKT_TYPE_ERROR:
        log_it(L_DEBUG, "Got ERROR paket to %s chain in net %s", l_net_pvt->sync_context.cur_chain->name, l_net->pub.name);
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
        break;

    case DAP_CHAIN_CH_PKT_TYPE_SYNCED_CHAIN: {
        log_it(L_DEBUG, "Got SYNCED_CHAIN paket to %s chain net %s", l_net_pvt->sync_context.cur_chain->name, l_net->pub.name);
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_SYNCED;
        uint64_t l_atom_count = l_net_pvt->sync_context.cur_chain->callback_count_atom(l_net_pvt->sync_context.cur_chain);
        if (l_net_pvt->sync_context.cur_chain->atom_num_last < l_atom_count)
            l_net_pvt->sync_context.cur_chain->atom_num_last = l_atom_count;
        l_net_pvt->sync_context.last_progress_activity = dap_time_now();
        break;
    }

    case DAP_CHAIN_CH_PKT_TYPE_CHAIN_MISS: {
        size_t l_chain_pkt_data_size = a_data_size - sizeof(l_chain_pkt->hdr);
        if (l_chain_pkt_data_size < sizeof(dap_chain_ch_miss_info_t)) {
            s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
            log_it(L_WARNING, "CHAIN_MISS payload too small (%zu bytes, header %u, required %zu) in net %s",
                              l_chain_pkt_data_size, l_chain_pkt->hdr.data_size, sizeof(dap_chain_ch_miss_info_t), l_net->pub.name);
            break;
        }
        dap_chain_ch_miss_info_t *l_miss_info = (dap_chain_ch_miss_info_t *)l_chain_pkt->data;
        if (!dap_hash_fast_compare(&l_miss_info->missed_hash, &l_net_pvt->sync_context.requested_atom_hash)) {
            s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_invalid_pkt_count);
            char l_missed_hash_str[DAP_HASH_FAST_STR_SIZE];
            dap_hash_fast_to_str(&l_miss_info->missed_hash, l_missed_hash_str, DAP_HASH_FAST_STR_SIZE);
            log_it(L_WARNING, "Get irrelevant chain sync MISSED packet from " NODE_ADDR_FP_STR
                                                        " with missed hash %s, but requested hash is %s. Net %s chain %s",
                                                        NODE_ADDR_FP_ARGS_S(a_ch->stream->node),
                                                        l_missed_hash_str,
                                                        dap_hash_fast_to_str_static(&l_net_pvt->sync_context.requested_atom_hash),
                                                        l_net->pub.name, l_net_pvt->sync_context.cur_chain->name);
            break;
        }
        if (!s_sync_miss_rewind_try_set_in_progress(l_net_pvt)) {
            debug_if(s_debug_more, L_DEBUG, "Skip CHAIN_MISS handling in net %s chain %s, rewind processing is already in progress",
                                           l_net->pub.name, l_net_pvt->sync_context.cur_chain->name);
            break;
        }
        l_net_pvt->sync_context.miss_count++;
        sync_miss_rewind_arg_t *l_miss_rewind_arg = DAP_NEW_Z(sync_miss_rewind_arg_t);
        if (!l_miss_rewind_arg) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            s_sync_miss_rewind_clear_if_session(l_net_pvt, l_notifier_session_id);
            l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
            break;
        }
        l_miss_rewind_arg->net_id = l_net->pub.id;
        l_miss_rewind_arg->session_id = l_notifier_session_id;
        l_miss_rewind_arg->chain_id = l_net_pvt->sync_context.cur_chain->id;
        l_miss_rewind_arg->cell_id = l_net_pvt->sync_context.cur_cell ? l_net_pvt->sync_context.cur_cell->id : c_dap_chain_cell_id_null;
        l_miss_rewind_arg->requested_atom_hash = l_net_pvt->sync_context.requested_atom_hash;
        l_miss_rewind_arg->requested_atom_num = l_net_pvt->sync_context.requested_atom_num;
        l_miss_rewind_arg->last_hash = l_miss_info->last_hash;
        l_miss_rewind_arg->last_num = l_miss_info->last_num;
        if (dap_proc_thread_callback_add(NULL, s_sync_process_chain_miss_rewind_cb, l_miss_rewind_arg)) {
            log_it(L_CRITICAL, "Can't offload CHAIN_MISS rewind processing for net %s chain %s",
                               l_net->pub.name, l_net_pvt->sync_context.cur_chain->name);
            DAP_DELETE(l_miss_rewind_arg);
            s_sync_miss_rewind_clear_if_session(l_net_pvt, l_notifier_session_id);
            l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
        }
        break;
    }
    case DAP_CHAIN_CH_PKT_TYPE_CHAIN:
        l_net_pvt->sync_context.last_progress_activity = dap_time_now();
        break;
    case DAP_CHAIN_CH_PKT_TYPE_CHAIN_SUMMARY:
    default:
        break;
    }
lb_exit:
    s_sync_notifier_leave(l_notifier_arg);
}

static void s_ch_out_pkt_callback(dap_stream_ch_t *a_ch, uint8_t a_type, const void *a_data, size_t a_data_size, void *a_arg)
{
    (void)a_data;
    sync_notifier_arg_t *l_notifier_arg = a_arg;
    dap_chain_net_t *l_net = NULL;
    if (!s_sync_notifier_try_enter(l_notifier_arg, &l_net))
        return;
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    uint64_t l_notifier_session_id = s_sync_notifier_session_get(l_notifier_arg);
    if (l_notifier_session_id != s_sync_session_get(l_net_pvt)) {
        s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_stale_drop_count);
        debug_if(s_debug_more, L_DEBUG, "Ignoring stale OUT sync packet type %hhu for net %s, session %" DAP_UINT64_FORMAT_U
                                        " != %" DAP_UINT64_FORMAT_U,
                                        a_type, l_net->pub.name, l_notifier_session_id, s_sync_session_get(l_net_pvt));
        goto lb_exit;
    }
    if (!l_net_pvt->sync_context.cur_chain)
        goto lb_exit;
    switch (a_type) {
    case DAP_CHAIN_CH_PKT_TYPE_ERROR:
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
        break;
    default:
        break;
    }
    debug_if(s_debug_more, L_DEBUG, "Sent OUT sync packet type %hhu size %zu to addr " NODE_ADDR_FP_STR,
                                    a_type, a_data_size, NODE_ADDR_FP_ARGS_S(a_ch->stream->node));
lb_exit:
    s_sync_notifier_leave(l_notifier_arg);
}


static int s_restart_sync_chains(dap_chain_net_t *a_net, dap_chain_net_sync_restart_reason_t a_reason)
{
    // sanity check
    dap_return_val_if_pass(!a_net, -1);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    a_reason = s_sync_restart_reason_norm(a_reason);
    atomic_store_explicit(&l_net_pvt->sync_context.diag_restart_reason_last, a_reason, memory_order_relaxed);
    s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_restart_reason_count[a_reason]);

    dap_cluster_t *l_cluster = dap_cluster_by_mnemonim(a_net->pub.name);
    if (!l_cluster) {
        log_it(L_WARNING, "No cluster for net %s", a_net->pub.name);
        return -2;
    }
    if (!dap_stream_node_addr_is_blank(&l_net_pvt->sync_context.notifier_link)) {
        if (l_net_pvt->sync_context.in_notifier_arg)
            dap_stream_ch_del_notifier(&l_net_pvt->sync_context.notifier_link, DAP_CHAIN_CH_ID,
                                        DAP_STREAM_PKT_DIR_IN, s_ch_in_pkt_callback,
                                        l_net_pvt->sync_context.in_notifier_arg);
        if (l_net_pvt->sync_context.out_notifier_arg)
            dap_stream_ch_del_notifier(&l_net_pvt->sync_context.notifier_link, DAP_CHAIN_CH_ID,
                                        DAP_STREAM_PKT_DIR_OUT, s_ch_out_pkt_callback,
                                        l_net_pvt->sync_context.out_notifier_arg);
    }
    dap_stream_node_addr_t l_prev_link = l_net_pvt->sync_context.current_link;
    uint64_t l_session_id = s_sync_session_advance(l_net_pvt);
    size_t l_uplinks_count = 0, l_downlinks_count = 0;
    dap_stream_node_addr_t *l_links_addrs = dap_link_manager_get_net_links_addrs(a_net->pub.id.uint64,
                                                                                  &l_uplinks_count,
                                                                                  &l_downlinks_count,
                                                                                  true);
    if (l_links_addrs && (l_uplinks_count + l_downlinks_count)) {
        size_t l_links_count = l_uplinks_count + l_downlinks_count;
        const bool l_try_sticky = !dap_stream_node_addr_is_blank(&l_prev_link)
                && !s_sync_restart_should_rotate_peer(a_reason);
        l_net_pvt->sync_context.current_link.uint64 = 0;
        if (l_try_sticky) {
            for (size_t i = 0; i < l_links_count; ++i) {
                if (l_links_addrs[i].uint64 != l_prev_link.uint64)
                    continue;
                l_net_pvt->sync_context.current_link = l_prev_link;
                break;
            }
        }
        if (dap_stream_node_addr_is_blank(&l_net_pvt->sync_context.current_link)) {
            for (size_t i = 0; i < l_links_count; ++i) {
                if (l_links_addrs[i].uint64 == l_prev_link.uint64)
                    continue;
                l_net_pvt->sync_context.current_link = l_links_addrs[i];
                break;
            }
            if (dap_stream_node_addr_is_blank(&l_net_pvt->sync_context.current_link))
                l_net_pvt->sync_context.current_link = l_links_addrs[0];
        }
        if (!dap_stream_node_addr_is_blank(&l_prev_link)
                && l_prev_link.uint64 != l_net_pvt->sync_context.current_link.uint64) {
            log_it(L_INFO, "Sync peer rotate " NODE_ADDR_FP_STR " -> " NODE_ADDR_FP_STR " in net %s (%s, uplinks %zu, downlinks %zu)",
                   NODE_ADDR_FP_ARGS_S(l_prev_link),
                   NODE_ADDR_FP_ARGS_S(l_net_pvt->sync_context.current_link),
                   a_net->pub.name, s_sync_restart_reason_to_str(a_reason), l_uplinks_count, l_downlinks_count);
        }
    } else
        l_net_pvt->sync_context.current_link = dap_cluster_get_random_link(l_cluster);
    DAP_DELETE(l_links_addrs);
    if (dap_stream_node_addr_is_blank(&l_net_pvt->sync_context.current_link)) {
        log_it(L_DEBUG, "No links in net %s cluster", a_net->pub.name);
        return -7;     // No links in cluster
    }
    s_sync_timer_rebind_owner_async(a_net);
    l_net_pvt->sync_context.cur_chain = a_net->pub.chains;
    if (!l_net_pvt->sync_context.cur_chain) {
        log_it(L_ERROR, "No chains in net %s", a_net->pub.name);
        return -3;
    }
    if (!l_net_pvt->sync_context.in_notifier_arg)
        l_net_pvt->sync_context.in_notifier_arg = DAP_NEW_Z(sync_notifier_arg_t);
    if (!l_net_pvt->sync_context.out_notifier_arg)
        l_net_pvt->sync_context.out_notifier_arg = DAP_NEW_Z(sync_notifier_arg_t);
    if (!l_net_pvt->sync_context.in_notifier_arg || !l_net_pvt->sync_context.out_notifier_arg) {
        log_it(L_ERROR, "Can't allocate sync notifier context in net %s", a_net->pub.name);
        return -4;
    }
    s_sync_notifier_activate(l_net_pvt->sync_context.in_notifier_arg, a_net, l_session_id);
    s_sync_notifier_activate(l_net_pvt->sync_context.out_notifier_arg, a_net, l_session_id);
    if (dap_stream_ch_add_notifier(&l_net_pvt->sync_context.current_link, DAP_CHAIN_CH_ID,
                                    DAP_STREAM_PKT_DIR_IN, s_ch_in_pkt_callback, l_net_pvt->sync_context.in_notifier_arg)) {
        log_it(L_ERROR, "Can't add IN sync notifier for net %s", a_net->pub.name);
        return -5;
    }
    if (dap_stream_ch_add_notifier(&l_net_pvt->sync_context.current_link, DAP_CHAIN_CH_ID,
                                    DAP_STREAM_PKT_DIR_OUT, s_ch_out_pkt_callback, l_net_pvt->sync_context.out_notifier_arg)) {
        dap_stream_ch_del_notifier(&l_net_pvt->sync_context.current_link, DAP_CHAIN_CH_ID,
                                    DAP_STREAM_PKT_DIR_IN, s_ch_in_pkt_callback, l_net_pvt->sync_context.in_notifier_arg);
        log_it(L_ERROR, "Can't add OUT sync notifier for net %s", a_net->pub.name);
        return -6;
    }
    l_net_pvt->sync_context.notifier_link = l_net_pvt->sync_context.current_link;
    dap_chain_t *l_chain = NULL;
    DL_FOREACH(a_net->pub.chains, l_chain) {
        if (l_chain->state != CHAIN_SYNC_STATE_ERROR)
            l_chain->state = CHAIN_SYNC_STATE_IDLE;
    }
    l_net_pvt->sync_context.cur_cell = NULL;
    l_net_pvt->sync_context.requested_atom_hash = (dap_hash_fast_t){};
    l_net_pvt->sync_context.requested_atom_num = 0;
    l_net_pvt->sync_context.miss_count = 0;
    atomic_store_explicit(&l_net_pvt->sync_context.miss_rewind_in_progress, false, memory_order_release);
    atomic_store_explicit(&l_net_pvt->sync_context.start_req_in_progress, false, memory_order_release);
    l_net_pvt->sync_context.req_send_retry_count = 0;
    // A restart may follow a failed enqueue or send. Keep the pending
    // from-zero request until the owner actually submits it to the stream.
    l_net_pvt->sync_context.sync_from_zero |= dap_chain_net_get_flag_sync_from_zero(a_net);
    dap_chain_net_set_flag_sync_from_zero(a_net, false);
    dap_time_t l_now = dap_time_now();
    l_net_pvt->sync_context.stage_last_activity = l_now;
    l_net_pvt->sync_context.last_rx_activity = l_now;
    l_net_pvt->sync_context.last_progress_activity = l_now;
    s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_restart_count);
    uint8_t l_restart_reason = atomic_load_explicit(&l_net_pvt->sync_context.diag_restart_reason_last, memory_order_relaxed);
    debug_if(s_debug_more, L_DEBUG, "Sync diag for net %s: session=%" DAP_UINT64_FORMAT_U
                                     " restarts=%" DAP_UINT64_FORMAT_U
                                     " send_fail=%" DAP_UINT64_FORMAT_U
                                     " stale_drop=%" DAP_UINT64_FORMAT_U
                                     " invalid_pkt=%" DAP_UINT64_FORMAT_U
                                     " timeout_liveness=%" DAP_UINT64_FORMAT_U
                                     " timeout_progress=%" DAP_UINT64_FORMAT_U
                                     " sync_from_zero=%" DAP_UINT64_FORMAT_U
                                     " restart_reason=%s(reason_count=%" DAP_UINT64_FORMAT_U ")",
                                     a_net->pub.name,
                                     l_session_id,
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_restart_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_send_fail_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_stale_drop_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_invalid_pkt_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_timeout_liveness_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_timeout_progress_count),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_sync_from_zero_count),
                                     s_sync_restart_reason_to_str(l_restart_reason),
                                     s_sync_diag_counter_get(&l_net_pvt->sync_context.diag_restart_reason_count[s_sync_restart_reason_norm(l_restart_reason)]));
    return 0;
}

static dap_chain_t *s_switch_sync_chain(dap_chain_net_t *a_net)
{
// sanity check
    dap_return_val_if_pass(!a_net, NULL);
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
// func work
    dap_chain_t *l_curr_chain = l_net_pvt->sync_context.cur_chain;
    if (l_curr_chain)
        l_curr_chain = l_curr_chain->next;
    else {
        log_it(L_WARNING, "Sync context has no current chain in net %s, restoring chain iteration from head", a_net->pub.name);
        for (l_curr_chain = a_net->pub.chains; l_curr_chain && l_curr_chain->state == CHAIN_SYNC_STATE_SYNCED; l_curr_chain = l_curr_chain->next) {
            // find first not synced chain from head
        }
    }
    if (l_curr_chain) {
        debug_if(s_debug_more, L_DEBUG, "Go to chain \"%s\" for net %s", l_curr_chain->name, l_curr_chain->net_name);
        return l_curr_chain;
    }
    debug_if(s_debug_more, L_DEBUG, "Go to next chain: <NULL>");
    if (l_net_pvt->state_target != NET_STATE_ONLINE) {
        dap_chain_net_state_go_to(a_net, NET_STATE_OFFLINE);
        return NULL;
    }
    dap_chain_net_state_t l_prev_state = l_net_pvt->state;
    l_net_pvt->state = NET_STATE_ONLINE;
    l_net_pvt->was_online = true;  // Mark that network has reached ONLINE state
    l_net_pvt->sync_context.last_progress_activity = dap_time_now();
    s_net_states_proc(a_net);
    // Offload potentially heavy post-sync tasks to proc-thread queue.
    s_sync_heavy_ops_exec_async(a_net, l_prev_state == NET_STATE_SYNC_CHAINS, true);
    return NULL;
}

// Root nodes must still have at least one ordinary peer: they need mainchain
// blocks/data from masters/full nodes, while ordinary nodes are no longer
// allowed to keep static links to every root. A root node therefore pulls a
// single non-root peer (preferring the local GDB node list, which avoids
// hitting any root balancer) when none is linked yet.
static void s_net_maybe_request_nonroot_peer(dap_chain_net_t *a_net)
{
    dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
    if (!dap_chain_node_role_is_root(l_net_pvt->node_role))
        return;
    dap_chain_net_state_t l_state = atomic_load_explicit(&l_net_pvt->state, memory_order_relaxed);
    if (l_state != NET_STATE_LINKS_ESTABLISHED && l_state != NET_STATE_SYNC_CHAINS &&
            l_state != NET_STATE_ONLINE)
        return;
    dap_time_t l_now = dap_time_now();
    if (l_net_pvt->root_nonroot_request_time &&
            l_now < l_net_pvt->root_nonroot_request_time + 60)
        return;
    size_t l_uplinks = 0, l_downlinks = 0;
    dap_stream_node_addr_t *l_links = dap_link_manager_get_net_links_addrs(a_net->pub.id.uint64,
            &l_uplinks, &l_downlinks, true);
    bool l_has_nonroot = false;
    for (size_t i = 0; l_links && i < l_uplinks + l_downlinks; ++i) {
        if (!s_net_addr_is_authorized_root(a_net, l_links + i)) {
            l_has_nonroot = true;
            break;
        }
    }
    DAP_DELETE(l_links);
    if (l_has_nonroot) {
        l_net_pvt->root_nonroot_request_time = 0;
        return;
    }
    l_net_pvt->root_nonroot_request_time = l_now;
    // Only ask when a non-root candidate is actually known in the node list:
    // a root-only network should not generate futile balancer requests.
    dap_list_t *l_nodes = dap_chain_node_get_states_list_sort(a_net, NULL, 0);
    bool l_has_candidate = false;
    for (dap_list_t *l_it = l_nodes; l_it; l_it = l_it->next) {
        dap_chain_node_states_info_t *l_state_info = l_it->data;
        if (l_state_info && !dap_chain_node_role_is_root(l_state_info->role)) {
            l_has_candidate = true;
            break;
        }
    }
    dap_list_free_full(l_nodes, NULL);
    if (!l_has_candidate)
        return;
    log_it(L_DEBUG, "Root node in net %s has no non-root peer; requesting one extra peer",
           a_net->pub.name);
    s_net_schedule_balancer_request(a_net, true);
}

static void s_sync_timer_callback(void *a_arg)
{
    dap_chain_net_t *l_net = a_arg;
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    s_sync_heavy_ops_retry_pending(l_net);
    if (l_net_pvt->state_target == NET_STATE_OFFLINE) // if offline no need sync
        return;
    s_net_maybe_request_nonroot_peer(l_net);
    dap_time_t l_now = dap_time_now();
    dap_chain_sync_state_t l_state_forming = CHAIN_SYNC_STATE_IDLE;
    dap_chain_net_sync_restart_reason_t l_restart_reason = DAP_CHAIN_NET_SYNC_RESTART_REASON_UNSPECIFIED;
    dap_chain_t *l_chain = l_net_pvt->sync_context.cur_chain;
    if (!l_chain) {
        dap_time_t l_resync_anchor = l_net_pvt->sync_split_timeouts
                                     ? l_net_pvt->sync_context.last_progress_activity
                                     : l_net_pvt->sync_context.stage_last_activity;
        // if sync more than 3 mins after online state, change state to SYNC
        if (l_net_pvt->state == NET_STATE_ONLINE) {
            bool l_known_chain_ahead = false;
            for (dap_chain_t *l_chain_iter = l_net->pub.chains; l_chain_iter; l_chain_iter = l_chain_iter->next) {
                if (!s_sync_chain_known_ahead(l_chain_iter))
                    continue;
                l_known_chain_ahead = true;
                log_it(L_INFO, "Force resync for net %s chain %s: known atoms %" DAP_UINT64_FORMAT_U
                               " > local atoms %" DAP_UINT64_FORMAT_U,
                       l_net->pub.name, l_chain_iter->name, l_chain_iter->atom_num_last,
                       l_chain_iter->callback_count_atom(l_chain_iter));
                break;
            }
            if (!l_known_chain_ahead && l_now - l_resync_anchor <= l_net_pvt->sync_context.sync_idle_time)
                return;
            l_net_pvt->state = NET_STATE_SYNC_CHAINS;
            s_net_states_proc(l_net);
            l_restart_reason = DAP_CHAIN_NET_SYNC_RESTART_REASON_IDLE_RESYNC;
        }
        if (s_restart_sync_chains(l_net, l_restart_reason)) {
            log_it(L_WARNING, "Can't start sync chains in net %s, wait next attempt", l_net->pub.name);
            return;
        }
        l_chain = l_net_pvt->sync_context.cur_chain;
    } else {
        l_state_forming = l_chain->state;
        if (l_net_pvt->sync_split_timeouts) {
            if (l_now - l_net_pvt->sync_context.last_rx_activity > l_net_pvt->sync_context.sync_activity_timeout) {
                // check if need restart sync chains (emergency mode)
                log_it(L_WARNING, "Chain %s of net %s sync liveness timeout", l_chain->name, l_net->pub.name);
                l_state_forming = CHAIN_SYNC_STATE_ERROR;
                l_restart_reason = DAP_CHAIN_NET_SYNC_RESTART_REASON_ACTIVITY_TIMEOUT;
                s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_timeout_liveness_count);
            } else if (l_now - l_net_pvt->sync_context.last_progress_activity > l_net_pvt->sync_context.sync_progress_timeout) {
                log_it(L_WARNING, "Chain %s of net %s sync progress timeout", l_chain->name, l_net->pub.name);
                l_state_forming = CHAIN_SYNC_STATE_ERROR;
                l_restart_reason = DAP_CHAIN_NET_SYNC_RESTART_REASON_PROGRESS_TIMEOUT;
                s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_timeout_progress_count);
            }
        } else if (l_now - l_net_pvt->sync_context.stage_last_activity > l_net_pvt->sync_context.sync_activity_timeout) {
            log_it(L_WARNING, "Chain %s of net %s sync activity timeout", l_chain->name, l_net->pub.name);
            l_state_forming = CHAIN_SYNC_STATE_ERROR;
            l_restart_reason = DAP_CHAIN_NET_SYNC_RESTART_REASON_ACTIVITY_TIMEOUT;
            s_sync_diag_counter_inc(&l_net_pvt->sync_context.diag_timeout_liveness_count);
        }
        // Check if too many MISS packets - need to sync from zero
        if (l_net_pvt->sync_context.miss_count >= DAP_CHAIN_NET_SYNC_MISS_COUNT_MAX) {
            log_it(L_WARNING, "Chain %s of net %s reached MISS count limit (%u), will sync from zero",
                              l_chain->name, l_net->pub.name, l_net_pvt->sync_context.miss_count);
            l_net_pvt->sync_context.miss_count = 0;
            l_net_pvt->sync_context.sync_from_zero = true;
            l_state_forming = CHAIN_SYNC_STATE_IDLE;  // Force new sync request
        }
    }

    switch (l_state_forming) {
    case CHAIN_SYNC_STATE_ERROR:
        if (s_restart_sync_chains(l_net, l_restart_reason)) {
            log_it(L_WARNING, "Can't start sync chains in net %s, wait next attempt", l_net->pub.name);
            return;
        }
        break;
    case CHAIN_SYNC_STATE_SYNCED:
        l_net_pvt->sync_context.cur_chain = s_switch_sync_chain(l_net);
        if (!l_net_pvt->sync_context.cur_chain)
            return;
        break;
    case CHAIN_SYNC_STATE_WAITING:
        return;
    default:
        break;
    }

    if (l_net_pvt->sync_context.cur_chain->callback_load_from_gdb) {
        // This type of chain is GDB based and not synced by chains protocol
        log_it(L_DEBUG, "Chain %s in net %s will sync from gdb", l_net_pvt->sync_context.cur_chain->name, l_net->pub.name);
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_SYNCED;
        l_net_pvt->sync_context.last_progress_activity = dap_time_now();
        return;
    }

    l_net_pvt->sync_context.cur_cell = l_net_pvt->sync_context.cur_chain->cells;
    if (!s_sync_start_req_try_set_in_progress(l_net_pvt)) {
        debug_if(s_debug_more, L_DEBUG, "Skip start CHAIN_REQ in net %s chain %s, processing is already in progress",
                                       l_net->pub.name, l_net_pvt->sync_context.cur_chain->name);
        return;
    }
    l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_WAITING;
    uint64_t l_session_id = s_sync_session_get(l_net_pvt);
    sync_start_req_arg_t *l_start_req_arg = DAP_NEW_Z(sync_start_req_arg_t);
    if (!l_start_req_arg) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        s_sync_start_req_clear_if_session(l_net_pvt, l_session_id);
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
        return;
    }
    l_start_req_arg->net_id = l_net->pub.id;
    l_start_req_arg->session_id = l_session_id;
    l_start_req_arg->chain_id = l_net_pvt->sync_context.cur_chain->id;
    l_start_req_arg->cell_id = l_net_pvt->sync_context.cur_cell ? l_net_pvt->sync_context.cur_cell->id : c_dap_chain_cell_id_null;
    l_start_req_arg->sync_from_zero = l_net_pvt->sync_context.sync_from_zero;
    if (dap_proc_thread_callback_add(NULL, s_sync_process_start_request_cb, l_start_req_arg)) {
        log_it(L_CRITICAL, "Can't offload start CHAIN_REQ processing for net %s chain %s",
                           l_net->pub.name, l_net_pvt->sync_context.cur_chain->name);
        DAP_DELETE(l_start_req_arg);
        s_sync_start_req_clear_if_session(l_net_pvt, l_session_id);
        l_net_pvt->sync_context.cur_chain->state = CHAIN_SYNC_STATE_ERROR;
    }
}

/**
 * @brief s_net_states_proc
 * @param l_net
 */
static bool s_net_states_proc(void *a_arg)
{
    bool l_repeat_after_exit = false; // If true - repeat on next iteration of proc thread loop
    dap_chain_net_t *l_net = (dap_chain_net_t *) a_arg;
    assert(l_net);
    dap_chain_net_pvt_t *l_net_pvt = PVT(l_net);
    assert(l_net_pvt);
    s_sync_heavy_ops_retry_pending(l_net);
    if (l_net_pvt->state_target == NET_STATE_OFFLINE) {
        if (l_net_pvt->state == NET_STATE_SYNC_CHAINS)
            s_sync_heavy_ops_exec_async(l_net, true, false);
        l_net_pvt->state = NET_STATE_OFFLINE;
        l_net_pvt->was_online = false;  // Reset flag when going offline
    }

    switch ((dap_chain_net_state_t)l_net_pvt->state) {
        // State OFFLINE where we don't do anything
        case NET_STATE_OFFLINE: {
            log_it(L_NOTICE,"%s.state: %s", l_net->pub.name, c_net_states[l_net_pvt->state]);
            // delete all links
            if ( l_net_pvt->state_target != NET_STATE_OFFLINE ){
                l_net_pvt->state = NET_STATE_LINKS_PREPARE;
                l_repeat_after_exit = true;
            }
        } break;

        case NET_STATE_LINKS_PREPARE:
        case NET_STATE_LINKS_CONNECTING:
        case NET_STATE_LINKS_ESTABLISHED:
        case NET_STATE_SYNC_CHAINS:
        case NET_STATE_ONLINE:
            log_it(L_INFO,"%s.state: %s", l_net->pub.name, c_net_states[l_net_pvt->state]);
            break;
        default:
            log_it(L_DEBUG, "Unprocessed state");
    }
    s_net_states_notify(l_net);
    return l_repeat_after_exit;
}

/**
 * @brief set current network state to F_DAP_CHAIN_NET_GO_SYNC
 *
 * @param a_net dap_chain_net_t network object
 * @param a_new_state dap_chain_net_state_t new network state
 * @return int
 */
int dap_chain_net_state_go_to(dap_chain_net_t *a_net, dap_chain_net_state_t a_new_state)
{
    if (dap_chain_net_get_load_mode(a_net)) {
        log_it(L_ERROR, "Can't change state of loading network '%s'", a_net->pub.name);
        return -1;
    }
    if (PVT(a_net)->state_target == a_new_state) {
        log_it(L_NOTICE, "Network %s already %s state %s", a_net->pub.name,
                                PVT(a_net)->state == a_new_state ? "have" : "going to", dap_chain_net_state_to_str(a_new_state));
        // A previous enqueue may have failed after publishing the target.
        return PVT(a_net)->state == a_new_state ? 0 : s_net_states_proc_schedule(a_net);
    }
    PVT(a_net)->state_target = a_new_state;
    if (a_new_state == NET_STATE_OFFLINE) {
        char l_err_str[] = "ERROR_NET_IS_OFFLINE";
        size_t l_error_size = sizeof(dap_stream_ch_chain_net_pkt_t) + sizeof(l_err_str);
        dap_stream_ch_chain_net_pkt_t *l_error = DAP_NEW_STACK_SIZE(dap_stream_ch_chain_net_pkt_t, l_error_size);
        l_error->hdr.version = DAP_STREAM_CH_CHAIN_NET_PKT_VERSION;
        l_error->hdr.net_id = a_net->pub.id;
        l_error->hdr.data_size = sizeof(l_err_str);
        memcpy(l_error->data, l_err_str, sizeof(l_err_str));
        dap_cluster_broadcast(PVT(a_net)->nodes_cluster->links_cluster, DAP_STREAM_CH_CHAIN_NET_ID,
                              DAP_STREAM_CH_CHAIN_NET_PKT_TYPE_ERROR, l_error, l_error_size, NULL, 0);
        dap_link_manager_set_net_condition(a_net->pub.id.uint64, false);
        dap_chain_esbocs_stop_timer(a_net->pub.id);
    } else if (PVT(a_net)->state == NET_STATE_OFFLINE) {
        dap_link_manager_set_net_condition(a_net->pub.id.uint64, true);
        dap_chain_net_pvt_t *l_net_pvt = PVT(a_net);
        bool l_local_is_root = dap_chain_node_role_is_root(l_net_pvt->node_role);
        bool l_has_nonroot_permanent = false;
        for (uint16_t i = 0; i < l_net_pvt->permanent_links_addrs_count; ++i) {
            dap_stream_node_addr_t *l_addr = l_net_pvt->permanent_links_addrs + i;
            if (l_addr->uint64 == g_node_addr.uint64)
                continue;
            if (!s_net_addr_is_authorized_root(a_net, l_addr)) {
                l_has_nonroot_permanent = true;
                break;
            }
        }
        bool l_links_added = false;
        for (uint16_t i = 0; i < l_net_pvt->permanent_links_addrs_count; ++i) {
            dap_stream_node_addr_t *l_addr = l_net_pvt->permanent_links_addrs + i;
            if (l_addr->uint64 == g_node_addr.uint64)
                continue;   // never report self as a failed permanent link
            bool l_peer_is_root = s_net_addr_is_authorized_root(a_net, l_addr);
            if (!dap_chain_net_permanent_link_allowed(l_local_is_root, l_peer_is_root,
                                                      l_has_nonroot_permanent)) {
                log_it(L_INFO, "Skipping configured permanent link to root node " NODE_ADDR_FP_STR
                       " for non-root role %s in net %s (using non-root permanent peers)",
                       NODE_ADDR_FP_ARGS(l_addr), dap_chain_node_role_to_str(l_net_pvt->node_role),
                       a_net->pub.name);
                continue;
            }
            struct request_link_info *l_host = (i < l_net_pvt->permanent_links_hosts_count)
                    ? l_net_pvt->permanent_links_hosts[i] : NULL;
            int l_rc = dap_chain_net_link_add(a_net, l_addr,
                    l_host ? l_host->addr : NULL, l_host ? l_host->port : 0);
            if (l_rc) {
                if (l_rc != -3)
                    log_it(L_ERROR, "Can't create permanent link to addr " NODE_ADDR_FP_STR,
                           NODE_ADDR_FP_ARGS(l_addr));
                continue;
            }
            l_links_added = true;
        }
        if (l_links_added)
            s_net_control_event_emit_async(a_net, DAP_CHAIN_NET_CONTROL_EVENT_LINKS_CONNECTING, 0);
        if (a_new_state == NET_STATE_ONLINE) {
            dap_chain_esbocs_start_timer(a_net->pub.id);
            s_net_control_event_emit_async(a_net, DAP_CHAIN_NET_CONTROL_EVENT_SYNC_CONTEXT_RESET, 0);
        }
    }
    return s_net_states_proc_schedule(a_net);
}

DAP_INLINE dap_chain_net_state_t dap_chain_net_get_target_state(dap_chain_net_t *a_net)
{
    return PVT(a_net)->state_target;
}

bool dap_chain_net_stop(dap_chain_net_t *a_net)
{
    int l_attempts_count = 0;
    bool l_ret = false;
    if (dap_chain_net_get_target_state(a_net) == NET_STATE_ONLINE) {
        dap_chain_net_state_go_to(a_net, NET_STATE_OFFLINE);
        l_ret = true;
    } else if (dap_chain_net_get_state(a_net) != NET_STATE_OFFLINE) {
        dap_chain_net_state_go_to(a_net, NET_STATE_OFFLINE);
    }
    while (dap_chain_net_get_state(a_net) != NET_STATE_OFFLINE && l_attempts_count++ < 5) { sleep(1); }
    if (dap_chain_net_get_state(a_net) != NET_STATE_OFFLINE) {
        log_it(L_ERROR, "Can't stop net %s", a_net->pub.name);
    }
    return l_ret;
}

/*------------------------------------State machine block end---------------------------------*/
