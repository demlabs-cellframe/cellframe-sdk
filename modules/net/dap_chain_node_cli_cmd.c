/*
 * Authors:
 * Dmitriy A. Gerasimov <gerasimov.dmitriy@demlabs.net>
 * Alexander Lysikov <alexander.lysikov@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * Cellframe Network  https://github.com/demlabs-cellframe
 * Copyright  (c) 2019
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

#include "json_object.h"
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>

#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#include <io.h>
#include "wepoll.h"
#else
#include <sys/types.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#endif
#include <pthread.h>

#include "uthash.h"
#include "utlist.h"
#include "dap_string.h"
#include "dap_hash.h"
#include "dap_chain_common.h"
#include "dap_strfuncs.h"
#include "dap_list.h"
#include "dap_string.h"
#include "dap_cert.h"
#include "dap_cert_file.h"
#include "dap_file_utils.h"
#include "dap_enc_base58.h"
#include "dap_enc_ks.h"
#include "dap_chain_wallet.h"
#include "dap_chain_wallet_internal.h"
#include "dap_chain_wallet_shared.h"
#include "dap_chain_node.h"
#include "dap_global_db.h"
#include "dap_global_db_driver.h"
#include "dap_chain_node_client.h"
#include "dap_chain_node_cli_cmd.h"
#include "dap_rpc_cache.h"
#include "dap_chain_node_cli_cmd_tx.h"
#include "dap_chain_node_cli_cmd_arbitrage.h"
#include "dap_net.h"
#include "dap_chain_net_srv.h"
#include "dap_chain_net_tx.h"
#include "dap_chain_net_balancer.h"
#include "dap_chain_cell.h"
#include "dap_enc_base64.h"

#ifdef DAP_OS_UNIX
#include <dirent.h>
#endif

#include "dap_chain_common.h"
#include "dap_chain_datum.h"
#include "dap_chain_datum_token.h"
#include "dap_chain_datum_tx_items.h"
#include "dap_chain_ledger.h"
#include "dap_chain_ledger_utxo.h"
#include "dap_chain_mempool.h"
#include "dap_global_db.h"
#include "dap_global_db_pkt.h"
#include "dap_chain_ch.h"
#include "dap_enc_base64.h"
#include "dap_chain_net_node_list.h"

#include "dap_json_rpc_errors.h"
#include "dap_http_ban_list_client.h"
#include "dap_chain_datum_tx_voting.h"
#include "dap_chain_wallet_cache.h"
#include "dap_json_rpc.h"
#include "dap_json_rpc_request.h"
#include "dap_client_pvt.h"
#include "dap_enc.h"
#include "dap_notify_srv.h"
#include "dap_chain_wallet_cache.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_policy.h"
#include "dap_time.h"
#include "dap_chain_cs_blocks.h"

#include "dap_chain_net_tx.h"

#define LOG_TAG "chain_node_cli_cmd"

// Debug flag for CLI commands (read from config: cli-server.debug_more)
static bool s_debug_more = false;

/**
 * @brief Initialize CLI commands module
 * Called during module initialization
 * @param a_config Configuration object
 */
void dap_chain_node_cli_cmd_init(dap_config_t *a_config)
{
    if (a_config) {
        s_debug_more = dap_config_get_item_bool_default(a_config, "cli-server", "debug_more", false);
    }
}

int _cmd_mempool_add_ca(dap_chain_net_t *a_net, dap_chain_t *a_chain, dap_cert_t *a_cert, void **a_str_reply);
static int _cmd_tx_cond_create(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_refill(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_remove(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_unspent_find(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_info(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_list(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static int _cmd_tx_cond_history(int a_argc, char **a_argv, void **a_str_reply, int a_version);
static dap_list_t* s_hashes_parse_str_list(const char *a_hashes_str);
static void s_new_wallet_info_notify(const char *a_wallet_name); 
struct json_object *wallet_list_json_collect(int a_version);

dap_chain_t *s_get_chain_with_datum(dap_chain_net_t *a_net, const char *a_datum_hash) {
    dap_chain_t *l_chain = NULL;
    DL_FOREACH(a_net->pub.chains, l_chain) {
        char *l_gdb_mempool = dap_chain_net_get_gdb_group_mempool_new(l_chain);
        bool is_hash = dap_global_db_driver_is(l_gdb_mempool, a_datum_hash);
        DAP_DELETE(l_gdb_mempool);
        if (is_hash)
            return l_chain;
    }
    return NULL;
}

/**
 * @brief node_info_read_and_reply
 * Read node from base
 * @param a_net
 * @param a_address
 * @param a_str_reply
 * @return dap_chain_node_info_t*
 */
static dap_chain_node_info_t* node_info_read_and_reply(dap_chain_net_t * a_net, dap_chain_node_addr_t *a_address,
        void **a_str_reply)
{
    dap_chain_node_info_t* l_res = dap_chain_node_info_read(a_net, a_address);
    if (!l_res)
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Node record is corrupted or doesn't exist");
    return l_res;
}


/**
 * @brief node_info_save_and_reply
 * Save node to base
 * @param a_net
 * @param a_node_info
 * @param str_reply
 * @return true
 * @return false
 */
static int node_info_save_and_reply(dap_chain_net_t * a_net, dap_chain_node_info_t *a_node_info, void **a_str_reply)
{
    return !a_node_info || !a_node_info->address.uint64
        ? dap_cli_server_cmd_set_reply_text(a_str_reply, "Invalid node address"), -1
        : dap_global_db_set_sync(a_net->pub.gdb_nodes, dap_stream_node_addr_to_str_static(a_node_info->address),
            (uint8_t*)a_node_info, dap_chain_node_info_get_size(a_node_info), false);
}


/**
 * @brief node_info_add_with_reply
 * Handler of command 'global_db node add'
 *
 * str_reply[out] for reply
 * return 0 Ok, -1 error
 * @param a_net
 * @param a_node_info
 * @param a_alias_str
 * @param a_cell_str
 * @param a_ipv4_str
 * @param a_ipv6_str
 * @param a_str_reply
 * @return int
 */
static int node_info_add_with_reply(dap_chain_net_t * a_net, dap_chain_node_info_t *a_node_info,
        const char *a_alias_str, const char *a_cell_str, const char *a_ip_str, void **a_str_reply)
{

    if(!a_node_info->address.uint64) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "not found -addr parameter");
        return -1;
    }
    if(!a_cell_str) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "not found -cell parameter");
        return -1;
    }

    if(a_alias_str) {
        // add alias
        if(!dap_chain_node_alias_register(a_net, a_alias_str, &a_node_info->address)) {
            log_it(L_WARNING, "can't save alias %s", a_alias_str);
            dap_cli_server_cmd_set_reply_text(a_str_reply, "alias '%s' can't be mapped to addr=0x%"DAP_UINT64_FORMAT_U,
                    a_alias_str, a_node_info->address.uint64);
            return -1;
        }
    }

    return !node_info_save_and_reply(a_net, a_node_info, a_str_reply)
        ? dap_cli_server_cmd_set_reply_text(a_str_reply, "node added"), 0
        : -1;
}

// Short-TTL cache (5 s) for the raw 'nodes' GDB group records served to
// 'node list'/'node dump': the group changes rarely, the polling is frequent,
// and every miss was a full-group mdbx read transaction. Returns a deep copy,
// so callers keep owning (and freeing) what they get.
#define DAP_NODE_LIST_CACHE_TTL_NS (5ull * 1000ull * 1000ull * 1000ull)
static dap_global_db_obj_t *s_node_list_cache_objs = NULL;
static size_t s_node_list_cache_count = 0;
static dap_chain_net_t *s_node_list_cache_net = NULL;
static dap_chain_net_id_t s_node_list_cache_net_id = { };
static dap_nanotime_t s_node_list_cache_ts = 0;
static pthread_mutex_t s_node_list_cache_lock = PTHREAD_MUTEX_INITIALIZER;

static dap_global_db_obj_t *s_node_list_cache_get(dap_chain_net_t *a_net, size_t *a_count) {
    dap_nanotime_t l_now = dap_nanotime_now();
    pthread_mutex_lock(&s_node_list_cache_lock);
    if (s_node_list_cache_net != a_net || s_node_list_cache_net_id.uint64 != a_net->pub.id.uint64 ||
            l_now - s_node_list_cache_ts >= DAP_NODE_LIST_CACHE_TTL_NS) {
        dap_global_db_objs_delete(s_node_list_cache_objs, s_node_list_cache_count);
        s_node_list_cache_objs = dap_global_db_get_all_sync(a_net->pub.gdb_nodes, &s_node_list_cache_count);
        s_node_list_cache_net = a_net;
        s_node_list_cache_net_id = a_net->pub.id;
        s_node_list_cache_ts = l_now;
    }
    if (!s_node_list_cache_objs || !s_node_list_cache_count) {
        size_t l_zero = 0;
        if (a_count) *a_count = l_zero;
        pthread_mutex_unlock(&s_node_list_cache_lock);
        return NULL;
    }
    dap_global_db_obj_t *l_copy = DAP_NEW_Z_COUNT(dap_global_db_obj_t, s_node_list_cache_count);
    if (!l_copy) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        if (a_count) *a_count = 0;
        pthread_mutex_unlock(&s_node_list_cache_lock);
        return NULL;
    }
    size_t l_copied = 0;
    for (size_t i = 0; i < s_node_list_cache_count; ++i) {
        l_copy[i].key = dap_strdup(s_node_list_cache_objs[i].key);
        l_copy[i].value_len = s_node_list_cache_objs[i].value_len;
        l_copy[i].value = l_copy[i].value_len ? DAP_DUP_SIZE(s_node_list_cache_objs[i].value, l_copy[i].value_len) : NULL;
        l_copy[i].timestamp = s_node_list_cache_objs[i].timestamp;
        l_copy[i].is_pinned = s_node_list_cache_objs[i].is_pinned;
        if (!l_copy[i].key || (l_copy[i].value_len && !l_copy[i].value)) {
            // Partial copy: hand back only the fully built prefix.
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            break;
        }
        ++l_copied;
    }
    // Free the key/value of the unfinished tail only; the array itself stays
    // owned by the caller (it frees it via dap_global_db_objs_delete(l_objs,
    // l_copied), which releases the whole allocation).
    for (size_t i = l_copied; i < s_node_list_cache_count; ++i)
        DAP_DEL_MULTY(l_copy[i].key, l_copy[i].value);
    if (a_count)
        *a_count = l_copied;
    pthread_mutex_unlock(&s_node_list_cache_lock);
    return l_copied ? l_copy : (DAP_DELETE(l_copy), NULL);
}

/**
 * @brief s_node_info_list_with_reply Handler of command 'node dump'
 * @param a_net
 * @param a_addr
 * @param a_is_full
 * @param a_alias
 * @param a_str_reply
 * @return int 0 Ok, -1 error
 */
static int s_node_info_list_with_reply(dap_chain_net_t *a_net, dap_chain_node_addr_t * a_addr, bool a_is_full,
        const char *a_alias, void **a_str_reply)
{
    int l_ret = 0;
    dap_string_t *l_string_reply = dap_string_new("Node list:\n");

    if ((a_addr && a_addr->uint64) || a_alias) {
        dap_chain_node_addr_t *l_addr = a_alias
                ? dap_chain_node_alias_find(a_net, a_alias)
                : DAP_DUP(a_addr);

        if (!l_addr) {
            log_it(L_ERROR, "Node address with specified params not found");
            return -1;
        }

        // read node
        dap_chain_node_info_t *node_info_read = node_info_read_and_reply(a_net, l_addr, a_str_reply);
        if(!node_info_read) {
            DAP_DEL_Z(l_addr);
            dap_string_free(l_string_reply, true);
            return -2;
        }

        // get aliases in form of string
        /*dap_string_t *aliases_string = dap_string_new(NULL);
        dap_list_t *list_aliases = get_aliases_by_name(a_net, l_addr);
        if(list_aliases)
        {
            dap_list_t *list = list_aliases;
            while(list)
            {
                const char *alias = (const char *) list->data;
                dap_string_append_printf(aliases_string, "\nalias %s", alias);
                list = dap_list_next(list);
            }
            dap_list_free_full(list_aliases, NULL);
        }
        else
            dap_string_append(aliases_string, "\nno aliases");



        const int hostlen = 128;
        char *host4 = (char*) alloca(hostlen);
        char *host6 = (char*) alloca(hostlen);
        struct sockaddr_in sa4 = { .sin_family = AF_INET, .sin_addr = node_info_read->hdr.ext_addr_v4 };
        const char* str_ip4 = inet_ntop(AF_INET, &(((struct sockaddr_in *) &sa4)->sin_addr), host4, hostlen);

        struct sockaddr_in6 sa6 = { .sin6_family = AF_INET6, .sin6_addr = node_info_read->hdr.ext_addr_v6 };
        const char* str_ip6 = inet_ntop(AF_INET6, &(((struct sockaddr_in6 *) &sa6)->sin6_addr), host6, hostlen);

        // get links in form of string
        dap_string_t *links_string = dap_string_new(NULL);
        for(unsigned int i = 0; i < node_info_read->hdr.links_number; i++) {
            dap_chain_node_addr_t link_addr = node_info_read->links[i];
            dap_string_append_printf(links_string, "\nlink%02d address : " NODE_ADDR_FP_STR, i,
                    NODE_ADDR_FP_ARGS_S(link_addr));
        }

        dap_string_append_printf(l_string_reply, "\n");
        char l_port_str[10];
        sprintf(l_port_str,"%d",node_info_read->hdr.ext_port);

        // set short reply with node param
        if(!a_is_full)
            dap_string_append_printf(l_string_reply,
                    "node address "NODE_ADDR_FP_STR"\tcell 0x%016"DAP_UINT64_FORMAT_x"\tipv4 %s\tport: %s\tnumber of links %u",
                    NODE_ADDR_FP_ARGS_S(node_info_read->hdr.address),
                    node_info_read->hdr.cell_id.uint64, str_ip4,
                    node_info_read->hdr.ext_port ? l_port_str : "default",
                    node_info_read->hdr.links_number);
        else
            // set full reply with node param
            dap_string_append_printf(l_string_reply,
                    "node address " NODE_ADDR_FP_STR "\ncell 0x%016"DAP_UINT64_FORMAT_x"\nipv4 %s\nipv6 %s\nport: %s%s\nlinks %u%s",
                    NODE_ADDR_FP_ARGS_S(node_info_read->hdr.address),
                    node_info_read->hdr.cell_id.uint64,
                    str_ip4, str_ip6,
                    node_info_read->hdr.ext_port ? l_port_str : "default",
                    aliases_string->str,
                    node_info_read->hdr.links_number, links_string->str);
        dap_string_free(aliases_string, true);
        dap_string_free(links_string, true);

        DAP_DELETE(l_addr);
        DAP_DELETE(node_info_read);*/ // TODO

    } else { // Dump list with !a_addr && !a_alias
        size_t l_nodes_count = 0;
        // Node lists change rarely but dashboards poll 'node list' often;
        // serve the raw records from a short-TTL cache instead of a full GDB
        // group read per request. The records are deserialized by the callers
        // below, so the cache stores the raw GDB objects.
        dap_global_db_obj_t *l_objs = s_node_list_cache_get(a_net, &l_nodes_count);

        if(!l_nodes_count || !l_objs) {
            dap_string_append_printf(l_string_reply, "No records\n");
            dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_string_reply->str);
            dap_string_free(l_string_reply, true);
            dap_global_db_objs_delete(l_objs, l_nodes_count);
            return -1;
        } else {
            dap_string_append_printf(l_string_reply, "Got %zu nodes:\n", l_nodes_count);
            dap_string_append_printf(l_string_reply, "%-26s%-20s%-8s%s", "Address", "IPv4", "Port", "Timestamp\n");

            for (size_t i = 0; i < l_nodes_count; i++) {
                if (!dap_chain_node_info_record_valid(l_objs[i].value, l_objs[i].value_len)) {
                    log_it(L_ERROR, "Empty or malformed node record %s (host length), skip it", l_objs[i].key);
                    continue;
                }
                dap_chain_node_info_t *l_node_info = (dap_chain_node_info_t*)l_objs[i].value;

                if (dap_chain_node_addr_is_blank(&l_node_info->address)){
                    log_it(L_ERROR, "Node address is empty");
                    continue;
                }

                char l_ts[DAP_TIME_STR_SIZE] = { '\0' };
                dap_nanotime_to_str_rfc822(l_ts, sizeof(l_ts), l_objs[i].timestamp);

                dap_string_append_printf(l_string_reply, NODE_ADDR_FP_STR"    %-20s%-8d%-32s\n",
                                         NODE_ADDR_FP_ARGS_S(l_node_info->address),
                                         l_node_info->ext_host, l_node_info->ext_port,
                                         l_ts);

                // TODO make correct work with aliases
                /*dap_string_t *aliases_string = dap_string_new(NULL);

                for (size_t i = 0; i < l_data_size; i++) {
                    //dap_chain_node_addr_t addr_i;
                    dap_global_db_obj_t *l_obj = l_aliases_objs + i;
                    if (!l_obj)
                        break;
                    dap_chain_node_addr_t *l_addr = (dap_chain_node_addr_t *)l_obj->value;
                    if (l_addr && l_obj->value_len == sizeof(dap_chain_node_addr_t) &&
                            l_node_info->hdr.address.uint64 == l_addr->uint64) {
                        dap_string_append_printf(aliases_string, "\nalias %s", l_obj->key);
                    }
                }
                if (!l_data_size)
                    dap_string_append(aliases_string, "\nno aliases");

                // get links in form of string
                dap_string_t *links_string = dap_string_new(NULL);
                for(unsigned int i = 0; i < l_node_info->hdr.links_number; i++) {
                    dap_chain_node_addr_t link_addr = l_node_info->links[i];
                    dap_string_append_printf(links_string, "\nlink%02d address : " NODE_ADDR_FP_STR, i,
                            NODE_ADDR_FP_ARGS_S(link_addr));
                }

                if(i)
                    dap_string_append_printf(l_string_reply, "\n");
                char l_port_str[10];
                sprintf(l_port_str, "%d", l_node_info->hdr.ext_port);
                // set short reply with node param
                if(!a_is_full)
                    dap_string_append_printf(l_string_reply,
                            "node address "NODE_ADDR_FP_STR"\tcell 0x%016"DAP_UINT64_FORMAT_x"\tipv4 %s\tport: %s\tnumber of links %u",
                            NODE_ADDR_FP_ARGS_S(l_node_info->hdr.address),
                            l_node_info->hdr.cell_id.uint64, str_ip4,
                            l_node_info->hdr.ext_port ? l_port_str : "default",
                            l_node_info->hdr.links_number);
                else
                    // set full reply with node param
                    dap_string_append_printf(l_string_reply,
                            "node address " NODE_ADDR_FP_STR "\ncell 0x%016"DAP_UINT64_FORMAT_x"\nipv4 %s\nipv6 %s\nport: %s%s\nlinks %u%s",
                            NODE_ADDR_FP_ARGS_S(l_node_info->hdr.address),
                            l_node_info->hdr.cell_id.uint64,
                            str_ip4, str_ip6,
                            l_node_info->hdr.ext_port ? l_port_str : "default",
                            aliases_string->str,
                            l_node_info->hdr.links_number, links_string->str);
                dap_string_free(aliases_string, true);
                dap_string_free(links_string, true);*/
            }
        }
        dap_global_db_objs_delete(l_objs, l_nodes_count);
    }
    dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_string_reply->str);
    dap_string_free(l_string_reply, true);
    return l_ret;
}

/**
 * @brief com_global_db
 * global_db command
 * @param a_argc
 * @param a_argv
 * @param arg_func
 * @param a_str_reply
 * @return int
 * return 0 OK, -1 Err
 */
int com_global_db(int a_argc, char ** a_argv, void **a_str_reply, int a_version)
{
    
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    enum {
        CMD_NONE, CMD_ADD, CMD_FLUSH, CMD_RECORD, CMD_WRITE, CMD_READ,
        CMD_DELETE, CMD_DROP, CMD_GET_KEYS, CMD_GROUP_LIST, CMD_CLEAR
    };
    int arg_index = 1;
    int cmd_name = CMD_NONE;
    // find 'cells' as first parameter only
    if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "flush", NULL))
        cmd_name = CMD_FLUSH;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "record", NULL))
            cmd_name = CMD_RECORD;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "write", NULL))
                cmd_name = CMD_WRITE;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "read", NULL))
                cmd_name = CMD_READ;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "delete", NULL))
                cmd_name = CMD_DELETE;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "drop_table", NULL))
                cmd_name = CMD_DROP;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "get_keys", NULL))
            cmd_name = CMD_GET_KEYS;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "group_list", NULL))
            cmd_name = CMD_GROUP_LIST;
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "clear", NULL))
            cmd_name = CMD_CLEAR;

    switch (cmd_name) {
    case CMD_FLUSH:
    {
        json_object* json_obj_flush = NULL;
        int res_flush = dap_global_db_flush_sync();
        switch (res_flush) {
        case 0:
            json_obj_flush = json_object_new_object();
            json_object_object_add(json_obj_flush, a_version == 1 ? "command status" : "command_status", json_object_new_string("Commit data base and filesystem caches to disk completed.\n\n"));
            json_object_array_add(*a_json_arr_reply, json_obj_flush);
            break;
        case -1:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_CAN_NOT_OPEN_DIR,
                                                        "Couldn't open db directory. Can't init cdb\n"
                                                        "Reboot the node.\n\n");
            break;
        case -2:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_CAN_NOT_INIT_DB,
                                                        "Couldn't open db directory. Can't init cdb\n"
                                                        "Reboot the node.\n\n");
            break;
        case -3:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_CAN_NOT_INIT_SQL,
                                                        "Can't init sqlite\n"
                                                        "Reboot the node.\n\n");
            break;
        default:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_CAN_NOT_COMMIT_TO_DISK,
                                                        "Can't commit data base caches to disk completed.\n"
                                                        "Reboot the node.\n\n");
            break;
        }
        return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
    }
    case CMD_RECORD:
    {
        enum {
            SUMCMD_GET, SUMCMD_PIN, SUMCMD_UNPIN
        };
        if(!arg_index || a_argc < 3) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,"parameters are not valid");
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }
        int arg_index_n = ++arg_index;
        int l_subcmd;
        // Get value
        if((arg_index_n = dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "get", NULL))!= 0) {
            l_subcmd = SUMCMD_GET;
        }
        // Pin record
        else if((arg_index_n = dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "pin", NULL)) != 0) {
            l_subcmd = SUMCMD_PIN;
        }
        // Unpin record
        else if((arg_index_n = dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "unpin", NULL)) != 0) {
            l_subcmd = SUMCMD_UNPIN;
        }
        else{
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "Subcommand '%s' not recognized, available subcommands are 'get', 'pin' or 'unpin'", a_argv[2]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }
        // read record from database
        const char *l_key = NULL;
        const char *l_group = NULL;
        // find key and group
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-key", &l_key);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group);
        size_t l_value_len = 0;
        bool l_is_pinned = false;
        dap_nanotime_t l_ts =0;
        uint8_t *l_value = dap_global_db_get_sync(l_group, l_key, &l_value_len, &l_is_pinned, &l_ts);
        if(!l_value || !l_value_len) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_FOUND,
                                            "Record not found\n\n");
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_FOUND;
        }
        json_object* json_obj_rec = json_object_new_object();
        int l_ret = 0;
        // prepare record information
        switch (l_subcmd) {
            case SUMCMD_GET: // Get value
            {
                char *l_value_str = DAP_NEW_Z_SIZE(char, l_value_len * 2 + 2);
                if(!l_value_str) {
                    log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                    DAP_DELETE(l_value);
                    json_object_put(json_obj_rec);
                    return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_MEMORY_ERR;
                }
                json_object_object_add(json_obj_rec, a_version == 1 ? "command status" : "command_status",json_object_new_string("Commit data base and filesystem caches to disk completed."));

                dap_bin2hex(l_value_str, l_value, l_value_len);
                json_object_object_add(json_obj_rec, a_version == 1 ? "command status" : "command_status",json_object_new_string("Record found"));
                json_object_object_add(json_obj_rec, a_version == 1 ? "lenght(byte)" : "lenght_byte", json_object_new_uint64(l_value_len));
                json_object_object_add(json_obj_rec, "hash", json_object_new_string(dap_get_data_hash_str(l_value, l_value_len).s));
                if (a_version == 1) {
                    json_object_object_add(json_obj_rec, "pinned", l_is_pinned ? json_object_new_string("Yes") : json_object_new_string("No") );
                } else {
                    json_object_object_add(json_obj_rec, "pinned", json_object_new_boolean(l_is_pinned));
                }
                json_object_object_add(json_obj_rec, "value", json_object_new_string(l_value_str));
                DAP_DELETE(l_value_str);
                break;
            }
            case SUMCMD_PIN: // Pin record
            {
                if(l_is_pinned){
                    json_object_object_add(json_obj_rec, a_version == 1 ? "pinned status" : "pinned_status",json_object_new_string("record already pinned"));
                    break;
                }
                if(dap_global_db_pin_sync( l_group, l_key) ==0 ){
                    json_object_object_add(json_obj_rec, a_version == 1 ? "pinned status" : "pinned_status",json_object_new_string("record successfully pinned"));
                }
                else{
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_PINED,
                                            "can't pin the record");
                    l_ret = -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_PINED;
                }
                break;
            }
            case SUMCMD_UNPIN: // Unpin record
            {
                if(!l_is_pinned) {
                    json_object_object_add(json_obj_rec, a_version == 1 ? "unpinned status" : "unpinned_status",json_object_new_string("record already unpinned"));
                    break;
                }
                if(dap_global_db_unpin_sync(l_group,l_key) == 0 ) {
                    json_object_object_add(json_obj_rec, a_version == 1 ? "unpinned status" : "unpinned_status",json_object_new_string("record successfully unpinned"));
                }
                else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_UNPINED,
                                            "can't unpin the record");
                    l_ret = -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_UNPINED;
                }
                break;
            }
        }
        json_object_array_add(*a_json_arr_reply, json_obj_rec);
        DAP_DELETE(l_value);
        return l_ret;
    }
    case CMD_WRITE:
    {
        const char *l_group_str = NULL;
        const char *l_key_str = NULL;
        const char *l_value_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-key", &l_key_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_str);

        if (!l_group_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'group' to be valid", a_argv[0]);

            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if (!l_key_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'key' to be valid", a_argv[0]);

            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if (!l_value_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'value' to be valid", a_argv[0]);

            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if (!dap_global_db_set_sync(l_group_str, l_key_str, l_value_str, strlen(l_value_str) +1 , false)) {
            json_object* json_obj_write = json_object_new_object();
            json_object_object_add(json_obj_write, a_version == 1 ? "write status" : "write_status",json_object_new_string("Data has been successfully written to the database"));
            json_object_array_add(*a_json_arr_reply, json_obj_write);
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_WRITING_FILED,
                                            "Data writing is failed");
        }
    }
    case CMD_READ:
    {
        const char *l_group_str = NULL;
        const char *l_key_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-key", &l_key_str);

        if(!l_group_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'group' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if(!l_key_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'key' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        size_t l_out_len = 0;
        dap_nanotime_t l_ts = 0;
        uint8_t *l_value_out = dap_global_db_get_sync(l_group_str, l_key_str, &l_out_len, NULL, &l_ts);
        /*if (!l_value_out || !l_out_len)
        {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Record with key %s in group %s not found", l_key_str, l_group_str);
            return -121;
        }*/
        json_object* json_obj_read = json_object_new_object();
        if (l_ts) {
            char l_ts_str[80] = { '\0' };
            dap_nanotime_to_str_rfc822(l_ts_str, sizeof(l_ts_str), l_ts);
            char *l_value_hexdump = dap_dump_hex(l_value_out, l_out_len);
            if (l_value_hexdump) {
                char *l_value_hexdump_new = dap_strdup_printf("\n%s", l_value_hexdump);
                json_object_object_add(json_obj_read, "group", json_object_new_string(l_group_str));
                json_object_object_add(json_obj_read, "key", json_object_new_string(l_key_str));
                json_object_object_add(json_obj_read, "time", json_object_new_string(l_ts_str));
                json_object_object_add(json_obj_read, a_version == 1 ? "value len" : "value_len",json_object_new_uint64(l_out_len));
                json_object_object_add(json_obj_read, a_version == 1 ? "value hex" : "value_hex",json_object_new_string(l_value_hexdump_new));
                DAP_DELETE(l_value_hexdump_new);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_TIME_NO_VALUE,
                                            "\n\"%s : %s\"\nTime: %s\nNo value\n",
                                                  l_group_str, l_key_str, l_ts_str);
            }
        } else if (dap_global_db_group_match_mask(l_group_str, "*.mempool") && !l_value_out) {
            // read hole value (error) in mempool
            dap_store_obj_t* l_read_obj = dap_global_db_get_raw_sync(l_group_str, l_key_str);
            if (!l_read_obj || !l_read_obj->value || !l_read_obj->value_len) {
               dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_TIME_NO_VALUE,
                                            "\n\"%s : %s\"\nNo value\n",
                                                  l_group_str, l_key_str);
            } else {
                json_object_object_add(json_obj_read, "group", json_object_new_string(l_group_str));
                json_object_object_add(json_obj_read, "key", json_object_new_string(l_key_str));
                json_object_object_add(json_obj_read, "error", json_object_new_string((char*)l_read_obj->value));
            }
            dap_store_obj_free_one(l_read_obj);
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_RECORD_NOT_FOUND,
                                            "\nRecord \"%s : %s\" not found\n",
                                              l_group_str, l_key_str);
        }
        DAP_DELETE(l_value_out);
        json_object_array_add(*a_json_arr_reply, json_obj_read);
        return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
    }
    case CMD_DELETE:
    {
        const char *l_group_str = NULL;
        const char *l_key_str = NULL;

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-key", &l_key_str);

        if(!l_group_str || !l_key_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,
                                            "%s requires parameter 'group' and 'key' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if (!dap_global_db_driver_is(l_group_str, l_key_str)) {
                dap_json_rpc_error_add(*a_json_arr_reply, -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_NO_DATA_IN_GROUP,
                                            "Key %s not found in group %s", l_key_str, l_group_str);
                return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_NO_DATA_IN_GROUP;
        }

        bool l_del_success = false;

        if (dap_global_db_group_match_mask(l_group_str, "local.*")) {
            dap_store_obj_t *l_read_obj = dap_global_db_get_raw_sync(l_group_str, l_key_str);
            l_del_success = !dap_global_db_driver_delete(l_read_obj, 1);
            dap_store_obj_free_one(l_read_obj);
        } else {
            l_del_success = !dap_global_db_del_sync(l_group_str, l_key_str);
        }

        if (l_del_success) {
            json_object* json_obj_del = json_object_new_object();
            json_object_object_add(json_obj_del, a_version == 1 ? "Record key" : "record_key",json_object_new_string(l_key_str));
            json_object_object_add(json_obj_del, a_version == 1 ? "Group name" : "group_name",json_object_new_string(l_group_str));
            json_object_object_add(json_obj_del, "status", json_object_new_string("deleted"));
            json_object_array_add(*a_json_arr_reply, json_obj_del);
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_DELETE_FAILD,
                                   "Record with key %s in group %s deleting failed", l_group_str, l_key_str);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_DELETE_FAILD;
        }
    }
    case CMD_DROP:
    {
        const char *l_group_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);

        if(!l_group_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,"%s requires parameter 'group' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        if (!dap_global_db_erase_table_sync(l_group_str))
        {
            json_object* json_obj_drop = json_object_new_object();
            json_object_object_add(json_obj_drop, a_version == 1 ? "Dropped table" : "table_dropped",json_object_new_string(l_group_str));
            json_object_array_add(*a_json_arr_reply, json_obj_drop);
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_DROP_FAILED,"Failed to drop table %s", l_group_str);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_DROP_FAILED;
        }
    }
    case CMD_GET_KEYS:
    {
        const char *l_group_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);

        if(!l_group_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,"%s requires parameter 'group' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }

        const char *l_limit_str = NULL, *l_offset_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
        size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
        size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;

        size_t l_objs_count = 0;
        dap_store_obj_t *l_objs = dap_global_db_get_all_raw_sync(l_group_str, &l_objs_count);

        if (!l_objs || !l_objs_count)
        {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_NO_DATA_IN_GROUP,"No data in group %s.", l_group_str);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_NO_DATA_IN_GROUP;
        }

        json_object* json_arr_keys = json_object_new_array();
        json_object* json_obj_keys = NULL;
        for(size_t i = 0; i < l_objs_count; i++) {
            if (l_offset > 0) { --l_offset; continue; }
            char l_ts[64] = { '\0' };
            dap_nanotime_to_str_rfc822(l_ts, sizeof(l_ts), l_objs[i].timestamp);
            json_obj_keys = json_object_new_object();
            json_object_object_add(json_obj_keys, "key", json_object_new_string(l_objs[i].key));
            json_object_object_add(json_obj_keys, "time", json_object_new_string(l_ts));
            json_object_object_add(json_obj_keys, "type", json_object_new_string(
                                       dap_store_obj_get_type(l_objs + i) == DAP_GLOBAL_DB_OPTYPE_ADD ?  "record" : "hole"));
            json_object_array_add(json_arr_keys, json_obj_keys);
            if (l_limit > 0 && !--l_limit)
                break;
        }
        dap_store_obj_free(l_objs, l_objs_count);

        json_object* json_keys_list = json_object_new_object();
        json_object_object_add(json_keys_list, a_version == 1 ? "group name" : "group_name",json_object_new_string(l_group_str));
        json_object_object_add(json_keys_list, a_version == 1 ? "keys list" : "keys_list", json_arr_keys);
        json_object_array_add(*a_json_arr_reply, json_keys_list);
        return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
    }
    case CMD_GROUP_LIST: {
        const char *l_mask = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-mask", &l_mask);
        json_object *json_group_list = json_object_new_object();
        dap_list_t *l_group_list = dap_global_db_driver_get_groups_by_mask(l_mask ? l_mask : "*");
        size_t l_count = 0;
        json_object *json_arr_group = json_object_new_array();
        json_object *json_obj_list = NULL;
        for (dap_list_t *l_list = l_group_list; l_list; l_list = dap_list_next(l_list), ++l_count) {
            json_obj_list = json_object_new_object();
            json_object_object_add(json_obj_list, (char*)l_list->data,
                                   json_object_new_uint64(dap_global_db_driver_count((char*)l_list->data, c_dap_global_db_driver_hash_blank, dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "-all") != -1)));
            json_object_array_add(json_arr_group, json_obj_list);
        }
        json_object_object_add(json_group_list, a_version == 1 ? "group list" : "group_list", json_arr_group);
        json_object_object_add(json_group_list, a_version == 1 ? "total count" : "total_count", json_object_new_uint64(l_count));
        json_object_array_add(*a_json_arr_reply, json_group_list);
        dap_list_free_full(l_group_list, NULL);
        return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
    }
    case CMD_CLEAR: {
        const char
            *l_group_str = NULL,
            *l_mask = NULL;
        bool l_pinned = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-pinned", NULL);
        bool l_all = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-all", NULL);
        size_t l_arg_count = (size_t)l_all;
        l_arg_count += !!dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-group", &l_group_str);
        l_arg_count += !!dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-mask", &l_mask);
        if ((!l_group_str && !l_mask && !l_all) || l_arg_count != 1) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR, "%s requires parameter 'group' or 'all' or 'mask' to be valid", a_argv[0]);
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }
        json_object *l_json_arr_clear = json_object_new_array();
        size_t l_total_count = 0;
        if (l_group_str) {
            json_object *l_json_obj_clear = json_object_new_object();
            json_object_object_add(l_json_obj_clear, l_group_str, json_object_new_uint64(dap_global_db_clear_table(l_group_str, l_pinned)));
            json_object_array_add(l_json_arr_clear, l_json_obj_clear);
            l_total_count = 1;
        }
        if (l_all || l_mask) {
            dap_list_t *l_group_list = dap_global_db_driver_get_groups_by_mask(l_mask ? l_mask : "*");
            for (dap_list_t *l_list = l_group_list; l_list; l_list = dap_list_next(l_list)) {
                size_t l_count = dap_global_db_clear_table((const char *)(l_list->data), l_pinned);
                if (l_count) {
                    json_object *l_json_obj_clear = json_object_new_object();
                    json_object_object_add(l_json_obj_clear, (const char *)(l_list->data), json_object_new_uint64(l_count));
                    json_object_array_add(l_json_arr_clear, l_json_obj_clear);
                    ++l_total_count;
                }
            }
            dap_list_free_full(l_group_list, NULL);
        }
        json_object *l_json_obj_clear = json_object_new_object();
        json_object_object_add(l_json_obj_clear, "group_list_clear", l_json_arr_clear);
        json_object_object_add(l_json_obj_clear, "total_count", json_object_new_uint64(l_total_count));
        json_object_array_add(*a_json_arr_reply, l_json_obj_clear);
        return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_JSON_OK;
    }
    
    default:
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR,"parameters are not valid");
            return -DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
    }
}

static dap_tsd_t* s_chain_node_cli_com_node_create_tsd_addr(char **a_argv, int a_arg_start, int a_arg_end, void **a_str_reply, const char *a_specified_decree) {
    const char *l_ban_addr_str = NULL;
    if (dap_cli_server_cmd_find_option_val(a_argv, a_arg_start, a_arg_end, "-addr", &l_ban_addr_str)) {
        dap_stream_node_addr_t l_addr = {0};
        if (dap_stream_node_addr_from_str(&l_addr, l_ban_addr_str))
            return dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't convert the -addr option value to node address"), NULL;
        return dap_tsd_create_string(DAP_CHAIN_DATUM_DECREE_TSD_TYPE_STRING, l_ban_addr_str);
    } else if (dap_cli_server_cmd_find_option_val(a_argv, a_arg_start, a_arg_end, "-host", &l_ban_addr_str))
        return dap_tsd_create_string(DAP_CHAIN_DATUM_DECREE_TSD_TYPE_HOST, l_ban_addr_str);
    else
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "The -host or -addr option was not "
                                                       "specified to create a %s entry creation decree.", a_specified_decree), NULL;
}

/**
 * Node command
 */
int com_node(int a_argc, char ** a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    enum {
        CMD_NONE, CMD_ADD, CMD_DEL, CMD_ALIAS, CMD_HANDSHAKE, CMD_CONNECT, CMD_LIST, CMD_DUMP, CMD_CONNECTIONS, CMD_BALANCER,
        CMD_BAN, CMD_UNBAN, CMD_BANLIST
    };
    int arg_index = 1;
    int cmd_num = CMD_NONE;
    if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "add", NULL)) {
        cmd_num = CMD_ADD;
    }
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "del", NULL)) {
        cmd_num = CMD_DEL;
    } // find  add parameter ('alias' or 'handshake')
    else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "handshake", NULL)) {
        cmd_num = CMD_HANDSHAKE;
    }
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "connect", NULL)) {
        cmd_num = CMD_CONNECT;
    }
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "alias", NULL)) {
        cmd_num = CMD_ALIAS;
    }
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "list", NULL)) {
        cmd_num = CMD_LIST;
    }
    else if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "dump", NULL)) {
        cmd_num = CMD_DUMP;
    }
    else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "connections", NULL)) {
        cmd_num = CMD_CONNECTIONS;
    } else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index+1), "ban", NULL)) {
        cmd_num = CMD_BAN;
    } else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index+1), "unban", NULL)) {
        cmd_num = CMD_UNBAN;
    } else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index+1), "banlist", NULL)) {
        cmd_num = CMD_BANLIST;
    } else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), "balancer", NULL)){
        cmd_num = CMD_BALANCER;
    }
    arg_index++;
    if(cmd_num == CMD_NONE) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "command %s not recognized", a_argv[1]);
        return -1;
    }
    const char *l_addr_str = NULL, *l_port_str = NULL, *alias_str = NULL;
    const char *l_cell_str = NULL, *l_link_str = NULL, *l_hostname = NULL;
    const char *l_ipv4_str = NULL, *l_ipv6_str = NULL;

    // find net
    dap_chain_net_t *l_net = NULL;

    int l_net_parse_val = dap_chain_node_cli_cmd_values_parse_net_chain(&arg_index, a_argc, a_argv, a_str_reply, NULL, &l_net, CHAIN_TYPE_INVALID);
    if(l_net_parse_val < 0 && cmd_num != CMD_BANLIST) {
        if ((cmd_num != CMD_CONNECTIONS && cmd_num != CMD_DUMP) || l_net_parse_val == -102)
            return -11;
    }

    // find addr, alias
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-port", &l_port_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-alias", &alias_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cell", &l_cell_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-host", &l_hostname);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-ipv4", &l_ipv4_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-ipv6", &l_ipv6_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-link", &l_link_str);

    // struct to write to the global db
    dap_chain_node_addr_t l_node_addr = {}, l_link;
    uint32_t l_info_size = sizeof(dap_chain_node_info_t) + DAP_HOSTADDR_STRLEN + 1;
    dap_chain_node_info_t *l_node_info = DAP_NEW_STACK_SIZE(dap_chain_node_info_t, l_info_size);
    memset(l_node_info, 0, l_info_size);;
    //TODO need to rework with new node info / alias /links concept

    if (l_addr_str) {
        if (dap_chain_node_addr_from_str(&l_node_info->address, l_addr_str)) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't parse node address %s", l_addr_str);
            return -5;
        }
    }
    if (l_port_str) {
        dap_digit_from_string(l_port_str, &l_node_info->ext_port, sizeof(uint16_t));
        if (!l_node_info->ext_port) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't parse host port %s", l_port_str);
            return -4;
        }
    }
    if (l_cell_str) {
        dap_digit_from_string(l_cell_str, l_node_info->cell_id.raw, sizeof(l_node_info->cell_id.raw)); //DAP_CHAIN_CELL_ID_SIZE);
    }
    if (l_link_str) {   // TODO
        if(dap_chain_node_addr_from_str(&l_link, l_link_str) != 0) {
            dap_digit_from_string(l_link_str, l_link.raw, sizeof(l_link.raw));
        }
    }
    switch (cmd_num) {

    case CMD_ADD: {
        int l_res = -10;
        uint16_t l_port = 0;
        if (l_addr_str || l_hostname || l_ipv4_str || l_ipv6_str) {
            if (!dap_chain_net_is_my_node_authorized(l_net)) {
                dap_cli_server_cmd_set_reply_text(a_str_reply,
                        "You have no access rights: node add -addr/-host requires this node to be authorized in the network nodelist");
                return l_res;
            }
            // We're in authorized list, add directly
            const char *l_host_spec = l_hostname ? l_hostname : (l_ipv4_str ? l_ipv4_str : l_ipv6_str);
            if (!l_host_spec) {
                dap_cli_server_cmd_set_reply_text(a_str_reply,
                        "node add -addr requires -host <ip[:port]> (or -ipv4/-ipv6)");
                return -6;
            }
            struct sockaddr_storage l_verifier = { };
            if ( 0 > dap_net_parse_config_address(l_host_spec, l_node_info->ext_host, &l_port, &l_verifier, NULL) ) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't parse host string %s", l_host_spec);
                return -6;
            }
            if ( !l_node_info->ext_port && !(l_node_info->ext_port = l_port) )
                return dap_cli_server_cmd_set_reply_text(a_str_reply, "Unspecified port"), -7;

            size_t l_host_len = dap_strlen(l_node_info->ext_host);
            if (l_host_len > UINT8_MAX)
                return dap_cli_server_cmd_set_reply_text(a_str_reply,
                        "Host name is too long for a node record (max %u bytes)", UINT8_MAX), -6;
            l_node_info->ext_host_len = (uint8_t)l_host_len;

            dap_chain_node_info_t* l_check_node_info = dap_chain_node_list_ip_check(l_node_info, l_net);
            if (l_check_node_info) {
                log_it(L_INFO, "Replace existed node with same ip %s address %s -> %s", l_check_node_info->ext_host,
                                         dap_stream_node_addr_to_str_static(l_check_node_info->address), dap_stream_node_addr_to_str_static(l_node_info->address));
                dap_chain_node_info_del(l_net, l_check_node_info);
            }

            l_res = dap_chain_node_info_save(l_net, l_node_info);
            return dap_cli_server_cmd_set_reply_text(a_str_reply, l_res ? "Can't add node %s, error %d" : "Successfully added node %s", l_addr_str, l_res), l_res;
        }
        // Synchronous request, wait for reply
        if ( !(l_port = l_node_info->ext_port) 
             && !(l_port = dap_chain_net_get_my_node_info(l_net)->ext_port)
             && !(l_port = dap_config_get_item_int16(g_config, "server", DAP_CFG_PARAM_LEGACY_PORT)) )
        {
            if ( dap_config_get_item_bool_default(g_config, "server", "enabled", false) ) {
                const char **l_listening = dap_config_get_array_str(g_config, "server", DAP_CFG_PARAM_LISTEN_ADDRS, NULL);
                if ( l_listening && dap_net_parse_config_address(*l_listening, NULL, &l_port, NULL, NULL) < 0 )
                    return dap_cli_server_cmd_set_reply_text(a_str_reply, "Invalid server IP address, check [server] section in cellframe-node.cfg"), -8;
            }
            if (!l_port)
                return dap_cli_server_cmd_set_reply_text(a_str_reply, "Unspecified port"), -9; 
        }
        switch ( l_res = dap_chain_net_node_list_request(l_net, l_port, true, 'a') )
        {
            case 1: return dap_cli_server_cmd_set_reply_text(a_str_reply, "Successfully added"), 0;
            case 2: return dap_cli_server_cmd_set_reply_text(a_str_reply,
                    "No server: no authorized root nodes in GlobalDB and no configured permanent/seed hosts answered. "
                    "A node add without -addr needs an authorized root node; direct publishing needs node add -addr <addr> -host <ip[:port]> from an authorized node"), l_res;
            case 3: return dap_cli_server_cmd_set_reply_text(a_str_reply, "Didn't add your address node to node list"), l_res;
            case 4: return dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't calculate hash for your addr"), l_res;
            case 5: return dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't do handshake for your node"), l_res;
            case 6: return dap_cli_server_cmd_set_reply_text(a_str_reply, "The node already exists"), l_res;
            case 7: return dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't process node list HTTP request"), l_res;
            default:return dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't process request, error %d", l_res), l_res;
        }
    }

    case CMD_DEL: {
        // handler of command 'node del'
        if (l_addr_str) {
            if (!dap_chain_net_is_my_node_authorized(l_net)) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "You have no access rights");
                return -10;
            }
            int l_res = dap_chain_node_info_del(l_net, l_node_info);
            if (l_res)
                dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't delete node %s, error %d", l_addr_str, l_res);
            else
                dap_cli_server_cmd_set_reply_text(a_str_reply, "Successfully deleted node %s", l_addr_str);
            return l_res;
        }
        // Synchronous request, wait for reply
        int l_res = dap_chain_net_node_list_request(l_net, 0, true, 'r');
        switch (l_res) {
            case 8:  dap_cli_server_cmd_set_reply_text(a_str_reply, "Sucessfully deleted"); return 0;
            default: dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't process request, error %d", l_res); return l_res;
        }
    }

    case CMD_LIST:{
        // handler of command 'node dump'
        bool l_is_full = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-full", NULL);
        return s_node_info_list_with_reply(l_net, &l_node_addr, l_is_full, alias_str, a_str_reply);
    }
    case CMD_DUMP: {
        dap_string_t *l_string_reply = dap_chain_node_states_info_read(l_net, l_node_info->address);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_string_reply->str);
        dap_string_free(l_string_reply, true);
        return 0;
    }
        // add alias
    case CMD_ALIAS:
        if(alias_str) {
            if(l_addr_str) {
                // add alias
                if(!dap_chain_node_alias_register(l_net, alias_str, &l_node_addr))
                    log_it(L_WARNING, "can't save alias %s", alias_str);
                else {
                    dap_cli_server_cmd_set_reply_text(a_str_reply, "alias mapped successfully");
                }
            }
            else {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "alias can't be mapped because -addr is not found");
                return -1;
            }
        }
        else {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "alias can't be mapped because -alias is not found");
            return -1;
        }

        break;
        // make connect
    case CMD_CONNECT:
         dap_cli_server_cmd_set_reply_text(a_str_reply, "Not implemented yet");
         break;
#if 0
        // get address from alias if addr not defined
        if(alias_str && !l_node_addr.uint64) {
            dap_chain_node_addr_t *address_tmp = dap_chain_node_alias_find(l_net, alias_str);
            if(address_tmp) {
                l_node_addr = *address_tmp;
                DAP_DELETE(address_tmp);
            }
            else {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "no address found by alias");
                return -1;
            }
        }
        // for auto mode
        int l_is_auto = 0;
        // list of dap_chain_node_addr_t struct
        unsigned int l_nodes_count = 0;
        dap_list_t *l_node_list = NULL;
        dap_chain_node_addr_t *l_remote_node_addr = NULL;
        if(!l_node_addr.uint64) {
            // check whether auto mode
            l_is_auto = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "auto", NULL);
            if(!l_is_auto) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "addr not found");
                return -1;
            }
            // if auto mode, then looking for the node address

            // get cur node links
            bool a_is_only_cur_cell = false;
            // TODO rewrite this command totally
            // dap_list_t *l_node_link_list = dap_chain_net_get_link_node_list(l_net, a_is_only_cur_cell);
            // get all nodes list if no links
            l_node_list = dap_chain_net_get_node_list(l_net);
            // select random node from the list
            l_nodes_count = dap_list_length(l_node_list);
            if(l_nodes_count > 0) {
                unsigned int l_node_pos = rand() % l_nodes_count;
                dap_list_t *l_tmp = dap_list_nth(l_node_list, l_node_pos);
                l_remote_node_addr = l_tmp->data;
                l_node_addr.uint64 = l_remote_node_addr->uint64;
            }

            if(!l_node_addr.uint64) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "no node is available");
                return -1;
            }
        }
        dap_chain_node_info_t *l_remote_node_info;
        dap_chain_node_client_t *l_node_client;
        int res;
        do {
            l_remote_node_info = node_info_read_and_reply(l_net, &l_node_addr, a_str_reply);
            if(!l_remote_node_info) {
                return -1;
            }
            // start connect
            l_node_client = dap_chain_node_client_connect_default_channels(l_net,l_remote_node_info);
            if(!l_node_client) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "can't connect");
                DAP_DELETE(l_remote_node_info);
                return -1;
            }
            // wait connected
            int timeout_ms = 7000; // 7 sec = 7000 ms
            res = dap_chain_node_client_wait(l_node_client, NODE_CLIENT_STATE_ESTABLISHED, timeout_ms);
            // select new node addr
            if(l_is_auto && res){
                if(l_remote_node_addr && l_nodes_count>1){
                    l_nodes_count--;
                    l_node_list = dap_list_remove(l_node_list, l_remote_node_addr);
                    DAP_DELETE(l_remote_node_addr);
                    unsigned int l_node_pos = rand() % l_nodes_count;
                    dap_list_t *l_tmp = dap_list_nth(l_node_list, l_node_pos);
                    l_remote_node_addr = l_tmp->data;
                    l_node_addr.uint64 = l_remote_node_addr->uint64;

                    // clean client struct
                    dap_chain_node_client_close_mt(l_node_client);
                    DAP_DELETE(l_remote_node_info);
                    //return -1;
                    continue;
                }
            }
            break;
        }
        while(1);
        // for auto mode only
        if(l_is_auto) {
            //start background thread for testing connect to the nodes
            dap_chain_node_ping_background_start(l_net, l_node_list);
            dap_list_free_full(l_node_list, NULL);
        }



        if(res) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "no response from remote node(s)");
            log_it(L_WARNING, "No response from remote node(s): err code %d", res);
            // clean client struct
            dap_chain_node_client_close_mt(l_node_client);
            //DAP_DELETE(l_remote_node_info);
            return -1;
        }
        log_it(L_NOTICE, "Stream connection established");

        dap_chain_ch_sync_request_old_t l_sync_request = {};
        dap_stream_ch_t *l_ch_chain = dap_client_get_stream_ch_unsafe(l_node_client->client, DAP_CHAIN_CH_ID);
        // fill begin id
        l_sync_request.id_start = 1;
        // fill current node address
        l_sync_request.node_addr.uint64 = dap_chain_net_get_cur_addr_int(l_net);

        log_it(L_INFO, "Requested GLOBAL_DB syncronizatoin, %"DAP_UINT64_FORMAT_U":%"DAP_UINT64_FORMAT_U" period",
                                                        l_sync_request.id_start, l_sync_request.id_end);
        if(0 == dap_chain_ch_pkt_write_unsafe(l_ch_chain, DAP_CHAIN_CH_PKT_TYPE_SYNC_GLOBAL_DB,
                l_net->pub.id.uint64, 0, 0, &l_sync_request,
                sizeof(l_sync_request))) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Error: Can't send sync chains request");
            // clean client struct
            dap_chain_node_client_close_mt(l_node_client);
            DAP_DELETE(l_remote_node_info);
            return -1;
        }
        dap_stream_ch_set_ready_to_write_unsafe(l_ch_chain, true);
        // wait for finishing of request
        int timeout_ms = 420000; // 7 min = 420 sec = 420 000 ms
        // TODO add progress info to console
        res = dap_chain_node_client_wait(l_node_client, NODE_CLIENT_STATE_SYNCED, timeout_ms);
        if(res < 0) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Error: can't sync with node "NODE_ADDR_FP_STR,
                                            NODE_ADDR_FP_ARGS_S(l_node_client->remote_node_addr));
            dap_chain_node_client_close_mt(l_node_client);
            DAP_DELETE(l_remote_node_info);
            log_it(L_WARNING, "Gdb synced err -2");
            return -2;

        }
        // flush global_db
        dap_global_db_flush_sync();
        log_it(L_INFO, "Gdb synced Ok");

        // Requesting chains
        dap_chain_t *l_chain = NULL;
        DL_FOREACH(l_net->pub.chains, l_chain)
        {
            // reset state NODE_CLIENT_STATE_SYNCED
            dap_chain_node_client_reset(l_node_client);
            // send request
            dap_chain_ch_sync_request_old_t l_sync_request = {};
            if(0 == dap_chain_ch_pkt_write_unsafe(l_ch_chain, DAP_CHAIN_CH_PKT_TYPE_SYNC_CHAINS,
                    l_net->pub.id.uint64, l_chain->id.uint64, l_remote_node_info->hdr.cell_id.uint64, &l_sync_request,
                    sizeof(l_sync_request))) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "Error: Can't send sync chains request");
                // clean client struct
                dap_chain_node_client_close_mt(l_node_client);
                DAP_DELETE(l_remote_node_info);
                log_it(L_INFO, "Chain '%s' synced error: Can't send sync chains request", l_chain->name);
                return -3;
            }
            log_it(L_NOTICE, "Requested syncronization for chain \"%s\"", l_chain->name);
            dap_stream_ch_set_ready_to_write_unsafe(l_ch_chain, true);

            // wait for finishing of request
            timeout_ms = 120000; // 2 min = 120 sec = 120 000 ms
            // TODO add progress info to console
            res = dap_chain_node_client_wait(l_node_client, NODE_CLIENT_STATE_SYNCED, timeout_ms);
            if(res < 0) {
                log_it(L_ERROR, "Error: Can't sync chain %s", l_chain->name);
            }
        }
        log_it(L_INFO, "Chains and gdb are synced");
        DAP_DELETE(l_remote_node_info);
        //dap_client_disconnect(l_node_client->client);
        //l_node_client->client = NULL;
        dap_chain_node_client_close_mt(l_node_client);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Node sync completed: Chains and gdb are synced");
        return 0;

    }
#endif
        // make handshake
    case CMD_HANDSHAKE: {
        // get address from alias if addr not defined
        if(alias_str && !l_node_addr.uint64) {
            dap_chain_node_addr_t *address_tmp = dap_chain_node_alias_find(l_net, alias_str);
            if(address_tmp) {
                l_node_addr = *address_tmp;
                DAP_DELETE(address_tmp);
            }
            else {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "No address found by alias");
                return -4;
            }
        }
        l_node_addr = l_node_info->address;
        if(!l_node_addr.uint64) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Addr not found");
            return -5;
        }

        dap_chain_node_info_t *node_info = node_info_read_and_reply(l_net, &l_node_addr, a_str_reply);
        if(!node_info)
            return -6;
        int timeout_ms = 5000; //5 sec = 5000 ms
        // start handshake
        dap_chain_node_client_t *l_client = dap_chain_node_client_connect_default_channels(l_net,node_info);
        if(!l_client) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't connect");
            DAP_DELETE(node_info);
            return -7;
        }
        // wait handshake
        int res = dap_chain_node_client_wait(l_client, NODE_CLIENT_STATE_ESTABLISHED, timeout_ms);
        if (res) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "No response from node");
            // clean client struct
            // dap_chain_node_client_close_unsafe(l_client); del in s_go_stage_on_client_worker_unsafe
            DAP_DELETE(node_info);
            return -8;
        }
        DAP_DELETE(node_info);
        dap_chain_node_client_close_mt(l_client);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Connection established");
    } break;

    case CMD_CONNECTIONS: {

        if (l_net) {
            dap_cluster_t *l_links_cluster = dap_cluster_by_mnemonim(l_net->pub.name);
            if (!l_links_cluster) {
                 dap_cli_server_cmd_set_reply_text(a_str_reply, "Not found links cluster for net %s", l_net->pub.name);
                 break;
            }
            *a_str_reply = dap_cluster_get_links_info(l_links_cluster);
        } else {
            const char *l_guuid_str = NULL;
            dap_cluster_t *l_cluster = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cluster", &l_guuid_str);
            if (l_guuid_str) {
                bool l_success = false;
                dap_guuid_t l_guuid = dap_guuid_from_hex_str(l_guuid_str, &l_success);
                if (!l_success) {
                    dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't parse cluster guid %s", l_guuid_str);
                    break;
                }
                l_cluster = dap_cluster_find(l_guuid);
                
                if (!l_cluster) {
                    dap_cli_server_cmd_set_reply_text(a_str_reply, "Not found cluster with ID %s", l_guuid_str);
                    break;
                }
            }
            *a_str_reply = dap_cluster_get_links_info(l_cluster);
        }
    } break;

    case  CMD_BAN: {
        dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_DECREE);
        if(!l_chain) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Network %s does not support decrees.", l_net->pub.name);
            return -11;
        }
        const char * l_hash_out_type = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
        if(!l_hash_out_type)
            l_hash_out_type = "hex";
        if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "invalid parameter -H, valid values: -H <hex | base58>");
            return -1;
        }
        const char *l_certs_str = NULL;
        size_t l_certs_count = 0;
        dap_cert_t **l_certs = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-certs", &l_certs_str);
        if (!l_certs_str) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "ban create requires parameter '-certs'");
            return -106;
        }
        dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_count);
        if(!l_certs_count) {
            dap_cli_server_cmd_set_reply_text(a_str_reply,
                                              "decree create command request at least one valid certificate to sign the decree");
            return -106;
        }
        dap_chain_datum_decree_t *l_decree = NULL;
        dap_tsd_t *l_addr_tsd = s_chain_node_cli_com_node_create_tsd_addr(a_argv, arg_index, a_argc, a_str_reply, "bun");
        if (!l_addr_tsd) {
            return -112;
        }
        l_decree = DAP_NEW_Z_SIZE(dap_chain_datum_decree_t, sizeof(dap_chain_datum_decree_t) + dap_tsd_size(l_addr_tsd));
        l_decree->decree_version = DAP_CHAIN_DATUM_DECREE_VERSION;
        l_decree->header.ts_created = dap_time_now();
        l_decree->header.type = DAP_CHAIN_DATUM_DECREE_TYPE_COMMON;
        l_decree->header.common_decree_params.net_id = l_net->pub.id;
        l_decree->header.common_decree_params.chain_id = l_chain->id;
        l_decree->header.common_decree_params.cell_id = *dap_chain_net_get_cur_cell(l_net);
        l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_BAN;
        l_decree->header.data_size = dap_tsd_size(l_addr_tsd);
        l_decree->header.signs_size = 0;
        memcpy(l_decree->data_n_signs, l_addr_tsd, dap_tsd_size(l_addr_tsd));
        size_t l_total_signs_success = 0;
        l_decree = dap_chain_datum_decree_sign_in_cycle(l_certs, l_decree, l_certs_count, &l_total_signs_success);
        if (!l_decree || !l_total_signs_success) {
            dap_cli_server_cmd_set_reply_text(a_str_reply,
                                              "Decree creation failed. Successful count of certificate signing is 0");
            return -108;
        }
        dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_DECREE, l_decree,
                                                            sizeof(*l_decree) + l_decree->header.data_size +
                                                            l_decree->header.signs_size);
        DAP_DELETE(l_decree);
        char *l_key_str_out = dap_chain_mempool_datum_add(l_datum, l_chain, l_hash_out_type);
        DAP_DELETE(l_datum);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Datum %s is %s placed in datum pool",
                                          l_key_str_out ? l_key_str_out : "",
                                          l_key_str_out ? "" : " not");
        DAP_DELETE(l_key_str_out);
    } break;

    case CMD_UNBAN: {
        dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_DECREE);
        if(!l_chain) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "Network %s does not support decrees.", l_net->pub.name);
            return -11;
        }
        const char * l_hash_out_type = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
        if(!l_hash_out_type)
            l_hash_out_type = "hex";
        if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "invalid parameter -H, valid values: -H <hex | base58>");
            return -1;
        }
        const char *l_certs_str = NULL;
        size_t l_certs_count = 0;
        dap_cert_t **l_certs = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-certs", &l_certs_str);
        if (!l_certs_str) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "ban create requires parameter '-certs'");
            return -106;
        }
        dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_count);
        if(!l_certs_count) {
            dap_cli_server_cmd_set_reply_text(a_str_reply,
                                              "decree create command request at least one valid certificate to sign the decree");
            return -106;
        }
        dap_chain_datum_decree_t *l_decree = NULL;
        dap_tsd_t *l_addr_tsd = s_chain_node_cli_com_node_create_tsd_addr(a_argv, arg_index, a_argc, a_str_reply, "unbun");
        if (!l_addr_tsd) {
            return -112;
        }
        l_decree = DAP_NEW_Z_SIZE(dap_chain_datum_decree_t, sizeof(dap_chain_datum_decree_t) + dap_tsd_size(l_addr_tsd));
        l_decree->decree_version = DAP_CHAIN_DATUM_DECREE_VERSION;
        l_decree->header.ts_created = dap_time_now();
        l_decree->header.type = DAP_CHAIN_DATUM_DECREE_TYPE_COMMON;
        l_decree->header.common_decree_params.net_id = l_net->pub.id;
        l_decree->header.common_decree_params.chain_id = l_chain->id;
        l_decree->header.common_decree_params.cell_id = *dap_chain_net_get_cur_cell(l_net);
        l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_UNBAN;
        l_decree->header.data_size = dap_tsd_size(l_addr_tsd);
        l_decree->header.signs_size = 0;
        memcpy(l_decree->data_n_signs, l_addr_tsd, dap_tsd_size(l_addr_tsd));
        size_t l_total_signs_success = 0;
        l_decree = dap_chain_datum_decree_sign_in_cycle(l_certs, l_decree, l_certs_count, &l_total_signs_success);
        if (!l_decree || !l_total_signs_success) {
            dap_cli_server_cmd_set_reply_text(a_str_reply,
                                              "Decree creation failed. Successful count of certificate signing is 0");
            return -108;
        }
        dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_DECREE, l_decree,
                                                            sizeof(*l_decree) + l_decree->header.data_size +
                                                            l_decree->header.signs_size);
        DAP_DELETE(l_decree);
        char *l_key_str_out = dap_chain_mempool_datum_add(l_datum, l_chain, l_hash_out_type);
        DAP_DELETE(l_datum);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Datum %s is %s placed in datum pool",
                                          l_key_str_out ? l_key_str_out : "",
                                          l_key_str_out ? "" : " not");
        DAP_DELETE(l_key_str_out);
    } break;

    case CMD_BANLIST: {
        char *l_str_banlist = dap_http_ban_list_client_dump(NULL);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_str_banlist);
        DAP_DELETE(l_str_banlist);
    } break;

    case CMD_BALANCER: {
        //balancer link list
        dap_string_t *l_links_str = dap_chain_net_balancer_get_node_str(l_net);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_links_str->str);
        dap_string_free(l_links_str, true);
    } break;

    default:
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Unrecognized subcommand '%s'",
                                          arg_index < a_argc ? a_argv[arg_index] : "(null)");
        break;
    }
    return 0;
}

/**
 * @brief com_version
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 */
int com_version(int argc, char ** argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    (void) argc;
    (void) argv;
#ifndef DAP_VERSION
#define DAP_VERSION "0.9-15"
#endif
    json_object* json_obj_out = json_object_new_object();
    char *l_vers = dap_strdup_printf("%s version "DAP_VERSION"\n", dap_get_appname());
    json_object_object_add(json_obj_out, "status", json_object_new_string(l_vers));
    DAP_DELETE(l_vers);
    json_object_array_add(*a_json_arr_reply, json_obj_out);
    return 0;
}


/**
 * @brief
 * Help command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_help(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    if (a_argc > 1) {
        log_it(L_DEBUG, "Help for command %s", a_argv[1]);
        dap_cli_cmd_t *l_cmd = dap_cli_server_cmd_find(a_argv[1]);
        if(l_cmd) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "%s:\n%s", l_cmd->doc, l_cmd->doc_ex);
            return 0;
        } else {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "command \"%s\" not recognized", a_argv[1]);
        }
        return -1;
    } else {
        // TODO Read list of commands & return it
        log_it(L_DEBUG, "General help requested");
        dap_string_t * l_help_list_str = dap_string_new(NULL);
        dap_cli_cmd_t *l_cmd = dap_cli_server_cmd_get_first();
        while(l_cmd) {
            dap_string_append_printf(l_help_list_str, "%s:\t\t\t%s\n",
                    l_cmd->name, l_cmd->doc ? l_cmd->doc : "(undocumented command)");
            l_cmd = (dap_cli_cmd_t*) l_cmd->hh.next;
        }
        dap_cli_server_cmd_set_reply_text(a_str_reply,
                "Available commands:\n\n%s\n",
                l_help_list_str->len ? l_help_list_str->str : "NO ANY COMMAND WERE DEFINED");
        dap_string_free(l_help_list_str, true);
        return 0;
    }
}


void s_wallet_list(const char *a_wallet_path, json_object *a_json_arr_out, dap_chain_addr_t *a_addr, int a_version){
    if (!a_wallet_path || !a_json_arr_out)
        return;
    const char *l_addr_str = NULL;
    dap_chain_addr_t * l_addr = NULL;
    DIR * l_dir = opendir(a_wallet_path);
    if(l_dir) {
        struct dirent * l_dir_entry = NULL;
        while( (l_dir_entry = readdir(l_dir)) ) {
            if (dap_strcmp(l_dir_entry->d_name, "..") == 0 || dap_strcmp(l_dir_entry->d_name, ".") == 0)
                continue;
            const char *l_file_name = l_dir_entry->d_name;
            size_t l_file_name_len = (l_file_name) ? strlen(l_file_name) : 0;
            unsigned int res = 0;
            json_object * json_obj_wall = json_object_new_object();
            if (!json_obj_wall) 
                return;
            if ( (l_file_name_len > 8) && (!strcmp(l_file_name + l_file_name_len - 8, ".dwallet")) ) {
                char l_file_path_tmp[MAX_PATH] = {0};
                snprintf(l_file_path_tmp, sizeof(l_file_path_tmp) - 1, "%s/%s", a_wallet_path, l_file_name);
                dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_file_name, a_wallet_path, &res);

                if (l_wallet) {
                    if (a_addr) {
                        l_addr = dap_chain_wallet_get_addr(l_wallet, a_addr->net_id);
                        if (l_addr && dap_chain_addr_compare(l_addr, a_addr)) {
                            json_object_object_add(json_obj_wall, "wallet", json_object_new_string(l_file_name));
                            if(l_wallet->flags & DAP_WALLET$M_FL_ACTIVE)
                                json_object_object_add(json_obj_wall, "status", json_object_new_string("protected-active"));
                            else
                                json_object_object_add(json_obj_wall, "status", json_object_new_string("unprotected"));
                            json_object_object_add(json_obj_wall, "deprecated", json_object_new_string(
                                                        strlen(dap_chain_wallet_check_sign(l_wallet))!=0 ? "true" : "false"));
                        }
                        else {
                            json_object_put(json_obj_wall);
                            dap_chain_wallet_close(l_wallet);
                            DAP_DEL_Z(l_addr);
                            continue;
                        }
                        DAP_DEL_Z(l_addr);
                        dap_chain_wallet_close(l_wallet);
                        json_object_array_add(a_json_arr_out, json_obj_wall);
                        break;
                    }
                    //l_addr = l_net ? dap_chain_wallet_get_addr(l_wallet, l_net->pub.id) : NULL;
                    // const char *l_addr_str = dap_chain_addr_to_str_static(l_addr);
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet" : "wallet", json_object_new_string(l_file_name));
                    if(l_wallet->flags & DAP_WALLET$M_FL_ACTIVE)
                        json_object_object_add(json_obj_wall, "status", json_object_new_string("protected-active"));
                    else
                        json_object_object_add(json_obj_wall, "status", json_object_new_string("unprotected"));
                    json_object_object_add(json_obj_wall, "deprecated", json_object_new_string(
                            strlen(dap_chain_wallet_check_sign(l_wallet))!=0 ? "true" : "false"));
                    //if (l_addr_str) {
                    //    json_object_object_add(json_obj_wall, "addr", json_object_new_string(l_addr_str));
                    // }

                    //Get sign for wallet
                    json_object *l_jobj_sings = NULL;
                    dap_chain_wallet_internal_t *l_w_internal = DAP_CHAIN_WALLET_INTERNAL(l_wallet);
                    if (l_w_internal->certs_count == 1) {
                        l_jobj_sings = json_object_new_string(
                            dap_sign_type_to_str(
                                dap_sign_type_from_key_type(l_w_internal->certs[0]->enc_key->type)));
                    } else {
                        dap_string_t *l_str_signs = dap_string_new("");
                        for (size_t i = 0; i < l_w_internal->certs_count; i++) {
                            dap_string_append_printf(l_str_signs, "%s%s",
                                                    dap_sign_type_to_str(dap_sign_type_from_key_type(
                                                        l_w_internal->certs[i]->enc_key->type)),
                                                    ((i + 1) == l_w_internal->certs_count) ? "" : ", ");
                        }
                        l_jobj_sings = json_object_new_string(l_str_signs->str);
                        dap_string_free(l_str_signs, true);
                    }
                    json_object_object_add(json_obj_wall, "signs", l_jobj_sings);
                    dap_chain_wallet_close(l_wallet);
                } else if (!a_addr){
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet" : "wallet", json_object_new_string(l_file_name));
                    if(res==4)json_object_object_add(json_obj_wall, "status", json_object_new_string("protected-inactive"));
                    else if(res != 0)json_object_object_add(json_obj_wall, "status", json_object_new_string("invalid"));
                }
            } else if (a_addr) {
                json_object_put(json_obj_wall);
                continue;
            } else if ((l_file_name_len > 7) && (!strcmp(l_file_name + l_file_name_len - 7, ".backup"))) {
                json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet" : "wallet", json_object_new_string(l_file_name));
                json_object_object_add(json_obj_wall, "status", json_object_new_string("Backup"));
            }
            if (json_object_object_length(json_obj_wall)) 
                json_object_array_add(a_json_arr_out, json_obj_wall);
            else 
                json_object_put(json_obj_wall);
        }
        if (a_addr && (json_object_array_length(a_json_arr_out) == 0)) {
            json_object * json_obj_out = json_object_new_object();
            if (!json_obj_out) return;
            json_object_object_add(json_obj_out, "status", json_object_new_string("not found"));
            json_object_array_add(a_json_arr_out, json_obj_out);
        }
        closedir(l_dir);
    }
}

/**
 * @brief com_tx_wallet
 * Wallet info
 * com_tx_create command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
/* Fast path for repeated `wallet outputs -w` polls (crawlers): the wallet file (v3 salted KDF)
 * is opened only to derive the PUBLIC address, which is deterministic per (wallet, net) - the
 * private key material never enters this cache, so it stays out of the security posture. */
typedef struct s_wallet_addr_cache_entry {
    char *key;                /* "wallet_name|net_id" */
    dap_chain_addr_t addr;
    time_t file_mtime;        /* wallet file stamp at derivation time: the entry is valid only
                                 while the file is untouched (a `wallet new -force` or convert
                                 rewrites it, and a rewritten cert means a different address) */
    off_t file_size;
    UT_hash_handle hh;
} s_wallet_addr_cache_entry_t;
static s_wallet_addr_cache_entry_t *s_wallet_addr_cache;
static pthread_mutex_t s_wallet_addr_cache_lock = PTHREAD_MUTEX_INITIALIZER;
#define S_WALLET_ADDR_CACHE_MAX 256

static const dap_chain_addr_t *s_wallet_addr_cache_get(const char *a_wallet_name, dap_chain_net_t *a_net) {
    char l_key[256];
    snprintf(l_key, sizeof(l_key), "%s|%llu", a_wallet_name, (unsigned long long)a_net->pub.id.uint64);
    // Revalidate against the file itself (one stat, ~a microsecond): a rewritten wallet
    // (`wallet new -force`, convert with a new cert) has a different address, so the entry
    // must die with the old file stamp.
    char l_path[1024];
    snprintf(l_path, sizeof(l_path), "%s/%s.dwallet", dap_chain_wallet_get_path(g_config), a_wallet_name);
    struct stat l_st = {0};
    if (stat(l_path, &l_st))
        return NULL;
    pthread_mutex_lock(&s_wallet_addr_cache_lock);
    s_wallet_addr_cache_entry_t *l_e = NULL;
    HASH_FIND_STR(s_wallet_addr_cache, l_key, l_e);
    const dap_chain_addr_t *l_ret = NULL;
    if (l_e && l_e->file_mtime == l_st.st_mtime && l_e->file_size == l_st.st_size)
        l_ret = &l_e->addr;
    else if (l_e) {   /* stale: file changed since derivation */
        HASH_DEL(s_wallet_addr_cache, l_e);
        DAP_DEL_Z(l_e->key);
        DAP_DEL_Z(l_e);
    }
    pthread_mutex_unlock(&s_wallet_addr_cache_lock);
    return l_ret;
}

static void s_wallet_addr_cache_put(const char *a_wallet_name, dap_chain_net_t *a_net, const dap_chain_addr_t *a_addr) {
    char l_path[1024];
    snprintf(l_path, sizeof(l_path), "%s/%s.dwallet", dap_chain_wallet_get_path(g_config), a_wallet_name);
    struct stat l_st = {0};
    if (stat(l_path, &l_st))
        return;
    if (HASH_COUNT(s_wallet_addr_cache) >= S_WALLET_ADDR_CACHE_MAX) {
        pthread_mutex_lock(&s_wallet_addr_cache_lock);
        s_wallet_addr_cache_entry_t *l_it, *l_tmp;
        HASH_ITER(hh, s_wallet_addr_cache, l_it, l_tmp) {   /* bounded: drop all, repopulate lazily */
            HASH_DEL(s_wallet_addr_cache, l_it);
            DAP_DEL_Z(l_it->key);
            DAP_DEL_Z(l_it);
        }
        pthread_mutex_unlock(&s_wallet_addr_cache_lock);
    }
    s_wallet_addr_cache_entry_t *l_e = DAP_NEW_Z(s_wallet_addr_cache_entry_t);
    if (!l_e)
        return;
    l_e->key = dap_strdup_printf("%s|%llu", a_wallet_name, (unsigned long long)a_net->pub.id.uint64);
    if (!l_e->key) {
        DAP_DEL_Z(l_e);
        return;
    }
    l_e->addr = *a_addr;
    l_e->file_mtime = l_st.st_mtime;
    l_e->file_size = l_st.st_size;
    pthread_mutex_lock(&s_wallet_addr_cache_lock);
    HASH_ADD_KEYPTR(hh, s_wallet_addr_cache, l_e->key, strlen(l_e->key), l_e);
    pthread_mutex_unlock(&s_wallet_addr_cache_lock);
}
int com_tx_wallet(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
json_object ** a_json_arr_reply = (json_object **) a_str_reply;
const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
enum { CMD_NONE, CMD_WALLET_NEW, CMD_WALLET_LIST, CMD_WALLET_INFO, CMD_WALLET_ACTIVATE, 
            CMD_WALLET_DEACTIVATE, CMD_WALLET_CONVERT, CMD_WALLET_OUTPUTS, CMD_WALLET_FIND, CMD_WALLET_SHARED};
int l_arg_index = 1, l_rc, cmd_num = CMD_NONE;

    // find  add parameter ('alias' or 'handshake')
    if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "new", NULL))
        cmd_num = CMD_WALLET_NEW;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "list", NULL))
        cmd_num = CMD_WALLET_LIST;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "info", NULL))
        cmd_num = CMD_WALLET_INFO;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "activate", NULL))
        cmd_num = CMD_WALLET_ACTIVATE;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "deactivate", NULL))
        cmd_num = CMD_WALLET_DEACTIVATE;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "convert", NULL))
        cmd_num = CMD_WALLET_CONVERT;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "outputs", NULL))
        cmd_num = CMD_WALLET_OUTPUTS;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "find", NULL))
        cmd_num = CMD_WALLET_FIND;
    else if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, dap_min(a_argc, l_arg_index + 1), "shared", NULL))
        cmd_num = CMD_WALLET_SHARED;

    l_arg_index++;

    if(cmd_num == CMD_NONE) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR,
                "Format of command: wallet { new -w <wallet_name> | list | info | activate | deactivate | convert | outputs | find | shared }");
        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR;        
    }

    const char *l_addr_str = NULL, *l_wallet_name = NULL, *l_net_name = NULL, *l_sign_type_str = NULL, *l_restore_str = NULL,
            *l_pass_str = NULL, *l_ttl_str = NULL, *l_file_path = NULL;

    // find wallet addr
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-addr", &l_addr_str);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-w", &l_wallet_name);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-net", &l_net_name);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-password", &l_pass_str);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-sign", &l_sign_type_str);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-file", &l_file_path);

    // Check if wallet name has only digits and English letter
    if (l_wallet_name && !dap_isstralnum(l_wallet_name)){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR,
        "Wallet name must contains digits and aplhabetical symbols");
        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR;
    }

    dap_chain_net_t * l_net = l_net_name ? dap_chain_net_by_name(l_net_name) : NULL;
    dap_chain_wallet_t *l_wallet = NULL;
    dap_chain_addr_t *l_addr = NULL;
    // Serialized-reply cache key for 'wallet outputs': filled once the address is
    // resolved, so '-w' and '-addr' requests share entries.
    char l_wo_cache_key[512] = {0};
    bool l_wo_cache_store = false;

    if(l_net_name && !l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
        "Not found net by name '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
    }
    json_object * json_obj_out = NULL;
    json_object * json_arr_out = json_object_new_array();
    if (!json_arr_out) {
        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_MEMORY_ERR;
    }
    switch (cmd_num) {
        // wallet list
        case CMD_WALLET_LIST:
            s_wallet_list(c_wallets_path, json_arr_out, NULL, a_version);
            if (json_object_array_length(json_arr_out) == 0) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_FOUND_ERR,
                    "Couldn't find any wallets");
            }
            break;
        // wallet info
        case CMD_WALLET_INFO: {
            dap_ledger_t *l_ledger = NULL;
            if ((l_wallet_name && l_addr_str) || (!l_wallet_name && !l_addr_str)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR,
                "You should use either the -w or -addr option for the wallet info command.");
                json_object_put(json_arr_out);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR;
            }
            if(l_wallet_name) {
                if(!l_net) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
                                           "Subcommand info requires parameter '-net'");
                    json_object_put(json_arr_out);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
                }
                l_wallet = dap_chain_wallet_open(l_wallet_name, c_wallets_path, NULL);
                l_addr = (dap_chain_addr_t *) dap_chain_wallet_get_addr(l_wallet, l_net->pub.id );
            } else {
                l_addr = dap_chain_addr_from_str(l_addr_str);
            }
            
            if (!l_addr || dap_chain_addr_is_blank(l_addr)){
                if (l_wallet) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CAN_NOT_GET_ADDR,
                                           "Wallet %s contains an unknown certificate type, the wallet address could not be calculated.", l_wallet_name);
                    dap_chain_wallet_close(l_wallet);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CAN_NOT_GET_ADDR;
                }
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_FOUND_ERR,
                                       "Wallet not found or addr not recognized");
                json_object_put(json_arr_out);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_FOUND_ERR;
            } else {
                l_net = dap_chain_net_by_id(l_addr->net_id);
                if (l_net) {
                    l_ledger = l_net->pub.ledger;
                    l_net_name = l_net->pub.name;
                } else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_ERR,
                                           "Can't find network id 0x%016"DAP_UINT64_FORMAT_X" from address %s",
                                           l_addr->net_id.uint64, l_addr_str);
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    if (l_wallet)
                        dap_chain_wallet_close(l_wallet);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_ERR;
                }
            }
            json_object * json_obj_wall = json_object_new_object();
            if(l_wallet)
            {
                json_object_object_add(json_obj_wall, "sign", json_object_new_string(
                                                                  strlen(dap_chain_wallet_check_sign(l_wallet))!=0 ?
                                                                  dap_chain_wallet_check_sign(l_wallet) : "correct"));
                json_object_object_add(json_obj_wall, "wallet", json_object_new_string(l_wallet->name));
            }
            json_object_object_add(json_obj_wall, "addr", json_object_new_string(dap_chain_addr_to_str_static(l_addr)));
            
            json_object_object_add(json_obj_wall, "pkey_hash", json_object_new_string(dap_hash_fast_to_str_static(&l_addr->data.hash_fast)));
            json_object_object_add(json_obj_wall, "network", l_net_name? json_object_new_string(l_net_name) : json_object_new_string("-"));

            size_t l_addr_tokens_size = 0;
            char **l_addr_tokens = NULL;
            dap_ledger_addr_get_token_ticker_all(l_ledger, l_addr, &l_addr_tokens, &l_addr_tokens_size);
            if (l_wallet) {
                //Get sign for wallet
                json_object *l_jobj_sings = NULL;
                dap_chain_wallet_internal_t *l_w_internal = DAP_CHAIN_WALLET_INTERNAL(l_wallet);
                if (l_w_internal->certs_count == 1) {
                    l_jobj_sings = json_object_new_string(
                        dap_sign_type_to_str(
                            dap_sign_type_from_key_type(l_w_internal->certs[0]->enc_key->type)));
                } else {
                    dap_string_t *l_str_signs = dap_string_new("");
                    for (size_t i = 0; i < l_w_internal->certs_count; i++) {
                        dap_string_append_printf(l_str_signs, "%s%s",
                                                 dap_sign_type_to_str(dap_sign_type_from_key_type(
                                                     l_w_internal->certs[i]->enc_key->type)),
                                                 ((i + 1) == l_w_internal->certs_count) ? "" : ", ");
                    }
                    l_jobj_sings = json_object_new_string(l_str_signs->str);
                    dap_string_free(l_str_signs, true);
                }
                json_object_object_add(json_obj_wall, "signs", l_jobj_sings);
            } else {
                json_object_object_add(json_obj_wall, "signs",
                                       json_object_new_string(dap_sign_type_to_str(l_addr->sig_type)));
            }
            if (l_addr_tokens_size) {
                json_object * j_arr_balance = json_object_new_array();
                for(size_t i = 0; i < l_addr_tokens_size; i++) {
                    json_object *l_jobj_token = json_object_new_object();
                    json_object *l_jobj_ticker = json_object_new_string(l_addr_tokens[i]);
                    const char *l_description =  dap_ledger_get_description_by_ticker(l_ledger, l_addr_tokens[i]);
                    json_object *l_jobj_description = l_description ? json_object_new_string(l_description)
                                                                    : json_object_new_null();
                    json_object_object_add(l_jobj_token, "ticker", l_jobj_ticker);
                    json_object_object_add(l_jobj_token, "description", l_jobj_description);
                    json_object * j_balance_data = json_object_new_object();
                    uint256_t l_balance = dap_ledger_calc_balance(l_ledger, l_addr, l_addr_tokens[i]);
                    const char *l_balance_coins, *l_balance_datoshi = dap_uint256_to_char(l_balance, &l_balance_coins);
                    json_object_object_add(j_balance_data, "balance", json_object_new_string(""));
                    json_object_object_add(j_balance_data, "coins", json_object_new_string(l_balance_coins));
                    json_object_object_add(j_balance_data, "datoshi", json_object_new_string(l_balance_datoshi));
                    json_object_object_add(j_balance_data, "token", l_jobj_token);
                    json_object_array_add(j_arr_balance, j_balance_data);
                    DAP_DELETE(l_addr_tokens[i]);
                }
                json_object_object_add(json_obj_wall, "tokens", j_arr_balance);
            }
            DAP_DEL_Z(l_addr_tokens);
            dap_ledger_locked_out_t *l_locked_outs = dap_ledger_get_locked_values(l_ledger, l_addr);
            if (l_locked_outs) {
                json_object *j_arr_locked_balance = json_object_new_array();
                dap_ledger_locked_out_t *it, *tmp;
                LL_FOREACH_SAFE(l_locked_outs, it, tmp) {
                    json_object *l_jobj_token = json_object_new_object();
                    json_object *l_jobj_ticker = json_object_new_string(it->ticker);
                    const char *l_description =  dap_ledger_get_description_by_ticker(l_ledger, it->ticker);
                    json_object *l_jobj_description = l_description ? json_object_new_string(l_description)
                                                                    : json_object_new_null();
                    json_object_object_add(l_jobj_token, "ticker", l_jobj_ticker);
                    json_object_object_add(l_jobj_token, "description", l_jobj_description);
                    json_object *j_balance_data = json_object_new_object();
                    const char *l_balance_coins, *l_balance_datoshi = dap_uint256_to_char(it->value, &l_balance_coins);
                    json_object_object_add(j_balance_data, "coins", json_object_new_string(l_balance_coins));
                    json_object_object_add(j_balance_data, "datoshi", json_object_new_string(l_balance_datoshi));
                    json_object_object_add(j_balance_data, "token", l_jobj_token);
                    char ts[DAP_TIME_STR_SIZE];
                    dap_time_to_str_rfc822(ts, DAP_TIME_STR_SIZE, it->unlock_time);
                    json_object_object_add(j_balance_data, "locked_until", json_object_new_string(ts));
                    json_object_array_add(j_arr_locked_balance, j_balance_data);
                    LL_DELETE(l_locked_outs, it);
                    DAP_DELETE(it);
                }
                json_object_object_add(json_obj_wall, "locked_outs", j_arr_locked_balance);
            } else if (!l_addr_tokens_size)
                json_object_object_add(json_obj_wall, "balance", json_object_new_string("0"));

            // add shared wallet tx hashes (created by this wallet)
            json_object *l_tx_hashes = dap_chain_wallet_shared_get_tx_hashes_json(&l_addr->data.hash_fast, l_net->pub.name, l_net->pub.id);
            if (l_tx_hashes)
                json_object_object_add(json_obj_wall, "wallet_shared_tx_hashes", l_tx_hashes);
            // add shared wallet tx hashes (where this wallet is an owner)
            json_object *l_tx_hashes_owner = dap_chain_wallet_shared_get_tx_hashes_owner_json(&l_addr->data.hash_fast, l_net->pub.name, l_net->pub.id);
            if (l_tx_hashes_owner)
                json_object_object_add(json_obj_wall, "wallet_shared_tx_hashes_owner", l_tx_hashes_owner);

            json_object_array_add(json_arr_out, json_obj_wall);
            DAP_DELETE(l_addr);

            if(l_wallet)
                dap_chain_wallet_close(l_wallet);
            break;
        }
        case CMD_WALLET_OUTPUTS: {
            if ((l_wallet_name && l_addr_str) || (!l_wallet_name && !l_addr_str)) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR,
                "You should use either the -w or -addr option for the wallet info command.");
                json_object_put(json_arr_out);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR;
            }
            if(l_wallet_name) {
                if(!l_net) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
                                            "Subcommand info requires parameter '-net'");
                    json_object_put(json_arr_out);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
                }
                // The wallet file (v3 salted KDF) is needed only to derive the public address:
                // serve repeats from the name->addr cache and skip the KDF + file read entirely.
                const dap_chain_addr_t *l_cached_addr = s_wallet_addr_cache_get(l_wallet_name, l_net);
                if (l_cached_addr) {
                    l_addr = DAP_NEW(dap_chain_addr_t);
                    if (!l_addr) {
                        json_object_put(json_arr_out);
                        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_MEMORY_ERR;
                    }
                    *l_addr = *l_cached_addr;
                } else {
                l_wallet = dap_chain_wallet_open(l_wallet_name, c_wallets_path, NULL);
                if (!l_wallet){
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
                                           "Can't find wallet (%s)", l_wallet_name);
                    json_object_put(json_arr_out);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
                }
                l_addr = (dap_chain_addr_t *) dap_chain_wallet_get_addr(l_wallet, l_net->pub.id );
                s_wallet_addr_cache_put(l_wallet_name, l_net, l_addr);
                dap_chain_wallet_close(l_wallet);
                l_wallet = NULL;
                }
                if (!l_addr){
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
                                           "Can't get addr from wallet (%s)", l_wallet_name);
                    json_object_put(json_arr_out);
                    dap_chain_wallet_close(l_wallet);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
                }
            } else {
                l_addr = dap_chain_addr_from_str(l_addr_str);
                if (!l_addr) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR,
                                           "Invalid address '%s'", l_addr_str);
                    json_object_put(json_arr_out);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR;
                }
                // The network may not be passed together with -addr (the address string
                // encodes its own network), so resolve it before the comparison below
                // dereferences it - this used to segfault on '-addr' without '-net'.
                if (!l_net)
                    l_net = dap_chain_net_by_id(l_addr->net_id);
                if (!l_net) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR,
                                           "Can't get net from wallet addr");
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NET_PARAM_ERR;
                }
                // The address string encodes its own network; a SubZero/testnet
                // address asked against Backbone (-net) must fail fast instead of
                // silently scanning a ledger where it will never match
                if (l_addr->net_id.uint64 != l_net->pub.id.uint64) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR,
                                           "Address '%s' belongs to a different network than '%s'",
                                           l_addr_str, l_net->pub.name);
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR;
                }
            }

            const char *l_token_tiker = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-token", &l_token_tiker);
            if (!l_token_tiker) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR,
                                       "Subcommand outputs requires parameter '-token'");
                json_object_put(json_arr_out);
                DAP_DELETE(l_addr);
                if (l_wallet) dap_chain_wallet_close(l_wallet);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR;
            }

            // Serialized-reply cache: keyed by the resolved address, so '-w' and '-addr'
            // requests share entries. Mempool-dependent requests are cached too, keyed by
            // the mempool spent-outs index version: a hit lives only while the mempool is
            // unchanged. While that index is inactive its version is 0 - bypass the cache.
            bool l_wo_mempool = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-mempool_check", NULL);
            uint64_t l_wo_mempool_ver = l_wo_mempool ? dap_chain_mempool_out_version() : 0;
            if (!l_wo_mempool || l_wo_mempool_ver) {
                const char *l_wo_value = NULL, *l_wo_type = NULL;
                dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-value", &l_wo_value);
                dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-type", &l_wo_type);
                bool l_wo_cond = dap_cli_server_cmd_check_option(a_argv, l_arg_index, a_argc, "-cond") != -1;
                snprintf(l_wo_cache_key, sizeof(l_wo_cache_key), "%s|%s|%s|%d|%s|%s|d%d|m%" DAP_UINT64_FORMAT_U,
                         dap_chain_addr_to_str_static(l_addr), l_net->pub.name, l_token_tiker,
                         l_wo_cond ? 1 : 0, l_wo_value ? l_wo_value : "-",
                         l_wo_type ? l_wo_type : "-", a_version, l_wo_mempool_ver);
                char *l_wo_hit = dap_rpc_cache_get(dap_rpc_cache_class_get("wallet_outputs"), l_wo_cache_key, NULL);
                if (l_wo_hit) {
                    // Hand the ready reply to the executor verbatim; its envelope is built
                    // around this fragment and no tree re-serialization is needed.
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    if (l_wallet) dap_chain_wallet_close(l_wallet);
                    dap_cli_cmd_reply_set_raw_json(l_wo_hit);
                    return 0;
                }
            }

            json_object *json_obj_wall = json_object_new_object();
            json_object_object_add(json_obj_wall, "wallet_addr", json_object_new_string(dap_chain_addr_to_str_static(l_addr)));
            struct json_object *l_json_outs_arr = json_object_new_array();
            if (!l_json_outs_arr) {
                json_object_put(json_obj_wall);
                json_object_put(json_arr_out);
                DAP_DELETE(l_addr);
                if (l_wallet) dap_chain_wallet_close(l_wallet);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_MEMORY_ERR;
            }
            uint256_t l_value_sum = uint256_0;
            uint256_t l_available_sum = uint256_0, l_blocked_sum = uint256_0;
            bool l_cond_outs = dap_cli_server_cmd_check_option(a_argv, l_arg_index, a_argc, "-cond") != -1;

            if (l_addr->addr_type == DAP_CHAIN_ADDR_TYPE_SHARED) {
                dap_hash_fast_t l_hold_hash = l_addr->data.hash_fast;
                const char *l_shared_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_net->pub.ledger, &l_hold_hash);
                if (!l_shared_ticker || dap_strcmp(l_shared_ticker, l_token_tiker)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR,
                                           "Token '%s' does not match shared wallet token '%s'",
                                           l_token_tiker, l_shared_ticker ? l_shared_ticker : "unknown");
                    json_object_put(json_obj_wall);
                    json_object_put(l_json_outs_arr);
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    if (l_wallet) dap_chain_wallet_close(l_wallet);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR;
                }
                dap_hash_fast_t l_final_hash = dap_ledger_get_final_chain_tx_hash(
                    l_net->pub.ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_WALLET_SHARED, &l_hold_hash, true);
                if (!dap_hash_fast_is_blank(&l_final_hash)) {
                    dap_chain_datum_tx_t *l_final_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_final_hash);
                    if (l_final_tx) {
                        int l_cond_idx = 0;
                        dap_chain_tx_out_cond_t *l_cond = dap_chain_datum_tx_out_cond_get(
                            l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_WALLET_SHARED, &l_cond_idx);
                        if (l_cond) {
                            l_value_sum = l_cond->header.value;
                            const char *l_coins_str, *l_datoshi_str = dap_uint256_to_char(l_cond->header.value, &l_coins_str);
                            json_object *json_obj_item = json_object_new_object();
                            json_object_object_add(json_obj_item, "item_type", json_object_new_string("unspent_cond_out"));
                            json_object_object_add(json_obj_item, "value_coins", json_object_new_string(l_coins_str));
                            json_object_object_add(json_obj_item, a_version == 1 ? "value_datosi" : "value_datoshi",
                                                   json_object_new_string(l_datoshi_str));
                            json_object_object_add(json_obj_item, "prev_hash",
                                                   json_object_new_string(dap_hash_fast_to_str_static(&l_final_hash)));
                            json_object_object_add(json_obj_item, "out_prev_idx", json_object_new_int64(l_cond_idx));
                            json_object_array_add(l_json_outs_arr, json_obj_item);
                        }
                    }
                }
            } else {
                const char *l_value_str = NULL, *l_cond_type_str = NULL;
                uint256_t l_value_datoshi = uint256_0;
                dap_chain_tx_out_cond_subtype_t l_cond_type = DAP_CHAIN_TX_OUT_COND_SUBTYPE_ALL;
                if (!l_cond_outs) {
                    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-value", &l_value_str);
                    if (l_value_str) {
                        l_value_datoshi = dap_chain_balance_scan(l_value_str);
                        if (IS_ZERO_256(l_value_datoshi)) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR,
                                                   "Can't convert -value param to 256bit integer");
                            json_object_put(json_obj_wall);
                            json_object_put(l_json_outs_arr);
                            json_object_put(json_arr_out);
                            DAP_DELETE(l_addr);
                            if (l_wallet) dap_chain_wallet_close(l_wallet);
                            return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR;
                        }
                    }
                } else {
                    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-type", &l_cond_type_str);
                    if (l_cond_type_str) {
                        l_cond_type = dap_chain_tx_out_cond_subtype_from_str_short(l_cond_type_str);
                        if (l_cond_type == DAP_CHAIN_TX_OUT_COND_SUBTYPE_UNDEFINED) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR,
                                                   "Invalid conditional output type '%s'. Available types: srv_pay, srv_xchange, srv_stake_pos_delegate, srv_stake_lock, fee",
                                                   l_cond_type_str);
                            json_object_put(json_obj_wall);
                            json_object_put(l_json_outs_arr);
                            json_object_put(json_arr_out);
                            DAP_DELETE(l_addr);
                            if (l_wallet) dap_chain_wallet_close(l_wallet);
                            return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PARAM_ERR;
                        }
                    }
                }
                dap_list_t *l_outs_list = NULL;
                bool l_check_mempool = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-mempool_check", NULL);
                int l_cache_rc = 0;
                if (l_cond_outs)
                    l_outs_list = dap_ledger_get_list_tx_cond_outs(l_net->pub.ledger, l_cond_type, l_token_tiker, l_addr);
                else if (l_value_str)
                    l_cache_rc = dap_chain_wallet_cache_tx_find_outs_with_val_mempool_check(l_net, l_token_tiker, l_addr, &l_outs_list,
                                                                                            l_value_datoshi, &l_value_sum, l_check_mempool, true);
                else
                    l_cache_rc = dap_chain_wallet_cache_tx_find_outs_mempool_check(l_net, l_token_tiker, l_addr, &l_outs_list,
                                                                                    &l_value_sum, l_check_mempool, true);
                // With wallets_cache=all the cache is the UTXO index of this
                // node. A miss while it is still being built must not turn into
                // a full ledger scan on a public RPC node: answer "index warming"
                // with a 503 + Retry-After instead, the client retries later.
                // -101 also means "address unknown to the cache": that is a real
                // answer (empty) once the index is warm, not a reason for a 503.
                if (l_cache_rc == -101 && !l_cond_outs && dap_chain_wallet_cache_cold_reply_unavailable()
                        && !dap_chain_wallet_cache_is_warm(l_net->pub.id, NULL, 0)) {
                    char l_reason[128] = "";
                    dap_chain_wallet_cache_is_warm(l_net->pub.id, l_reason, sizeof(l_reason));
                    dap_cli_cmd_reply_set_unavailable(5);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INDEX_WARMING,
                                           "UTXO index is warming up for this address, retry later%s%s",
                                           *l_reason ? ": " : "", l_reason);
                    json_object_put(json_obj_wall);
                    json_object_put(l_json_outs_arr);
                    json_object_put(json_arr_out);
                    DAP_DELETE(l_addr);
                    if (l_wallet) dap_chain_wallet_close(l_wallet);
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INDEX_WARMING;
                }
                if (l_cond_outs) {
                    // cond outs come straight from the ledger above
                } else if (l_value_str) {
                    if (l_cache_rc) {
                        debug_if(s_debug_more, L_DEBUG, "[WALLET_OUTPUTS] Wallet cache failed, using ledger fallback for %s (value needed)",
                                 dap_chain_addr_to_str_static(l_addr));
                        l_outs_list = dap_ledger_get_list_tx_outs_with_val_skip_blocklist(l_net->pub.ledger, l_token_tiker, l_addr, l_value_datoshi, &l_value_sum);
                        if (l_outs_list) {
                            debug_if(s_debug_more, L_DEBUG, "[WALLET_OUTPUTS] Ledger fallback found %" DAP_UINT64_FORMAT_U " UTXO",
                                     dap_list_length(l_outs_list));
                        }
                    }
                } else {
                    if (l_cache_rc) {
                        debug_if(s_debug_more, L_DEBUG, "[WALLET_OUTPUTS] Wallet cache failed, using ledger fallback for %s",
                                 dap_chain_addr_to_str_static(l_addr));
                        l_outs_list = dap_ledger_get_list_tx_outs_mempool_check(l_net->pub.ledger, l_token_tiker, l_addr, &l_value_sum, l_check_mempool);
                        if (l_outs_list) {
                            debug_if(s_debug_more, L_DEBUG, "[WALLET_OUTPUTS] Ledger fallback found %" DAP_UINT64_FORMAT_U " UTXO",
                                     dap_list_length(l_outs_list));
                        }
                    }
                }
                for (dap_list_t *l_temp = l_outs_list; l_temp; l_temp = l_temp->next) {
                    json_object *json_obj_item = json_object_new_object();
                    if (!json_obj_item) {
                        dap_list_free_full(l_outs_list, NULL);
                        json_object_put(json_obj_wall);
                        json_object_put(l_json_outs_arr);
                        json_object_put(json_arr_out);
                        DAP_DELETE(l_addr);
                        if (l_wallet) dap_chain_wallet_close(l_wallet);
                        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_MEMORY_ERR;
                    }
                    dap_chain_tx_used_out_item_t *l_item = l_temp->data;
                    const char *l_out_value_coins_str, *l_out_value_str = dap_uint256_to_char(l_item->value, &l_out_value_coins_str);
                    // The list is requested with skip_blocklist=true above so that blocked UTXOs
                    // are shown too; their state is reported per item instead of being hidden.
                    bool l_is_blocked = !l_cond_outs &&
                        dap_ledger_utxo_is_blocked_by_ticker(l_net->pub.ledger, l_token_tiker,
                                                             &l_item->tx_hash_fast, l_item->num_idx_out);
                    json_object_object_add(json_obj_item, "item_type", json_object_new_string(l_cond_outs ? "unspent_cond_out" : "unspent_out"));
                    json_object_object_add(json_obj_item, "status", json_object_new_string(l_is_blocked ? "blocked" : "available"));
                    json_object_object_add(json_obj_item, "value_coins", json_object_new_string(l_out_value_coins_str));
                    json_object_object_add(json_obj_item, a_version == 1 ? "value_datosi" : "value_datoshi", json_object_new_string(l_out_value_str));
                    json_object_object_add(json_obj_item, "prev_hash", json_object_new_string(dap_hash_fast_to_str_static(&l_item->tx_hash_fast)));
                    json_object_object_add(json_obj_item, "out_prev_idx", json_object_new_int64(l_item->num_idx_out));
                    json_object_array_add(l_json_outs_arr, json_obj_item);
                    if (l_is_blocked)
                        SUM_256_256(l_blocked_sum, l_item->value, &l_blocked_sum);
                    else
                        SUM_256_256(l_available_sum, l_item->value, &l_available_sum);
                    if (l_cond_outs)
                        SUM_256_256(l_value_sum, l_item->value, &l_value_sum);
                }
                dap_list_free_full(l_outs_list, NULL);
                if (!l_cond_outs)
                    SUM_256_256(l_available_sum, l_blocked_sum, &l_value_sum);
            }

            const char *l_out_total_value_coins_str, *l_out_total_value_str = dap_uint256_to_char(l_value_sum, &l_out_total_value_coins_str);
            json_object_object_add(json_obj_wall, "total_value_coins", json_object_new_string(l_out_total_value_coins_str));
            json_object_object_add(json_obj_wall, "total_value_datoshi", json_object_new_string(l_out_total_value_str));
            if (!l_cond_outs && !IS_ZERO_256(l_blocked_sum)) {
                const char *l_avail_coins_str, *l_avail_str = dap_uint256_to_char(l_available_sum, &l_avail_coins_str);
                const char *l_block_coins_str, *l_block_str = dap_uint256_to_char(l_blocked_sum, &l_block_coins_str);
                json_object_object_add(json_obj_wall, "available_value_coins", json_object_new_string(l_avail_coins_str));
                json_object_object_add(json_obj_wall, "available_value_datoshi", json_object_new_string(l_avail_str));
                json_object_object_add(json_obj_wall, "blocked_value_coins", json_object_new_string(l_block_coins_str));
                json_object_object_add(json_obj_wall, "blocked_value_datoshi", json_object_new_string(l_block_str));
            }
            json_object_object_add(json_obj_wall, "outs", l_json_outs_arr);
            json_object_array_add(json_arr_out, json_obj_wall);
            if (l_wo_cache_key[0])
                l_wo_cache_store = true;
            DAP_DELETE(l_addr);
            if (l_wallet) dap_chain_wallet_close(l_wallet);
        } break;
        case CMD_WALLET_FIND: {
            if (l_addr_str) {
                l_addr = dap_chain_addr_from_str(l_addr_str);
                if (l_addr) {
                    if (l_file_path)
                        s_wallet_list(l_file_path, json_arr_out, l_addr, a_version);
                    else 
                        s_wallet_list(c_wallets_path, json_arr_out, l_addr, a_version);
                    DAP_DELETE(l_addr);
                } else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR,
                        "addr not recognized");
                    return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR;
                }
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR,
                                                "You should use -addr option for the wallet find command.");
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ADDR_ERR;
            }           
        } break;
        case CMD_WALLET_SHARED:
            json_object_put(json_arr_out);
            return dap_chain_wallet_shared_cli(a_argc, a_argv, a_str_reply, a_version);
        default: {
            if( !l_wallet_name ) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR,
                                       "Wallet name option <-w>  not defined");
                json_object_put(json_arr_out);
                return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_NAME_ERR;
            }
            if( cmd_num != CMD_WALLET_DEACTIVATE && !l_pass_str && cmd_num != CMD_WALLET_NEW && cmd_num != CMD_WALLET_CONVERT) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR,
                                       "Wallet password option <-password>  not defined");
                json_object_put(json_arr_out);
                return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR;
            }
            if ( cmd_num != CMD_WALLET_DEACTIVATE && l_pass_str && DAP_WALLET$SZ_PASS < strnlen(l_pass_str, DAP_WALLET$SZ_PASS + 1) ) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_TO_LONG_ERR,
                                       "Wallet's password is too long ( > %d)", DAP_WALLET$SZ_PASS);
                log_it(L_ERROR, "Wallet's password is too long ( > %d)", DAP_WALLET$SZ_PASS);
                json_object_put(json_arr_out);
                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_TO_LONG_ERR;
            }
            switch (cmd_num) {
                case CMD_WALLET_ACTIVATE:
                case CMD_WALLET_DEACTIVATE: {
                    json_object * json_obj_wall = json_object_new_object();
                    const char *l_prefix = cmd_num == CMD_WALLET_ACTIVATE ? "" : "de";
                    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-ttl", &l_ttl_str);
                    l_rc = l_ttl_str ? strtoul(l_ttl_str, NULL, 10) : 60;

                    l_rc = cmd_num == CMD_WALLET_ACTIVATE
                            ? dap_chain_wallet_activate(l_wallet_name, strlen(l_wallet_name), NULL, l_pass_str, strlen(l_pass_str), l_rc)
                            : dap_chain_wallet_deactivate (l_wallet_name, strlen(l_wallet_name));

                    switch (l_rc) {
                    case 0:
                        json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet name" : "wallet_name", json_object_new_string(l_wallet_name));
                        json_object_object_add(json_obj_wall, "protection", cmd_num == CMD_WALLET_ACTIVATE ?
                        json_object_new_string("is activated") : json_object_new_string("is deactivated"));
                        // Notify about wallet
                        s_new_wallet_info_notify(l_wallet_name);
                        struct json_object *l_json_wallets = wallet_list_json_collect(a_version);
                        dap_notify_server_send_mt(json_object_get_string(l_json_wallets));
                        json_object_put(l_json_wallets);
                        break;
                    case -EBUSY:
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ALREADY_ERR,
                                               "Error: wallet %s is already %sactivated\n", l_wallet_name, l_prefix);
                        break;
                    case -EAGAIN:
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR,
                                "Wrong password for wallet %s\n", l_wallet_name);
                        break;
                    case -101:
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR,
                                "Can't active unprotected wallet: %s\n", l_wallet_name);
                        break;
                    default: {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ACTIVE_ERR,
                                "Wallet %s %sactivation error %d : %s\n", l_wallet_name, l_prefix, l_rc, dap_strerror(l_rc));
                        break;
                    }
                    }
                    json_object_array_add(json_arr_out, json_obj_wall);
                } break;
                // convert wallet
                case CMD_WALLET_CONVERT: {
                    bool l_remove_password = false;
                    if(dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-remove_password", NULL))
                        l_remove_password = true;

                    l_wallet = dap_chain_wallet_open(l_wallet_name, c_wallets_path, NULL);
                    if (!l_wallet) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR,
                                               "Can't open wallet check activation");
                        json_object_put(json_arr_out);
                        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR;
                    } else if (l_wallet->flags & DAP_WALLET$M_FL_ACTIVE && !l_remove_password) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CONVERT_ERR,
                                            "Wallet can't be converted twice");
                        json_object_put(json_arr_out);
                        dap_chain_wallet_close(l_wallet);
                        return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CONVERT_ERR;
                    }
                    if (l_pass_str && !dap_check_valid_password(l_pass_str, dap_strlen(l_pass_str))) {
                        dap_json_rpc_error_add(*a_json_arr_reply,
                                               DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INVALID_CHARACTERS_USED_FOR_PASSWORD,
                                               "Invalid characters used for password.");
                        dap_chain_wallet_close(l_wallet);
                        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INVALID_CHARACTERS_USED_FOR_PASSWORD;
                    }
                    // create wallet backup 
                    dap_chain_wallet_internal_t* l_file_name = DAP_CHAIN_WALLET_INTERNAL(l_wallet);
                    snprintf(l_file_name->file_name, sizeof(l_file_name->file_name), "%s/%s_%012lld%s", c_wallets_path, l_wallet_name, (long long)time(NULL),".backup");
                    if ( dap_chain_wallet_save(l_wallet, NULL) ) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_BACKUP_ERR,
                                               "Can't create backup wallet file because of internal error");
                        json_object_put(json_arr_out);
                        dap_chain_wallet_close(l_wallet);
                        return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_BACKUP_ERR;
                    }
                    if (l_remove_password) {  
                        if (dap_chain_wallet_deactivate(l_wallet_name, strlen(l_wallet_name))){
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_BACKUP_ERR,
                                                "Can't deactivate wallet");
                            dap_chain_wallet_close(l_wallet);
                            json_object_put(json_arr_out);
                            return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_DEACT_ERR;
                        }
                    } else if (!l_pass_str) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR,
                                       "Wallet password option <-password>  not defined");
                        json_object_put(json_arr_out);
                        dap_chain_wallet_close(l_wallet);
                        return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PASS_ERR;
                    }
                    // change to old filename
                    snprintf(l_file_name->file_name, sizeof(l_file_name->file_name), "%s/%s%s", c_wallets_path, l_wallet_name, ".dwallet");
                    if ( dap_chain_wallet_save(l_wallet, l_remove_password ? NULL : l_pass_str) ) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CONVERT_ERR,
                                               "Wallet is not converted because of internal error");
                        json_object_put(json_arr_out);
                        dap_chain_wallet_close(l_wallet);
                        return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_CONVERT_ERR;
                    }
                    json_object * json_obj_wall = json_object_new_object();
                    log_it(L_INFO, "Wallet %s has been converted", l_wallet_name);
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Sign wallet" : "sig_wallet", json_object_new_string(
                                                                              strlen(dap_chain_wallet_check_sign(l_wallet))!=0 ?
                                                                              dap_chain_wallet_check_sign(l_wallet) : "correct"));
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet name" : "wallet_name", json_object_new_string(l_wallet_name));
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Status" : "status", json_object_new_string( a_version == 1 ? "successfully converted" : "success"));
                    dap_chain_wallet_close(l_wallet);
                    json_object_array_add(json_arr_out, json_obj_wall);

                    // Notify about wallet
                    s_new_wallet_info_notify(l_wallet_name);
                    struct json_object *l_json_wallets = wallet_list_json_collect(a_version);
                    dap_notify_server_send_mt(json_object_get_string(l_json_wallets));
                    json_object_put(l_json_wallets);
                    break;
                }
                // new wallet
                case CMD_WALLET_NEW: {
                    int l_restore_opt = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-restore", &l_restore_str);
                    int l_restore_legacy_opt = 0;
                    if (!l_restore_str)
                        l_restore_legacy_opt = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-restore_legacy", &l_restore_str);
                    // rewrite existing wallet
                    int l_is_force = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-force", NULL);

                    // check wallet existence
                    if (!l_is_force) {
                        char *l_file_name = dap_strdup_printf("%s/%s.dwallet", c_wallets_path, l_wallet_name);
                        FILE *l_exists = fopen(l_file_name, "rb");
                        DAP_DELETE(l_file_name);
                        if (l_exists) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ALREADY_ERR,"Wallet %s already exists",l_wallet_name);
                            fclose(l_exists);
                            json_object_put(json_arr_out);
                            return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_ALREADY_ERR;
                        }
                    }

                    dap_sign_type_t l_sign_types[MAX_ENC_KEYS_IN_MULTYSIGN] = {};
                    size_t l_sign_count = 0;
                    if (!l_sign_type_str) {
                        l_sign_types[0].type = SIG_TYPE_DILITHIUM;
                        l_sign_type_str = dap_sign_type_to_str(l_sign_types[0]);
                        l_sign_count = 1;
                    } else {
                        l_sign_types[0] = dap_sign_type_from_str(l_sign_type_str);
                        if (l_sign_types[0].type == SIG_TYPE_NULL){
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR,
                                                   "'%s' unknown signature type, please use:\n%s",
                                                   l_sign_type_str, dap_sign_get_str_recommended_types());
                            json_object_put(json_arr_out);
                            return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR;
                        }
                        if (l_sign_types[0].type == SIG_TYPE_MULTI_CHAINED) {
                            int l_sign_index = dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, l_sign_type_str, NULL);
                            l_sign_index++;
                            for (;l_sign_index && l_sign_index < a_argc; ++l_sign_index) {
                                l_sign_types[l_sign_count] = dap_sign_type_from_str(a_argv[l_sign_index]);
                                if (l_sign_types[l_sign_count].type == SIG_TYPE_NULL ||
                                    l_sign_types[l_sign_count].type == SIG_TYPE_MULTI_CHAINED) {
                                    break;
                                }
                                l_sign_count++;
                            }
                            if (l_sign_count < 2) {
                                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR,
                                                      "You did not specify an additional signature after "
                                                      "sig_multi_chained. You must specify at least two more "
                                                      "signatures other than sig_multi_chained.\n"
                                                      "After sig_multi_chained, you must specify two more signatures "
                                                      "from the list:\n%s", dap_cert_get_str_recommended_sign());
                                json_object_put(json_arr_out);
                                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR;
                            }
                        } else {
                            l_sign_count = 1;
                        }
                    }
                    // Check unsupported tesla and bliss algorithm

                    for (size_t i = 0; i < l_sign_count; ++i) {
                        if (dap_sign_type_is_deprecated(l_sign_types[i])) {
                            if (l_restore_opt || l_restore_legacy_opt) {
                                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR,
                                                   "CAUTION!!! CAUTION!!! CAUTION!!!\nThe Bliss, Tesla and Picnic signatures are deprecated. We recommend you to create a new wallet with another available signature and transfer funds there.\n");
                                break;
                            } else {
                                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR,
                                                   "This signature algorithm is no longer supported, please, use another variant");
                                json_object_put(json_arr_out);
                                return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_UNKNOWN_SIGN_ERR;
                            }
                        }
                    }

                    uint8_t *l_seed = NULL;
                    size_t l_seed_size = 0, l_restore_str_size = dap_strlen(l_restore_str);

                    if(l_restore_opt || l_restore_legacy_opt) {
                        if (l_restore_str_size > 3 && !dap_strncmp(l_restore_str, "0x", 2) && (!dap_is_hex_string(l_restore_str + 2, l_restore_str_size - 2) || l_restore_legacy_opt)) {
                            l_seed_size = (l_restore_str_size - 2) / 2;
                            l_seed = DAP_NEW_Z_SIZE(uint8_t, l_seed_size + 1);
                            if(!l_seed) {
                                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                                json_object_put(json_arr_out);
                                return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_MEMORY_ERR;
                            }
                            dap_hex2bin(l_seed, l_restore_str + 2, l_restore_str_size - 2);
                            if (l_restore_legacy_opt) {
                                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_PROTECTION_ERR,
                                                       "CAUTION!!! CAUTION!!! CAUTION!!!\nYour wallet has a low level of protection. Please create a new wallet again with the option -restore\n");
                            }
                        } else {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_HASH_ERR,
                                                   "Restored hash is invalid or too short, wallet is not created. Please use -restore 0x<hex_value> or -restore_legacy 0x<restore_string>");
                            json_object_put(json_arr_out);
                            return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_HASH_ERR;
                        }
                    }
                    // Checking that if a password is set, it contains only Latin characters, numbers and special characters, except for spaces.
                    if (l_pass_str && !dap_check_valid_password(l_pass_str, dap_strlen(l_pass_str))) {
                        dap_json_rpc_error_add(*a_json_arr_reply,
                                               DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INVALID_CHARACTERS_USED_FOR_PASSWORD,
                                               "Invalid characters used for password.");
                        return DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INVALID_CHARACTERS_USED_FOR_PASSWORD;
                    }

                    // Creates new wallet
                    l_wallet = dap_chain_wallet_create_with_seed_multi(l_wallet_name, c_wallets_path, l_sign_types, l_sign_count,
                            l_seed, l_seed_size, l_pass_str);
                    DAP_DELETE(l_seed);
                    if (!l_wallet) {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INTERNAL_ERR,
                                               "Wallet is not created because of internal error. Check name or password length (max 64 chars)");
                        json_object_put(json_arr_out);
                        return  DAP_CHAIN_NODE_CLI_COM_TX_WALLET_INTERNAL_ERR;
                    }

                    json_object * json_obj_wall = json_object_new_object();
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Wallet name" : "wallet_name", json_object_new_string(l_wallet->name));
                    if (l_sign_count > 1) {
                        dap_string_t *l_signs_types_str = dap_string_new("sig_multi_chained, ");
                        for (size_t i = 0; i < l_sign_count; i++) {
                            dap_string_append_printf(l_signs_types_str, "%s%s",
                                                     dap_sign_type_to_str(l_sign_types[i]), (i+1) == l_sign_count ? "": ", ");
                        }
                        json_object_object_add(json_obj_wall, a_version == 1 ? "Sign type" : "sig_type", json_object_new_string(l_signs_types_str->str));
                        dap_string_free(l_signs_types_str, true);
                    } else
                        json_object_object_add(json_obj_wall, a_version == 1 ? "Sign type" : "sig_type", json_object_new_string(l_sign_type_str));
                    json_object_object_add(json_obj_wall, a_version == 1 ? "Status" : "status", json_object_new_string(a_version == 1 ? "successfully created" : "success"));

                    if ( l_net ) {
                        json_object_object_add(json_obj_wall, a_version == 1 ? "new address" : "new_addr", json_object_new_string(dap_chain_addr_to_str_static(dap_chain_wallet_get_addr(l_wallet,l_net->pub.id))) );
                    }
                    json_object_array_add(json_arr_out, json_obj_wall);
                    dap_chain_wallet_close(l_wallet);
                    // Notify about wallet
                    s_new_wallet_info_notify(l_wallet_name);
                    struct json_object *l_json_wallets = wallet_list_json_collect(a_version);
                    dap_notify_server_send_mt(json_object_get_string(l_json_wallets));
                    json_object_put(l_json_wallets);
                    break;
                }
            }
        }
    }

    if (json_arr_out) {
            json_object_array_add(*a_json_arr_reply, json_arr_out);
            // Cache the reply exactly as the executor will serialize it (the enclosing
            // array with the collected rows), so a later hit can be embedded verbatim.
            if (l_wo_cache_store && dap_rpc_cache_is_enabled()) {
                const char *l_wo_ser = json_object_to_json_string_ext(*a_json_arr_reply, JSON_C_TO_STRING_PLAIN);
                if (l_wo_ser)
                    dap_rpc_cache_put(dap_rpc_cache_class_get("wallet_outputs"), l_wo_cache_key, l_wo_ser, 0);
            }
        } else {
            json_object_array_add(*a_json_arr_reply, json_object_new_string("empty"));
        }
    return 0;
}


typedef enum dap_chain_node_cli_cmd_values_parse_net_chain_err_to_json {
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_INTERNAL_COMMAND_PROCESSING = 101,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_STR_IS_NUL = 102,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_NOT_FOUND = 103,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_CHAIN_NOT_FOUND = 104,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_CHAIN_STR_IS_NULL = 105,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_CONFIG_DEFAULT_DATUM = 106,
    DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_CONVERT_BASE58_TO_ADDR_WALLET = 107,
    DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_FAST_AND_BASE58_ADDR,
    DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_CAN_NOT_FIND_DEFAULT_CHAIN_WITH_TYPE,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_LEDGER_TOKEN_TICKER,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_UNKNOWN_TOKEN_TYPE,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
    DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_PARAMS_MUST_BE_UNSIGNED
} dap_chain_node_cli_cmd_values_parse_net_chain_err_to_json;
int dap_chain_node_cli_cmd_values_parse_net_chain_for_json(json_object* a_json_arr_reply, int *a_arg_index, int a_argc,
                                                           char **a_argv,
                                                           dap_chain_t **a_chain, dap_chain_net_t **a_net,
                                                           dap_chain_type_t a_default_chain_type) {
    const char * l_chain_str = NULL;
    const char * l_net_str = NULL;

    // Net name - search from beginning (index 0) to find -net parameter
    if(a_net) {
        // Debug: log all arguments to understand command structure
        debug_if(s_debug_more, L_DEBUG, "dap_chain_node_cli_cmd_values_parse_net_chain_for_json: argc=%d, argv[0]=%s", a_argc, a_argv[0] ? a_argv[0] : "NULL");
        for (int i = 0; i < a_argc && i < 10; i++) {
            debug_if(s_debug_more, L_DEBUG, "  argv[%d]=%s", i, a_argv[i] ? a_argv[i] : "NULL");
        }
        dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-net", &l_net_str);
        debug_if(s_debug_more, L_DEBUG, "After search for -net: l_net_str=%s", l_net_str ? l_net_str : "NULL");
    } else {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_INTERNAL_COMMAND_PROCESSING,
                               "Error in internal command processing.");
        return DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_INTERNAL_COMMAND_PROCESSING;
    }

    // Select network
    if(!l_net_str) {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_STR_IS_NUL, "%s requires parameter '-net'", a_argv[0] ? a_argv[0] : "unknown");
        return DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_STR_IS_NUL;
    }

    if (! (*a_net = dap_chain_net_by_name(l_net_str)) ) { // Can't find such network
        return dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_NOT_FOUND,
                                                        "Network %s not found", l_net_str),
                DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_NET_NOT_FOUND;
    }

    // Chain name
    if(a_chain) {
        dap_cli_server_cmd_find_option_val(a_argv, *a_arg_index, a_argc, "-chain", &l_chain_str);

        // Select chain
        if(l_chain_str) {
            if ((*a_chain = dap_chain_net_get_chain_by_name(*a_net, l_chain_str)) == NULL) { // Can't find such chain
                dap_string_t *l_reply = dap_string_new("");
                dap_string_append_printf(l_reply, "Invalid '-chain' parameter \"%s\", not found in net %s\n"
                                                  "Available chains:",
                                                  l_chain_str, l_net_str);
                dap_chain_t *l_chain;
                DL_FOREACH((*a_net)->pub.chains, l_chain) {
                    dap_string_append_printf(l_reply, "\n\t%s", l_chain->name);
                }
                char *l_str_reply = dap_string_free(l_reply, false);
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_CHAIN_NOT_FOUND, "%s", l_str_reply);
                return DAP_DELETE(l_str_reply), DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_CHAIN_NOT_FOUND;
            }
        } else if (a_default_chain_type != CHAIN_TYPE_INVALID) {
            // First try to get default chain by type
            if ((*a_chain = dap_chain_net_get_default_chain_by_chain_type(*a_net, a_default_chain_type)) != NULL) {
                return 0;
            }
            // If default chain not found, try to get any chain that supports this type
            if ((*a_chain = dap_chain_net_get_chain_by_chain_type(*a_net, a_default_chain_type)) != NULL) {
                return 0;
            }
            // If still not found, return error
                dap_json_rpc_error_add(a_json_arr_reply, 
                        DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_CAN_NOT_FIND_DEFAULT_CHAIN_WITH_TYPE,
                        "Unable to get the default chain of type %s for the network.", dap_chain_type_to_str(a_default_chain_type));
                return DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_CAN_NOT_FIND_DEFAULT_CHAIN_WITH_TYPE;
        }
    }
    
    return 0;
}


/**
 * @brief s_values_parse_net_chain
 * @param argc
 * @param argv
 * @param str_reply
 * @param l_chain
 * @param l_net
 * @return
 */
int dap_chain_node_cli_cmd_values_parse_net_chain(int *a_arg_index, int a_argc, char **a_argv, void **a_str_reply,
        dap_chain_t **a_chain, dap_chain_net_t **a_net, dap_chain_type_t a_default_chain_type)
{
    const char * l_chain_str = NULL;
    const char * l_net_str = NULL;

    // Net name - search from current position (*a_arg_index) to find -net parameter
    if(a_net)
        dap_cli_server_cmd_find_option_val(a_argv, *a_arg_index, a_argc, "-net", &l_net_str);
    else
        return -100;

    // Select network
    if(!l_net_str) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s requires parameter '-net'", a_argv[0]);
        return -101;
    }

    if(! (*a_net = dap_chain_net_by_name(l_net_str)) ) { // Can't find such network
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s can't find network \"%s\"", a_argv[0], l_net_str);
        return -102;
    }

    // Chain name
    if(a_chain) {
        dap_cli_server_cmd_find_option_val(a_argv, *a_arg_index, a_argc, "-chain", &l_chain_str);

        // Select chain
        if(l_chain_str) {
            if ((*a_chain = dap_chain_net_get_chain_by_name(*a_net, l_chain_str)) == NULL) { // Can't find such chain
                dap_string_t *l_reply = dap_string_new("");
                    dap_string_append_printf(l_reply, "Invalid '-chain' parameter \"%s\", not found in net %s\n"
                                                      "Available chains:",
                                                      l_chain_str, l_net_str);
                    dap_chain_t *l_chain;
                    DL_FOREACH((*a_net)->pub.chains, l_chain) {
                        dap_string_append_printf(l_reply, "\n\t%s", l_chain->name);
                    }
                    char *l_str_reply = dap_string_free(l_reply, false);
                    return dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", l_str_reply), DAP_DELETE(l_str_reply), -103;
            }
        } else if (a_default_chain_type != CHAIN_TYPE_INVALID) {
            if ((*a_chain = dap_chain_net_get_default_chain_by_chain_type(*a_net, a_default_chain_type)) != NULL) {
                return 0;
            } else {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "Unable to get the default chain of type %s for the network.",
                                                  dap_chain_type_to_str(a_default_chain_type));
                return -104;
            }
        } else {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "%s requires parameter '-chain'", a_argv[0]);
            return -104;
        }
    }
    return 0;
}

/**
 * @brief
 * sign data (datum_token) by certificates (1 or more)
 * successful count of signes return in l_sign_counter
 * @param l_certs - array with certificates loaded from dcert file
 * @param l_datum_token - updated pointer for l_datum_token variable after realloc
 * @param l_certs_count - count of certificate
 * @param l_datum_data_offset - offset of datum
 * @param l_sign_counter - counter of successful data signing operation
 * @return dap_chain_datum_token_t*
 */
static dap_chain_datum_token_t * s_sign_cert_in_cycle(dap_cert_t ** l_certs, dap_chain_datum_token_t *l_datum_token, size_t l_certs_count,
            size_t *l_datum_signs_offset, uint16_t * l_sign_counter)
{
    if (!l_datum_signs_offset) {
        log_it(L_DEBUG,"l_datum_data_offset is NULL");
        return NULL;
    }

    size_t l_tsd_size = 0;
    if ((l_datum_token->type == DAP_CHAIN_DATUM_TOKEN_TYPE_DECL) &&
            ((l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE)
            ||(l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE)))
        l_tsd_size = l_datum_token->header_native_decl.tsd_total_size;
    if ((l_datum_token->type == DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE) &&
            ((l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE)
             ||(l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE)))
        l_tsd_size = l_datum_token->header_native_update.tsd_total_size;
    uint16_t l_tmp_cert_sign_count = l_datum_token->signs_total;
    debug_if(s_debug_more, L_DEBUG, "[SIGN_CERT_CYCLE] Starting: saved signs_total=%u, certs_count=%zu, tsd_size=%zu", 
             l_tmp_cert_sign_count, l_certs_count, l_tsd_size);
    l_datum_token->signs_total = 0;

    for(size_t i = 0; i < l_certs_count; i++)
    {
        dap_chain_hash_fast_t l_cert_pkey_hash_before_sign = {0};
        size_t l_cert_pkey_ser_size = 0;
        uint8_t *l_cert_pkey_ser = NULL;
        if (l_certs[i] && l_certs[i]->enc_key) {
            dap_enc_key_get_pkey_hash(l_certs[i]->enc_key, &l_cert_pkey_hash_before_sign);
            l_cert_pkey_ser = dap_enc_key_serialize_pub_key(l_certs[i]->enc_key, &l_cert_pkey_ser_size);
        }
        
        dap_sign_t * l_sign = dap_cert_sign(l_certs[i], l_datum_token, sizeof(*l_datum_token) + l_tsd_size);
        if (l_sign) {
            dap_chain_hash_fast_t l_sign_pkey_hash = {0};
            dap_sign_get_pkey_hash(l_sign, &l_sign_pkey_hash);
            
            // Check if serialized pkey in sign matches serialized pkey from enc_key
            bool l_pkey_match = false;
            if (l_cert_pkey_ser && l_cert_pkey_ser_size == l_sign->header.sign_pkey_size) {
                l_pkey_match = !memcmp(l_cert_pkey_ser, l_sign->pkey_n_sign, l_cert_pkey_ser_size);
            }
            
            log_it(L_INFO, "s_sign_cert_in_cycle: cert[%zu] '%s' pkey hash: %s, sign pkey hash: %s, ser_pkey_match: %s (cert_size=%zu, sign_size=%u)", 
                   i, l_certs[i]->name, 
                   dap_hash_fast_to_str_static(&l_cert_pkey_hash_before_sign),
                   dap_hash_fast_to_str_static(&l_sign_pkey_hash),
                   l_pkey_match ? "true" : "false",
                   l_cert_pkey_ser_size, l_sign->header.sign_pkey_size);
            
            DAP_DELETE(l_cert_pkey_ser);
            
            size_t l_sign_size = dap_sign_get_size(l_sign);
            dap_chain_datum_token_t *l_datum_token_new
                = DAP_REALLOC_RET_VAL_IF_FAIL(l_datum_token, sizeof(*l_datum_token) + (*l_datum_signs_offset) + l_sign_size, NULL, l_sign);
            l_datum_token = l_datum_token_new;
            memcpy(l_datum_token->tsd_n_signs + *l_datum_signs_offset, l_sign, l_sign_size);
            *l_datum_signs_offset += l_sign_size;
            DAP_DELETE(l_sign);
            log_it(L_DEBUG,"<-- Signed with '%s'", l_certs[i]->name);
            (*l_sign_counter)++;
        }
    }
    debug_if(s_debug_more, L_DEBUG, "[SIGN_CERT_CYCLE] Finished: added %u signatures, restoring signs_total from %u to %u", 
             *l_sign_counter, l_datum_token->signs_total, l_tmp_cert_sign_count);
    l_datum_token->signs_total = l_tmp_cert_sign_count;
    debug_if(s_debug_more, L_DEBUG, "[SIGN_CERT_CYCLE] Final signs_total=%u", l_datum_token->signs_total);

    return l_datum_token;
}

/**
 * @brief com_token_decl_sign
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 */
int com_token_decl_sign(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) a_str_reply;
    int arg_index = 1;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_H_PARAM_ERR,
                                       "invalid parameter -H, valid values: -H <hex | base58>");
        return -1;
    }

    const char * l_datum_hash_str = NULL;
    // Chain name
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-datum", &l_datum_hash_str);
    if(l_datum_hash_str) {
        char *l_datum_hash_hex_str = NULL, *l_datum_hash_base58_str = NULL;
        const char * l_certs_str = NULL;
        dap_cert_t ** l_certs = NULL;
        size_t l_certs_count = 0;
        dap_chain_t * l_chain = NULL;
        dap_chain_net_t * l_net = NULL;

        dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index, a_argc, a_argv,&l_chain, &l_net,
                                                      CHAIN_TYPE_TOKEN);
        if(!l_net)
            return -1;
        
        // Certificates thats will be used to sign currend datum token
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-certs", &l_certs_str);

        // Load certs lists
        if (l_certs_str)
            dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_count);
        
        // Debug: log certificate pkey hashes for token_decl_sign
        for (size_t i = 0; i < l_certs_count; i++) {
            if (l_certs[i] && l_certs[i]->enc_key) {
                dap_chain_hash_fast_t l_cert_pkey_hash = {0};
                if (dap_cert_get_pkey_hash(l_certs[i], &l_cert_pkey_hash)) {
                    log_it(L_DEBUG, "token_decl: cert[%zu] '%s' pkey hash: %s", 
                           i, l_certs[i]->name, dap_hash_fast_to_str_static(&l_cert_pkey_hash));
                }
            }
        }

        if(!l_certs_count) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_NOT_VALID_CERT_ERR,
                                       "token_sign command requres at least one valid certificate to sign the basic transaction of emission");
            return -7;
        }

        char * l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(l_chain);
        if(!l_gdb_group_mempool) {
            l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_by_chain_type(l_net, CHAIN_TYPE_TOKEN);
        }
        // datum hash may be in hex or base58 format
        if(!dap_strncmp(l_datum_hash_str, "0x", 2) || !dap_strncmp(l_datum_hash_str, "0X", 2)) {
            l_datum_hash_hex_str = dap_strdup(l_datum_hash_str);
            l_datum_hash_base58_str = dap_enc_base58_from_hex_str_to_str(l_datum_hash_str);
        } else {
            l_datum_hash_hex_str = dap_enc_base58_to_hex_str_from_str(l_datum_hash_str);
            l_datum_hash_base58_str = dap_strdup(l_datum_hash_str);
        }
        const char *l_datum_hash_out_str = dap_strcmp(l_hash_out_type,"hex")
            ? l_datum_hash_base58_str
            : l_datum_hash_hex_str;

        log_it(L_DEBUG, "Requested to sign token declaration %s in gdb://%s with certs %s",
                l_gdb_group_mempool, l_datum_hash_hex_str, l_certs_str);

        dap_chain_datum_t * l_datum = NULL;
        size_t l_datum_size = 0;
        size_t l_tsd_size = 0;
        if((l_datum = (dap_chain_datum_t*) dap_global_db_get_sync(l_gdb_group_mempool,
                l_datum_hash_hex_str, &l_datum_size, NULL, NULL )) != NULL) {

            // Check if its token declaration
            if(l_datum->header.type_id == DAP_CHAIN_DATUM_TOKEN) {
                dap_chain_datum_token_t *l_datum_token = DAP_DUP_SIZE((dap_chain_datum_token_t*)l_datum->data, l_datum->header.data_size);    // for realloc
                DAP_DELETE(l_datum);
                if ((l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE)
                    ||  (l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE))
                    l_tsd_size = l_datum_token->header_native_decl.tsd_total_size;
                // Check EXISTING signatures (only those currently present, not the required total)
                // signs_total now reflects actual count of signatures, not required count
                size_t l_signs_size = 0, i = 1;
                uint16_t l_current_signs_count = l_datum_token->signs_total;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Reading datum from mempool: signs_total=%u, tsd_size=%zu", 
                         l_current_signs_count, l_tsd_size);
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Datum size=%zu, token struct size=%zu", 
                         l_datum_size, sizeof(*l_datum_token));
                if (l_current_signs_count > 10) {
                    log_it(L_WARNING, "token_decl_sign: Reading datum from mempool, signs_total=%u seems too high (should be actual count, not required)", 
                           l_current_signs_count);
                }
                l_datum_token->signs_total = 0;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Verifying %u existing signature(s) before adding new ones", l_current_signs_count);
                
                // Calculate available memory for signatures
                // Total datum size minus token struct size minus TSD size
                size_t l_available_memory = l_datum_size - sizeof(*l_datum_token) - l_tsd_size;
                uint16_t l_actual_signs_count = 0;
                
                for (i = 1; i <= l_current_signs_count; i++){
                    // Check if we have enough memory for another signature
                    if (l_signs_size + sizeof(dap_sign_t) > l_available_memory) {
                        log_it(L_WARNING, "token_decl_sign: Not enough memory for signature %zu (signs_size=%zu, available=%zu, datum_hash=%s)", 
                               i, l_signs_size, l_available_memory, l_datum_hash_out_str);
                        break; // Stop checking signatures if we're out of memory
                    }
                    
                    dap_sign_t *l_sign = (dap_sign_t *)(l_datum_token->tsd_n_signs + l_tsd_size + l_signs_size);
                    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Checking signature %zu/%u at offset %zu (tsd_size=%zu, signs_size=%zu)", 
                             i, l_current_signs_count, l_tsd_size + l_signs_size, l_tsd_size, l_signs_size);
                    
                    // Validate signature structure before using it
                    size_t l_remaining_memory = l_available_memory - l_signs_size;
                    if (dap_sign_verify_size(l_sign, l_remaining_memory)) {
                        log_it(L_WARNING, "token_decl_sign: Invalid signature structure at position %zu (datum_hash=%s, remaining_memory=%zu)", 
                               i, l_datum_hash_out_str, l_remaining_memory);
                        break; // Stop checking signatures if structure is invalid
                    }
                    
                    // Get signature size before verification to ensure we don't read beyond bounds
                    uint64_t l_sign_size = dap_sign_get_size(l_sign);
                    if (l_sign_size == 0 || l_sign_size > l_remaining_memory) {
                        log_it(L_WARNING, "token_decl_sign: Invalid signature size %llu at position %zu (datum_hash=%s, remaining_memory=%zu)", 
                               (unsigned long long)l_sign_size, i, l_datum_hash_out_str, l_remaining_memory);
                        break; // Stop checking signatures if size is invalid
                    }
                    
                    if( dap_sign_verify(l_sign, l_datum_token, sizeof(*l_datum_token) + l_tsd_size) ) {
                        log_it(L_WARNING, "Wrong existing signature %zu for datum_token with key %s in mempool!", i, l_datum_hash_out_str);
                        debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Signature %zu verification failed: sign at %p, datum_token at %p, size=%zu", 
                                 i, l_sign, l_datum_token, sizeof(*l_datum_token) + l_tsd_size);
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_DATUM_HAS_WRONG_SIGNATURE_ERR,
                                       "Datum %s with datum token has wrong existing signature %zu, break process and exit",
                                        l_datum_hash_out_str, i);
                        DAP_DELETE(l_datum_token);
                        DAP_DELETE(l_gdb_group_mempool);
                        return -6;
                    }else{
                        debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Existing sign %zu passed verification", i);
                    }
                    l_signs_size += l_sign_size;
                    l_actual_signs_count++;
                }
                
                // Use actual count of verified signatures instead of signs_total from datum
                if (l_actual_signs_count != l_current_signs_count) {
                    log_it(L_WARNING, "token_decl_sign: Actual signature count (%u) differs from signs_total (%u) in datum %s", 
                           l_actual_signs_count, l_current_signs_count, l_datum_hash_out_str);
                }
                l_datum_token->signs_total = l_actual_signs_count;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Restored signs_total=%u after verification (total sign size=%zu)", 
                         l_datum_token->signs_total, l_signs_size);
                log_it(L_DEBUG, "Datum %s with token declaration: %hu existing signatures are verified well (sign_size = %zu)",
                                 l_datum_hash_out_str, l_datum_token->signs_total, l_signs_size);

                // CRITICAL: Remove TOTAL_PKEYS_ADD sections from TSD before adding new signatures
                // These sections were created by token_decl via -pub_certs, but keys will be added via signatures
                // Keeping them would cause duplicate key errors in ledger processing
                // Filter TSD: remove TOTAL_PKEYS_ADD sections, keep all other sections
                // Initialize l_data_size before filtering (will be updated if TSD size changes)
                size_t l_data_size = l_tsd_size + l_signs_size;
                size_t l_filtered_tsd_size = 0;
                byte_t *l_filtered_tsd = NULL;
                if (l_tsd_size > 0) {
                    // First pass: calculate size of filtered TSD (without TOTAL_PKEYS_ADD sections)
                    uint64_t l_offset = 0;
                    dap_tsd_t *l_tsd_iter = (dap_tsd_t *)l_datum_token->tsd_n_signs;
                    while (l_offset < l_tsd_size) {
                        if (l_offset + sizeof(dap_tsd_t) > l_tsd_size) break;
                        size_t l_tsd_section_size = dap_tsd_size(l_tsd_iter);
                        if (l_offset + l_tsd_section_size > l_tsd_size) break;
                        
                        // Skip TOTAL_PKEYS_ADD sections (they will be replaced by signatures)
                        if (l_tsd_iter->type != DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_ADD) {
                            l_filtered_tsd_size += l_tsd_section_size;
                        } else {
                            log_it(L_DEBUG, "token_decl_sign: Removing TOTAL_PKEYS_ADD section from TSD (key will be added via signature)");
                        }
                        
                        l_offset += l_tsd_section_size;
                        l_tsd_iter = (dap_tsd_t *)((byte_t *)l_tsd_iter + l_tsd_section_size);
                    }
                    
                    // Second pass: copy filtered TSD (without TOTAL_PKEYS_ADD sections)
                    if (l_filtered_tsd_size > 0 && l_filtered_tsd_size < l_tsd_size) {
                        l_filtered_tsd = DAP_NEW_SIZE(byte_t, l_filtered_tsd_size);
                        if (l_filtered_tsd) {
                            l_offset = 0;
                            size_t l_filtered_offset = 0;
                            l_tsd_iter = (dap_tsd_t *)l_datum_token->tsd_n_signs;
                            while (l_offset < l_tsd_size && l_filtered_offset < l_filtered_tsd_size) {
                                if (l_offset + sizeof(dap_tsd_t) > l_tsd_size) break;
                                size_t l_tsd_section_size = dap_tsd_size(l_tsd_iter);
                                if (l_offset + l_tsd_section_size > l_tsd_size) break;
                                
                                // Copy all sections except TOTAL_PKEYS_ADD
                                if (l_tsd_iter->type != DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_ADD) {
                                    memcpy(l_filtered_tsd + l_filtered_offset, l_tsd_iter, l_tsd_section_size);
                                    l_filtered_offset += l_tsd_section_size;
                                }
                                
                                l_offset += l_tsd_section_size;
                                l_tsd_iter = (dap_tsd_t *)((byte_t *)l_tsd_iter + l_tsd_section_size);
                            }
                            
                            // Replace TSD in datum_token with filtered version
                            // Need to shift signatures if TSD size changed
                            if (l_filtered_tsd_size != l_tsd_size) {
                                size_t l_tsd_diff = l_tsd_size - l_filtered_tsd_size;
                                // Move signatures to new position
                                memmove(l_datum_token->tsd_n_signs + l_filtered_tsd_size, 
                                       l_datum_token->tsd_n_signs + l_tsd_size, 
                                       l_signs_size);
                                // Copy filtered TSD
                                memcpy(l_datum_token->tsd_n_signs, l_filtered_tsd, l_filtered_tsd_size);
                                // Update TSD size in header
                                if ((l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE)
                                    || (l_datum_token->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE))
                                    l_datum_token->header_native_decl.tsd_total_size = l_filtered_tsd_size;
                                // Update data_size (TSD + signatures)
                                l_data_size = l_filtered_tsd_size + l_signs_size;
                                l_tsd_size = l_filtered_tsd_size;
                                log_it(L_INFO, "token_decl_sign: Filtered TSD: removed %zu bytes of TOTAL_PKEYS_ADD sections", l_tsd_diff);
                            } else {
                                // No change needed, just copy filtered TSD
                                memcpy(l_datum_token->tsd_n_signs, l_filtered_tsd, l_filtered_tsd_size);
                            }
                            DAP_DELETE(l_filtered_tsd);
                        } else {
                            log_it(L_WARNING, "token_decl_sign: Failed to allocate memory for filtered TSD, keeping original");
                        }
                    } else if (l_filtered_tsd_size == l_tsd_size) {
                        // No TOTAL_PKEYS_ADD sections found, no filtering needed
                        log_it(L_DEBUG, "token_decl_sign: No TOTAL_PKEYS_ADD sections found in TSD, no filtering needed");
                    }
                }

                // Add new signatures from certificates
                uint16_t l_sign_counter = 0;
                // l_data_size already initialized above (updated if TSD was filtered)
                l_datum_token = s_sign_cert_in_cycle(l_certs, l_datum_token, l_certs_count, &l_data_size,
                                                            &l_sign_counter);
                log_it(L_INFO, "Added %u new signature(s) to datum %s (total now: %u)", 
                       l_sign_counter, l_datum_hash_hex_str, l_actual_signs_count + l_sign_counter);
                if (!l_sign_counter) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_SERT_NOT_VALID_ERR,
                                       "Error! Used certs not valid");
                    DAP_DEL_MULTY(l_datum_token, l_datum_hash_hex_str, l_datum_hash_base58_str, l_gdb_group_mempool);
                    return -9;
                }
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Before adding new signatures: current signs_total=%u, new signs=%u", 
                         l_datum_token->signs_total, l_sign_counter);
                l_datum_token->signs_total += l_sign_counter;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] After adding new signatures: signs_total=%u", 
                         l_datum_token->signs_total);
                size_t l_token_size = sizeof(*l_datum_token) + l_data_size;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] Creating new datum: token_size=%zu, data_size=%zu", 
                         l_token_size, l_data_size);
                l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TOKEN,
                                                                     l_datum_token, l_token_size);
                // Verify signs_total in new datum
                dap_chain_datum_token_t *l_new_check_token = (dap_chain_datum_token_t *)l_datum->data;
                debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL_SIGN] New datum created: signs_total in datum data=%u (expected %u)", 
                         l_new_check_token->signs_total, l_actual_signs_count + l_sign_counter);
                DAP_DELETE(l_datum_token);
                // Calc datum's hash
                l_datum_size = dap_chain_datum_size(l_datum);
                dap_chain_hash_fast_t l_key_hash = { };
                dap_hash_fast(l_datum->data, l_token_size, &l_key_hash);
                char    *l_key_str = strdup(dap_chain_hash_fast_to_str_static(&l_key_hash)),
                        *l_key_str_base58 = strdup(dap_enc_base58_encode_hash_to_str_static(&l_key_hash)),
                        *l_key_out_str = dap_strcmp(l_hash_out_type, "hex") ? l_key_str_base58 : l_key_str;
                int rc = 0;
                // Add datum to mempool with datum_token hash as a key
                if( dap_global_db_set_sync(l_gdb_group_mempool, l_key_str, l_datum, dap_chain_datum_size(l_datum), false) == 0) {
                    char* l_hash_str = l_datum_hash_hex_str;
                    // Remove old datum from pool
                    if( dap_global_db_del_sync(l_gdb_group_mempool, l_hash_str ) == 0) {
                        if (a_version == 1) {
                            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_OK,
                                        "Datum was replaced in datum pool:\n\tOld: %s\n\tNew: %s",
                                    l_datum_hash_out_str, l_key_out_str);
                        } else {
                            char *l_str_reply_tmp = dap_strdup_printf("Datum was replaced in datum pool:\n\tOld: %s\n\tNew: %s",
                                l_datum_hash_out_str, l_key_out_str);
                            json_object* json_obj_out = json_object_new_object();
                            json_object_object_add(json_obj_out, "status", json_object_new_string(l_str_reply_tmp));
                            json_object_array_add(*a_json_arr_reply, json_obj_out);
                            DAP_DELETE(l_str_reply_tmp);                            
                        }
                    } else {
                        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_CANT_REMOVE_OLD_DATUM_ERR,
                                       "Warning! Can't remove old datum %s ( new datum %s added normaly in datum pool)",
                                l_datum_hash_out_str, l_key_out_str);
                        rc = -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_CANT_REMOVE_OLD_DATUM_ERR;
                    }
                } else {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_DATUM_CANT_BE_PL_MEMPOOL_ERR,
                                       "Error! datum %s produced from %s can't be placed in mempool",
                            l_key_out_str, l_datum_hash_out_str);
                    rc = -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_DATUM_CANT_BE_PL_MEMPOOL_ERR;
                }
                DAP_DEL_MULTY(l_datum_hash_hex_str, l_datum_hash_base58_str, l_datum, l_gdb_group_mempool, l_key_str, l_key_str_base58);
                return rc;
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_WRONG_DATUM_TYPE_ERR,
                                       "Error! Wrong datum type. token_decl_sign sign only token declarations datum");
                return -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_WRONG_DATUM_TYPE_ERR;
            }
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_CANT_FIND_DATUM_ERR,
                                       "token_decl_sign can't find datum with %s hash in the mempool of %s:%s",l_datum_hash_out_str,l_net? l_net->pub.name: "<undefined>",
                                        l_chain?l_chain->name:"<undefined>");
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_CANT_FIND_DATUM_ERR;
        }
        DAP_DEL_MULTY(l_datum_hash_hex_str, l_datum_hash_base58_str);
    } else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_NEED_DATUM_ARG_ERR,
                                       "token_decl_sign need -datum <datum hash> argument");
        return -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_SIGN_NEED_DATUM_ARG_ERR;
    }
    return 0;
}

/**
 * @brief s_com_mempool_list_print_for_chain
 *
 * @param a_net
 * @param a_chain
 * @param a_str_tmp
 * @param a_hash_out_type
 */
void s_com_mempool_list_print_for_chain(json_object* a_json_arr_reply, dap_chain_net_t * a_net, dap_chain_t * a_chain, const char * a_addr,
                                        json_object *a_json_obj, const char *a_hash_out_type, bool a_fast, size_t a_limit, size_t a_offset, int a_version)
{
    dap_chain_addr_t l_wallet_addr = {};
    if (a_addr) {
        dap_chain_addr_t *l_wallet_addr_tmp = dap_chain_addr_from_str(a_addr);
        if (!l_wallet_addr_tmp) {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_CONVERT_BASE58_TO_ADDR_WALLET, "Cannot convert "
                                                                                                 "string '%s' to binary address.\n", a_addr);
            return;
        }
        l_wallet_addr = *l_wallet_addr_tmp;
        DAP_DELETE(l_wallet_addr_tmp);
    }

    if (a_addr && a_fast) {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUE_PARSE_FAST_AND_BASE58_ADDR,
                               "In fast mode, it is impossible to count the number of transactions and emissions "
                               "for a specific address. The -brief and -addr options are mutually exclusive.\n");
        return;
    }
    
    // Create main object for chain and immediately add it to a_json_obj
    json_object *l_obj_chain = json_object_new_object();
    if (!l_obj_chain) {
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    
    // Add chain name
    json_object *l_obj_chain_name = json_object_new_string(a_chain->name);
    if (!l_obj_chain_name) {
        json_object_put(l_obj_chain);
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    json_object_object_add(l_obj_chain, "name", l_obj_chain_name);
    
    // The janitorial filter runs on a background timer now (it used to read
    // and re-hash the whole mempool group on every listing); report the last
    // pass's removal count.
    int l_removed = dap_chain_mempool_filter_last_removed(a_chain);
    
    json_object *l_jobj_removed = json_object_new_int(l_removed);
    if (!l_jobj_removed) {
        json_object_put(l_obj_chain);
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    json_object_object_add(l_obj_chain, "removed", l_jobj_removed);
    
    // Get all objects from mempool
    size_t l_objs_count = 0;
    char * l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    if(!l_gdb_group_mempool) {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_MEMPOOL_LIST_CAN_NOT_GET_MEMPOOL_GROUP,
                               "%s.%s: chain not found\n", a_net->pub.name, a_chain->name);
        return;
    }
    dap_global_db_obj_t * l_objs = dap_global_db_get_all_sync(l_gdb_group_mempool, &l_objs_count);
    DAP_DELETE(l_gdb_group_mempool);    
    // Create array for datums
    json_object *l_jobj_datums = json_object_new_array();
    if (!l_jobj_datums) {
        dap_global_db_objs_delete(l_objs, l_objs_count);
        json_object_put(l_obj_chain);
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    // Add datums array to chain object
    json_object_object_add(l_obj_chain, "datums", l_jobj_datums);
    if (l_objs_count == 0 || l_objs_count <= a_offset)
        goto return_obj_chain;
    // Add pagination information
    size_t l_arr_start = 0;
    size_t l_arr_end = 0;
    json_object *l_json_pages = json_object_new_array();
    if (!l_json_pages) {
        json_object_put(l_jobj_datums);
        json_object_put(l_obj_chain);
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    dap_chain_set_offset_limit_json(l_json_pages, &l_arr_start, &l_arr_end, a_limit, a_offset, l_objs_count, false);
    if (l_arr_end > l_objs_count)
        l_arr_end = l_objs_count;
    if (l_arr_start > l_objs_count)
        l_arr_start = l_objs_count;
    json_object_object_add(l_obj_chain, "pages", l_json_pages);
    
    // Process each object from mempool
    for (size_t i = l_arr_start; i < l_arr_end; i++) {
        dap_chain_datum_t *l_datum = (dap_chain_datum_t *) l_objs[i].value;
        // The janitorial filter no longer runs right before the listing, so a
        // record that it would have purged (empty or size-mismatched value) can
        // be here: validate it before touching the header or hashing the body.
        if (!l_datum || l_objs[i].value_len < sizeof(l_datum->header) || !l_datum->header.data_size
                || dap_chain_datum_size(l_datum) != l_objs[i].value_len) {
            log_it(L_ERROR, "Trash datum in GDB %s.%s, key: %s value_len:%zu",
                    a_net->pub.name, a_chain->name, l_objs[i].key, l_objs[i].value_len);
            continue;
        }
        
        // Create object for current datum
        json_object *l_jobj_datum = json_object_new_object();
        if (!l_jobj_datum) {
            dap_global_db_objs_delete(l_objs, l_objs_count);
            json_object_put(l_obj_chain);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_array_add(l_jobj_datums, l_jobj_datum);
        
        // Fill in creation time and hash information
        dap_time_t l_ts_create = (dap_time_t) l_datum->header.ts_create;
        const char *l_datum_type = dap_chain_datum_type_id_to_str(l_datum->header.type_id);
        
        dap_hash_fast_t l_datum_real_hash = {0};
        dap_hash_fast_t l_datum_hash_from_key = {0};
        dap_chain_datum_calc_hash(l_datum, &l_datum_real_hash);
        dap_chain_hash_fast_from_str(l_objs[i].key, &l_datum_hash_from_key);
        
        char buff_time[DAP_TIME_STR_SIZE];
        dap_time_to_str_rfc822(buff_time, DAP_TIME_STR_SIZE, l_datum->header.ts_create);
        
        // Add basic datum information
        // Create JSON objects for type, hash and creation time
        json_object *l_jobj_type = json_object_new_string(l_datum_type);      
        if (!l_jobj_type) {
            json_object_put(l_obj_chain);
            dap_global_db_objs_delete(l_objs, l_objs_count);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_object_add(l_jobj_datum, a_version == 1 ? "type" : "datum_type", l_jobj_type);
        json_object *l_jobj_hash = json_object_new_string(l_objs[i].key);
        if (!l_jobj_hash) {
            json_object_put(l_obj_chain);
            dap_global_db_objs_delete(l_objs, l_objs_count);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_object_add(l_jobj_datum, a_version == 1 ? "hash" : "datum_hash", l_jobj_hash);
        json_object *l_jobj_ts_created = json_object_new_object();
        if (!l_jobj_ts_created) {
            json_object_put(l_obj_chain);
            dap_global_db_objs_delete(l_objs, l_objs_count);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_object_add(l_jobj_datum, "created", l_jobj_ts_created);
        
        
        json_object *l_jobj_ts_created_time_stamp = json_object_new_uint64(l_ts_create);      
        if (!l_jobj_ts_created_time_stamp) {
            json_object_put(l_obj_chain);
            dap_global_db_objs_delete(l_objs, l_objs_count);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_object_add(l_jobj_ts_created, "time_stamp", l_jobj_ts_created_time_stamp);
        json_object *l_jobj_ts_created_str = json_object_new_string(buff_time);
        if (!l_jobj_ts_created_str) {
            json_object_put(l_obj_chain);
            dap_global_db_objs_delete(l_objs, l_objs_count);
            dap_json_rpc_allocation_error(a_json_arr_reply);
            return;
        }
        json_object_object_add(l_jobj_ts_created, "str", l_jobj_ts_created_str);
        
        // Check hash and key correspondence
        if (!dap_hash_fast_compare(&l_datum_real_hash, &l_datum_hash_from_key)) {
            char *l_drh_str = dap_hash_fast_to_str_new(&l_datum_real_hash);
            char *l_wgn = dap_strdup_printf("Key field in DB %s does not match datum's hash %s\n",
                                            l_objs[i].key, l_drh_str);
            DAP_DELETE(l_drh_str);
            
            if (!l_wgn) {
                json_object_put(l_obj_chain);
                dap_global_db_objs_delete(l_objs, l_objs_count);
                dap_json_rpc_allocation_error(a_json_arr_reply);
                return;
            }
            
            json_object *l_jobj_warning = json_object_new_string(l_wgn);
            DAP_DELETE(l_wgn);
            
            if (!l_jobj_warning) {
                json_object_put(l_obj_chain);
                dap_global_db_objs_delete(l_objs, l_objs_count);
                dap_json_rpc_allocation_error(a_json_arr_reply);
                return;
            }
            json_object_object_add(l_jobj_datum, "warning", l_jobj_warning);
            continue;
        }

        if (a_fast) {
            if (a_addr)
                json_object_array_del_idx(l_jobj_datums, json_object_array_length(l_jobj_datums) - 1, 1);
            continue;
        }

        // Process different datum types            
        bool l_datum_is_accepted_addr = false;
        switch (l_datum->header.type_id) {
            case DAP_CHAIN_DATUM_TX: {
                dap_chain_addr_t l_addr_from;
                dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t *) l_datum->data;

                // Get information from ledger
                int l_ledger_rc = DAP_LEDGER_CHECK_INVALID_ARGS;
                dap_chain_token_ticker_str_t l_main_ticker_str = dap_ledger_tx_calculate_main_ticker_(a_net->pub.ledger, l_tx, &l_ledger_rc);
                const char *l_main_ticker = l_main_ticker_str.s;
                const char *l_ledger_rc_str = dap_ledger_check_error_str(l_ledger_rc);

                // Create JSON objects for main_ticker and ledger_rc
                json_object *l_jobj_main_ticker = json_object_new_string(l_main_ticker ? l_main_ticker : "UNKNOWN");
                if (!l_jobj_main_ticker) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "main_ticker", l_jobj_main_ticker);
                json_object *l_jobj_ledger_rc = json_object_new_string(l_ledger_rc_str);
                if (!l_jobj_ledger_rc) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "ledger_rc", l_jobj_ledger_rc);

                // Add service and action information
                dap_chain_net_srv_uid_t uid;
                char *service_name;
                dap_chain_tx_tag_action_type_t action;
                int l_rc = dap_ledger_deduct_tx_tag(a_net->pub.ledger, l_tx, &service_name, &uid, &action);
                json_object *l_jobj_service = json_object_new_string(l_rc ? service_name : "UNKNOWN");
                if (!l_jobj_service) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object *l_jobj_action = json_object_new_string(l_rc ? dap_ledger_tx_action_str(action) : "UNKNOWN");
                json_object_object_add(l_jobj_datum, "service", l_jobj_service);
                if (!l_jobj_action) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "action", l_jobj_action);

                // Add batching information
                json_object *l_jobj_batching = json_object_new_string(
                    !dap_chain_datum_tx_item_get_tsd_by_type(l_tx, DAP_CHAIN_DATUM_TRANSFER_TSD_TYPE_OUT_COUNT) ? "false" : "true");     
                if (!l_jobj_batching) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "batching", l_jobj_batching);
               
                // Get transaction signature
                dap_chain_tx_sig_t *l_sig = (dap_chain_tx_sig_t*)dap_chain_datum_tx_item_get(l_tx, NULL, NULL, TX_ITEM_TYPE_SIG, NULL);
                if (!l_sig) {
                    // Handle situation when signature is not found
                    json_object *l_jobj_wgn = json_object_new_string(
                            "An item with a type TX_ITEM_TYPE_SIG for the "
                            "transaction was not found, the transaction may "
                            "be corrupted.");
                    json_object_object_add(l_jobj_datum, "warning", l_jobj_wgn);
                    continue;
                }
                dap_sign_t *l_sign = dap_chain_datum_tx_item_sign_get_sig(l_sig);
                dap_chain_addr_fill_from_sign(&l_addr_from, l_sign, a_net->pub.id);
                if (a_addr && dap_chain_addr_compare(&l_wallet_addr, &l_addr_from))
                    l_datum_is_accepted_addr = true;

                json_object_object_add(l_jobj_datum, "from", json_object_new_string(dap_chain_addr_to_str_static(&l_addr_from)));
                json_object *l_jobj_to_list = json_object_new_array();
                if (!l_jobj_to_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "to", l_jobj_to_list);
                json_object *l_jobj_change_list = json_object_new_array();
                if (!l_jobj_change_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "change", l_jobj_change_list);
                json_object *l_jobj_fee_list = json_object_new_array();
                if (!l_jobj_fee_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object *l_jobj_to_from_emi = json_object_new_array();
                if (!l_jobj_to_from_emi) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "to_from_emi", l_jobj_to_from_emi);
                json_object_object_add(l_jobj_datum, "fee", l_jobj_fee_list);
                json_object *l_jobj_stake_lock_list = json_object_new_array();
                if (!l_jobj_stake_lock_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_stake_lock", l_jobj_stake_lock_list);
                json_object *l_jobj_xchange_list = json_object_new_array();
                if (!l_jobj_xchange_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_xchange", l_jobj_xchange_list);
                json_object *l_jobj_stake_pos_delegate_list = json_object_new_array();
                if (!l_jobj_stake_pos_delegate_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_stake_pos_delegate", l_jobj_stake_pos_delegate_list);
                json_object *l_jobj_wallet_shared_list = json_object_new_array();
                if (!l_jobj_wallet_shared_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_wallet_shared", l_jobj_wallet_shared_list);
                json_object *l_jobj_stake_ext_lock_list = json_object_new_array();
                if (!l_jobj_stake_ext_lock_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_stake_ext_lock", l_jobj_stake_ext_lock_list);
                json_object *l_jobj_pay_list = json_object_new_array();
                if (!l_jobj_pay_list) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "srv_pay", l_jobj_pay_list);

                enum {
                    OUT_COND_TYPE_UNKNOWN,
                    OUT_COND_TYPE_PAY,
                    OUT_COND_TYPE_FEE,
                    OUT_COND_TYPE_STAKE_LOCK,
                    OUT_COND_TYPE_XCHANGE,
                    OUT_COND_TYPE_POS_DELEGATE,
                    OUT_COND_TYPE_WALLET_SHARED,
                    OUT_COND_TYPE_stake_ext_lock
                } l_out_cond_subtype = {0};

                dap_list_t *l_list_in_reward = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_IN_REWARD, NULL);
                if (l_list_in_reward) {
                    /*json_object *l_obj_in_reward_arary = json_object_new_array();
                    if (!l_obj_in_reward_arary) {
                        dap_list_free(l_list_in_reward);
                        json_object_put(l_jobj_datum);
                        json_object_put(l_jobj_datums);
                        json_object_put(l_obj_chain);
                        dap_global_db_objs_delete(l_objs, l_objs_count);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return;
                    }
                    for (dap_list_t *it = l_list_in_reward; it; it = it->next) {
                        dap_chain_tx_in_reward_t *l_in_reward = (dap_chain_tx_in_reward_t *) it->data;
                        char *l_block_hash = dap_chain_hash_fast_to_str_new(&l_in_reward->block_hash);
                        json_object *l_jobj_block_hash = json_object_new_string(l_block_hash);
                        if (!l_jobj_block_hash) {
                            DAP_DELETE(l_block_hash);
                            json_object_put(l_obj_in_reward_arary);
                            dap_list_free(l_list_in_reward);
                            json_object_put(l_jobj_datum);
                            json_object_put(l_jobj_datums);
                            json_object_put(l_obj_chain);
                            dap_global_db_objs_delete(l_objs, l_objs_count);
                            dap_json_rpc_allocation_error(*a_json_arr_reply);
                            return;
                        }
                        json_object_array_add(l_obj_in_reward_arary, l_jobj_block_hash);
                        DAP_DELETE(l_block_hash);
                    }*/
                    dap_list_free(l_list_in_reward);
                }

                json_object *l_jobj_diff = NULL;
                dap_list_t *l_list_out_items = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_OUT_ALL, NULL);
                for (dap_list_t *it = l_list_out_items; it; it = it->next) {
                    dap_chain_addr_t *l_dist_addr = NULL;
                    uint256_t l_value = uint256_0;
                    const char *l_dist_token = NULL;
                    uint8_t l_type = *(uint8_t *) it->data;
                    switch (l_type) {
                        case TX_ITEM_TYPE_OUT: {
                            l_value = ((dap_chain_tx_out_t *) it->data)->header.value;
                            l_dist_token = l_main_ticker;
                            l_dist_addr = &((dap_chain_tx_out_t *) it->data)->addr;
                        }
                            break;
                        case TX_ITEM_TYPE_OUT_EXT: {
                            l_value = ((dap_chain_tx_out_ext_t *) it->data)->header.value;
                            l_dist_token = ((dap_chain_tx_out_ext_t *) it->data)->token;
                            l_dist_addr = &((dap_chain_tx_out_ext_t *) it->data)->addr;
                        }
                            break;
                        case TX_ITEM_TYPE_OUT_STD: {
                            l_value = ((dap_chain_tx_out_std_t *) it->data)->value;
                            l_dist_token = ((dap_chain_tx_out_std_t *) it->data)->token;
                            l_dist_addr = &((dap_chain_tx_out_std_t *) it->data)->addr;
                        }
                            break;
                        case TX_ITEM_TYPE_OUT_COND: {
                            dap_chain_tx_out_cond_t *l_out_cond = (dap_chain_tx_out_cond_t *) it->data;
                            l_value = ((dap_chain_tx_out_cond_t *) it->data)->header.value;
                            switch (l_out_cond->header.subtype) {
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_FEE: {
                                    l_dist_token = a_net->pub.native_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_FEE;
                                }
                                    break;
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_STAKE_LOCK: {
                                    l_dist_token = l_main_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_STAKE_LOCK;
                                }
                                    break;
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_XCHANGE: {
                                    l_dist_token = l_main_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_XCHANGE;
                                }
                                    break;
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_STAKE_POS_DELEGATE: {
                                    l_dist_token = l_main_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_POS_DELEGATE;
                                }
                                    break;
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY: {
                                    l_dist_token = l_main_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_PAY;
                                }
                                    break;
                                case DAP_CHAIN_TX_OUT_COND_SUBTYPE_WALLET_SHARED: {
                                    l_dist_token = l_main_ticker;
                                    l_out_cond_subtype = OUT_COND_TYPE_WALLET_SHARED;
                                }
                                    break;
                                default:
                                    break;
                            }
                        }
                            break;
                        default:
                            break;
                    }

                    json_object *l_jobj_money = json_object_new_object();
                    if (!l_jobj_money) {
                        json_object_put(l_obj_chain);
                        dap_global_db_objs_delete(l_objs, l_objs_count);
                        dap_list_free(l_list_out_items);
                        dap_json_rpc_allocation_error(a_json_arr_reply);
                        return;
                    }
                    const char *l_value_coins_str, *l_value_str = dap_uint256_to_char(l_value, &l_value_coins_str);
                    json_object_object_add(l_jobj_money, "value", json_object_new_string(l_value_str));
                    json_object_object_add(l_jobj_money, "coins", json_object_new_string(l_value_coins_str));

                    if (l_dist_token) {
                        json_object *l_jobj_token = json_object_new_string(l_dist_token);
                        if (!l_jobj_token) {
                            json_object_put(l_jobj_money);
                            json_object_put(l_obj_chain);
                            dap_global_db_objs_delete(l_objs, l_objs_count);
                            dap_list_free(l_list_out_items);
                            dap_json_rpc_allocation_error(a_json_arr_reply);
                            return;
                        }
                        json_object_object_add(l_jobj_money, "token", l_jobj_token);
                    }

                    if (l_dist_addr) {
                        if (!l_datum_is_accepted_addr && a_addr) {
                            l_datum_is_accepted_addr = dap_chain_addr_compare(&l_wallet_addr, l_dist_addr);
                        }
                        json_object *l_jobj_f = json_object_new_object();
                        if (!l_jobj_f) {
                            json_object_put(l_jobj_money);
                            json_object_put(l_obj_chain);
                            dap_global_db_objs_delete(l_objs, l_objs_count);
                            dap_list_free(l_list_out_items);
                            dap_json_rpc_allocation_error(a_json_arr_reply);
                            return;
                        }
                        json_object_object_add(l_jobj_f, "money", l_jobj_money);
                        if (dap_chain_addr_compare(&l_addr_from, l_dist_addr)) {
                            bool l_in_from_emi = false;
                            // Get item of IN_EMS type
                            dap_list_t *l_list_in_ems = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_IN_EMS, NULL);
                            for (dap_list_t *it_ems = l_list_in_ems; it_ems; it_ems = it_ems->next) {
                                dap_chain_tx_in_ems_t *l_in_ems = (dap_chain_tx_in_ems_t *) it_ems->data;
                                if (!dap_strcmp(l_in_ems->header.ticker, l_dist_token)) {
                                    l_in_from_emi = true;
                                    dap_hash_fast_t l_ems_hash = l_in_ems->header.token_emission_hash;
                                    char l_ems_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
                                    dap_hash_fast_to_str(&l_ems_hash, l_ems_hash_str,
                                                            DAP_CHAIN_HASH_FAST_STR_SIZE);
                                    json_object *l_obj_ems_hash = json_object_new_string(l_ems_hash_str);
                                    if (!l_obj_ems_hash) {
                                        json_object_put(l_obj_chain);
                                        json_object_put(l_jobj_f);
                                        dap_global_db_objs_delete(l_objs, l_objs_count);
                                        dap_list_free(l_list_out_items);
                                        dap_json_rpc_allocation_error(a_json_arr_reply);
                                        return;
                                    }
                                    json_object_object_add(l_jobj_f, "token_emission_hash", l_obj_ems_hash);
                                    break;
                                }
                            }
                            if (l_in_from_emi)
                                json_object_array_add(l_jobj_to_from_emi, l_jobj_f);
                            else
                                json_object_array_add(l_jobj_change_list, l_jobj_f);
                        } else {
                            json_object_object_add(l_jobj_f, "addr", json_object_new_string(dap_chain_addr_to_str_static(l_dist_addr)));
                            json_object_array_add(l_jobj_to_list, l_jobj_f);
                        }
                    } else {
                        switch (l_out_cond_subtype) {
                            case OUT_COND_TYPE_PAY:
                                json_object_array_add(l_jobj_pay_list, l_jobj_money);
                                break;
                            case OUT_COND_TYPE_FEE:
                                json_object_array_add(l_jobj_fee_list, l_jobj_money);
                                break;
                            case OUT_COND_TYPE_STAKE_LOCK:
                                json_object_array_add(l_jobj_stake_lock_list, l_jobj_money);
                                break;
                            case OUT_COND_TYPE_XCHANGE:
                                json_object_array_add(l_jobj_xchange_list, l_jobj_money);
                                break;
                            case OUT_COND_TYPE_POS_DELEGATE:
                                json_object_array_add(l_jobj_stake_pos_delegate_list, l_jobj_money);
                                break;
                            case OUT_COND_TYPE_WALLET_SHARED: {
                                json_object_array_add(l_jobj_wallet_shared_list, l_jobj_money);
                                dap_chain_tx_tsd_t *l_diff_tx_tsd = dap_chain_datum_tx_item_get_tsd_by_type(l_tx, DAP_CHAIN_WALLET_SHARED_TSD_WRITEOFF);
                                if (l_diff_tx_tsd || (l_diff_tx_tsd = dap_chain_datum_tx_item_get_tsd_by_type(l_tx, DAP_CHAIN_WALLET_SHARED_TSD_REFILL))) {
                                    uint256_t l_diff_value = {};
                                    memcpy(&l_diff_value, ((dap_tsd_t *)(l_diff_tx_tsd->tsd))->data, sizeof(uint256_t));
                                    l_value_str = dap_uint256_to_char(l_diff_value, &l_value_coins_str);
                                    l_jobj_diff = json_object_new_array();
                                    json_object *l_jobj_diff_obj = json_object_new_object();
                                    json_object_object_add(l_jobj_diff_obj, "value", json_object_new_string(l_value_str));
                                    json_object_object_add(l_jobj_diff_obj, "coins", json_object_new_string(l_value_coins_str));
                                    json_object_object_add(l_jobj_diff_obj, "token", json_object_new_string(l_main_ticker));
                                    json_object_array_add(l_jobj_diff, l_jobj_diff_obj);
                                }
                            } break;
                            case OUT_COND_TYPE_stake_ext_lock:
                                json_object_array_add(l_jobj_stake_ext_lock_list, l_jobj_money);
                                break;
                            default:
                                log_it(L_ERROR,
                                        "An unknown subtype output was found in a transaction in the mempool list.");
                                break;
                        }
                    }
                }
                dap_list_free(l_list_out_items);
                json_object *l_jobj_tx_vote = json_object_new_array();
                if (!l_jobj_tx_vote) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "vote", l_jobj_tx_vote);
                dap_list_t *l_vote_list = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_VOTE, NULL);
                for (dap_list_t *it = l_vote_list; it; it = it->next) {
                    json_object *l_jobj_vote = dap_chain_datum_tx_item_vote_to_json(
                            (dap_chain_tx_vote_t *) it->data, a_net->pub.ledger, a_version);
                    json_object_array_add(l_jobj_tx_vote, l_jobj_vote);
                }
                dap_list_free(l_vote_list);

                json_object *l_jobj_tx_voting = json_object_new_array();
                if (!l_jobj_tx_voting) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "voting", l_jobj_tx_voting);
                dap_list_t *l_voting_list = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_VOTING, NULL);
                for (dap_list_t *it = l_voting_list; it; it = it->next) {
                    json_object *l_jobj_voting = dap_chain_datum_tx_item_voting_tsd_to_json(l_tx, a_version);
                    json_object_array_add(l_jobj_tx_voting, l_jobj_voting);
                }
                dap_list_free(l_voting_list);

                json_object *l_jobj_tx_event = json_object_new_array();
                if (!l_jobj_tx_event) {
                    json_object_put(l_obj_chain);
                    dap_global_db_objs_delete(l_objs, l_objs_count);
                    dap_json_rpc_allocation_error(a_json_arr_reply);
                    return;
                }
                json_object_object_add(l_jobj_datum, "event", l_jobj_tx_event);
                dap_list_t *l_event_list = dap_chain_datum_tx_items_get(l_tx, TX_ITEM_TYPE_EVENT, NULL);
                for (dap_list_t *it = l_event_list; it; it = it->next) {
                    json_object *l_jobj_event = json_object_new_object();
                    if (!l_jobj_event) {
                        json_object_put(l_obj_chain);
                        dap_global_db_objs_delete(l_objs, l_objs_count);
                        dap_json_rpc_allocation_error(a_json_arr_reply);
                        return;
                    }
                    int l_ret = dap_chain_datum_tx_item_event_to_json(l_jobj_event, (dap_chain_tx_item_event_t *)it->data);
                    if (l_ret == 0) {
                        json_object_array_add(l_jobj_tx_event, l_jobj_event);
                    } else {
                        json_object_put(l_jobj_event);
                    }
                }
                dap_list_free(l_event_list);
                
                if (l_jobj_diff)
                    json_object_object_add(l_jobj_datum, "operation", l_jobj_diff);

                if (!json_object_array_length(l_jobj_pay_list))
                    json_object_object_del(l_jobj_datum, "srv_pay");
                if (!json_object_array_length(l_jobj_xchange_list))
                    json_object_object_del(l_jobj_datum, "srv_xchange");
                if (!json_object_array_length(l_jobj_stake_lock_list))
                    json_object_object_del(l_jobj_datum, "srv_stake_lock");
                if (!json_object_array_length(l_jobj_stake_pos_delegate_list))
                    json_object_object_del(l_jobj_datum, "srv_stake_pos_delegate");
                if (!json_object_array_length(l_jobj_wallet_shared_list))
                    json_object_object_del(l_jobj_datum, "srv_wallet_shared");
                if (!json_object_array_length(l_jobj_to_from_emi))
                    json_object_object_del(l_jobj_datum, "from_emission");
                if (!json_object_array_length(l_jobj_tx_vote))
                    json_object_object_del(l_jobj_datum, "vote");
                if (!json_object_array_length(l_jobj_tx_voting))
                    json_object_object_del(l_jobj_datum, "voting");
                if (!json_object_array_length(l_jobj_tx_event))
                    json_object_object_del(l_jobj_datum, "event");
            } break;

            case DAP_CHAIN_DATUM_TOKEN_EMISSION: {
                size_t l_emi_size = l_datum->header.data_size;
                dap_chain_datum_token_emission_t *l_emi = dap_chain_datum_emission_read(l_datum->data,
                                                                                        &l_emi_size);
                if (a_addr && l_emi && dap_chain_addr_compare(&l_wallet_addr, &l_emi->hdr.address))
                    l_datum_is_accepted_addr = true;
                DAP_DELETE(l_emi);
                dap_chain_datum_dump_json(a_json_arr_reply, l_jobj_datum,l_datum,a_hash_out_type,a_net->pub.id, true, a_version);
            }
                break;
            default:
                dap_chain_datum_dump_json(a_json_arr_reply, l_jobj_datum,l_datum,a_hash_out_type,a_net->pub.id, true, a_version);
        }
        if (a_addr && !l_datum_is_accepted_addr)
            json_object_array_del_idx(l_jobj_datums, json_object_array_length(l_jobj_datums) - 1, 1);
    }
    // Free temporary resources
    dap_global_db_objs_delete(l_objs, l_objs_count);

    char *l_nets_str = NULL;

return_obj_chain:
    // Add total information
    l_nets_str = dap_strdup_printf("%s.%s: %zu", a_net->pub.name, a_chain->name, l_objs_count);
    json_object *l_object_total = json_object_new_string(l_nets_str);
    DAP_DELETE(l_nets_str);
    
    if (!l_object_total) {
        json_object_put(l_obj_chain);
        dap_json_rpc_allocation_error(a_json_arr_reply);
        return;
    }
    
    // Add total to chain object
    json_object_object_add(l_obj_chain, "total", l_object_total);
    
    // Add chain to general JSON objects array
    json_object_array_add(a_json_obj, l_obj_chain);    
}


static int mempool_delete_for_chain(dap_chain_t *a_chain, const char * a_datum_hash_str, json_object **a_json_arr_reply) {
        char * l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(a_chain);
        uint8_t *l_data_tmp = dap_global_db_get_sync(l_gdb_group_mempool, a_datum_hash_str,
                                                     NULL, NULL, NULL);
        if (!l_data_tmp) {
            DAP_DELETE(l_gdb_group_mempool);
            return 1;
        }
        if (dap_global_db_del_sync(l_gdb_group_mempool, a_datum_hash_str) == 0) {
            DAP_DELETE(l_gdb_group_mempool);
            DAP_DELETE(l_data_tmp);
            return 0;
        } else {
            DAP_DELETE(l_gdb_group_mempool);
            DAP_DELETE(l_data_tmp);
            return 2;
        }
}

typedef enum cmd_mempool_delete_err_list{
    COM_MEMPOOL_DELETE_ERR_DATUM_NOT_FOUND_IN_ARGUMENT = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    COM_MEMPOOL_DELETE_ERR_DATUM_NOT_FOUND
}cmd_mempool_delete_err_list_t;
/**
 * @brief _cmd_mempool_delete
 * @param argc
 * @param argv
 * @param arg_func
 * @param a_str_reply
 * @return
 */
int _cmd_mempool_delete(dap_chain_net_t *a_net, dap_chain_t *a_chain, const char *a_datum_hash, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    if (!a_net || !a_datum_hash) {
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_DELETE_ERR_DATUM_NOT_FOUND_IN_ARGUMENT, "Net or datum hash not specified");
        return COM_MEMPOOL_DELETE_ERR_DATUM_NOT_FOUND_IN_ARGUMENT;
    }
    int res = 0;
    json_object *l_jobj_ret = json_object_new_object();
    json_object *l_jobj_net = json_object_new_string(a_net->pub.name);
    json_object *l_jobj_chain = NULL;
    json_object *l_jobj_datum_hash = json_object_new_string(a_datum_hash);
    if (!a_chain) {
        dap_chain_t * l_chain = s_get_chain_with_datum(a_net, a_datum_hash);
        if (l_chain) {
            res = mempool_delete_for_chain(l_chain, a_datum_hash, a_json_arr_reply);
            l_jobj_chain = json_object_new_string(l_chain->name);
        } else {
            res = 1;
            l_jobj_chain = json_object_new_string("empty chain parameter");
        }
    } else {
        res = mempool_delete_for_chain(a_chain, a_datum_hash, a_json_arr_reply);
        l_jobj_chain = json_object_new_string(a_chain->name);
    }
    json_object_object_add(l_jobj_ret, "net", l_jobj_net);
    json_object_object_add(l_jobj_ret, "chain", l_jobj_chain);
    json_object_object_add(l_jobj_ret, a_version == 1 ? "hash" : "datum_hash", l_jobj_datum_hash);
    json_object_object_add(l_jobj_ret, "action", json_object_new_string("delete"));
    json_object *l_jobj_ret_code = json_object_new_int(res);
    json_object_object_add(l_jobj_ret, a_version == 1 ? "retCode" : "ret_code", l_jobj_ret_code);
    json_object *l_jobj_status = NULL;
    if (!res) {
        l_jobj_status = json_object_new_string("deleted");
    } else if (res == 1) {
        l_jobj_status = json_object_new_string("datum not found");
    } else {
        l_jobj_status = json_object_new_string("datum was found but could not be deleted");
    }
    json_object_object_add(l_jobj_ret, "status", l_jobj_status);
    json_object_array_add(*a_json_arr_reply, l_jobj_ret);
    if (res) {
        return COM_MEMPOOL_DELETE_ERR_DATUM_NOT_FOUND;
    }
    return 0;
}


/**
 * @brief s_com_mempool_check_datum_in_chain
 * @param a_chain
 * @param a_datum_hash_str
 * @return boolean
 */
static dap_store_obj_t *s_com_mempool_check_datum_in_chain(dap_chain_t *a_chain, const char *a_datum_hash_str)
{
    if (!a_datum_hash_str)
        return NULL;
    char *l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(a_chain);
    return dap_global_db_get_raw_sync(l_gdb_group_mempool, a_datum_hash_str);
}

typedef enum cmd_mempool_check_err_list {
    COM_MEMPOOL_CHECK_ERR_CAN_NOT_FIND_CHAIN = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    COM_MEMPOOL_CHECK_ERR_CAN_NOT_FIND_NET,
    COM_MEMPOOL_CHECK_ERR_REQUIRES_DATUM_HASH,
    COM_MEMPOOL_CHECK_ERR_INCORRECT_HASH_STR,
    COM_MEMPOOL_CHECK_ERR_DATUM_NOT_FIND,
    COM_MEMPOOL_CHECK_ERR_VALUE_NOT_FIND
}cmd_mempool_check_err_list_t;

/**
 * @brief _cmd_mempool_check
 * @param a_net
 * @param a_chain
 * @param a_datum_hash
 * @param a_hash_out_type
 * @param a_str_reply
 * @return int
 */
int _cmd_mempool_check(dap_chain_net_t *a_net, dap_chain_t *a_chain, const char *a_datum_hash, const char *a_hash_out_type, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;

    if (!a_net || !a_datum_hash) {
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_CHECK_ERR_CAN_NOT_FIND_NET, "Error! Both -net <network_name> "
                                                                       "and -datum <data_hash> parameters are required.");
        return COM_MEMPOOL_CHECK_ERR_CAN_NOT_FIND_NET;
    }
    dap_chain_datum_t *l_datum = NULL;
    char *l_chain_name = a_chain ? a_chain->name : NULL;
    bool l_found_in_chains = false;
    int l_ret_code = 0;
    dap_hash_fast_t l_atom_hash = {};
    // FIND in chain
    {
        //
        dap_hash_fast_t l_datum_hash;
        if (dap_chain_hash_fast_from_hex_str(a_datum_hash, &l_datum_hash)) {
            dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_CHECK_ERR_INCORRECT_HASH_STR,
                                    "Incorrect hash string %s", a_datum_hash);
            return COM_MEMPOOL_CHECK_ERR_INCORRECT_HASH_STR;
        }
        if (a_chain)
            l_datum = a_chain->callback_datum_find_by_hash(a_chain, &l_datum_hash, &l_atom_hash, &l_ret_code);
        else {
            dap_chain_t *it = NULL;
            DL_FOREACH(a_net->pub.chains, it) {
                l_datum = it->callback_datum_find_by_hash(it, &l_datum_hash, &l_atom_hash, &l_ret_code);
                if (l_datum) {
                    l_chain_name = it->name;
                    break;
                }
            }
        }
        if (l_datum)
            l_found_in_chains = true;
    }
    //  FIND in mempool
    bool l_hole = false;
    if (!l_found_in_chains) {
        dap_store_obj_t *l_store_obj = NULL;
        if (a_chain) {
            l_store_obj = s_com_mempool_check_datum_in_chain(a_chain, a_datum_hash);
        } else {
            dap_chain_t *it = NULL;
            DL_FOREACH(a_net->pub.chains, it) {
                l_store_obj = s_com_mempool_check_datum_in_chain(it, a_datum_hash);
                if (l_store_obj) {
                    l_chain_name = it->name;
                    break;
                }
            }
        }
        if (l_store_obj && l_store_obj->value) {
            l_hole = DAP_FLAG_CHECK(l_store_obj->flags, DAP_GLOBAL_DB_RECORD_DEL);
            if (l_hole) {
                l_ret_code = strtol((const char*)l_store_obj->value, NULL, 10);
            } else {
                l_datum = DAP_DUP_SIZE(l_store_obj->value, l_store_obj->value_len);
            }
            dap_store_obj_free_one(l_store_obj);
        }
    }
    json_object *l_jobj_datum = json_object_new_object();
    json_object *l_datum_hash = json_object_new_string(a_datum_hash);
    json_object *l_net_obj = json_object_new_string(a_net->pub.name);
    if (!l_jobj_datum || !l_datum_hash || !l_net_obj){
        json_object_put(l_jobj_datum);
        json_object_put(l_datum_hash);
        json_object_put(l_net_obj);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    json_object *l_chain_obj;
    if(l_chain_name) {
        l_chain_obj = json_object_new_string(l_chain_name);
        if (!l_chain_obj) {
            json_object_put(l_jobj_datum);
            json_object_put(l_datum_hash);
            json_object_put(l_net_obj);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
    } else
        l_chain_obj = json_object_new_null();
    json_object_object_add(l_jobj_datum, a_version == 1 ? "hash" : "datum_hash", l_datum_hash);
    json_object_object_add(l_jobj_datum, "net", l_net_obj);
    json_object_object_add(l_jobj_datum, "chain", l_chain_obj);
    json_object *l_find_bool;
    if (l_datum || l_hole) {
        l_find_bool = json_object_new_boolean(TRUE);
        json_object *l_find_chain_or_mempool = json_object_new_string(l_found_in_chains ? "chain" : "mempool");
        if (!l_find_chain_or_mempool || !l_find_bool) {
            json_object_put(l_find_chain_or_mempool);
            json_object_put(l_find_bool);
            json_object_put(l_jobj_datum);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_object_add(l_jobj_datum, "find", l_find_bool);
        json_object_object_add(l_jobj_datum, "source", l_find_chain_or_mempool);
        if (l_found_in_chains) {
            char l_atom_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(&l_atom_hash, l_atom_hash_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
            json_object *l_obj_atom = json_object_new_object();
            json_object *l_jobj_atom_hash = json_object_new_string(l_atom_hash_str);
            json_object *l_jobj_atom_err = json_object_new_string(dap_ledger_check_error_str(l_ret_code));
            if (!l_obj_atom || !l_jobj_atom_hash || !l_jobj_atom_err) {
                json_object_put(l_jobj_datum);
                json_object_put(l_obj_atom);
                json_object_put(l_jobj_atom_hash);
                json_object_put(l_jobj_atom_err);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            json_object_object_add(l_obj_atom, a_version == 1 ? "hash" : "atom_hash", l_jobj_atom_hash);
            json_object_object_add(l_obj_atom, "ledger_response_code", l_jobj_atom_err);
            json_object_object_add(l_jobj_datum, "atom", l_obj_atom);
        }
        if (l_hole) {
            json_object_object_add(l_jobj_datum, "status", json_object_new_string("hole"));
            json_object_object_add(l_jobj_datum, "ledger_response_code", json_object_new_string(dap_ledger_check_error_str(l_ret_code)));
            json_object_array_add(*a_json_arr_reply, l_jobj_datum);
            return 0;
        }
        json_object *l_datum_obj_inf = json_object_new_object();
        dap_chain_datum_dump_json(*a_json_arr_reply, l_datum_obj_inf, l_datum, a_hash_out_type, a_net->pub.id, true, a_version);
        if (!l_datum_obj_inf) {
            if (!l_found_in_chains)
                DAP_DELETE(l_datum);
            json_object_put(l_jobj_datum);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_JSON_RPC_ERR_CODE_SERIALIZATION_DATUM_TO_JSON,
                                    "Failed to serialize datum to JSON.");
            return DAP_JSON_RPC_ERR_CODE_SERIALIZATION_DATUM_TO_JSON;
        }
        json_object_object_add(l_jobj_datum, "datum", l_datum_obj_inf);
        if (!l_found_in_chains)
            DAP_DELETE(l_datum);
        json_object_array_add(*a_json_arr_reply, l_jobj_datum);
        return 0;
    } else {
        l_find_bool = json_object_new_boolean(FALSE);
        if (!l_find_bool) {
            json_object_put(l_jobj_datum);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_object_add(l_jobj_datum, "find", l_find_bool);
        json_object_array_add(*a_json_arr_reply, l_jobj_datum);
        return COM_MEMPOOL_CHECK_ERR_DATUM_NOT_FIND;
    }
}

typedef enum cmd_mempool_proc_list_error{
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_NODE_ROLE_NOT_FULL = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_GET_DATUM_HASH_FROM_STR,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_DATUM_CORRUPT_SIZE_DATUM_NOT_EQUALS_SIZE_RECORD,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_GROUP_NAME,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_FIND_DATUM,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_CONVERT_DATUM_HASH_TO_DIGITAL_FORM,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_REAL_HASH_DATUM_DOES_NOT_MATCH_HASH_DATA_STRING,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_FALSE_VERIFY,
    DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_MOVE_TO_NO_CONCENSUS_FROM_MEMPOOL

}cmd_mempool_proc_list_error_t;

/**
 * @brief _cmd_mempool_proc
 * process mempool datum
 * @param a_net
 * @param a_chain
 * @param a_datum_hash
 * @param a_str_reply
 * @return
 */
int _cmd_mempool_proc(dap_chain_net_t *a_net, dap_chain_t *a_chain, const char *a_datum_hash, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    // If full or light it doesnt work
    if(dap_chain_net_get_role(a_net).enums>= NODE_ROLE_FULL){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_NODE_ROLE_NOT_FULL,
                               "Need master node role or higher for network %s to process this command", a_net->pub.name);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_NODE_ROLE_NOT_FULL;
    }
    dap_chain_t *l_chain = !a_chain ? s_get_chain_with_datum(a_net, a_datum_hash) : a_chain;

    int ret = 0;
    char *l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(l_chain);
    if (!l_gdb_group_mempool){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_GROUP_NAME,
                               "Failed to get mempool group name on network %s", a_net->pub.name);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_GROUP_NAME;
    }
    size_t l_datum_size=0;

    dap_chain_datum_t * l_datum = (dap_chain_datum_t*)dap_global_db_get_sync(l_gdb_group_mempool, a_datum_hash,
                                                                             &l_datum_size, NULL, NULL );
    size_t l_datum_size2 = l_datum? dap_chain_datum_size( l_datum): 0;
    if (l_datum_size != l_datum_size2) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_DATUM_CORRUPT_SIZE_DATUM_NOT_EQUALS_SIZE_RECORD, "Error! Corrupted datum %s, size by datum headers is %zd when in mempool is only %zd bytes",
                                            a_datum_hash, l_datum_size2, l_datum_size);
        DAP_DELETE(l_gdb_group_mempool);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_DATUM_CORRUPT_SIZE_DATUM_NOT_EQUALS_SIZE_RECORD;
    }
    if (!l_datum) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_FIND_DATUM,
                               "Error! Can't find datum %s", a_datum_hash);
        DAP_DELETE(l_gdb_group_mempool);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_FIND_DATUM;
    }
    dap_hash_fast_t l_datum_hash, l_real_hash;
    if (dap_chain_hash_fast_from_hex_str(a_datum_hash, &l_datum_hash)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_CONVERT_DATUM_HASH_TO_DIGITAL_FORM,
                               "Error! Can't convert datum hash string %s to digital form",
                               a_datum_hash);
        DAP_DELETE(l_gdb_group_mempool);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_CONVERT_DATUM_HASH_TO_DIGITAL_FORM;
    }
    dap_chain_datum_calc_hash(l_datum, &l_real_hash);
    if (!dap_hash_fast_compare(&l_datum_hash, &l_real_hash)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_REAL_HASH_DATUM_DOES_NOT_MATCH_HASH_DATA_STRING,
                               "Error! Datum's real hash doesn't match datum's hash string %s",
                               a_datum_hash);
        DAP_DELETE(l_gdb_group_mempool);
        return DAP_COM_MEMPOOL_PROC_LIST_ERROR_REAL_HASH_DATUM_DOES_NOT_MATCH_HASH_DATA_STRING;
    }
    char buf[DAP_TIME_STR_SIZE];
    dap_time_t l_ts_create = (dap_time_t)l_datum->header.ts_create;
    const char *l_type = NULL;
    DAP_DATUM_TYPE_STR(l_datum->header.type_id, l_type);
    json_object *l_jobj_res = json_object_new_object();
    json_object *l_jobj_datum = json_object_new_object();
    json_object *l_jobj_hash = json_object_new_string(a_datum_hash);
    json_object *l_jobj_type = json_object_new_string(l_type);
    json_object *l_jobj_ts_created = json_object_new_object();
    json_object *l_jobj_ts_created_time_stamp = json_object_new_uint64(l_ts_create);
    int l_res = dap_time_to_str_rfc822(buf, DAP_TIME_STR_SIZE, l_ts_create);
    if (l_res < 0 || !l_jobj_ts_created || !l_jobj_ts_created_time_stamp || !l_jobj_type ||
        !l_jobj_hash || !l_jobj_datum || !l_jobj_res) {
        json_object_put(l_jobj_res);
        json_object_put(l_jobj_datum);
        json_object_put(l_jobj_hash);
        json_object_put(l_jobj_type);
        json_object_put(l_jobj_ts_created);
        json_object_put(l_jobj_ts_created_time_stamp);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    json_object *l_jobj_ts_created_str = json_object_new_string(buf);
    json_object *l_jobj_data_size = json_object_new_uint64(l_datum->header.data_size);
    if (!l_jobj_ts_created_str || !l_jobj_data_size) {
        json_object_put(l_jobj_res);
        json_object_put(l_jobj_datum);
        json_object_put(l_jobj_hash);
        json_object_put(l_jobj_type);
        json_object_put(l_jobj_ts_created);
        json_object_put(l_jobj_ts_created_time_stamp);
        json_object_put(l_jobj_ts_created_str);
        json_object_put(l_jobj_data_size);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    json_object_object_add(l_jobj_datum, a_version == 1 ? "hash" : "datum_hash", l_jobj_hash);
    json_object_object_add(l_jobj_datum, a_version == 1 ? "type" : "datum_type", l_jobj_type);
    json_object_object_add(l_jobj_ts_created, "time_stamp", l_jobj_ts_created_time_stamp);
    json_object_object_add(l_jobj_ts_created, "str", l_jobj_ts_created_str);
    json_object_object_add(l_jobj_datum, "ts_created", l_jobj_ts_created);
    json_object_object_add(l_jobj_datum, "data_size", l_jobj_data_size);
    json_object_object_add(l_jobj_res, "datum", l_jobj_datum);
    json_object *l_jobj_verify = json_object_new_object();
    if (!l_jobj_verify) {
        json_object_put(l_jobj_res);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    int l_verify_datum = dap_chain_net_verify_datum_for_add(l_chain, l_datum, &l_datum_hash);
    if (l_verify_datum){
        json_object *l_jobj_verify_err = json_object_new_string(dap_chain_net_verify_datum_err_code_to_str(l_datum, l_verify_datum));
        json_object *l_jobj_verify_status = json_object_new_boolean(FALSE);
        if (!l_jobj_verify_status || !l_jobj_verify_err) {
            json_object_put(l_jobj_verify_status);
            json_object_put(l_jobj_verify_err);
            json_object_put(l_jobj_verify);
            json_object_put(l_jobj_res);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_object_add(l_jobj_verify, a_version == 1 ? "isProcessed" : "processed", l_jobj_verify_status);
        json_object_object_add(l_jobj_verify, "error", l_jobj_verify_err);
        ret = DAP_COM_MEMPOOL_PROC_LIST_ERROR_FALSE_VERIFY;
    } else {
        if (l_chain->callback_add_datums) {
            if (l_chain->callback_add_datums(l_chain, &l_datum, 1) == 0) {
                json_object *l_jobj_verify_status = json_object_new_boolean(FALSE);
                if (!l_jobj_verify_status) {
                    json_object_put(l_jobj_verify_status);
                    json_object_put(l_jobj_verify);
                    json_object_put(l_jobj_res);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_verify, a_version == 1 ? "isProcessed" : "processed", l_jobj_verify_status);
                ret = DAP_COM_MEMPOOL_PROC_LIST_ERROR_FALSE_VERIFY;
            } else {
                json_object *l_jobj_verify_status = json_object_new_boolean(TRUE);
                if (!l_jobj_verify_status) {
                    json_object_put(l_jobj_verify);
                    json_object_put(l_jobj_res);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_verify, a_version == 1 ? "isProcessed" : "processed", l_jobj_verify_status);
                if (false) { //dap_global_db_del_sync(l_gdb_group_mempool, a_datum_hash)){
                    json_object *l_jobj_wrn_text = json_object_new_string("Can't delete datum from mempool!");
                    if (!l_jobj_wrn_text) {
                        json_object_put(l_jobj_verify);
                        json_object_put(l_jobj_res);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_object_add(l_jobj_verify, "warning", l_jobj_wrn_text);
                } else {
                    json_object *l_jobj_text = json_object_new_string("Removed datum from mempool.");
                    if (!l_jobj_text) {
                        json_object_put(l_jobj_verify);
                        json_object_put(l_jobj_res);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_object_add(l_jobj_verify, "notice", l_jobj_text);
                }
            }
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_MOVE_TO_NO_CONCENSUS_FROM_MEMPOOL, "Error! Can't move to no-concensus chains from mempool");
            ret = DAP_COM_MEMPOOL_PROC_LIST_ERROR_CAN_NOT_MOVE_TO_NO_CONCENSUS_FROM_MEMPOOL;
        }
    }
    DAP_DELETE(l_gdb_group_mempool);
    json_object_object_add(l_jobj_res, "verify", l_jobj_verify);
    json_object_array_add(*a_json_arr_reply, l_jobj_res);
    return ret;
}


/**
 * @breif _cmd_mempool_proc_all
 * @param a_net
 * @param a_chain
 * @param a_str_reply
 * @return
 */
int _cmd_mempool_proc_all(dap_chain_net_t *a_net, dap_chain_t *a_chain, void **a_str_reply)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    if (!a_net || !a_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, -2, "The net and chain argument is not set");
        return -2;
    }

    json_object *l_ret = json_object_new_object();
    if (!l_ret){
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    if(!dap_chain_net_by_id(a_chain->net_id)) {
        char *l_warn_str = dap_strdup_printf("%s.%s: chain not found\n", a_net->pub.name,
                                             a_chain->name);
        if (!l_warn_str) {
            json_object_put(l_ret);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object *l_warn_obj = json_object_new_string(l_warn_str);
        DAP_DELETE(l_warn_str);
        if (!l_warn_obj){
            json_object_put(l_ret);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_object_add(l_ret, "warning", l_warn_obj);
    }

   dap_chain_node_mempool_process_all(a_chain, true);
    char *l_str_result = dap_strdup_printf("The entire mempool has been processed in %s.%s.",
                                           a_net->pub.name, a_chain->name);
    if (!l_str_result) {
        json_object_put(l_ret);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    json_object *l_obj_result = json_object_new_string(l_str_result);
    DAP_DEL_Z(l_str_result);
    if (!l_obj_result) {
        json_object_put(l_ret);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }
    json_object_object_add(l_ret, "result", l_obj_result);
    json_object_array_add(*a_json_arr_reply, l_obj_result);
    return 0;
}

typedef enum _cmd_mempool_dump_error_list{
    COM_DUMP_ERROR_LIST_CORRUPTED_SIZE = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    COM_DUMP_ERROR_CAN_NOT_FIND_DATUM,
    COM_DUMP_ERROR_NULL_IS_ARGUMENT_FUNCTION
}_cmd_mempool_dump_error_list_t;

int _cmd_mempool_dump_from_group(dap_chain_net_id_t a_net_id, const char *a_group_gdb, const char *a_datum_hash,
                                 const char *a_hash_out_type, json_object **a_json_arr_reply, int a_version, bool a_tx_to_json)
{
    size_t l_datum_size = 0;
    dap_chain_datum_t *l_datum = (dap_chain_datum_t *)dap_global_db_get_sync(a_group_gdb, a_datum_hash,
                                                         &l_datum_size, NULL, NULL );
    size_t l_datum_size2 = l_datum? dap_chain_datum_size( l_datum): 0;
    if (l_datum_size != l_datum_size2) {
        dap_json_rpc_error_add(*a_json_arr_reply, COM_DUMP_ERROR_LIST_CORRUPTED_SIZE, "Error! Corrupted datum %s, size by datum headers "
                                                                   "is %zd when in mempool is only %zd bytes",
                                 a_datum_hash, l_datum_size2, l_datum_size);
        return COM_DUMP_ERROR_LIST_CORRUPTED_SIZE;
    }
    if (!l_datum) {
        dap_json_rpc_error_add(*a_json_arr_reply, COM_DUMP_ERROR_LIST_CORRUPTED_SIZE, "Error! Can't find datum %s in %s", a_datum_hash, a_group_gdb);
        return COM_DUMP_ERROR_CAN_NOT_FIND_DATUM;
    }

    json_object *l_jobj_datum = json_object_new_object();
    if (a_tx_to_json && l_datum->header.type_id == DAP_CHAIN_DATUM_TX) {
        dap_chain_net_tx_to_json((dap_chain_datum_tx_t *)l_datum->data, l_jobj_datum);
    } else {
        dap_chain_datum_dump_json(*a_json_arr_reply, l_jobj_datum, l_datum, a_hash_out_type, a_net_id, true, a_version);
    }
    json_object_array_add(*a_json_arr_reply, l_jobj_datum);
    return 0;
}

int _cmd_mempool_dump(dap_chain_net_t *a_net, dap_chain_t *a_chain, const char *a_datum_hash, const char *a_hash_out_type, json_object **a_json_arr_reply, int a_version, bool a_tx_to_json)
{
    if (!a_net || !a_datum_hash || !a_hash_out_type) {
        dap_json_rpc_error_add(*a_json_arr_reply, COM_DUMP_ERROR_NULL_IS_ARGUMENT_FUNCTION, "The following arguments are not set: network,"
                                                                         " datum hash, and output hash type. "
                                                                         "Functions required for operation.");
        return COM_DUMP_ERROR_NULL_IS_ARGUMENT_FUNCTION;
    }
    if (a_chain) {
        char *l_group_mempool = dap_chain_net_get_gdb_group_mempool_new(a_chain);
        _cmd_mempool_dump_from_group(a_net->pub.id, l_group_mempool, a_datum_hash, a_hash_out_type, a_json_arr_reply, a_version, a_tx_to_json);
        DAP_DELETE(l_group_mempool);
    } else {
        dap_chain_t *l_chain = NULL;
        DL_FOREACH(a_net->pub.chains, l_chain){
            char *l_group_mempool = dap_chain_net_get_gdb_group_mempool_new(l_chain);
            if (!_cmd_mempool_dump_from_group(a_net->pub.id, l_group_mempool, a_datum_hash, a_hash_out_type, a_json_arr_reply, a_version, a_tx_to_json)){
                DAP_DELETE(l_group_mempool);
                break;
            }
            DAP_DELETE(l_group_mempool);
        }
    }
    return 0;
}

int com_mempool(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;
    dap_chain_net_t *l_net = NULL;
    dap_chain_t *l_chain = NULL;
    enum _subcmd {SUBCMD_LIST, SUBCMD_PROC, SUBCMD_PROC_ALL, SUBCMD_DELETE, SUBCMD_ADD_CA, SUBCMD_CHECK, SUBCMD_DUMP,
            SUBCMD_COUNT};
    enum _subcmd l_cmd = 0;
    if (a_argv[1]) {
        if (!dap_strcmp(a_argv[1], "list")) {
            l_cmd = SUBCMD_LIST;
        } else if (!dap_strcmp(a_argv[1], "proc")) {
            l_cmd = SUBCMD_PROC;
        } else if (!dap_strcmp(a_argv[1], "proc_all")) {
            l_cmd = SUBCMD_PROC_ALL;
        } else if (!dap_strcmp(a_argv[1], "delete")) {
            l_cmd = SUBCMD_DELETE;
        } else if (!dap_strcmp(a_argv[1], "add_ca")) {
            l_cmd = SUBCMD_ADD_CA;
        } else if (!dap_strcmp(a_argv[1], "dump")) {
            l_cmd = SUBCMD_DUMP;
        } else if (!dap_strcmp(a_argv[1], "check")) {
            l_cmd = SUBCMD_CHECK;
        } else if (!dap_strcmp(a_argv[1], "count")) {
            l_cmd = SUBCMD_COUNT;
        } else {
            char *l_str_err = dap_strdup_printf("Invalid sub command specified. Sub command %s "
                                                           "is not supported.", a_argv[1]);
            if (!l_str_err) {
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return -1;
            }
            json_object *l_jobj_str_err = json_object_new_string(l_str_err);
            DAP_DELETE(l_str_err);
            if (!l_jobj_str_err) {
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return -1;
            }
            json_object_array_add(*a_json_arr_reply, l_jobj_str_err);
            return -2;
        }
    }
    int cmd_parse_status = dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index, a_argc, a_argv, &l_chain, &l_net, CHAIN_TYPE_INVALID);
    if (cmd_parse_status != 0){
        dap_json_rpc_error_add(*a_json_arr_reply, cmd_parse_status, "Request parsing error (code: %d)", cmd_parse_status);
            return cmd_parse_status;
    }
    const char *l_hash_out_type = "hex";
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    const char *l_datum_hash_in = NULL;
    char *l_datum_hash = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-datum", &l_datum_hash_in);
    if (l_datum_hash_in) {
        if(dap_strncmp(l_datum_hash_in, "0x", 2) && dap_strncmp(l_datum_hash_in, "0X", 2)) {
            l_datum_hash = dap_enc_base58_to_hex_str_from_str(l_datum_hash_in);
        } else
            l_datum_hash = dap_strdup(l_datum_hash_in);
        if (!l_datum_hash) {
            dap_json_rpc_error_add(*a_json_arr_reply, -4, "Can't convert hash string %s to hex string", l_datum_hash_in);
            return -4;
        }
    }
    int ret = -100;
    switch (l_cmd) {
        case SUBCMD_LIST: {
            if (!l_net) {
                dap_json_rpc_error_add(*a_json_arr_reply, -5, "The command does not include the net parameter. Please specify the "
                                           "parameter something like this mempool list -net <net_name>");
                return -5;
            }
            json_object *obj_ret = json_object_new_object();
            json_object *obj_net = json_object_new_string(l_net->pub.name);
            if (!obj_ret || !obj_net) {
                json_object_put(obj_ret);
                json_object_put(obj_net);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return -1;
            }
            json_object_object_add(obj_ret, "net", obj_net);
            const char *l_wallet_addr = NULL;
            if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_wallet_addr) && !l_wallet_addr) {
                json_object *l_jobj_err = json_object_new_string("Parameter '-addr' require <addr>");
                if (!l_jobj_err) {
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return -1;
                }
                json_object_array_add(*a_json_arr_reply, l_jobj_err);
                return -3;
            }
            json_object *l_jobj_chains = json_object_new_array();
            if (!l_jobj_chains) {
                json_object_put(obj_ret);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return -1;
            }
            bool l_fast = (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "-brief") != -1) ? true : false;
            size_t l_limit = 0, l_offset = 0;
            const char *l_limit_str = NULL, *l_offset_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
            l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
            l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;
            if(l_chain) {
                s_com_mempool_list_print_for_chain(*a_json_arr_reply, l_net, l_chain, l_wallet_addr, l_jobj_chains, l_hash_out_type, l_fast, l_limit, l_offset, a_version);
            } else {
                DL_FOREACH(l_net->pub.chains, l_chain) {
                    s_com_mempool_list_print_for_chain(*a_json_arr_reply, l_net, l_chain, l_wallet_addr, l_jobj_chains, l_hash_out_type, l_fast, l_limit, l_offset, a_version);
                }
            }
            json_object_object_add(obj_ret, "chains", l_jobj_chains);
            json_object_array_add(*a_json_arr_reply, obj_ret);
            ret = 0;
        } break;
        case SUBCMD_PROC: {
            ret = _cmd_mempool_proc(l_net, l_chain, l_datum_hash, a_str_reply, a_version);
        } break;
        case SUBCMD_PROC_ALL: {
            ret = _cmd_mempool_proc_all(l_net, l_chain, a_str_reply);
        } break;
        case SUBCMD_DELETE: {
            if (l_datum_hash) {
                ret = _cmd_mempool_delete(l_net, l_chain, l_datum_hash, a_str_reply, a_version);
            } else {
                dap_json_rpc_error_add(*a_json_arr_reply, -3, "Error! %s requires -datum <datum hash> option", a_argv[0]);
                ret = -3;
            }
        } break;
        case SUBCMD_ADD_CA: {
            const char *l_ca_name  = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-ca_name", &l_ca_name);
            if (!l_ca_name) {
                dap_json_rpc_error_add(*a_json_arr_reply, -3, "mempool add_ca requires parameter '-ca_name' to specify the certificate name");
                ret = -3;
            }
            dap_cert_t *l_cert = dap_cert_find_by_name(l_ca_name);
            if (!l_cert) {
                dap_json_rpc_error_add(*a_json_arr_reply, -4, "Cert with name '%s' not found.", l_ca_name);
                ret = -4;
            }
            ret = _cmd_mempool_add_ca(l_net, l_chain, l_cert, a_str_reply);
            DAP_DELETE(l_cert);
        } break;
        case SUBCMD_CHECK: {
            ret = _cmd_mempool_check(l_net, l_chain, l_datum_hash, l_hash_out_type, a_str_reply, a_version);
        } break;
        case SUBCMD_DUMP: {
            if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx_to_json", NULL)) {
                ret = _cmd_mempool_dump(l_net, l_chain, l_datum_hash, l_hash_out_type, a_json_arr_reply, a_version, true);
            } else {
                ret = _cmd_mempool_dump(l_net, l_chain, l_datum_hash, l_hash_out_type, a_json_arr_reply, a_version, false);
            }
        } break;
        case SUBCMD_COUNT: {
            char *l_mempool_group;
            json_object *obj_ret = json_object_new_object();
            json_object *obj_net = json_object_new_string(l_net->pub.name);
            if (!obj_ret || !obj_net) {
                json_object_put(obj_ret);
                json_object_put(obj_net);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            json_object_object_add(obj_ret, "net", obj_net);
            json_object *l_jobj_chains = json_object_new_array();
            if (!l_jobj_chains) {
                json_object_put(obj_ret);
                dap_json_rpc_allocation_error(*a_json_arr_reply);
                return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
            }
            if(l_chain) {
                l_mempool_group = dap_chain_net_get_gdb_group_mempool_new(l_chain);
                // Count via the driver instead of loading every datum; without holes, i.e. only live
                // records, as the former dap_global_db_get_all_sync() did - deleted mempool datums
                // stay in the table as tombstones until GDB cleanup.
                size_t l_objs_count = dap_global_db_driver_count(l_mempool_group, c_dap_global_db_driver_hash_blank, false);
                DAP_DELETE(l_mempool_group);
                json_object *l_jobj_chain = json_object_new_object();
                json_object *l_jobj_chain_name = json_object_new_string(l_chain->name);
                json_object *l_jobj_count = json_object_new_uint64(l_objs_count);
                if (!l_jobj_chain || !l_jobj_chain_name || !l_jobj_count) {
                    json_object_put(l_jobj_chains);
                    json_object_put(l_jobj_chain);
                    json_object_put(l_jobj_chain_name);
                    json_object_put(l_jobj_count);
                    json_object_put(obj_ret);
                    dap_json_rpc_allocation_error(*a_json_arr_reply);
                    return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                }
                json_object_object_add(l_jobj_chain, "name", l_jobj_chain_name);
                json_object_object_add(l_jobj_chain, "count", l_jobj_count);
                json_object_array_add(l_jobj_chains, l_jobj_chain);
            } else {
                DL_FOREACH(l_net->pub.chains, l_chain) {
                    l_mempool_group = dap_chain_net_get_gdb_group_mempool_new(l_chain);
                    size_t l_objs_count = dap_global_db_driver_count(l_mempool_group, c_dap_global_db_driver_hash_blank, false);
                    DAP_DELETE(l_mempool_group);
                    json_object *l_jobj_chain = json_object_new_object();
                    json_object *l_jobj_chain_name = json_object_new_string(l_chain->name);
                    json_object *l_jobj_count = json_object_new_uint64(l_objs_count);
                    if (!l_jobj_chain || !l_jobj_chain_name || !l_jobj_count) {
                        json_object_put(l_jobj_chains);
                        json_object_put(l_jobj_chain);
                        json_object_put(l_jobj_chain_name);
                        json_object_put(l_jobj_count);
                        json_object_put(obj_ret);
                        dap_json_rpc_allocation_error(*a_json_arr_reply);
                        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
                    }
                    json_object_object_add(l_jobj_chain, "name", l_jobj_chain_name);
                    json_object_object_add(l_jobj_chain, "count", l_jobj_count);
                    json_object_array_add(l_jobj_chains, l_jobj_chain);
                }
            }
            json_object_object_add(obj_ret, "chains", l_jobj_chains);
            json_object_array_add(*a_json_arr_reply, obj_ret);
            ret = 0;
        } break;
    }
    DAP_DEL_Z(l_datum_hash);
    return ret;
}

typedef enum _s_where_search{
    ALL,
    CHAINS,
    MEMPOOL
}_s_where_search_t;

void _cmd_find_type_decree_in_chain(json_object *a_out, dap_chain_t *a_chain, uint16_t a_decree_type, _s_where_search_t a_where, const char *a_hash_out_type, int a_version) {
    json_object *l_common_decree_arr = json_object_new_array();
    json_object *l_service_decree_arr = json_object_new_array();
    if (a_where == ALL || a_where == CHAINS) {
        dap_chain_cell_t *l_cell, *l_iter_tmp;
        HASH_ITER(hh, a_chain->cells, l_cell, l_iter_tmp) {
            dap_chain_atom_iter_t *l_atom_iter = l_cell->chain->callback_atom_iter_create(l_cell->chain, l_cell->id,
                                                                                          NULL);
            dap_chain_atom_ptr_t l_atom;
            size_t l_atom_size = 0;
            for (l_atom = l_cell->chain->callback_atom_iter_get(l_atom_iter, DAP_CHAIN_ITER_OP_FIRST, &l_atom_size);
                 l_atom && l_atom_size;
                 l_atom = l_cell->chain->callback_atom_iter_get(l_atom_iter, DAP_CHAIN_ITER_OP_NEXT, &l_atom_size)) {
                size_t l_datum_count = 0;
                dap_chain_datum_t **l_datums = l_cell->chain->callback_atom_get_datums(l_atom, l_atom_size,
                                                                                       &l_datum_count);
                char l_buff_ts[50] = {'\0'};
                dap_time_to_str_rfc822(l_buff_ts, 50, l_atom_iter->cur_ts);
                for (size_t i = 0; i < l_datum_count; i++) {
                    // Bug fix: l_datums[i] already selects the i-th datum pointer into
                    // l_datum; indexing it again as l_datum[i] treated it as an array of
                    // dap_chain_datum_t starting at that pointer, reading i structs past the
                    // actual datum for every i>0 - an out-of-bounds/garbage read.
                    dap_chain_datum_t *l_datum = l_datums[i];
                    if (l_datum->header.type_id != DAP_CHAIN_DATUM_DECREE) continue;
                    dap_chain_datum_decree_t *l_decree = (dap_chain_datum_decree_t *) l_datum->data;
                    if (l_decree->header.sub_type == a_decree_type) {
                        json_object *l_jobj_atom = json_object_new_object();
                        json_object *l_jobj_atom_create = json_object_new_string(l_buff_ts);
                        json_object *l_jobj_atom_hash = json_object_new_string(
                                !dap_strcmp(a_hash_out_type, "base58") ?
                                dap_enc_base58_encode_hash_to_str_static(l_atom_iter->cur_hash) :
                                dap_hash_fast_to_str_static(l_atom_iter->cur_hash));
                        json_object_object_add(l_jobj_atom, a_version == 1 ? "hash" : "atom_hash", l_jobj_atom_hash);
                        json_object_object_add(l_jobj_atom, "created", l_jobj_atom_create);
                        json_object *l_jobj_decree = json_object_new_object();
                        size_t l_decree_size = dap_chain_datum_decree_get_size(l_decree);
                        dap_chain_datum_decree_dump_json(l_jobj_decree, l_decree, l_decree_size, a_hash_out_type, a_version);
                        json_object *l_obj_source = json_object_new_object();
                        json_object_object_add(l_obj_source, "atom", l_jobj_atom);
                        json_object_object_add(l_jobj_decree, "source", l_obj_source);
                        (l_decree->header.type == DAP_CHAIN_DATUM_DECREE_TYPE_COMMON) ?
                            json_object_array_add(l_common_decree_arr, l_jobj_decree) :
                            json_object_array_add(l_service_decree_arr, l_jobj_decree);
                    }
                }
            }
            l_cell->chain->callback_atom_iter_delete(l_atom_iter);
        }
    }
    if (a_where == ALL || a_where == MEMPOOL) {
        char *l_gdb_group_mempool = dap_chain_net_get_gdb_group_mempool_new(a_chain);
        size_t l_mempool_count = 0;
        dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_gdb_group_mempool, &l_mempool_count);
        for (size_t i = 0; i < l_mempool_count; i++) {
            dap_chain_datum_t *l_datum = (dap_chain_datum_t *) (l_objs[i].value);
            if (l_datum->header.type_id != DAP_CHAIN_DATUM_DECREE) continue;
            dap_chain_datum_decree_t *l_decree = (dap_chain_datum_decree_t *) l_datum->data;
            if (l_decree->header.sub_type == a_decree_type) {
                json_object *l_jobj_decree = json_object_new_object();
                size_t l_decree_size = dap_chain_datum_decree_get_size(l_decree);
                dap_chain_datum_decree_dump_json(l_jobj_decree, l_decree, l_decree_size, a_hash_out_type, a_version);
                json_object_object_add(l_jobj_decree, "source", json_object_new_string("mempool"));
                (l_decree->header.type == DAP_CHAIN_DATUM_DECREE_TYPE_COMMON) ?
                json_object_array_add(l_common_decree_arr, l_jobj_decree) :
                json_object_array_add(l_service_decree_arr, l_jobj_decree);
            }
        }
        dap_global_db_objs_delete(l_objs, l_mempool_count);
    }
    json_object_object_add(a_out, "common", l_common_decree_arr);
    json_object_object_add(a_out, "service", l_service_decree_arr);
}

int cmd_find(int a_argc, char **a_argv, void **a_reply, int a_version) {
    json_object **a_json_reply = (json_object **)a_reply;
    int arg_index = 1;
    dap_chain_net_t *l_net = NULL;
    dap_chain_t *l_chain = NULL;
    enum _subcmd {SUBCMD_DATUM, SUBCMD_ATOM, SUBCMD_DECREE};
    enum _subcmd l_cmd = 0;
    if (a_argv[1]) {
        if (!dap_strcmp(a_argv[1], "datum")) {
            l_cmd = SUBCMD_DATUM;
        } else if (!dap_strcmp(a_argv[1], "atom")) {
            l_cmd = SUBCMD_ATOM;
        } else if (!dap_strcmp(a_argv[1], "decree")) {
            l_cmd = SUBCMD_DECREE;
        } else {
            dap_json_rpc_error_add(*a_json_reply,DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD,"Invalid sub command specified. Sub command %s "
                                                "is not supported.", a_argv[1]);
            return DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD;
        }
    }
    int cmd_parse_status = dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_reply, &arg_index, a_argc, a_argv, &l_chain, &l_net, CHAIN_TYPE_INVALID);
    if (cmd_parse_status != 0){
        dap_json_rpc_error_add(*a_json_reply, cmd_parse_status, "Request parsing error (code: %d)", cmd_parse_status);
            return cmd_parse_status;
    }
    const char *l_hash_out_type = "hex";
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    switch (l_cmd) {
        case SUBCMD_DATUM: {
            const char *l_datum_hash = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_datum_hash);
            if (!l_datum_hash) {
                dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-datum", &l_datum_hash);
                if (!l_datum_hash) {
                    dap_json_rpc_error_add(*a_json_reply, DAP_CHAIN_NODE_CLI_FIND_ERR_HASH_IS_NOT_SPECIFIED,
                                           "The hash of the datum is not specified.");
                    return DAP_CHAIN_NODE_CLI_FIND_ERR_HASH_IS_NOT_SPECIFIED;
                }
            }
            return _cmd_mempool_check(l_net, l_chain, l_datum_hash, l_hash_out_type, a_reply, a_version);
        } break;
        case SUBCMD_ATOM: {
            const char *l_atom_hash_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hash", &l_atom_hash_str);
            dap_hash_fast_t l_atom_hash = {0};
            if (!l_atom_hash_str) {
                dap_json_rpc_error_add(*a_json_reply, DAP_CHAIN_NODE_CLI_FIND_ERR_HASH_IS_NOT_SPECIFIED, "The hash of the atom is not specified.");
                return DAP_CHAIN_NODE_CLI_FIND_ERR_HASH_IS_NOT_SPECIFIED;
            }
            if (dap_chain_hash_fast_from_str(l_atom_hash_str, &l_atom_hash)) {
                dap_json_rpc_error_add(*a_json_reply, DAP_CHAIN_NODE_CLI_FIND_ERR_PARSE_HASH, "Failed to convert the value '%s' to a hash.", l_atom_hash_str);
                return DAP_CHAIN_NODE_CLI_FIND_ERR_PARSE_HASH;
            }
            json_object *l_obj_atom = json_object_new_object();
            json_object *l_obj_atom_hash = json_object_new_string(l_atom_hash_str);
            json_object_object_add(l_obj_atom, a_version == 1 ? "hash" : "atom_hash", l_obj_atom_hash);
            dap_chain_atom_ptr_t l_atom_ptr = NULL;
            size_t l_atom_size = 0;
            if (l_chain) {
                l_atom_ptr = dap_chain_get_atom_by_hash(l_chain, &l_atom_hash, &l_atom_size);
            } else {
                for (l_chain = l_net->pub.chains ; l_chain; l_chain = l_chain->next){
                    l_atom_ptr = dap_chain_get_atom_by_hash(l_chain, &l_atom_hash, &l_atom_size);
                    if (l_atom_ptr) break;
                }
            }
            json_object *l_obj_source = NULL;
            json_object *l_jobj_find = NULL;
            if (l_atom_ptr) {
                l_obj_source = json_object_new_object();
                json_object *l_obj_net = json_object_new_string(l_net->pub.name);
                json_object *l_obj_chain = json_object_new_string(l_chain->name);
                json_object_object_add(l_obj_source, "net", l_obj_net);
                json_object_object_add(l_obj_source, "chain", l_obj_chain);
                l_jobj_find = json_object_new_boolean(TRUE);
                json_object_object_add(l_obj_atom, "source", l_obj_source);
                json_object_object_add(l_obj_atom, "dump", l_chain->callback_atom_dump_json(a_json_reply, l_chain, l_atom_ptr, l_atom_size, l_hash_out_type, a_version));
            } else {
                l_jobj_find = json_object_new_boolean(FALSE);
            }
            json_object_object_add(l_obj_atom, "find", l_jobj_find);
            json_object_array_add(*a_json_reply, l_obj_atom);
        } break;
        case SUBCMD_DECREE: {
            const char* l_type_decre_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-type", &l_type_decre_str);
            if (!l_type_decre_str){
                dap_json_rpc_error_add(*a_json_reply, DAP_CHIAN_NODE_CLI_FIND_ERR_SUBTYPE_DECREE_IS_NOT_SPECIFIED,
                                       "The type of decree you are looking for is not specified.");
                return DAP_CHIAN_NODE_CLI_FIND_ERR_SUBTYPE_DECREE_IS_NOT_SPECIFIED;
            }
            uint16_t l_subtype_decree = dap_chain_datum_decree_type_from_str(l_type_decre_str);
            if (!l_subtype_decree) {
                dap_json_rpc_error_add(*a_json_reply, DAP_CHAIN_NODE_CLI_FIND_ERR_UNKNOWN_SUBTYPE_DECREE,
                                       "There is no decree of type '%s'.", l_type_decre_str);
                return DAP_CHAIN_NODE_CLI_FIND_ERR_UNKNOWN_SUBTYPE_DECREE;
            }
            const char *l_with_type_str = NULL;
            const char *l_where_str = NULL;
            dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-where", &l_where_str);
            _s_where_search_t l_where = ALL;
            if (l_where_str) {
                if (!dap_strcmp(l_where_str, "chains")) {
                    l_where = CHAINS;
                } else if (!dap_strcmp(l_where_str, "mempool")) {
                    l_where = MEMPOOL;
                } else {
                    dap_json_rpc_error_add(*a_json_reply, DAP_CHAIN_NODE_CLI_FIND_ERR_UNKNOWN_PARAMETR_WHERE,
                                       "'%s' is not a valid place to look. Use mempool or chains.",
                                           l_where_str);
                    return DAP_CHAIN_NODE_CLI_FIND_ERR_UNKNOWN_PARAMETR_WHERE;
                }
            }
            json_object *l_obj = json_object_new_object();
            json_object_object_add(l_obj, a_version == 1 ? "type" : "decree_type", json_object_new_string(l_type_decre_str));
            json_object *l_jobj_chains = json_object_new_object();
            if (l_chain) {
                json_object *l_jobj_data = json_object_new_object();
                _cmd_find_type_decree_in_chain(l_jobj_data, l_chain, l_subtype_decree, l_where, l_hash_out_type, a_version);
                json_object_object_add(l_jobj_chains, l_chain->name, l_jobj_data);
            } else {
                for (l_chain = l_net->pub.chains; l_chain; l_chain = l_chain->next) {
                    json_object *l_jobj_data = json_object_new_object();
                    _cmd_find_type_decree_in_chain(l_jobj_data, l_chain, l_subtype_decree, l_where, l_hash_out_type, a_version);
                    json_object_object_add(l_jobj_chains, l_chain->name, l_jobj_data);
                }
            }
            json_object_object_add(l_obj, "chains", l_jobj_chains);
            json_object_array_add(*a_json_reply, l_obj);
        } break;
    }
    return DAP_CHAIN_NODE_CLI_FIND_OK;
}

/**
 * @brief
 *
 * @param a_tx_address
 * @param l_tsd_list
 * @param l_tsd_total_size
 * @param flag
 * @return dap_list_t*
 */
dap_list_t* s_parse_wallet_addresses(const char *a_tx_address, dap_list_t *l_tsd_list, size_t *l_tsd_total_size, uint32_t flag)
{
    if (!a_tx_address){
       log_it(L_DEBUG,"a_tx_address is null");
       return l_tsd_list;
    }

    char ** l_str_wallet_addr = NULL;
    l_str_wallet_addr = dap_strsplit(a_tx_address,",",0xffff);

    if (!l_str_wallet_addr){
       log_it(L_DEBUG,"Error in wallet addresses array parsing in tx_receiver_allowed parameter");
       return l_tsd_list;
    }

    while (l_str_wallet_addr && *l_str_wallet_addr){
        log_it(L_DEBUG,"Processing wallet address: %s", *l_str_wallet_addr);
        dap_chain_addr_t *addr_to = dap_chain_addr_from_str(*l_str_wallet_addr);
        if (addr_to){
            dap_tsd_t * l_tsd = dap_tsd_create(flag, addr_to, sizeof(dap_chain_addr_t));
            l_tsd_list = dap_list_append(l_tsd_list, l_tsd);
            *l_tsd_total_size += dap_tsd_size(l_tsd);
        }else{
            log_it(L_DEBUG,"Error in wallet address parsing");
        }
        l_str_wallet_addr++;
    }

    return l_tsd_list;
}

typedef struct _dap_cli_token_additional_params {
    const char* flags;
    const char* delegated_token_from;
    const char* total_signs_valid;
    const char *total_supply_change;
    const char* datum_type_allowed;
    const char* datum_type_blocked;
    const char* tx_receiver_allowed;
    const char* tx_receiver_blocked;
    const char* tx_sender_allowed;
    const char* tx_sender_blocked;
    uint16_t    parsed_flags;
    size_t      tsd_total_size;
    byte_t      *parsed_tsd;
} dap_cli_token_additional_params;

typedef struct _dap_sdk_cli_params {
    const char *hash_out_type;
    const char *chain_str;
    const char *net_str;
    const char *ticker;
    const char *type_str;
    const char *certs_str;
    dap_chain_t *chain;
    dap_chain_net_t *net;
    uint16_t type;
    uint16_t subtype;
    uint16_t signs_total;
    uint16_t signs_emission;
    uint256_t total_supply;
    const char* decimals_str;
    dap_cli_token_additional_params ext;
} dap_sdk_cli_params, *pdap_sdk_cli_params;

static int s_parse_common_token_decl_arg(int a_argc, char ** a_argv, json_object* a_json_arr_reply, dap_sdk_cli_params* a_params, bool a_update_token)
{
    a_params->type = DAP_CHAIN_DATUM_TOKEN_TYPE_DECL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-H", &a_params->hash_out_type);
    if(!a_params->hash_out_type)
        a_params->hash_out_type = "hex";
    if(dap_strcmp(a_params->hash_out_type,"hex") && dap_strcmp(a_params->hash_out_type,"base58")) {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_INTERNAL_COMMAND_PROCESSING,
                               "invalid parameter -H, valid values: -H <hex | base58>");
        return -DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_INTERNAL_COMMAND_PROCESSING;
    }

    int l_arg_index = 0;
    int l_res = dap_chain_node_cli_cmd_values_parse_net_chain_for_json(a_json_arr_reply, &l_arg_index, a_argc, a_argv,
                                                              &a_params->chain, &a_params->net, CHAIN_TYPE_TOKEN);

    if(!a_params->net || !a_params->chain)
        return l_res;    
    //net name
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-net", &a_params->net_str);
    //chainname
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-chain", &a_params->chain_str);
    //token_ticker
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-token", &a_params->ticker);
    // Token type
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-type", &a_params->type_str);

    if (a_update_token)
    {
        dap_chain_datum_token_t* l_current_token = dap_ledger_token_ticker_check(a_params->net->pub.ledger, a_params->ticker);
        if (!l_current_token) {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_LEDGER_TOKEN_TICKER,
                               "The updated token '%s' was not found in the '%s' network ledger.",
                a_params->ticker, a_params->net->pub.name);
            return -7;
        }
        a_params->type = DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE;
        a_params->subtype = l_current_token->subtype;
    } else if (a_params->type_str) {
        if (strcmp(a_params->type_str, "private") == 0) {
            a_params->type = a_update_token ? DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE : DAP_CHAIN_DATUM_TOKEN_TYPE_DECL; // 256
            a_params->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE;
        } else if (strcmp(a_params->type_str, "CF20") == 0) {
            a_params->type = a_update_token ? DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE : DAP_CHAIN_DATUM_TOKEN_TYPE_DECL; // 256
            a_params->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE;
        } else if (strcmp(a_params->type_str, "public_simple") == 0 && !a_update_token) {
            a_params->type = DAP_CHAIN_DATUM_TOKEN_TYPE_DECL;
            a_params->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PUBLIC; // 256
        } else  {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_UNKNOWN_TOKEN_TYPE,
                               "Unknown token type %s was specified. Supported types:\n"
                        "   private\n"
                        "   CF20\n"
                        "Default token type is CF20.\n", a_params->type_str);
            return -1;
        }
    }


    // Certificates thats will be used to sign currend datum token
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-certs", &a_params->certs_str);
    // Signs number thats own emissioncan't find
    const char* l_signs_total_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-signs_total", &l_signs_total_str);
    // Signs total
    char* l_tmp = NULL;
    if(l_signs_total_str){
        if((a_params->signs_total = (uint16_t) strtol(l_signs_total_str, &l_tmp, 10)) == 0){
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_PARAMS_MUST_BE_UNSIGNED,
                               "'signs_total' parameter must be unsigned integer value that fits in 2 bytes");
            return -8;
        }
    }
    // Signs minimum number thats need to authorize the emission
    const char* l_signs_emission_str = NULL;
    l_tmp = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-signs_emission", &l_signs_emission_str);
    if (l_signs_emission_str){
        if((a_params->signs_emission = (uint16_t) strtol(l_signs_emission_str, &l_tmp, 10)) == 0){
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_PARAMS_MUST_BE_UNSIGNED,
                               "%s requires parameter 'signs_emission' to be unsigned integer value that fits in 2 bytes", a_update_token ? "token_update" : "token_decl");
            return -6;
        }
    }
    if (!a_update_token) {
        // Total supply value
        const char* l_total_supply_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-total_supply", &l_total_supply_str);
        if (l_total_supply_str){
            a_params->total_supply = dap_chain_balance_scan(l_total_supply_str);
        } else {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_PARAMS_MUST_BE_UNSIGNED,
                               "'-total_supply' must be unsigned integer value that fits in 32 bytes\n"
                                                        "You are update a token, be careful!\n"
                                                        "You can reset total_supply and make it infinite for native (CF20) tokens only, if set 0"
                                                        "for private tokens, you must specify the same or more total_supply.");
            return -4;
        }
    }
    // Total supply value
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-decimals", &a_params->decimals_str);

    return 0;
}

static int s_parse_additional_token_decl_arg(int a_argc, char ** a_argv, json_object* a_json_arr_reply, dap_sdk_cli_params* a_params, bool a_update_token)
{
    debug_if(s_debug_more, L_DEBUG, "s_parse_additional_token_decl_arg: a_update_token=%d, subtype=%d", a_update_token, a_params->subtype);
    
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-flags", &a_params->ext.flags);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-total_signs_valid", &a_params->ext.total_signs_valid);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-total_supply_change", &a_params->ext.total_supply_change);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-delegated_token_from", &a_params->ext.delegated_token_from);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-datum_type_allowed", &a_params->ext.datum_type_allowed);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-datum_type_blocked", &a_params->ext.datum_type_blocked);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-tx_receiver_allowed", &a_params->ext.tx_receiver_allowed);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-tx_receiver_blocked", &a_params->ext.tx_receiver_blocked);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-tx_sender_allowed", &a_params->ext.tx_sender_allowed);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-tx_sender_blocked", &a_params->ext.tx_sender_blocked);

    if (a_params->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE) {
        debug_if(s_debug_more, L_DEBUG, "SIMPLE subtype, skipping flag processing");
        return 0;
    }

    dap_list_t *l_tsd_list = NULL;
    size_t l_tsd_total_size = 0;
    uint16_t l_flags = 0;
    uint32_t l_utxo_flags = 0;  // Separate storage for UTXO flags (TSD-based)
    char ** l_str_flags = NULL;

    if (!a_update_token) {
        if (a_params->ext.flags){   // Flags
            l_str_flags = dap_strsplit(a_params->ext.flags,",",0xffff );
            while (l_str_flags && *l_str_flags){
                // Try parsing as regular flag first
                uint16_t l_flag = dap_chain_datum_token_flag_from_str(*l_str_flags);
                
                // If not a regular flag, try parsing as UTXO flag
                if (l_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                    uint32_t l_utxo_flag = dap_chain_datum_token_utxo_flag_from_str(*l_str_flags);
                    if (l_utxo_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                   "Flag can't be \"%s\"",*l_str_flags);
                        return -20;
                    }
                    l_utxo_flags |= l_utxo_flag;  // UTXO flag
                } else {
                    l_flags |= l_flag;  // Regular flag
                }
                l_str_flags++;
            }
        }
        
        // Create TSD section for UTXO flags if any were set
        if (l_utxo_flags != 0) {
            dap_tsd_t *l_utxo_flags_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_FLAGS, 
                                                          &l_utxo_flags, sizeof(uint32_t));
            l_tsd_list = dap_list_append(l_tsd_list, l_utxo_flags_tsd);
            l_tsd_total_size += dap_tsd_size(l_utxo_flags_tsd);
        }
    } else {
        const char *l_set_flags = NULL;
        const char *l_unset_flags = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-flag_set", &l_set_flags);
        dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-flag_unset", &l_unset_flags);

        debug_if(s_debug_more, L_DEBUG, "Found flags: -flag_set='%s', -flag_unset='%s'", 
               l_set_flags ? l_set_flags : "NULL", l_unset_flags ? l_unset_flags : "NULL");
        if (l_set_flags) {
            l_str_flags = dap_strsplit(l_set_flags,",",0xffff );
            while (l_str_flags && *l_str_flags){
                // Try parsing as regular flag first
                uint16_t l_flag = dap_chain_datum_token_flag_from_str(*l_str_flags);
                
                // If not a regular flag, try parsing as UTXO flag
                if (l_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                    uint32_t l_utxo_flag = dap_chain_datum_token_utxo_flag_from_str(*l_str_flags);
                    if (l_utxo_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                   "Flag can't be \"%s\"",*l_str_flags);
                        return -20;
                    }
                    l_utxo_flags |= l_utxo_flag;  // UTXO flag
                } else {
                    l_flags |= l_flag;  // Regular flag
                }
                l_str_flags++;
            }
            
            // Create TSD for regular flags if any were set
            if (l_flags != 0) {
                dap_tsd_t *l_flag_set_tsd = dap_tsd_create_scalar(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_SET_FLAGS, l_flags);
                l_flags = 0;
                l_tsd_list = dap_list_append(l_tsd_list, l_flag_set_tsd);
                l_tsd_total_size += dap_tsd_size(l_flag_set_tsd);
            }
            
            // Create TSD for UTXO flags if any were set
            if (l_utxo_flags != 0) {
                dap_tsd_t *l_utxo_flags_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_FLAGS, 
                                                              &l_utxo_flags, sizeof(uint32_t));
                l_utxo_flags = 0;
                l_tsd_list = dap_list_append(l_tsd_list, l_utxo_flags_tsd);
                l_tsd_total_size += dap_tsd_size(l_utxo_flags_tsd);
            }
        }
        if (l_unset_flags) {
            debug_if(s_debug_more, L_DEBUG, "Processing -flag_unset with flags: '%s'", l_unset_flags);
            l_str_flags = dap_strsplit(l_unset_flags,",",0xffff );
            while (l_str_flags && *l_str_flags){
                // Try parsing as regular flag first
                uint16_t l_flag = dap_chain_datum_token_flag_from_str(*l_str_flags);
                debug_if(s_debug_more, L_DEBUG, "Parsing flag: '%s' -> regular flag=0x%04X (UNDEFINED=0x%04X)", 
                       *l_str_flags, l_flag, DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED);
                
                // If not a regular flag, try parsing as UTXO flag
                if (l_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                    uint32_t l_utxo_flag = dap_chain_datum_token_utxo_flag_from_str(*l_str_flags);
                    debug_if(s_debug_more, L_DEBUG, "Parsing UTXO flag: '%s' -> 0x%08X", *l_str_flags, l_utxo_flag);
                    
                    if (l_utxo_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UNDEFINED) {
                        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                   "Flag can't be \"%s\"",*l_str_flags);
                        return -20;
                    }
                    
                    // Check if this UTXO flag is irreversible
                    // Irreversible flags cannot be unset once they are set
                    // This check prevents unsetting: ARBITRAGE_TX_DISABLED, DISABLE_ADDRESS_SENDER_BLOCKING, DISABLE_ADDRESS_RECEIVER_BLOCKING
                    uint32_t l_irreversible_mask = DAP_CHAIN_DATUM_TOKEN_FLAG_UTXO_IRREVERSIBLE_MASK;
                    debug_if(s_debug_more, L_DEBUG, "Checking irreversible: flag=0x%08X, mask=0x%08X, result=0x%08X", 
                           l_utxo_flag, l_irreversible_mask, l_utxo_flag & l_irreversible_mask);
                    
                    if (l_utxo_flag & DAP_CHAIN_DATUM_TOKEN_FLAG_UTXO_IRREVERSIBLE_MASK) {
                        log_it(L_WARNING, "Attempt to unset irreversible UTXO flag 0x%08X (flag: %s) via -flag_unset is not allowed", 
                               l_utxo_flag, *l_str_flags);
                        // Provide specific error message for ARBITRAGE_TX_DISABLED
                        if (l_utxo_flag == DAP_CHAIN_DATUM_TOKEN_FLAG_UTXO_ARBITRAGE_TX_DISABLED) {
                        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Cannot unset UTXO_ARBITRAGE_TX_DISABLED flag. This flag can only be SET (via -flag_set), never unset. Once set, arbitrage transactions are permanently disabled for this token.");
                        } else {
                            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Cannot unset irreversible UTXO flags (ARBITRAGE_TX_DISABLED, DISABLE_ADDRESS_SENDER_BLOCKING, DISABLE_ADDRESS_RECEIVER_BLOCKING). These flags can only be SET, never unset.");
                        }
                        return -21;
                    }
                    
                    l_utxo_flags |= l_utxo_flag;  // UTXO flag (only reversible ones allowed here)
                } else {
                    l_flags |= l_flag;  // Regular flag
                }
                l_str_flags++;
            }
            
            // Create TSD for regular flags if any were set
            if (l_flags != 0) {
                dap_tsd_t *l_flag_unset_tsd = dap_tsd_create_scalar(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UNSET_FLAGS, l_flags);
                l_flags = 0;
                l_tsd_list = dap_list_append(l_tsd_list, l_flag_unset_tsd);
                l_tsd_total_size += dap_tsd_size(l_flag_unset_tsd);
            }
            
            // For UTXO flags: need to get current flags and create new UTXO_FLAGS TSD without unset flags
            // UTXO flags are set/unset by providing full new value in UTXO_FLAGS TSD
            if (l_utxo_flags != 0) {
                // Get current flags using public API
                uint32_t l_current_flags = 0;
                // Check if token exists using dap_ledger_token_ticker_check
                dap_chain_datum_token_t *l_token_check = dap_ledger_token_ticker_check(a_params->net->pub.ledger, a_params->ticker);
                
                if (!l_token_check) {
                    dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_LEDGER_TOKEN_TICKER,
                               "Token '%s' not found in ledger", a_params->ticker);
                    return -7;
                }
                
                // Extract current UTXO flags using mask
                uint32_t l_current_utxo_flags = l_current_flags & DAP_CHAIN_DATUM_TOKEN_FLAG_UTXO_MASK;
                
                // Remove flags that should be unset
                uint32_t l_new_utxo_flags = l_current_utxo_flags & ~l_utxo_flags;
                
                // Create UTXO_FLAGS TSD with new value
                dap_tsd_t *l_utxo_flags_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_FLAGS, 
                                                              &l_new_utxo_flags, sizeof(uint32_t));
                l_tsd_list = dap_list_append(l_tsd_list, l_utxo_flags_tsd);
                l_tsd_total_size += dap_tsd_size(l_utxo_flags_tsd);
                l_utxo_flags = 0;
            }
        }
    }

    if (a_params->ext.total_signs_valid){ // Signs valid
        uint16_t l_param_value = (uint16_t)atoi(a_params->ext.total_signs_valid);
        dap_tsd_t * l_tsd = dap_tsd_create_scalar(
                                                DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_SIGNS_VALID, l_param_value);
        l_tsd_list = dap_list_append(l_tsd_list, l_tsd);
        l_tsd_total_size+= dap_tsd_size(l_tsd);
    }
    if (a_params->ext.datum_type_allowed){
        dap_tsd_t * l_tsd = dap_tsd_create_string(
                                                DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_DATUM_TYPE_ALLOWED_ADD, a_params->ext.datum_type_allowed);
        l_tsd_list = dap_list_append(l_tsd_list, l_tsd);
        l_tsd_total_size+= dap_tsd_size(l_tsd);
    }
    if (a_params->ext.datum_type_blocked){
        dap_tsd_t * l_tsd = dap_tsd_create_string(
                                                DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_DATUM_TYPE_BLOCKED_ADD, a_params->ext.datum_type_blocked);
        l_tsd_list = dap_list_append(l_tsd_list, l_tsd);
        l_tsd_total_size+= dap_tsd_size(l_tsd);
    }
    if (a_params->ext.tx_receiver_allowed)
        l_tsd_list = s_parse_wallet_addresses(a_params->ext.tx_receiver_allowed, l_tsd_list, &l_tsd_total_size, DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_RECEIVER_ALLOWED_ADD);

    if (a_params->ext.tx_receiver_blocked)
        l_tsd_list = s_parse_wallet_addresses(a_params->ext.tx_receiver_blocked, l_tsd_list, &l_tsd_total_size, DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_RECEIVER_BLOCKED_ADD);

    if (a_params->ext.tx_sender_allowed)
        l_tsd_list = s_parse_wallet_addresses(a_params->ext.tx_sender_allowed, l_tsd_list, &l_tsd_total_size, DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_SENDER_ALLOWED_ADD);

    if (a_params->ext.tx_sender_blocked)
        l_tsd_list = s_parse_wallet_addresses(a_params->ext.tx_sender_blocked, l_tsd_list, &l_tsd_total_size, DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_SENDER_BLOCKED_ADD);

    // Parse UTXO blocking parameters
    bool l_utxo_blocked_clear = false;

    l_utxo_blocked_clear = dap_cli_server_cmd_check_option(a_argv, 0, a_argc, "-utxo_blocked_clear") >= 0;

    // Process ALL -utxo_blocked_add parameters (iterate to handle multiple occurrences)
    {
        int l_arg_idx = 0;
        const char *l_utxo_val = NULL;
        while ((l_arg_idx = dap_cli_server_cmd_find_option_val(a_argv, l_arg_idx, a_argc,
                                                              "-utxo_blocked_add", &l_utxo_val)) > 0) {
            // Parse format: tx_hash:out_idx[:timestamp]
            dap_chain_hash_fast_t l_tx_hash = {};
            uint32_t l_out_idx = 0;
            dap_time_t l_timestamp = 0;

            char *l_utxo_str_copy = dap_strdup(l_utxo_val);
            char *l_saveptr = NULL;
            char *l_hash_str = strtok_r(l_utxo_str_copy, ":", &l_saveptr);
            char *l_idx_str = l_hash_str ? strtok_r(NULL, ":", &l_saveptr) : NULL;
            char *l_time_str = l_idx_str ? strtok_r(NULL, ":", &l_saveptr) : NULL;

            if (!l_hash_str || !l_idx_str) {
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Invalid UTXO format for -utxo_blocked_add. Expected: tx_hash:out_idx[:timestamp]");
                DAP_DELETE(l_utxo_str_copy);
                return -30;
            }

            if (dap_chain_hash_fast_from_str(l_hash_str, &l_tx_hash) != 0) {
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Invalid transaction hash in -utxo_blocked_add: %s", l_hash_str);
                DAP_DELETE(l_utxo_str_copy);
                return -31;
            }

            l_out_idx = (uint32_t)atoi(l_idx_str);
            if (l_time_str) {
                l_timestamp = (dap_time_t)atoll(l_time_str);
            }

            // Create TSD section
            typedef struct {
                dap_chain_hash_fast_t tx_hash;
                uint32_t out_idx;
                dap_time_t becomes_effective;  // Delayed activation timestamp (0 = immediate)
            } DAP_ALIGN_PACKED utxo_block_add_t;

            utxo_block_add_t l_utxo_data = {
                .tx_hash = l_tx_hash,
                .out_idx = l_out_idx,
                .becomes_effective = l_timestamp
            };

            dap_tsd_t *l_utxo_add_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_BLOCKED_ADD, 
                                                        &l_utxo_data, sizeof(utxo_block_add_t));
            l_tsd_list = dap_list_append(l_tsd_list, l_utxo_add_tsd);
            l_tsd_total_size += dap_tsd_size(l_utxo_add_tsd);

            // Log before freeing l_utxo_str_copy (l_hash_str points into it)
            log_it(L_INFO, "Added UTXO blocking: %s:%u%s", l_hash_str, l_out_idx, 
                   l_timestamp ? " (delayed)" : "");
            DAP_DELETE(l_utxo_str_copy);
            l_arg_idx++;
        }
    }
    
    // Process ALL -utxo_blocked_remove parameters (iterate to handle multiple occurrences)
    {
        int l_arg_idx = 0;
        const char *l_utxo_val = NULL;
        while ((l_arg_idx = dap_cli_server_cmd_find_option_val(a_argv, l_arg_idx, a_argc,
                                                              "-utxo_blocked_remove", &l_utxo_val)) > 0) {
            // Parse format: tx_hash:out_idx[:timestamp]
            dap_chain_hash_fast_t l_tx_hash = {};
            uint32_t l_out_idx = 0;
            dap_time_t l_timestamp = 0;

            char *l_utxo_str_copy = dap_strdup(l_utxo_val);
            char *l_saveptr = NULL;
            char *l_hash_str = strtok_r(l_utxo_str_copy, ":", &l_saveptr);
            char *l_idx_str = l_hash_str ? strtok_r(NULL, ":", &l_saveptr) : NULL;
            char *l_time_str = l_idx_str ? strtok_r(NULL, ":", &l_saveptr) : NULL;

            if (!l_hash_str || !l_idx_str) {
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Invalid UTXO format for -utxo_blocked_remove. Expected: tx_hash:out_idx[:timestamp]");
                DAP_DELETE(l_utxo_str_copy);
                return -32;
            }

            if (dap_chain_hash_fast_from_str(l_hash_str, &l_tx_hash) != 0) {
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                                       "Invalid transaction hash in -utxo_blocked_remove: %s", l_hash_str);
                DAP_DELETE(l_utxo_str_copy);
                return -33;
            }

            l_out_idx = (uint32_t)atoi(l_idx_str);
            if (l_time_str) {
                l_timestamp = (dap_time_t)atoll(l_time_str);
            }

            // Create TSD section
            typedef struct {
                dap_chain_hash_fast_t tx_hash;
                uint32_t out_idx;
                dap_time_t becomes_unblocked;  // Delayed unblocking timestamp (0 = immediate)
            } DAP_ALIGN_PACKED utxo_block_remove_t;

            utxo_block_remove_t l_utxo_data = {
                .tx_hash = l_tx_hash,
                .out_idx = l_out_idx,
                .becomes_unblocked = l_timestamp
            };

            dap_tsd_t *l_utxo_remove_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_BLOCKED_REMOVE, 
                                                           &l_utxo_data, sizeof(utxo_block_remove_t));
            l_tsd_list = dap_list_append(l_tsd_list, l_utxo_remove_tsd);
            l_tsd_total_size += dap_tsd_size(l_utxo_remove_tsd);

            // Log before freeing l_utxo_str_copy (l_hash_str points into it), as
            // in the -utxo_blocked_add branch above
            log_it(L_INFO, "Added UTXO unblocking: %s:%u%s", l_hash_str, l_out_idx,
                   l_timestamp ? " (delayed)" : "");
            DAP_DELETE(l_utxo_str_copy);
            l_arg_idx++;
        }
    }
    
    // Process -utxo_blocked_clear
    if (l_utxo_blocked_clear) {
        // Create empty TSD section for clearing blocklist
        dap_tsd_t *l_utxo_clear_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_UTXO_BLOCKED_CLEAR, 
                                                      NULL, 0);
        l_tsd_list = dap_list_append(l_tsd_list, l_utxo_clear_tsd);
        l_tsd_total_size += dap_tsd_size(l_utxo_clear_tsd);
        
        log_it(L_INFO, "Added UTXO blocklist clear command");
    }

    const char* l_new_certs_str = NULL;
    const char* l_remove_signs = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-add_certs", &l_new_certs_str);
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-remove_certs", &l_remove_signs);
    const char *l_description  = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-description", &l_description);

    //Added remove signs
    if (l_remove_signs) {
        size_t l_added_tsd_size = 0;
        char *l_remove_signs_ptrs = NULL;
        char *l_remove_signs_dup = strdup(l_remove_signs);
        char *l_remove_signs_str = strtok_r(l_remove_signs_dup, ",", &l_remove_signs_ptrs);
        for (; l_remove_signs_str; l_remove_signs_str = strtok_r(NULL, ",", &l_remove_signs_ptrs)) {
            dap_hash_fast_t l_hf;
            if (dap_chain_hash_fast_from_str(l_remove_signs_str, &l_hf) == 0) {
                dap_tsd_t *l_hf_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_REMOVE, &l_hf, sizeof(dap_hash_fast_t));
                size_t l_hf_tsd_size = dap_tsd_size(l_hf_tsd);
                l_tsd_list = dap_list_append(l_tsd_list, l_hf_tsd);
                l_added_tsd_size += l_hf_tsd_size;
            }
        }
        DAP_DELETE(l_remove_signs_dup);
        l_tsd_total_size += l_added_tsd_size;
    }
    //Added new certs
    dap_cert_t **l_new_certs = NULL;
    size_t l_new_certs_count = 0;
    if (l_new_certs_str) {
        dap_cert_parse_str_list(l_new_certs_str, &l_new_certs, &l_new_certs_count);
        for (size_t i = 0; i < l_new_certs_count; i++) {
            dap_pkey_t *l_pkey = dap_cert_to_pkey(l_new_certs[i]);
            if (!l_pkey) {
                log_it(L_ERROR, "Can't get pkey for cert: %s", l_new_certs[i]->name);
                continue;
            }
            size_t l_pkey_size = sizeof(dap_pkey_t) + l_pkey->header.size;
            dap_tsd_t *l_pkey_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_ADD, l_pkey, l_pkey_size);
            size_t l_pkey_tsd_size = dap_tsd_size(l_pkey_tsd);
            l_tsd_list = dap_list_append(l_tsd_list, l_pkey_tsd);
            l_tsd_total_size += l_pkey_tsd_size;
            DAP_DELETE(l_pkey);
        }
        DAP_DEL_Z(l_new_certs);
    }
    if (l_description) {
        dap_tsd_t *l_desc_token = dap_tsd_create_string(DAP_CHAIN_DATUM_TOKEN_TSD_TOKEN_DESCRIPTION, l_description);
        l_tsd_list = dap_list_append(l_tsd_list, l_desc_token);
        l_tsd_total_size += dap_tsd_size(l_desc_token);
    }
    if (a_params->ext.total_supply_change) {
        uint256_t l_total_supply = uint256_0;
        if (dap_strcmp(a_params->ext.total_supply_change, "INF")) {
            l_total_supply = dap_chain_balance_scan(a_params->ext.total_supply_change);
            if (IS_ZERO_256(l_total_supply)) {
                dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_FLAG_UNDEF,
                               "Unable to convert value '%s' to uint256_t, use INF, number, or integer.0e+degree to represent infinity",
                                                  a_params->ext.total_supply_change);
                return -2;
            }
        }
        dap_tsd_t *l_tsd_change_total_supply = dap_tsd_create_scalar(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_SUPPLY, l_total_supply);
        l_tsd_list = dap_list_append(l_tsd_list, l_tsd_change_total_supply);
        l_tsd_total_size += dap_tsd_size(l_tsd_change_total_supply);
    }
    
    // Process -total_signs_valid (or -signs_valid alias)
    const char *l_signs_valid_str = a_params->ext.total_signs_valid;
    if (l_signs_valid_str) {
        uint16_t l_signs_valid = (uint16_t)atoi(l_signs_valid_str);
        if (l_signs_valid > 0) {
            dap_tsd_t *l_signs_valid_tsd = dap_tsd_create_scalar(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_SIGNS_VALID, l_signs_valid);
            l_tsd_list = dap_list_append(l_tsd_list, l_signs_valid_tsd);
            l_tsd_total_size += dap_tsd_size(l_signs_valid_tsd);
            log_it(L_DEBUG, "Added TSD for total_signs_valid=%u", l_signs_valid);
        }
    }
    
    // Process -pub_certs parameter for multi-signature tokens (stage-env extension)
    const char *l_pub_certs_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-pub_certs", &l_pub_certs_str);
    if (l_pub_certs_str && !a_update_token) {
        log_it(L_INFO, "Processing -pub_certs: %s", l_pub_certs_str);
        
        // Get signing certificates from -certs parameter to check for duplicates
        const char *l_certs_str = NULL;
        dap_cli_server_cmd_find_option_val(a_argv, 0, a_argc, "-certs", &l_certs_str);
        dap_cert_t **l_certs = NULL;
        size_t l_certs_count = 0;
        if (l_certs_str) {
            dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_count);
        }
        
        // Build set of public key hashes from signing certificates (-certs) to avoid duplicates
        // Public keys from signing certificates are automatically added to auth_pkeys from signatures
        dap_hash_fast_t *l_signing_pkey_hashes = NULL;
        size_t l_signing_pkey_count = 0;
        if (l_certs && l_certs_count > 0) {
            l_signing_pkey_hashes = DAP_NEW_SIZE(dap_hash_fast_t, l_certs_count);
            if (l_signing_pkey_hashes) {
                for (size_t i = 0; i < l_certs_count; i++) {
                    dap_pkey_t *l_signing_pkey = dap_cert_to_pkey(l_certs[i]);
                    if (l_signing_pkey) {
                        dap_pkey_get_hash(l_signing_pkey, &l_signing_pkey_hashes[l_signing_pkey_count]);
                        l_signing_pkey_count++;
                        DAP_DELETE(l_signing_pkey);
                    }
                }
                log_it(L_DEBUG, "Collected %zu public key hash(es) from signing certificates to avoid duplicates", l_signing_pkey_count);
            }
        }
        
        // Parse comma-separated list of certificate names
        char *l_pub_certs_dup = dap_strdup(l_pub_certs_str);
        char *l_saveptr = NULL;
        char *l_cert_name = strtok_r(l_pub_certs_dup, ",", &l_saveptr);
        size_t l_added_pkeys = 0;
        size_t l_skipped_duplicates = 0;
        
        // Track public key hashes already added from -pub_certs to avoid duplicates within the list
        dap_hash_fast_t *l_added_pub_pkey_hashes = NULL;
        size_t l_added_pub_pkey_count = 0;
        
        while (l_cert_name) {
            // Trim whitespace
            while (*l_cert_name == ' ' || *l_cert_name == '\t') l_cert_name++;
            char *end = l_cert_name + strlen(l_cert_name) - 1;
            while (end > l_cert_name && (*end == ' ' || *end == '\t')) *end-- = '\0';
            
            // Try to load certificate (public or private, we only need public key)
            dap_cert_t *l_cert = dap_cert_find_by_name(l_cert_name);
            if (l_cert && l_cert->enc_key) {
                // Extract public key
                dap_pkey_t *l_pkey = dap_cert_to_pkey(l_cert);
                if (l_pkey) {
                    dap_chain_hash_fast_t l_pkey_hash = {0};
                    dap_pkey_get_hash(l_pkey, &l_pkey_hash);
                    
                    // Check if this public key is already from a signing certificate (-certs)
                    // This prevents duplicates when pvt.stagenet.root.0 and stagenet.root.0 are the same key
                    bool l_is_duplicate = false;
                    if (l_signing_pkey_hashes) {
                        for (size_t i = 0; i < l_signing_pkey_count; i++) {
                            if (dap_hash_fast_compare(&l_pkey_hash, &l_signing_pkey_hashes[i])) {
                                log_it(L_WARNING, "Skipping duplicate public key from cert '%s': %s (already present from signing certificate -certs, will be added via signature)",
                                       l_cert_name, dap_chain_hash_fast_to_str_static(&l_pkey_hash));
                                l_is_duplicate = true;
                                l_skipped_duplicates++;
                                break;
                            }
                        }
                    }
                    
                    // Also check by certificate name: if cert name matches a signing cert (without pvt. prefix)
                    // This handles the case where pvt.stagenet.root.0 and stagenet.root.0 are the same key
                    if (!l_is_duplicate && l_certs && l_certs_count > 0) {
                        // Extract base name (remove pvt. prefix if present)
                        const char *l_base_name = l_cert_name;
                        if (dap_strncmp(l_cert_name, "pvt.", 4) == 0) {
                            l_base_name = l_cert_name + 4;  // Skip "pvt." prefix
                        }
                        
                        for (size_t i = 0; i < l_certs_count; i++) {
                            if (!l_certs[i]) continue;
                            
                            const char *l_signing_base_name = l_certs[i]->name;
                            if (dap_strncmp(l_certs[i]->name, "pvt.", 4) == 0) {
                                l_signing_base_name = l_certs[i]->name + 4;  // Skip "pvt." prefix
                            }
                            
                            // Compare base names (without pvt. prefix)
                            if (dap_strcmp(l_base_name, l_signing_base_name) == 0) {
                                log_it(L_WARNING, "Skipping duplicate public key from cert '%s': %s (certificate name matches signing certificate '%s' - same key)",
                                       l_cert_name, dap_chain_hash_fast_to_str_static(&l_pkey_hash), l_certs[i]->name);
                                l_is_duplicate = true;
                                l_skipped_duplicates++;
                                break;
                            }
                        }
                    }
                    
                    // Check if this public key was already added from -pub_certs list (within the same list)
                    if (!l_is_duplicate && l_added_pub_pkey_hashes) {
                        for (size_t i = 0; i < l_added_pub_pkey_count; i++) {
                            if (dap_hash_fast_compare(&l_pkey_hash, &l_added_pub_pkey_hashes[i])) {
                                log_it(L_WARNING, "Skipping duplicate public key from cert '%s': %s (already added from -pub_certs list)",
                                       l_cert_name, dap_chain_hash_fast_to_str_static(&l_pkey_hash));
                                l_is_duplicate = true;
                                l_skipped_duplicates++;
                                break;
                            }
                        }
                    }
                    
                    if (!l_is_duplicate) {
                    size_t l_pkey_size = sizeof(dap_pkey_t) + l_pkey->header.size;
                    dap_tsd_t *l_pkey_tsd = dap_tsd_create(DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_ADD, 
                                                            l_pkey, l_pkey_size);
                    l_tsd_list = dap_list_append(l_tsd_list, l_pkey_tsd);
                    l_tsd_total_size += dap_tsd_size(l_pkey_tsd);
                    l_added_pkeys++;
                    
                        // Add to tracking list
                        dap_hash_fast_t *l_tmp = DAP_REALLOC_COUNT(l_added_pub_pkey_hashes, l_added_pub_pkey_count + 1);
                        if (l_tmp) {
                            l_added_pub_pkey_hashes = l_tmp;
                            l_added_pub_pkey_hashes[l_added_pub_pkey_count] = l_pkey_hash;
                            l_added_pub_pkey_count++;
                        }
                        
                        log_it(L_INFO, "Added public key from cert '%s': %s", 
                               l_cert_name, dap_chain_hash_fast_to_str_static(&l_pkey_hash));
                    }
                    DAP_DELETE(l_pkey);
                } else {
                    log_it(L_WARNING, "Failed to extract public key from cert '%s'", l_cert_name);
                }
            } else {
                log_it(L_WARNING, "Certificate '%s' not found or has no key", l_cert_name);
            }
            
            l_cert_name = strtok_r(NULL, ",", &l_saveptr);
        }
        DAP_DELETE(l_added_pub_pkey_hashes);
        DAP_DELETE(l_pub_certs_dup);
        DAP_DELETE(l_signing_pkey_hashes);
        // Free certificates if they were loaded
        if (l_certs) {
            for (size_t i = 0; i < l_certs_count; i++) {
                if (l_certs[i]) {
                    dap_cert_delete(l_certs[i]);
                }
            }
            DAP_DELETE(l_certs);
        }
        log_it(L_INFO, "Added %zu public keys from certificates (skipped %zu duplicates)", 
               l_added_pkeys, l_skipped_duplicates);
    }
    
    size_t l_tsd_offset = 0;
    a_params->ext.parsed_tsd = DAP_NEW_SIZE(byte_t, l_tsd_total_size);
    if(l_tsd_total_size && !a_params->ext.parsed_tsd) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }
    for (dap_list_t *l_iter = dap_list_first(l_tsd_list); l_iter; l_iter = l_iter->next) {
        dap_tsd_t * l_tsd = (dap_tsd_t *) l_iter->data;
        if (!l_tsd){
            log_it(L_ERROR, "NULL tsd in list!");
            continue;
        }
        size_t l_tsd_size = dap_tsd_size(l_tsd);
        memcpy(a_params->ext.parsed_tsd + l_tsd_offset, l_tsd, l_tsd_size);
        l_tsd_offset += l_tsd_size;
    }
    a_params->ext.tsd_total_size = l_tsd_total_size;
    dap_list_free_full(l_tsd_list, NULL);
    return 0;
}

static int s_token_decl_check_params(int a_argc, char **a_argv, void **a_str_reply, dap_sdk_cli_params *a_params, bool a_update_token)
{
    int l_parse_params = s_parse_common_token_decl_arg(a_argc,a_argv, *(json_object**)a_str_reply,a_params, a_update_token);
    if (l_parse_params)
        return l_parse_params;

    l_parse_params = s_parse_additional_token_decl_arg(a_argc,a_argv, *(json_object**)a_str_reply, a_params, a_update_token);
    if (l_parse_params)
        return l_parse_params;

    //DAP_CHAIN_DATUM_TOKEN_TYPE_NATIVE_DECL uses decimals parameter
    if (!a_update_token) {
        //// check l_decimals in CF20 token TODO: At the moment the checks are the same.
        if(!a_params->decimals_str) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "token_decl requires parameter '-decimals'");
            return -3;
        } else if (dap_strcmp(a_params->decimals_str, "18")) {
            dap_cli_server_cmd_set_reply_text(a_str_reply,
                                                "token_decl support '-decimals' to be 18 only");
            return -4;
        }
    }

    if (!a_params->signs_emission && !a_update_token) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "token_decl requires parameter '-signs_emission'");
        return -5;
    }

    if (!a_params->signs_total && !a_update_token){
        dap_cli_server_cmd_set_reply_text(a_str_reply, "token_decl requires parameter '-signs_total'");
        return -7;
    }

    if(!a_params->ticker){
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s requires parameter '-token'", a_update_token ? "token_update" : "token_decl");
        return -2;
    }

    // Check certs list
    if(!a_params->certs_str){
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s requires parameter 'certs'", a_update_token ? "token_update" : "token_decl");
        return -9;
    }
    return 0;
}


static int s_token_decl_check_params_json(int a_argc, char **a_argv, json_object* a_json_arr_reply, dap_sdk_cli_params *a_params, bool a_update_token)
{
    int l_parse_params = s_parse_common_token_decl_arg(a_argc,a_argv, a_json_arr_reply, a_params, a_update_token);
    if (l_parse_params)
        return l_parse_params;

    // For token_update, load existing token from ledger to determine its subtype
    // This is needed because s_parse_additional_token_decl_arg checks subtype
    if (a_update_token && a_params->net && a_params->chain && a_params->ticker) {
        dap_ledger_t *l_ledger = a_params->net->pub.ledger;
        dap_chain_datum_token_t *l_existing_token = dap_ledger_token_ticker_check(l_ledger, a_params->ticker);
        if (l_existing_token) {
            log_it(L_INFO, "Token '%s' found in ledger, subtype=%d (was %d)", 
                   a_params->ticker, l_existing_token->subtype, a_params->subtype);
            a_params->subtype = l_existing_token->subtype;
            // NOTE: l_existing_token is a pointer to internal ledger data (l_token_item->datum_token)
            // It should NOT be freed - it's managed by the ledger and will be freed when ledger is destroyed
        } else {
            log_it(L_WARNING, "Token '%s' not found in ledger, using default subtype=%d", 
                   a_params->ticker, a_params->subtype);
        }
    }

    l_parse_params = s_parse_additional_token_decl_arg(a_argc,a_argv, a_json_arr_reply, a_params, a_update_token);
    if (l_parse_params)
        return l_parse_params;

    //DAP_CHAIN_DATUM_TOKEN_TYPE_NATIVE_DECL uses decimals parameter
    if (!a_update_token) {
        //// check l_decimals in CF20 token TODO: At the moment the checks are the same.
        if(!a_params->decimals_str) {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "token_decl requires parameter '-decimals'");
            return -3;
        } else if (dap_strcmp(a_params->decimals_str, "18")) {
            dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "token_decl support '-decimals' to be 18 only");
            return -4;
        }
    }

    if (!a_params->signs_emission && !a_update_token) {
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "token_decl requires parameter '-signs_emission'");
        return -5;
    }

    if (!a_params->signs_total && !a_update_token){
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "token_decl requires parameter '-signs_total'");
        return -7;
    }

    if(!a_params->ticker){
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "%s requires parameter '-token'", a_update_token ? "token_update" : "token_decl");
        return -2;
    }

    // Check certs list
    if(!a_params->certs_str){
        dap_json_rpc_error_add(a_json_arr_reply, DAP_CHAIN_NODE_CLI_CMD_VALUES_PARSE_NET_CHAIN_ERR_REQUIRES_PARAM,
                               "%s requires parameter 'certs'", a_update_token ? "token_update" : "token_decl");
        return -9;
    }
    return 0;
}

/**
 * @brief com_token_decl
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 * @details token_decl -net <net name> -chain <chain name> -token <token ticker> -total_supply <total supply> -signs_total <sign total> -signs_emission <signs for emission> -certs <certs list>\n"
 *  \t Declare new simple token for <netname>:<chain name> with ticker <token ticker>, maximum emission <total supply> and <signs for emission> from <signs total> signatures on valid emission\n"
 *  \t   Extended private token declaration\n"
 *  \t token_decl -net <net name> -chain <chain name> -token <token ticker> -type private -flags [<Flag 1>][,<Flag 2>]...[,<Flag N>]...  [-<Param name 1> <Param Value 1>] [-Param name 2> <Param Value 2>] ...[-<Param Name N> <Param Value N>]\n"
 *  \t   Declare new token for <netname>:<chain name> with ticker <token ticker>, flags <Flag 1>,<Flag2>...<Flag N>"
 *  \t   and custom parameters list <Param 1>, <Param 2>...<Param N>."
 *  \n"
 *  ==Flags=="
 *  \t ALL_BLOCKED:\t Blocked all permissions, usefull add it first and then add allows what you want to allow\n"
 *  \t ALL_ALLOWED:\t Allowed all permissions if not blocked them. Be careful with this mode\n"
 *  \t ALL_FROZEN:\t All permissions are temprorary frozen\n"
 *  \t ALL_UNFROZEN:\t Unfrozen permissions\n"
 *  \t STATIC_ALL:\t No token manipulations after declarations at all. Token declares staticly and can't variabed after\n"
 *  \t STATIC_FLAGS:\t No token manipulations after declarations with flags\n"
 *  \t STATIC_PERMISSIONS_ALL:\t No all permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_DATUM_TYPE:\t No datum type permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_TX_SENDER:\t No tx sender permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_TX_RECEIVER:\t No tx receiver permissions lists manipulations after declarations\n"
    "\n"
    "==Params==\n"
    "General:\n"
    "\t -flags <value>:\t Set list of flags from <value> to token declaration\n"
    "\t -total_supply <value>:\t Set total supply - emission's maximum - to the <value>\n"
    "\t -signs_valid <value>:\t Set valid signatures count's minimum\n"
    "\t -signs <value>:\t Add signature's pkey fingerprint to the list of owners\n"
    "\nDatum type allowed/blocked:\n"
    "\t -datum_type_allowed <value>:\t Allowed datum type(s)\n"
    "\t -datum_type_blocked <value>:\t Blocked datum type(s)\n"
    "\nTx receiver addresses allowed/blocked:\n"
    "\t -tx_receiver_allowed <value>:\t Allowed tx receiver(s)\n"
    "\t -tx_receiver_blocked <value>:\t Blocked tx receiver(s)\n"
    "\n Tx sender addresses allowed/blocked:\n"
    "\t -tx_sender_allowed <value>:\t Allowed tx sender(s)\n"
    "\t -tx_sender_blocked <value>:\t Blocked tx sender(s)\n"
    "\n"
 */
int com_token_decl(int a_argc, char ** a_argv, void **a_str_reply, int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) a_str_reply;
    const char * l_ticker = NULL;
    uint256_t l_total_supply = {}; // 256
    uint16_t l_signs_emission = 0;
    uint16_t l_signs_total = 0;
    dap_cert_t ** l_certs = NULL;
    size_t l_certs_count = 0;

    dap_chain_t * l_chain = NULL;
    dap_chain_net_t * l_net = NULL;
    const char * l_hash_out_type = NULL;

    dap_sdk_cli_params* l_params = DAP_NEW_Z(dap_sdk_cli_params);

    if (!l_params) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }

    l_params->type = DAP_CHAIN_DATUM_TOKEN_TYPE_DECL;
    l_params->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE;

    int l_parse_params = s_token_decl_check_params_json(a_argc,a_argv,*a_json_arr_reply, l_params, false);
    if (l_parse_params) {
        DAP_DEL_Z(l_params);
        return l_parse_params;
    }

    dap_chain_datum_token_t * l_datum_token = NULL;
    size_t l_datum_data_offset = 0;

    // Load certs lists
    dap_cert_parse_str_list(l_params->certs_str, &l_certs, &l_certs_count);
    if(!l_certs_count){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_NOT_VALID_CERT_ERR,
                                       "token_decl command requres at least one valid certificate to sign token");
        DAP_DEL_Z(l_params);
        return -10;
    }
    
    // Debug: log certificate pkey hashes for token_decl
    log_it(L_INFO, "token_decl: parsing %zu certificates", l_certs_count);
    for (size_t i = 0; i < l_certs_count; i++) {
        if (!l_certs[i]) {
            log_it(L_WARNING, "token_decl: cert[%zu] is NULL", i);
            continue;
        }
        log_it(L_INFO, "token_decl: cert[%zu] '%s' found", i, l_certs[i]->name);
        if (!l_certs[i]->enc_key) {
            log_it(L_WARNING, "token_decl: cert[%zu] '%s' has no enc_key", i, l_certs[i]->name);
            continue;
        }
        dap_chain_hash_fast_t l_cert_pkey_hash = {0};
        if (dap_enc_key_get_pkey_hash(l_certs[i]->enc_key, &l_cert_pkey_hash) == 0) {
            log_it(L_INFO, "token_decl: cert[%zu] '%s' pkey hash: %s", 
                   i, l_certs[i]->name, dap_hash_fast_to_str_static(&l_cert_pkey_hash));
        } else {
            log_it(L_WARNING, "token_decl: cert[%zu] '%s' failed to get pkey hash", i, l_certs[i]->name);
        }
    }

    l_signs_emission = l_params->signs_emission;
    l_signs_total = l_params->signs_total;
    l_total_supply = l_params->total_supply;
    l_chain = l_params->chain;
    l_net = l_params->net;
    l_ticker = l_params->ticker;
    l_hash_out_type = l_params->hash_out_type;

    switch(l_params->subtype)
    {
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE:
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE:
		{ // 256
            dap_list_t *l_tsd_list = NULL;
            size_t l_tsd_local_list_size = 0;

            if (l_params->ext.delegated_token_from){
				dap_chain_datum_token_t *l_delegated_token_from;
				if (NULL == (l_delegated_token_from = dap_ledger_token_ticker_check(l_net->pub.ledger, l_params->ext.delegated_token_from))) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_FIND_TICKER_ERR,
                                       "To create a delegated token %s, can't find token by ticket %s", l_ticker, l_params->ext.delegated_token_from);
                    DAP_DEL_Z(l_params);
					return -91;
				}
                if (!dap_strcmp(l_ticker, l_params->ext.delegated_token_from)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_TOKEN_CANNOT_MATCH,
                                       "Delegated token ticker cannot match the original ticker");
                    DAP_DEL_Z(l_params);
                    return -92;
                }

				dap_chain_datum_token_tsd_delegate_from_stake_lock_t l_tsd_section;
                dap_strncpy(l_tsd_section.ticker_token_from, l_params->ext.delegated_token_from, DAP_CHAIN_TICKER_SIZE_MAX - 1);
//				l_tsd_section.token_from = dap_hash_fast();
				l_tsd_section.emission_rate = dap_chain_coins_to_balance("0.001");//	TODO: 'm' 1:1000 tokens
				dap_tsd_t * l_tsd = dap_tsd_create_scalar(
														DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_DELEGATE_EMISSION_FROM_STAKE_LOCK, l_tsd_section);
				l_tsd_list = dap_list_append(l_tsd_list, l_tsd);
				l_tsd_local_list_size += dap_tsd_size(l_tsd);
			}

            if (l_params->ext.total_signs_valid) {
                l_signs_total = (uint16_t)atoi(l_params->ext.total_signs_valid);
            }

            // NOTE: REQUIRED_SIGNS_COUNT TSD (0x002E) is deprecated and removed
            // It was causing "Unexpected TSD type" errors in ledger processing
            // The actual signs requirement is determined by signs_valid parameter only

            size_t l_tsd_total_size = l_tsd_local_list_size + l_params->ext.tsd_total_size;


            // if (l_params->ext.parsed_tsd)
                // l_tsd_total_size += l_params->ext.parsed_tsd_size;


            // Create new datum token
            l_datum_token = DAP_NEW_Z_SIZE(dap_chain_datum_token_t, sizeof(dap_chain_datum_token_t) + l_tsd_total_size);
            if (!l_datum_token) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_CANT_CREATE_DATUM,
                                       "Out of memory in com_token_decl");
                DAP_DEL_Z(l_params);
                return -1;
            }
            l_datum_token->version = 2;
            l_datum_token->type = l_params->type;
            l_datum_token->subtype = l_params->subtype;
            if (l_params->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE) {
                log_it(L_DEBUG,"Prepared TSD sections for private token on %zd total size", l_tsd_total_size);
                snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
                l_datum_token->header_private_decl.flags = l_params->ext.parsed_flags;
                l_datum_token->total_supply = l_total_supply;
                l_datum_token->signs_valid = l_signs_emission;
                l_datum_token->header_private_decl.tsd_total_size = l_tsd_local_list_size + l_params->ext.tsd_total_size;
                l_datum_token->header_private_decl.decimals = atoi(l_params->decimals_str);
            } else { //DAP_CHAIN_DATUM_TOKEN_TYPE_NATIVE_DECL
                log_it(L_DEBUG,"Prepared TSD sections for CF20 token on %zd total size", l_tsd_total_size);
                snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
                l_datum_token->header_native_decl.flags = l_params->ext.parsed_flags;
                l_datum_token->total_supply = l_total_supply;
                l_datum_token->signs_valid = l_signs_emission;
                l_datum_token->header_native_decl.tsd_total_size = l_tsd_total_size;
                l_datum_token->header_native_decl.decimals = atoi(l_params->decimals_str);
            }
            // Add TSD sections in the end
            for ( dap_list_t* l_iter=dap_list_first(l_tsd_list); l_iter; l_iter=l_iter->next){
                dap_tsd_t * l_tsd = (dap_tsd_t *) l_iter->data;
                if (l_tsd == NULL){
                    log_it(L_ERROR, "NULL tsd in list!");
                    continue;
                }
                switch (l_tsd->type){
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_SIGNS_VALID: {
                    uint16_t l_t = 0;
                        log_it(L_DEBUG,"== TOTAL_SIGNS_VALID: %u",
                                _dap_tsd_get_scalar(l_tsd, &l_t) );
                    break;
                }
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_DATUM_TYPE_ALLOWED_ADD:
                        log_it(L_DEBUG,"== DATUM_TYPE_ALLOWED_ADD: %s",
                               dap_tsd_get_string_const(l_tsd) );
                    break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_SENDER_ALLOWED_ADD:
                        log_it(L_DEBUG,"== TX_SENDER_ALLOWED_ADD: binary data");
                    break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_SENDER_BLOCKED_ADD:
                        log_it(L_DEBUG,"== TYPE_TX_SENDER_BLOCKED: binary data");
                    break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_RECEIVER_ALLOWED_ADD:
                        log_it(L_DEBUG,"== TX_RECEIVER_ALLOWED_ADD: binary data");
                    break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TX_RECEIVER_BLOCKED_ADD:
                        log_it(L_DEBUG,"== TX_RECEIVER_BLOCKED_ADD: binary data");
                    break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TYPE_TOTAL_PKEYS_ADD:
                        if(l_tsd->size >= sizeof(dap_pkey_t)){
                            char *l_hash_str;
                            dap_pkey_t *l_pkey = (dap_pkey_t*)l_tsd->data;
                            dap_hash_fast_t l_hf = {0};
                            if (!dap_pkey_get_hash(l_pkey, &l_hf)) {
                                log_it(L_DEBUG, "== TOTAL_PKEYS_ADD: <WRONG CALCULATION FINGERPRINT>");
                            } else {
                                log_it(L_DEBUG, "== TOTAL_PKEYS_ADD: %s",
                                    dap_chain_hash_fast_to_str_static(&l_hf));
                            }
                        } else
                            log_it(L_DEBUG,"== TOTAL_PKEYS_ADD: <WRONG SIZE %u>", l_tsd->size);
                        break;
                    case DAP_CHAIN_DATUM_TOKEN_TSD_TOKEN_DESCRIPTION:
                        log_it(L_DEBUG, "== DESCRIPTION: %s", l_tsd->data);
                        break;
                    default: log_it(L_DEBUG, "== 0x%04X: binary data %u size ",l_tsd->type, l_tsd->size );
                }
                size_t l_tsd_size = dap_tsd_size(l_tsd);
                memcpy(l_datum_token->tsd_n_signs + l_datum_data_offset, l_tsd, l_tsd_size);
                l_datum_data_offset += l_tsd_size;
            }
            if (l_params->ext.parsed_tsd) {
                memcpy(l_datum_token->tsd_n_signs + l_datum_data_offset,
                       l_params->ext.parsed_tsd,
                       l_params->ext.tsd_total_size);
                l_datum_data_offset += l_params->ext.tsd_total_size;
                DAP_DELETE(l_params->ext.parsed_tsd);
            }
            dap_list_free_full(l_tsd_list, NULL);
            log_it(L_DEBUG, "%s token declaration '%s' initialized", l_params->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE ?
                            "Private" : "CF20", l_datum_token->ticker);
        }break;//end
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE: { // 256
            l_datum_token = DAP_NEW_Z_SIZE(dap_chain_datum_token_t, sizeof(dap_chain_datum_token_t));
            if (!l_datum_token) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_CANT_CREATE_DATUM,
                                       "Out of memory in com_token_decl");
                DAP_DEL_Z(l_params);
                return -1;
            }
            l_datum_token->version = 2;
            l_datum_token->type = DAP_CHAIN_DATUM_TOKEN_TYPE_DECL; // 256
            l_datum_token->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE; // 256
            snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
            l_datum_token->total_supply = l_total_supply;
            l_datum_token->signs_valid = l_signs_emission;
            l_datum_token->header_simple.decimals = atoi(l_params->decimals_str);
        }break;
        default:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_UNKNOWN_TOKEN_TYPE,
                                       "Unknown token type");
            DAP_DEL_Z(l_params);
            return -8;
    }
    dap_uuid_generate_nonce(&l_datum_token->nonce, DAP_CHAIN_DATUM_NONCE_SIZE);
    // If we have more certs than we need signs - use only first part of the list
    if(l_certs_count > l_signs_total)
        l_certs_count = l_signs_total;
    // Sign header with all certificates in the list and add signs to the end of TSD cetions
    uint16_t l_sign_counter = 0;
    l_datum_token = s_sign_cert_in_cycle(l_certs, l_datum_token, l_certs_count, &l_datum_data_offset, &l_sign_counter);
    // For multi-sig tokens: signs_total = actual count of signatures added (can be incremented by token_decl_sign)
    // For single-sig tokens: signs_total = l_signs_total (1 or the value from -signs_total parameter)
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] Before setting signs_total: l_sign_counter=%u, l_signs_total=%u, current signs_total=%u", 
             l_sign_counter, l_signs_total, l_datum_token->signs_total);
    l_datum_token->signs_total = l_sign_counter;
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] After setting signs_total: signs_total=%u (actual signatures)", l_datum_token->signs_total);
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] Token created with %u signature(s), required: %u", l_sign_counter, l_signs_total);

    // We skip datum creation opeartion, if count of signed certificates in s_sign_cert_in_cycle is 0.
    // Usually it happen, when certificate in token_decl or token_update command doesn't contain private data or broken
    if (!l_datum_token || l_datum_token->signs_total == 0){        
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_FAILED,
                     "Token declaration failed. Successful count of certificate signing is 0");
            DAP_DEL_Z(l_params);
            return -9;
    }

    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] Before datum create: signs_total=%u, datum_data_offset=%zu", 
             l_datum_token->signs_total, l_datum_data_offset);
    dap_chain_datum_t * l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TOKEN,
                                                         l_datum_token,
                                                         sizeof(*l_datum_token) + l_datum_data_offset);
    // Verify signs_total in datum data after creation
    dap_chain_datum_token_t *l_check_token = (dap_chain_datum_token_t *)l_datum->data;
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] After datum create: signs_total in datum data=%u (expected %u)", 
             l_check_token->signs_total, l_sign_counter);
    DAP_DELETE(l_datum_token);
    size_t l_datum_size = dap_chain_datum_size(l_datum);

    // Calc datum's hash
    dap_chain_hash_fast_t l_key_hash;
    dap_chain_datum_calc_hash(l_datum, &l_key_hash);
    char *l_key_str = dap_chain_hash_fast_to_str_new(&l_key_hash);

    // Add datum to mempool with datum_token hash as a key
    char *l_gdb_group_mempool = l_chain
            ? dap_chain_net_get_gdb_group_mempool_new(l_chain)
            : dap_chain_net_get_gdb_group_mempool_by_chain_type(l_net, CHAIN_TYPE_TOKEN);
    if (!l_gdb_group_mempool) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_NO_SUITABLE_CHAIN,
                     "No suitable chain for placing token datum found");
        DAP_DELETE(l_datum);
        DAP_DEL_Z(l_params);
        return -DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_NO_SUITABLE_CHAIN;
    }
    // Verify signs_total before saving to mempool
    dap_chain_datum_token_t *l_save_check_token = (dap_chain_datum_token_t *)l_datum->data;
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] Before saving to mempool: signs_total in datum=%u (expected %u), datum_size=%zu", 
             l_save_check_token->signs_total, l_sign_counter, l_datum_size);
    bool l_placed = dap_global_db_set_sync(l_gdb_group_mempool, l_key_str, l_datum, l_datum_size, false) == 0;
    debug_if(s_debug_more, L_DEBUG, "[TOKEN_DECL] Saved to mempool: placed=%d, key=%s", l_placed, l_key_str);
    DAP_DELETE(l_gdb_group_mempool);
    if (a_version == 1) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_OK,
                     "Datum %s with token %s is%s placed in datum pool",
                        dap_strcmp(l_hash_out_type, "hex") ?
                        dap_enc_base58_encode_hash_to_str_static(&l_key_hash) : l_key_str, l_ticker, l_placed ? "" : " not");
    } else {
        char *l_str_reply_tmp = dap_strdup_printf("Datum %s with token %s is%s placed in datum pool",
            dap_strcmp(l_hash_out_type, "hex") ?
            dap_enc_base58_encode_hash_to_str_static(&l_key_hash) : l_key_str, l_ticker, l_placed ? "" : " not");

        json_object* json_obj_out = json_object_new_object();
        json_object_object_add(json_obj_out, "status", json_object_new_string(l_str_reply_tmp));
        json_object_array_add(*a_json_arr_reply, json_obj_out);
        
        DAP_DELETE(l_str_reply_tmp);
    }
    DAP_DEL_MULTY(l_key_str, l_datum, l_params);
    return l_placed ? DAP_CHAIN_NODE_CLI_COM_TOKEN_DECL_OK : -2;
}

/**
 * @brief com_token_decl_update
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 * @details token_update -net <net name> -chain <chain_name> -token <token ticker> [-type private] -flags [<Flag 1>][,<Flag 2>]...[,<Flag N>]...  [-<Param name 1> <Param Value 1>] [-Param name 2> <Param Value 2>] ...[-<Param Name N> <Param Value N>]\n"
 *  \t   Update token for <netname>:<chain name> with ticker <token ticker>, flags <Flag 1>,<Flag2>...<Flag N>"
 *  \t   and custom parameters list <Param 1>, <Param 2>...<Param N>."
 *  \n"
 *  ==Flags=="
 *  \t ALL_BLOCKED:\t Blocked all permissions, usefull add it first and then add allows what you want to allow\n"
 *  \t ALL_ALLOWED:\t Allowed all permissions if not blocked them. Be careful with this mode\n"
 *  \t ALL_FROZEN:\t All permissions are temprorary frozen\n"
 *  \t ALL_UNFROZEN:\t Unfrozen permissions\n"
 *  \t STATIC_ALL:\t No token manipulations after declarations at all. Token declares staticly and can't variabed after\n"
 *  \t STATIC_FLAGS:\t No token manipulations after declarations with flags\n"
 *  \t STATIC_PERMISSIONS_ALL:\t No all permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_DATUM_TYPE:\t No datum type permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_TX_SENDER:\t No tx sender permissions lists manipulations after declarations\n"
 *  \t STATIC_PERMISSIONS_TX_RECEIVER:\t No tx receiver permissions lists manipulations after declarations\n"
    "\n"
    "==Params==\n"
    "General:\n"
    "\t -flags_set <value>:\t Set list of flags from <value> to token declaration\n"
    "\t -flags_unset <value>:\t Unset list of flags from <value> from token declaration\n"
    "\t -total_supply <value>:\t Set total supply - emission's maximum - to the <value>\n"
    "\t -total_signs_valid <value>:\t Set valid signatures count's minimum\n"
    "\t -total_signs_add <value>:\t Add signature's pkey fingerprint to the list of owners\n"
    "\t -total_signs_remove <value>:\t Remove signature's pkey fingerprint from the owners\n"
    "\nDatum type allowed/blocked updates:\n"
    "\t -datum_type_allowed_add <value>:\t Add allowed datum type(s)\n"
    "\t -datum_type_allowed_remove <value>:\t Remove datum type(s) from allowed\n"
    "\t -datum_type_blocked_add <value>:\t Add blocked datum type(s)\n"
    "\t -datum_type_blocked_remove <value>:\t Remove datum type(s) from blocked\n"
    "\nTx receiver addresses allowed/blocked updates:\n"
    "\t -tx_receiver_allowed_add <value>:\t Add allowed tx receiver(s)\n"
    "\t -tx_receiver_allowed_remove <value>:\t Remove tx receiver(s) from allowed\n"
    "\t -tx_receiver_blocked_add <value>:\t Add blocked tx receiver(s)\n"
    "\t -tx_receiver_blocked_remove <value>:\t Remove tx receiver(s) from blocked\n"
    "\n Tx sender addresses allowed/blocked updates:\n"
    "\t -tx_sender_allowed_add <value>:\t Add allowed tx sender(s)\n"
    "\t -tx_sender_allowed_remove <value>:\t Remove tx sender(s) from allowed\n"
    "\t -tx_sender_blocked_add <value>:\t Add allowed tx sender(s)\n"
    "\t -tx_sender_blocked_remove <value>:\t Remove tx sender(s) from blocked\n"
    "\n"
 */
int com_token_update(int a_argc, char ** a_argv, void **a_str_reply, int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) a_str_reply;
    const char * l_ticker = NULL;
    uint256_t l_total_supply = {}; // 256
    uint16_t l_signs_emission = 0;
    dap_cert_t ** l_certs = NULL;
    size_t l_certs_count = 0;

    dap_chain_t * l_chain = NULL;
    dap_chain_net_t * l_net = NULL;
    const char * l_hash_out_type = NULL;

    dap_sdk_cli_params* l_params = DAP_NEW_Z(dap_sdk_cli_params);

    if (!l_params) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return -1;
    }

    l_params->type = DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE;
    l_params->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE;

    int l_parse_params = s_token_decl_check_params_json(a_argc,a_argv,*a_json_arr_reply,l_params, true);
    if (l_parse_params)
        return l_parse_params;

    dap_chain_datum_token_t * l_datum_token = NULL;
    size_t l_datum_data_offset = 0;

    // Load certs lists
    dap_cert_parse_str_list(l_params->certs_str, &l_certs, &l_certs_count);
    if(!l_certs_count){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_UPDATE_NOT_VALID_CERT_ERR,
                                       "com_token_update command requres at least one valid certificate to sign token");
        DAP_DEL_Z(l_params);
        return -10;
    }

    l_net = l_params->net;
    l_signs_emission = 0;
    l_total_supply = uint256_0;
    l_chain = l_params->chain;
    l_ticker = l_params->ticker;
    l_hash_out_type = l_params->hash_out_type;

    switch(l_params->subtype)
    {
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE:
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE:
        { // 256
            // Create new datum token
            l_datum_token = DAP_NEW_Z_SIZE(dap_chain_datum_token_t, sizeof(dap_chain_datum_token_t) + l_params->ext.tsd_total_size);
            if (!l_datum_token) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                return -1;
            }
            l_datum_token->version = 2;
            l_datum_token->type = DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE;
            l_datum_token->subtype = l_params->subtype;
            if (l_params->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_NATIVE) {
                log_it(L_DEBUG,"Prepared TSD sections for CF20 token on %zd total size", l_params->ext.tsd_total_size);
                snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
                l_datum_token->total_supply = l_total_supply;
                l_datum_token->signs_valid = l_signs_emission;
                l_datum_token->header_native_update.tsd_total_size = l_params->ext.tsd_total_size;
                l_datum_token->header_native_update.decimals = 0;
                l_datum_data_offset = l_params->ext.tsd_total_size;
            } else { // if (l_params->type == DAP_CHAIN_DATUM_TOKEN_TYPE_PRIVATE_UPDATE) {
                log_it(L_DEBUG,"Prepared TSD sections for private token on %zd total size", l_params->ext.tsd_total_size);
                snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
                l_datum_token->total_supply = l_total_supply;
                l_datum_token->signs_valid = l_signs_emission;
                l_datum_token->header_private_update.tsd_total_size = l_params->ext.tsd_total_size;
                l_datum_token->header_private_update.decimals = 0;
                l_datum_data_offset = l_params->ext.tsd_total_size;
            }
            // Add TSD sections in the end
            if (l_params->ext.tsd_total_size) {
                memcpy(l_datum_token->tsd_n_signs, l_params->ext.parsed_tsd, l_params->ext.tsd_total_size);
                DAP_DELETE(l_params->ext.parsed_tsd);
            }
            log_it(L_DEBUG, "%s token declaration update '%s' initialized", (	l_params->subtype == DAP_CHAIN_DATUM_TOKEN_SUBTYPE_PRIVATE)	?
                                                                     "Private" : "CF20", l_datum_token->ticker);
        }break;//end
        case DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE: { // 256
            l_datum_token = DAP_NEW_Z_SIZE(dap_chain_datum_token_t, sizeof(dap_chain_datum_token_t));
            if (!l_datum_token) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                return -1;
            }
            l_datum_token->version = 2;
            l_datum_token->subtype = DAP_CHAIN_DATUM_TOKEN_TYPE_UPDATE;
            l_datum_token->subtype = DAP_CHAIN_DATUM_TOKEN_SUBTYPE_SIMPLE; // 256
            snprintf(l_datum_token->ticker, sizeof(l_datum_token->ticker), "%s", l_ticker);
            l_datum_token->total_supply = l_total_supply;
            l_datum_token->signs_valid = l_signs_emission;
            if (l_params->decimals_str)
                l_datum_token->header_simple.decimals = 0;
        }break;
        default:
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_UPDATE_UNKNOWN_TOKEN_TYPE,
                                       "Unknown token type");
            return -8;
    }
    dap_uuid_generate_nonce(&l_datum_token->nonce, DAP_CHAIN_DATUM_NONCE_SIZE);
    // Sign header with all certificates in the list and add signs to the end of TSD cetions
    uint16_t l_sign_counter = 0;
    l_datum_token = s_sign_cert_in_cycle(l_certs, l_datum_token, l_certs_count, &l_datum_data_offset, &l_sign_counter);
    l_datum_token->signs_total = l_sign_counter;

    // We skip datum creation opeartion, if count of signed certificates in s_sign_cert_in_cycle is 0.
    // Usually it happen, when certificate in token_decl or token_update command doesn't contain private data or broken
//    if (!l_datum_token || l_datum_token->signs_total == 0){
//        dap_cli_server_cmd_set_reply_text(a_str_reply,
//                                          "Token declaration update failed. Successful count of certificate signing is 0");
//        return -9;
//    }

    dap_chain_datum_t * l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TOKEN,
                                                         l_datum_token,
                                                         sizeof(*l_datum_token) + l_datum_data_offset);
    DAP_DELETE(l_datum_token);
    size_t l_datum_size = dap_chain_datum_size(l_datum);

    // Calc datum's hash
    dap_chain_hash_fast_t l_key_hash;
    dap_chain_datum_calc_hash(l_datum, &l_key_hash);
    char *l_key_str = dap_chain_hash_fast_to_str_new(&l_key_hash);

    // Add datum to mempool with datum_token hash as a key
    char *l_gdb_group_mempool = l_chain
            ? dap_chain_net_get_gdb_group_mempool_new(l_chain)
            : dap_chain_net_get_gdb_group_mempool_by_chain_type(l_net, CHAIN_TYPE_TOKEN);
    if (!l_gdb_group_mempool) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_UPDATE_NO_SUITABLE_CHAIN,
                                   "No suitable chain for placing token datum found");
        DAP_DELETE(l_datum);
        return -10;
    }
    bool l_placed = !dap_global_db_set_sync(l_gdb_group_mempool, l_key_str, (uint8_t *)l_datum, l_datum_size, false);
    DAP_DELETE(l_gdb_group_mempool);
    if (a_version == 1) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_UPDATE_OK,
                           "Datum %s with token update for ticker %s is%s placed in datum pool",
                           dap_strcmp(l_hash_out_type, "hex") ?
                           dap_enc_base58_encode_hash_to_str_static(&l_key_hash) : l_key_str, l_ticker, l_placed ? "" : " not");
    } else {
        char *l_str_reply_tmp = dap_strdup_printf("Datum %s with token update for ticker %s is%s placed in datum pool",
            dap_strcmp(l_hash_out_type, "hex") ?
            dap_enc_base58_encode_hash_to_str_static(&l_key_hash) : l_key_str, l_ticker, l_placed ? "" : " not");

        json_object* json_obj_out = json_object_new_object();
        json_object_object_add(json_obj_out, "status", json_object_new_string(l_str_reply_tmp));
        json_object_array_add(*a_json_arr_reply, json_obj_out);
        
        DAP_DELETE(l_str_reply_tmp);
    }
    DAP_DEL_MULTY(l_key_str, l_datum, l_params);
    return l_placed ? DAP_CHAIN_NODE_CLI_COM_TOKEN_UPDATE_OK : -2;
}

/**
 * @brief com_token_emit
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return
 */
int com_token_emit(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) a_str_reply;
    int arg_index = 1;
    const char *str_tmp = NULL;
    char *l_str_reply_tmp = NULL;
    uint256_t l_emission_value = {};
    //uint256_t l_fee_value = {};

    const char *l_ticker = NULL, *l_emission_hash_str = NULL, *l_emission_hash_str_remove = NULL, *l_addr_str = NULL;
    dap_chain_hash_fast_t l_emission_hash;
    dap_chain_datum_token_emission_t *l_emission = NULL;
    size_t l_emission_size;

    const char * l_certs_str = NULL;

    dap_cert_t ** l_certs = NULL;
    size_t l_certs_size = 0;

    const char * l_chain_emission_str = NULL;
    dap_chain_t * l_chain_emission = NULL;

    dap_chain_net_t * l_net = NULL;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_H_PARAM_ERR,
                                   "invalid parameter -H, valid values: -H <hex | base58>");
        return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_H_PARAM_ERR;
    }

    dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index,a_argc,a_argv,NULL, &l_net, CHAIN_TYPE_INVALID);
    if( ! l_net) { // Can't find such network
        return -43;
    }
    // Token emission
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-emission", &l_emission_hash_str);

    // Emission certs
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-certs", &l_certs_str);

    // Wallet address that recieves the emission
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_str);

    // Token ticker
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_ticker);

    if(!l_certs_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CERTS,
                                   "token_emit requires parameter '-certs'");
        return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CERTS;
    }
    dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_size);

    if(!l_certs_size) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_NOT_VALID_CERT_ERRS,
                                   "token_emit command requres at least one valid certificate to sign the basic transaction of emission");
        return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_NOT_VALID_CERT_ERRS;
    }
    
    // Debug: log certificate pkey hashes
    log_it(L_INFO, "token_emit: parsing %zu certificates", l_certs_size);
    for (size_t i = 0; i < l_certs_size; i++) {
        if (!l_certs[i]) {
            log_it(L_WARNING, "token_emit: cert[%zu] is NULL", i);
            continue;
        }
        log_it(L_INFO, "token_emit: cert[%zu] '%s' found", i, l_certs[i]->name);
        if (!l_certs[i]->enc_key) {
            log_it(L_WARNING, "token_emit: cert[%zu] '%s' has no enc_key", i, l_certs[i]->name);
            continue;
        }
        dap_chain_hash_fast_t l_cert_pkey_hash = {0};
        if (dap_enc_key_get_pkey_hash(l_certs[i]->enc_key, &l_cert_pkey_hash) == 0) {
            log_it(L_INFO, "token_emit: cert[%zu] '%s' pkey hash: %s", 
                   i, l_certs[i]->name, dap_hash_fast_to_str_static(&l_cert_pkey_hash));
        } else {
            log_it(L_WARNING, "token_emit: cert[%zu] '%s' failed to get pkey hash", i, l_certs[i]->name);
        }
    }
    const char *l_add_sign = NULL;
    dap_chain_addr_t *l_addr = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, arg_index + 1, "sign", &l_add_sign);
    if (!l_add_sign) {      //Create the emission
        // Emission value
        if(dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-emission_value", &str_tmp)) {
            l_emission_value = dap_chain_balance_scan(str_tmp);
        }

        if (IS_ZERO_256(l_emission_value)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_EMISSION_VAL,
                                   "token_emit requires parameter '-emission_value'");
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_EMISSION_VAL;
        }

        if(!l_addr_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_ADDR,
                                   "token_emit requires parameter '-addr'");
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_ADDR;
        }

        if(!l_ticker) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_TOKEN,
                                   "token_emit requires parameter '-token'");
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_TOKEN;
        }

        l_addr = dap_chain_addr_from_str(l_addr_str);

        if(!l_addr) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_ADDR_INVALID_ERR,
                                   "address \"%s\" is invalid", l_addr_str);
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_ADDR_INVALID_ERR;
        }

        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-chain_emission", &l_chain_emission_str);
        if(l_chain_emission_str)
            l_chain_emission = dap_chain_net_get_chain_by_name(l_net, l_chain_emission_str);
        else
            l_chain_emission = dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_EMISSION);

        if (l_chain_emission == NULL) { // Can't find such chain
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CHAIN_EMISSION,
                                   "token_emit requires parameter '-chain_emission' to be valid chain name in chain net %s"
                                   "or set default datum type in chain configuration file", l_net->pub.name);
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CHAIN_EMISSION;
        }
    } else {
        if (l_emission_hash_str) {
            DL_FOREACH(l_net->pub.chains, l_chain_emission) {
                l_emission = dap_chain_mempool_emission_get(l_chain_emission, l_emission_hash_str);
                if (l_emission){
                    l_emission_hash_str_remove = l_emission_hash_str;
                    break;
                }
            }
            if (!l_emission){
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_CANT_FIND_EMI_ERR,
                                   "Can't find emission with hash \"%s\" for token %s on network %s",
                                                  l_emission_hash_str, l_ticker, l_net->pub.name);
                return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_CANT_FIND_EMI_ERR;
            }
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_EMISSION,
                                   "Subcommand 'sign' recuires parameter '-emission'");
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_EMISSION;
        }
    }

    if (!l_add_sign) {
        // Check, if network ID is same as ID in destination wallet address. If not - operation is cancelled.
        if (!dap_chain_addr_is_blank(l_addr) && l_addr->net_id.uint64 != l_net->pub.id.uint64) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_EMISSION,
                                   "destination wallet network ID=0x%"DAP_UINT64_FORMAT_x
                                                           " and network ID=0x%"DAP_UINT64_FORMAT_x" is not equal."
                                                           " Please, change network name or wallet address",
                                                           l_addr->net_id.uint64, l_net->pub.id.uint64);
            DAP_DEL_Z(l_addr);
            DAP_DEL_Z(l_emission);
            return -3;
        }

        if(!l_ticker) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_TOKEN,
                                   "token_emit requires parameter '-token'");
            DAP_DEL_Z(l_addr);
            return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_TOKEN;
        }
    
        if (!l_chain_emission) {
			if ( (l_chain_emission = dap_chain_net_get_default_chain_by_chain_type(l_net,CHAIN_TYPE_EMISSION)) == NULL ) {
				DAP_DEL_Z(l_addr);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CHAIN_EMISSION,
                    "token_create requires parameter '-chain_emission' to be valid chain name in chain net %s or set default datum type in chain configuration file",
						 l_net->pub.name);
				return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_REQUIRES_PARAMETER_CHAIN_EMISSION;
			}
        }
        // Create emission datum
        l_emission = dap_chain_datum_emission_create(l_emission_value, l_ticker, l_addr);
    }
    // Then add signs
    for(size_t i = 0; i < l_certs_size; i++)
        l_emission = dap_chain_datum_emission_add_sign(l_certs[i]->enc_key, l_emission);
    // Calc emission's hash
    l_emission_size = dap_chain_datum_emission_get_size((uint8_t *)l_emission);
    dap_hash_fast(l_emission, l_emission_size, &l_emission_hash);
    // Produce datum
    dap_chain_datum_t *l_datum_emission = dap_chain_datum_create(DAP_CHAIN_DATUM_TOKEN_EMISSION,
            l_emission,
            l_emission_size);
    // Delete token emission
    DAP_DEL_Z(l_emission);
    l_emission_hash_str = dap_chain_mempool_datum_add(l_datum_emission, l_chain_emission, l_hash_out_type);
    if (l_emission_hash_str)
        l_str_reply_tmp = dap_strdup_printf("Datum %s with 256bit emission is placed in datum pool", l_emission_hash_str);
    else
        l_str_reply_tmp = dap_strdup("Can't place emission datum in mempool, examine log files");
    DAP_DEL_Z(l_emission_hash_str);
    DAP_DEL_Z(l_datum_emission);

    //remove previous emission datum from mempool if have new signed emission datum
    if (l_emission_hash_str_remove) {
        char *l_gdb_group_mempool_emission = dap_chain_net_get_gdb_group_mempool_new(l_chain_emission);
        dap_global_db_del_sync(l_gdb_group_mempool_emission, l_emission_hash_str_remove);
        DAP_DEL_Z(l_gdb_group_mempool_emission);
    }
    json_object* json_obj_out = json_object_new_object();
    json_object_object_add(json_obj_out, "result", json_object_new_string(l_str_reply_tmp));
    json_object_array_add(*a_json_arr_reply, json_obj_out);
    DAP_DEL_MULTY(l_certs, l_str_reply_tmp, l_addr);
    return 0;
}


static int _cmd_tx_cond_create(int a_argc, char ** a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    (void) a_argc;
    json_object** a_json_arr_reply = (json_object**)a_str_reply;
    int arg_index = 1;
    const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
    const char * l_token_ticker = NULL;
    const char * l_wallet_str = NULL;
    const char * l_cert_str = NULL;
    const char * l_value_datoshi_str = NULL;
    const char * l_value_fee_str = NULL;
    const char * l_net_name = NULL;
    const char * l_unit_str = NULL;
    const char * l_srv_uid_str = NULL;
    const char * l_pkey_str = NULL;
    uint256_t l_value_datoshi = {};    
    uint256_t l_value_fee = {};
    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_INVALID_PARAMETER_HEX,
                               "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_INVALID_PARAMETER_HEX;
    }

    // Token ticker
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_token_ticker);
    // Wallet name - from
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
    // Public certifiacte of condition owner
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_str);
    // value datoshi
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_datoshi_str);
    // fee
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_value_fee_str);
    // net
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    // unit
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-unit", &l_unit_str);
    // service
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-srv_uid", &l_srv_uid_str);
    // pkey_hash
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-pkey", &l_pkey_str);

    if(!l_token_ticker) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_TOKEN, "tx_cond_create requires parameter '-token'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_TOKEN;
    }
    if (!l_wallet_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_W, "tx_cond_create requires parameter '-w'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_W;
    }
    if (!l_cert_str && !l_pkey_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT, "tx_cond_create requires parameter '-cert' or '-pkey'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT;
    }
    if(!l_value_datoshi_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_VALUE, "tx_cond_create requires parameter '-value'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_VALUE;
    }
    if(!l_value_fee_str){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_FEE, "tx_cond_create requires parameter '-fee'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_FEE;
    }
    if(!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET, "tx_cond_create requires parameter '-net'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET;
    }
    if(!l_unit_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_UNIT, "tx_cond_create requires parameter '-unit'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_UNIT;
    }

    if(!l_srv_uid_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_SRV_UID, "tx_cond_create requires parameter '-srv_uid'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_SRV_UID;
    }
    dap_chain_net_srv_uid_t l_srv_uid = {};
    l_srv_uid.uint64 = strtoll(l_srv_uid_str, NULL, 10);
    if (!l_srv_uid.uint64) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_SERVICE_UID, "Can't find service UID %s ", l_srv_uid_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_SERVICE_UID;
    }

    dap_chain_net_srv_price_unit_uid_t l_price_unit = { .enm = dap_chain_srv_str_to_unit_enum((char*)l_unit_str)};

    if(l_price_unit.enm == SERV_UNIT_UNDEFINED) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_UNIT,
                               "Can't recognize unit '%s'. Unit must look like { B | SEC }", l_unit_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_UNIT;
    }

    l_value_datoshi = dap_chain_balance_scan(l_value_datoshi_str);
    if(IS_ZERO_256(l_value_datoshi)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_VALUE,
                               "Can't recognize value '%s' as a number", l_value_datoshi_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_VALUE;
    }

    l_value_fee = dap_chain_balance_scan(l_value_fee_str);
    if(IS_ZERO_256(l_value_fee)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_VALUE_FEE,
                               "Can't recognize value '%s' as a number", l_value_fee_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_RECOGNIZE_VALUE_FEE;
    }

    dap_chain_net_t * l_net = l_net_name ? dap_chain_net_by_name(l_net_name) : NULL;
    if(!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET, "Can't find net '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET;
    }

    dap_hash_fast_t l_pkey_cond_hash = {};
    if (l_cert_str) {
        dap_cert_t *l_cert_cond = dap_cert_find_by_name(l_cert_str);
        if(!l_cert_cond) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_FIND_CERT, "Can't find cert '%s'", l_cert_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_FIND_CERT;
        }
        dap_cert_get_pkey_hash(l_cert_cond, &l_pkey_cond_hash);
    } else {
        dap_chain_hash_fast_from_str(l_pkey_str, &l_pkey_cond_hash);
    }
    if (dap_hash_fast_is_blank(&l_pkey_cond_hash)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_FIND_CERT, "Can't calc pkey hash");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_FIND_CERT;
    }

    dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path, NULL);
//    const char* l_sign_str = "";
    if(!l_wallet) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_OPEN_WALLET, "Can't open wallet '%s'", l_wallet_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_OPEN_WALLET;
    } else {
//        l_sign_str = dap_chain_wallet_check_sign(l_wallet);
    }

    dap_enc_key_t *l_key_from = dap_chain_wallet_get_key(l_wallet, 0);
        dap_chain_wallet_close(l_wallet);
    uint256_t l_value_per_unit_max = {};
    char *l_hash_str = dap_chain_mempool_tx_create_cond(l_net, l_key_from, &l_pkey_cond_hash, l_token_ticker,
                                                        l_value_datoshi, l_value_per_unit_max, l_price_unit,
                                                        l_srv_uid, l_value_fee, NULL, 0, l_hash_out_type);
    dap_enc_key_delete(l_key_from);

    if (l_hash_str) {
        json_object *l_jobj_ret = json_object_new_object();
        json_object *l_jobj_tx_cond_transfer = json_object_new_boolean(true);
        json_object *l_jobj_hash = json_object_new_string(l_hash_str);
        json_object_object_add(l_jobj_ret, "create_tx_cond", l_jobj_tx_cond_transfer);
        json_object_object_add(l_jobj_ret, "hash", l_jobj_hash);
        if (*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
            json_object_array_add(*a_json_arr_reply, l_jobj_ret);
        DAP_DELETE(l_hash_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_OK;
    }
    json_object *l_jobj_ret = json_object_new_object();
    json_object *l_jobj_tx_cond_transfer = json_object_new_boolean(false);
    json_object_object_add(l_jobj_ret, "create_tx_cond", l_jobj_tx_cond_transfer);
    if (*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);
    return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_CONDITIONAL_TX_CREATE;
}

/**
 * @brief Refill conditional SRV_PAY transaction
 * @param a_argc
 * @param a_argv
 * @param a_str_reply
 * @param a_version
 * @return
 */
static int _cmd_tx_cond_refill(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    (void)a_argc;
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;
    const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
    const char *l_wallet_str = NULL;
    const char *l_value_datoshi_str = NULL;
    const char *l_value_fee_str = NULL;
    const char *l_net_name = NULL;
    const char *l_tx_hash_str = NULL;
    uint256_t l_value_datoshi = {};
    uint256_t l_value_fee = {};
    const char *l_hash_out_type = NULL;

    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if (!l_hash_out_type)
        l_hash_out_type = "hex";
    if (dap_strcmp(l_hash_out_type, "hex") && dap_strcmp(l_hash_out_type, "base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H,
                               "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H;
    }

    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_datoshi_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_value_fee_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx", &l_tx_hash_str);

    if (!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_NET,
                               "tx_cond refill requires parameter '-net'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_NET;
    }
    if (!l_wallet_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_W,
                               "tx_cond refill requires parameter '-w'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_W;
    }
    if (!l_tx_hash_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_TX,
                               "tx_cond refill requires parameter '-tx'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_TX;
    }
    if (!l_value_datoshi_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_VALUE,
                               "tx_cond refill requires parameter '-value'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_VALUE;
    }
    if (!l_value_fee_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_FEE,
                               "tx_cond refill requires parameter '-fee'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_REQUIRES_PARAMETER_FEE;
    }

    l_value_datoshi = dap_chain_balance_scan(l_value_datoshi_str);
    if (IS_ZERO_256(l_value_datoshi)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_RECOGNIZE_VALUE,
                               "Can't recognize value '%s' as a number", l_value_datoshi_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_RECOGNIZE_VALUE;
    }

    l_value_fee = dap_chain_balance_scan(l_value_fee_str);
    if (IS_ZERO_256(l_value_fee)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_RECOGNIZE_FEE,
                               "Can't recognize fee '%s' as a number", l_value_fee_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_RECOGNIZE_FEE;
    }

    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_NET,
                               "Can't find net '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_NET;
    }

    dap_hash_fast_t l_tx_cond_hash = {};
    if (dap_chain_hash_fast_from_str(l_tx_hash_str, &l_tx_cond_hash)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't parse TX hash '%s'", l_tx_hash_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path, NULL);
    if (!l_wallet) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET,
                               "Can't open wallet '%s'", l_wallet_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET;
    }

    dap_enc_key_t *l_key = dap_chain_wallet_get_key(l_wallet, 0);
    dap_hash_fast_t l_wallet_pkey_hash = {};
    dap_chain_wallet_get_pkey_hash(l_wallet, &l_wallet_pkey_hash);
    dap_chain_wallet_close(l_wallet);

    dap_ledger_t *l_ledger = l_net->pub.ledger;

    // Find final TX in chain
    dap_hash_fast_t l_final_tx_hash = dap_ledger_get_final_chain_tx_hash(
        l_ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_tx_cond_hash, false);
    dap_chain_datum_tx_t *l_final_tx = dap_ledger_tx_find_by_hash(l_ledger, &l_final_tx_hash);
    if (!l_final_tx) {
        dap_enc_key_delete(l_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find conditional TX in ledger (TX may still be in mempool)");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    // Check if already spent
    int l_cond_idx = 0;
    dap_chain_tx_out_cond_t *l_final_cond = dap_chain_datum_tx_out_cond_get(
        l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_cond_idx);
    if (!l_final_cond || dap_ledger_tx_hash_is_used_out_item(l_ledger, &l_final_tx_hash, l_cond_idx, NULL)) {
        dap_enc_key_delete(l_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_CREATE_TX,
                               "Conditional TX is already spent (removed)");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_CREATE_TX;
    }

    // Find first TX to verify owner (if blank - this is the first TX)
    dap_hash_fast_t l_first_tx_hash = dap_ledger_get_first_chain_tx_hash(
        l_ledger, l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY);
    dap_chain_datum_tx_t *l_first_tx = dap_hash_fast_is_blank(&l_first_tx_hash)
        ? l_final_tx
        : dap_ledger_tx_find_by_hash(l_ledger, &l_first_tx_hash);
    if (!l_first_tx) {
        dap_enc_key_delete(l_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find first TX in chain");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    // Verify owner
    dap_sign_t *l_owner_sign = dap_chain_datum_tx_get_sign(l_first_tx, 0);
    if (!l_owner_sign) {
        dap_enc_key_delete(l_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't get owner signature from conditional TX");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }
    dap_hash_fast_t l_owner_pkey_hash = {};
    dap_sign_get_pkey_hash(l_owner_sign, &l_owner_pkey_hash);
    if (!dap_hash_fast_compare(&l_wallet_pkey_hash, &l_owner_pkey_hash)) {
        dap_enc_key_delete(l_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_NOT_OWNER,
                               "Wallet '%s' is not the owner of conditional TX", l_wallet_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_NOT_OWNER;
    }

    // Create refill TX
    char *l_hash_str = dap_chain_mempool_tx_cond_refill(l_net, l_key, &l_tx_cond_hash,
                                                        l_value_datoshi, l_value_fee, l_hash_out_type);
    dap_enc_key_delete(l_key);

    if (l_hash_str) {
        json_object *l_jobj_ret = json_object_new_object();
        if (!l_jobj_ret) {
            DAP_DELETE(l_hash_str);
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_object_add(l_jobj_ret, "status", json_object_new_string("success"));
        json_object_object_add(l_jobj_ret, "tx_hash", json_object_new_string(l_hash_str));
        if (*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
            json_object_array_add(*a_json_arr_reply, l_jobj_ret);
        DAP_DELETE(l_hash_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_OK;
    }

    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_CREATE_TX,
                           "Can't create refill transaction");
    return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_CREATE_TX;
}

static int _cmd_tx_cond_info(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;

    const char *l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if (!l_hash_out_type)
        l_hash_out_type = "hex";

    const char *l_net_name = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    if (!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET,
                               "Command requires parameter -net");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET;
    }

    const char *l_tx_hash_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx", &l_tx_hash_str);
    if (!l_tx_hash_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT,
                               "Command requires parameter -tx");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT;
    }

    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET,
                               "Can't find network '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET;
    }

    dap_hash_fast_t l_tx_hash = {};
    if (dap_chain_hash_fast_from_str(l_tx_hash_str, &l_tx_hash)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't parse TX hash '%s'", l_tx_hash_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    // Get first and final TX hashes
    dap_hash_fast_t l_final_tx_hash = dap_ledger_get_final_chain_tx_hash(
        l_net->pub.ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_tx_hash, false);

    dap_chain_datum_tx_t *l_final_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_final_tx_hash);
    if (!l_final_tx) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find final TX in ledger");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    dap_hash_fast_t l_first_tx_hash = dap_ledger_get_first_chain_tx_hash(
        l_net->pub.ledger, l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY);

    // Get first TX to extract srv_uid (if blank - this is the first TX)
    dap_chain_datum_tx_t *l_first_tx = dap_hash_fast_is_blank(&l_first_tx_hash)
        ? l_final_tx
        : dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_first_tx_hash);
    if (dap_hash_fast_is_blank(&l_first_tx_hash))
        l_first_tx_hash = l_final_tx_hash;
    if (!l_first_tx) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find first TX in ledger");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }
    dap_chain_tx_out_cond_t *l_first_cond = dap_chain_datum_tx_out_cond_get(
        l_first_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, NULL);
    if (!l_first_cond) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find OUT_COND in first TX");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }
    uint64_t l_srv_uid = l_first_cond->header.srv_uid.uint64;

    // Get OUT_COND from final TX (may be NULL if spent/removed)
    int l_cond_idx = 0;
    dap_chain_tx_out_cond_t *l_cond = dap_chain_datum_tx_out_cond_get(
        l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_cond_idx);

    // Determine status and balance
    bool l_is_spent = true;
    uint256_t l_balance = {};
    if (l_cond) {
        l_is_spent = dap_ledger_tx_hash_is_used_out_item(l_net->pub.ledger, &l_final_tx_hash, l_cond_idx, NULL);
        l_balance = l_cond->header.value;
    }

    // Get token ticker
    const char *l_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_net->pub.ledger, &l_first_tx_hash);
    if (!l_ticker)
        l_ticker = "unknown";

    // Get balance strings
    const char *l_balance_coins = NULL;
    const char *l_balance_datoshi = dap_uint256_to_char(l_balance, &l_balance_coins);

    // Get owner pkey_hash and address from first TX signature (owner = who created the cond TX)
    dap_sign_t *l_sign = dap_chain_datum_tx_get_sign(l_first_tx, 0);
    dap_hash_fast_t l_pkey_hash = {};
    dap_chain_addr_t l_owner_addr = {};
    if (l_sign) {
        dap_sign_get_pkey_hash(l_sign, &l_pkey_hash);
        dap_chain_addr_fill_from_sign(&l_owner_addr, l_sign, l_net->pub.id);
    }

    bool l_is_base58 = !dap_strcmp(l_hash_out_type, "base58");

    // Build JSON response with OOM checks
    json_object *l_jobj_info = json_object_new_object();
    json_object *l_jobj_balance = json_object_new_object();
    json_object *l_jobj_token = json_object_new_object();
    if (!l_jobj_info || !l_jobj_balance || !l_jobj_token) {
        json_object_put(l_jobj_info);
        json_object_put(l_jobj_balance);
        json_object_put(l_jobj_token);
        dap_json_rpc_allocation_error(*a_json_arr_reply);
        return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
    }

    // First TX hash
    json_object_object_add(l_jobj_info, "tx_first",
        json_object_new_string(l_is_base58 ?
            dap_enc_base58_encode_hash_to_str_static(&l_first_tx_hash) :
            dap_hash_fast_to_str_static(&l_first_tx_hash)));

    // Final TX hash
    json_object_object_add(l_jobj_info, "tx_last",
        json_object_new_string(l_is_base58 ?
            dap_enc_base58_encode_hash_to_str_static(&l_final_tx_hash) :
            dap_hash_fast_to_str_static(&l_final_tx_hash)));

    // Owner pkey hash (who created the TX)
    json_object_object_add(l_jobj_info, "owner_pkey_hash",
        json_object_new_string(l_is_base58 ?
            dap_enc_base58_encode_hash_to_str_static(&l_pkey_hash) :
            dap_hash_fast_to_str_static(&l_pkey_hash)));

    // Owner address
    json_object_object_add(l_jobj_info, "owner_addr",
        json_object_new_string(dap_chain_addr_to_str_static(&l_owner_addr)));

    // Cond pkey hash (who can use this conditional output - from certificate)
    json_object_object_add(l_jobj_info, "cond_pkey_hash",
        json_object_new_string(l_is_base58 ?
            dap_enc_base58_encode_hash_to_str_static(&l_first_cond->subtype.srv_pay.pkey_hash) :
            dap_hash_fast_to_str_static(&l_first_cond->subtype.srv_pay.pkey_hash)));

    // Expiration time
    if(l_first_cond->header.ts_expires)
        json_object_object_add(l_jobj_info, "ts_expires", json_object_new_uint64(l_first_cond->header.ts_expires));
    else
        json_object_object_add(l_jobj_info, "ts_expires", json_object_new_string("never"));

    // Status
    json_object_object_add(l_jobj_info, "status",
        json_object_new_string(l_is_spent ? "spent" : "unspent"));

    // Service UID
    json_object_object_add(l_jobj_info, "srv_uid", json_object_new_uint64(l_srv_uid));

    // Balance block
    json_object_object_add(l_jobj_balance, "coins", json_object_new_string(l_balance_coins));
    json_object_object_add(l_jobj_balance, "datoshi", json_object_new_string(l_balance_datoshi));
    json_object_object_add(l_jobj_info, "balance", l_jobj_balance);

    // Token block
    json_object_object_add(l_jobj_token, "ticker", json_object_new_string(l_ticker));
    json_object_object_add(l_jobj_info, "token", l_jobj_token);

    // OUT_COND details for compose (only if not spent)
    if (l_cond && !l_is_spent)
    {
        json_object *l_jobj_out_cond = json_object_new_object();
        if (l_jobj_out_cond) {
            json_object_object_add(l_jobj_out_cond, "idx", json_object_new_int(l_cond_idx));
            json_object_object_add(l_jobj_out_cond, "pkey_hash",
                json_object_new_string(l_is_base58 ?
                    dap_enc_base58_encode_hash_to_str_static(&l_cond->subtype.srv_pay.pkey_hash) :
                    dap_hash_fast_to_str_static(&l_cond->subtype.srv_pay.pkey_hash)));
            json_object_object_add(l_jobj_out_cond, "unit", json_object_new_int(l_cond->subtype.srv_pay.unit.enm));
            json_object_object_add(l_jobj_info, "out_cond", l_jobj_out_cond);
        }
    }

    if (*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
        json_object_array_add(*a_json_arr_reply, l_jobj_info);

    return 0;
}

static int _cmd_tx_cond_list(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;

    const char *l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if (!l_hash_out_type)
        l_hash_out_type = "hex";

    const char *l_net_name = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    if (!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET,
                               "Command requires parameter -net");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET;
    }

    const char *l_addr_str = NULL;
    const char *l_pkey_hash_str = NULL;
    const char *l_wallet_name = NULL;
    const char *l_status_str = NULL;
    const char *l_pkey_cert_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-pkey", &l_pkey_hash_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-status", &l_status_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-pkey_cert", &l_pkey_cert_str);
    const char *l_limit_str = NULL, *l_offset_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
    size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
    size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;

    // Parse status filter: all (default), spent, unspent
    enum { STATUS_ALL, STATUS_SPENT, STATUS_UNSPENT } l_status_filter = STATUS_ALL;
    if (l_status_str) {
        if (!dap_strcmp(l_status_str, "spent"))
            l_status_filter = STATUS_SPENT;
        else if (!dap_strcmp(l_status_str, "unspent"))
            l_status_filter = STATUS_UNSPENT;
        else if (dap_strcmp(l_status_str, "all")) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H,
                                   "Invalid -status value '%s'. Use: all, spent, unspent", l_status_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H;
        }
    }

    int l_filter_count = (bool)l_addr_str + (bool)l_pkey_hash_str + (bool)l_wallet_name;
    if (l_filter_count == 0) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT,
                               "Command requires parameter -addr, -pkey or -w");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT;
    }
    if (l_filter_count > 1) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT,
                               "Parameters -addr, -pkey and -w are mutually exclusive");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT;
    }

    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET,
                               "Can't find network '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET;
    }

    // Get pkey_hash from wallet, addr or directly
    dap_hash_fast_t l_pkey_hash = {};
    if (l_pkey_hash_str) {
        if (dap_chain_hash_fast_from_str(l_pkey_hash_str, &l_pkey_hash)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                                   "Can't parse pkey hash '%s'", l_pkey_hash_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
        }
    } else if (l_wallet_name) {
        dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_name, dap_chain_wallet_get_path(g_config), NULL);
        if (!l_wallet) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET,
                                   "Can't open wallet '%s'", l_wallet_name);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET;
        }
        if (dap_chain_wallet_get_pkey_hash(l_wallet, &l_pkey_hash)) {
            dap_chain_wallet_close(l_wallet);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET,
                                   "Can't get pkey hash from wallet '%s'", l_wallet_name);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_OPEN_WALLET;
        }
        dap_chain_wallet_close(l_wallet);
    } else if (l_addr_str) {
        dap_chain_addr_t *l_addr = dap_chain_addr_from_str(l_addr_str);
        if (!l_addr) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                                   "Can't parse address '%s'", l_addr_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
        }
        memcpy(&l_pkey_hash, &l_addr->data.hash, sizeof(dap_hash_fast_t));
        DAP_DELETE(l_addr);
    }

    // Parse optional pkey_cert filter
    dap_hash_fast_t l_pkey_cert_hash = {};
    bool l_filter_by_pkey_cert = false;
    if(l_pkey_cert_str)
    {
        if(dap_chain_hash_fast_from_str(l_pkey_cert_str, &l_pkey_cert_hash))
        {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                                   "Can't parse pkey_cert hash '%s'", l_pkey_cert_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
        }
        l_filter_by_pkey_cert = true;
    }

    // Get cached entries from in-memory cache
    srv_pay_cache_list_t *l_cache_list = dap_chain_srv_pay_cache_get(l_net, &l_pkey_hash);

    bool l_is_base58 = !dap_strcmp(l_hash_out_type, "base58");
    json_object *l_jobj_ret = json_object_new_object();
    json_object *l_jobj_tx_list = json_object_new_array();
    size_t l_filtered_count = 0;

    if (l_cache_list && l_cache_list->count > 0) {
        // Use cache
        for (size_t i = 0; i < l_cache_list->count; i++) {
            srv_pay_cache_entry_t *l_entry = l_cache_list->entries[i];
            if (!l_entry)
                continue;

            // Check if UT is spent: either marked as removed in cache, or OUT_COND is used
            bool l_is_spent = l_entry->is_removed ||
                dap_ledger_tx_hash_is_used_out_item(l_net->pub.ledger,
                    &l_entry->tail_hash, l_entry->prev_cond_idx, NULL);

            // Apply status filter
            if ((l_status_filter == STATUS_SPENT && !l_is_spent) ||
                (l_status_filter == STATUS_UNSPENT && l_is_spent))
                continue;

            // Get first TX and OUT_COND for pkey_cert filter and additional fields
            dap_chain_datum_tx_t *l_first_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_entry->root_hash);
            dap_chain_tx_out_cond_t *l_first_cond = l_first_tx ?
                dap_chain_datum_tx_out_cond_get(l_first_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, NULL) : NULL;

            // Apply pkey_cert filter
            if(l_filter_by_pkey_cert)
            {
                if(!l_first_cond || memcmp(&l_first_cond->subtype.srv_pay.pkey_hash, &l_pkey_cert_hash, sizeof(dap_hash_fast_t)) != 0)
                    continue;
            }

            if (l_offset > 0) { --l_offset; continue; }

            json_object *l_jobj_tx = json_object_new_object();
            json_object_object_add(l_jobj_tx, "tx_first",
                json_object_new_string(l_is_base58 ?
                    dap_enc_base58_encode_hash_to_str_static(&l_entry->root_hash) :
                    dap_hash_fast_to_str_static(&l_entry->root_hash)));
            json_object_object_add(l_jobj_tx, "tx_last",
                json_object_new_string(l_is_base58 ?
                    dap_enc_base58_encode_hash_to_str_static(&l_entry->tail_hash) :
                    dap_hash_fast_to_str_static(&l_entry->tail_hash)));
            json_object_object_add(l_jobj_tx, "srv_uid", json_object_new_uint64(l_entry->srv_uid));
            json_object_object_add(l_jobj_tx, "ticker", json_object_new_string(l_entry->ticker));
            // Add value from cache (0 for spent)
            uint256_t l_value = l_is_spent ? uint256_0 : l_entry->value;
            const char *l_value_coins = NULL;
            const char *l_value_str = dap_uint256_to_char(l_value, &l_value_coins);
            json_object_object_add(l_jobj_tx, "value", json_object_new_string(l_value_str));
            json_object_object_add(l_jobj_tx, "coins", json_object_new_string(l_value_coins));
            json_object_object_add(l_jobj_tx, "status",
                json_object_new_string(l_is_spent ? "spent" : "unspent"));
            
            // Add out_cond_idx for compose operations (only if unspent)
            if (!l_is_spent && l_entry->prev_cond_idx >= 0)
                json_object_object_add(l_jobj_tx, "out_cond_idx", json_object_new_int(l_entry->prev_cond_idx));

            // Add cond_pkey_hash, ts_expires and ts_created from first TX (already fetched for filter)
            if(l_first_tx)
            {
                char l_ts_str[DAP_TIME_STR_SIZE] = {};
                dap_time_to_str_rfc822(l_ts_str, DAP_TIME_STR_SIZE, l_first_tx->header.ts_created);
                json_object_object_add(l_jobj_tx, "ts_created", json_object_new_string(l_ts_str));
            }
            if(l_first_cond)
            {
                json_object_object_add(l_jobj_tx, "cond_pkey_hash",
                    json_object_new_string(l_is_base58 ?
                        dap_enc_base58_encode_hash_to_str_static(&l_first_cond->subtype.srv_pay.pkey_hash) :
                        dap_hash_fast_to_str_static(&l_first_cond->subtype.srv_pay.pkey_hash)));
                if(l_first_cond->header.ts_expires)
                    json_object_object_add(l_jobj_tx, "ts_expires", json_object_new_uint64(l_first_cond->header.ts_expires));
                else
                    json_object_object_add(l_jobj_tx, "ts_expires", json_object_new_string("never"));
            }

            json_object_array_add(l_jobj_tx_list, l_jobj_tx);
            l_filtered_count++;
            if (l_limit > 0 && !--l_limit)
                break;
        }
    }
    else
    {
        // Fallback: scan ledger directly (slower, but works without cache)
        dap_ledger_datum_iter_t *l_iter = dap_ledger_datum_iter_create(l_net);
        if (l_iter) {
            // Use UTHash for O(1) duplicate detection instead of O(n) linear search
            typedef struct processed_hash {
                dap_hash_fast_t hash;
                UT_hash_handle hh;
            } processed_hash_t;
            processed_hash_t *l_processed = NULL;
            
            for (dap_chain_datum_tx_t *l_tx = dap_ledger_datum_iter_get_first(l_iter);
                 l_tx;
                 l_tx = dap_ledger_datum_iter_get_next(l_iter))
            {
                // Check if TX has SRV_PAY OUT_COND
                int l_out_idx = 0;
                dap_chain_tx_out_cond_t *l_out_cond = dap_chain_datum_tx_out_cond_get(l_tx, 
                    DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_out_idx);
                if (!l_out_cond)
                    continue;

                // Check owner matches
                dap_sign_t *l_sign = dap_chain_datum_tx_get_sign(l_tx, 0);
                if (!l_sign)
                    continue;
                dap_hash_fast_t l_tx_owner = {};
                if (!dap_sign_get_pkey_hash(l_sign, &l_tx_owner))
                    continue;
                if (memcmp(&l_tx_owner, &l_pkey_hash, sizeof(dap_hash_fast_t)) != 0)
                    continue;

                // Get root hash (first TX in chain)
                dap_hash_fast_t l_root_hash = dap_ledger_get_first_chain_tx_hash(l_net->pub.ledger, 
                    l_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY);
                if (dap_hash_fast_is_blank(&l_root_hash))
                    l_root_hash = l_iter->cur_hash;

                // Skip if already processed this chain (O(1) lookup with UTHash)
                processed_hash_t *l_found = NULL;
                HASH_FIND(hh, l_processed, &l_root_hash, sizeof(dap_hash_fast_t), l_found);
                if (l_found)
                    continue;

                // Add to processed set (O(1) insert with UTHash)
                processed_hash_t *l_new_entry = DAP_NEW_Z(processed_hash_t);
                if (!l_new_entry)
                {
                    log_it(L_ERROR, "Memory allocation failed in tx_cond list");
                    continue;
                }
                l_new_entry->hash = l_root_hash;
                HASH_ADD(hh, l_processed, hash, sizeof(dap_hash_fast_t), l_new_entry);

                // Get final TX in chain (follow spend chain from current TX)
                dap_hash_fast_t l_final_hash = dap_ledger_get_final_chain_tx_hash(l_net->pub.ledger,
                    DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_iter->cur_hash, false);
                if (dap_hash_fast_is_blank(&l_final_hash))
                    l_final_hash = l_iter->cur_hash;

                // Get final TX data
                int l_final_out_idx = 0;
                dap_chain_datum_tx_t *l_final_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_final_hash);
                dap_chain_tx_out_cond_t *l_final_cond = l_final_tx ? 
                    dap_chain_datum_tx_out_cond_get(l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_final_out_idx) : NULL;

                // Determine spent status: if final TX has no OUT_COND, it's a remove TX (spent)
                bool l_is_spent = false;
                dap_hash_fast_t l_last_out_cond_hash = l_final_hash;
                dap_chain_tx_out_cond_t *l_last_out_cond = l_final_cond;
                
                if (!l_final_cond) {
                    // Final TX is remove TX - find prev TX with OUT_COND for value
                    l_is_spent = true;
                    dap_chain_tx_in_cond_t *l_in_cond = (dap_chain_tx_in_cond_t *)
                        dap_chain_datum_tx_item_get(l_final_tx, NULL, NULL, TX_ITEM_TYPE_IN_COND, NULL);
                    if (l_in_cond) {
                        dap_chain_datum_tx_t *l_prev_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, 
                            &l_in_cond->header.tx_prev_hash);
                        if (l_prev_tx) {
                            l_last_out_cond = dap_chain_datum_tx_out_cond_get(l_prev_tx, 
                                DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_final_out_idx);
                            l_last_out_cond_hash = l_in_cond->header.tx_prev_hash;
                        }
                    }
                } else {
                    l_is_spent = dap_ledger_tx_hash_is_used_out_item(l_net->pub.ledger, 
                        &l_final_hash, l_final_out_idx, NULL);
                }

                // Apply status filter
                if ((l_status_filter == STATUS_SPENT && !l_is_spent) ||
                    (l_status_filter == STATUS_UNSPENT && l_is_spent))
                    continue;

                // Get root TX and OUT_COND for pkey_cert filter and additional fields
                dap_chain_datum_tx_t *l_root_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_root_hash);
                dap_chain_tx_out_cond_t *l_root_cond = l_root_tx ?
                    dap_chain_datum_tx_out_cond_get(l_root_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, NULL) : NULL;

                // Apply pkey_cert filter
                if(l_filter_by_pkey_cert)
                {
                    if(!l_root_cond || memcmp(&l_root_cond->subtype.srv_pay.pkey_hash, &l_pkey_cert_hash, sizeof(dap_hash_fast_t)) != 0)
                        continue;
                }

                if (l_offset > 0) { --l_offset; continue; }

                // Build JSON
                json_object *l_jobj_tx = json_object_new_object();
                json_object_object_add(l_jobj_tx, "tx_first",
                    json_object_new_string(l_is_base58 ?
                        dap_enc_base58_encode_hash_to_str_static(&l_root_hash) :
                        dap_hash_fast_to_str_static(&l_root_hash)));
                json_object_object_add(l_jobj_tx, "tx_last",
                    json_object_new_string(l_is_base58 ?
                        dap_enc_base58_encode_hash_to_str_static(&l_final_hash) :
                        dap_hash_fast_to_str_static(&l_final_hash)));
                json_object_object_add(l_jobj_tx, "srv_uid", 
                    json_object_new_uint64(l_last_out_cond ? l_last_out_cond->header.srv_uid.uint64 : l_out_cond->header.srv_uid.uint64));
                const char *l_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_net->pub.ledger, &l_last_out_cond_hash);
                json_object_object_add(l_jobj_tx, "ticker", json_object_new_string(l_ticker ? l_ticker : ""));
                
                uint256_t l_value = l_is_spent ? uint256_0 : 
                    (l_last_out_cond ? l_last_out_cond->header.value : l_out_cond->header.value);
                const char *l_value_coins = NULL;
                const char *l_value_str = dap_uint256_to_char(l_value, &l_value_coins);
                json_object_object_add(l_jobj_tx, "value", json_object_new_string(l_value_str));
                json_object_object_add(l_jobj_tx, "coins", json_object_new_string(l_value_coins));
                json_object_object_add(l_jobj_tx, "status",
                    json_object_new_string(l_is_spent ? "spent" : "unspent"));

                // Add cond_pkey_hash, ts_expires and ts_created from root TX (already fetched for filter)
                if(l_root_tx)
                {
                    char l_ts_str[DAP_TIME_STR_SIZE] = {};
                    dap_time_to_str_rfc822(l_ts_str, DAP_TIME_STR_SIZE, l_root_tx->header.ts_created);
                    json_object_object_add(l_jobj_tx, "ts_created", json_object_new_string(l_ts_str));
                }
                if(l_root_cond)
                {
                    json_object_object_add(l_jobj_tx, "cond_pkey_hash",
                        json_object_new_string(l_is_base58 ?
                            dap_enc_base58_encode_hash_to_str_static(&l_root_cond->subtype.srv_pay.pkey_hash) :
                            dap_hash_fast_to_str_static(&l_root_cond->subtype.srv_pay.pkey_hash)));
                    if(l_root_cond->header.ts_expires)
                        json_object_object_add(l_jobj_tx, "ts_expires", json_object_new_uint64(l_root_cond->header.ts_expires));
                    else
                        json_object_object_add(l_jobj_tx, "ts_expires", json_object_new_string("never"));
                }
                // Add out_cond_idx for compose operations (only if unspent)
                if (!l_is_spent)
                    json_object_object_add(l_jobj_tx, "out_cond_idx", json_object_new_int(l_final_out_idx));

                json_object_array_add(l_jobj_tx_list, l_jobj_tx);
                l_filtered_count++;
                if (l_limit > 0 && !--l_limit)
                    break;
            }
            // Free UTHash entries
            processed_hash_t *l_entry, *l_tmp;
            HASH_ITER(hh, l_processed, l_entry, l_tmp) {
                HASH_DEL(l_processed, l_entry);
                DAP_DELETE(l_entry);
            }
            dap_ledger_datum_iter_delete(l_iter);
        }
    }

    json_object_object_add(l_jobj_ret, "transactions", l_jobj_tx_list);
    json_object_object_add(l_jobj_ret, "total_count", json_object_new_uint64(l_filtered_count));

    dap_chain_srv_pay_cache_list_free(l_cache_list);

    if (*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);

    return 0;
}

static int _cmd_tx_cond_history(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;

    const char *l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";

    const char *l_net_name = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    if(!l_net_name)
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET,
                               "Command requires parameter -net");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_NET;
    }

    const char *l_tx_hash_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx", &l_tx_hash_str);
    if(!l_tx_hash_str)
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT,
                               "Command requires parameter -tx");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_REQUIRES_PARAMETER_CERT;
    }

    // Parse action filter: all (default), refill, spend
    const char *l_action_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-action", &l_action_str);
    enum { ACTION_ALL, ACTION_REFILL, ACTION_SPEND } l_action_filter = ACTION_ALL;
    if(l_action_str)
    {
        if(!dap_strcmp(l_action_str, "refill"))
            l_action_filter = ACTION_REFILL;
        else if(!dap_strcmp(l_action_str, "spend"))
            l_action_filter = ACTION_SPEND;
        else if(dap_strcmp(l_action_str, "all"))
        {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H,
                                   "Invalid -action value '%s'. Use: all, refill, spend", l_action_str);
            return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_INVALID_PARAMETER_H;
        }
    }

    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if(!l_net)
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET,
                               "Can't find network '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_CREATE_CAN_NOT_FIND_NET;
    }

    dap_hash_fast_t l_tx_hash = {};
    if(dap_chain_hash_fast_from_str(l_tx_hash_str, &l_tx_hash))
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't parse TX hash '%s'", l_tx_hash_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    // Find first TX in chain
    dap_ledger_tx_item_t *l_item = NULL;
    dap_chain_datum_tx_t *l_tx = dap_ledger_tx_find_datum_by_hash(l_net->pub.ledger, &l_tx_hash, &l_item, false);
    if(!l_tx)
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX,
                               "Can't find TX in ledger");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REFILL_CAN_NOT_FIND_TX;
    }

    dap_hash_fast_t l_first_tx_hash = dap_ledger_get_first_chain_tx_hash(
        l_net->pub.ledger, l_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY);
    if(dap_hash_fast_is_blank(&l_first_tx_hash))
        l_first_tx_hash = l_tx_hash;

    bool l_is_base58 = !dap_strcmp(l_hash_out_type, "base58");

    // Build history by walking the chain from first to last TX
    json_object *l_jobj_ret = json_object_new_object();
    json_object *l_jobj_history = json_object_new_array();
    size_t l_entry_count = 0;
    size_t l_filtered_count = 0;

    dap_hash_fast_t l_cur_hash = l_first_tx_hash;
    uint256_t l_prev_value = {};

    while(!dap_hash_fast_is_blank(&l_cur_hash))
    {
        dap_ledger_tx_item_t *l_cur_item = NULL;
        dap_chain_datum_tx_t *l_cur_tx = dap_ledger_tx_find_datum_by_hash(
            l_net->pub.ledger, &l_cur_hash, &l_cur_item, false);
        if(!l_cur_tx)
            break;

        int l_cond_idx = 0;
        dap_chain_tx_out_cond_t *l_cond = dap_chain_datum_tx_out_cond_get(
            l_cur_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_cond_idx);

        // Determine action type
        const char *l_action = "unknown";
        uint256_t l_change = {};
        uint256_t l_cur_value = l_cond ? l_cond->header.value : uint256_0;

        bool l_is_refill = false;
        bool l_is_spend = false;

        if(l_entry_count == 0)
        {
            l_action = "create";
            l_change = l_cur_value;
        }
        else if(!l_cond)
        {
            l_action = "remove";
            l_change = l_prev_value;
            l_is_spend = true;
        }
        else if(compare256(l_cur_value, l_prev_value) > 0)
        {
            l_action = "refill";
            SUBTRACT_256_256(l_cur_value, l_prev_value, &l_change);
            l_is_refill = true;
        }
        else if(compare256(l_cur_value, l_prev_value) < 0)
        {
            l_action = "spend";
            SUBTRACT_256_256(l_prev_value, l_cur_value, &l_change);
            l_is_spend = true;
        }
        else
        {
            l_action = "update";
            l_change = uint256_0;
        }

        // Apply action filter
        bool l_skip = false;
        if(l_action_filter == ACTION_REFILL && !l_is_refill)
            l_skip = true;
        if(l_action_filter == ACTION_SPEND && !l_is_spend)
            l_skip = true;

        l_entry_count++;

        if(l_skip)
        {
            l_prev_value = l_cur_value;
            // Move to next TX in chain
            if(!l_cur_item || l_cond_idx < 0 || (uint32_t)l_cond_idx >= l_cur_item->cache_data.n_outs)
                break;
            if(dap_hash_fast_is_blank(&l_cur_item->cache_data.tx_hash_spent_fast[l_cond_idx]))
                break;
            l_cur_hash = l_cur_item->cache_data.tx_hash_spent_fast[l_cond_idx];
            continue;
        }

        // Get timestamp from TX header
        dap_time_t l_ts = l_cur_tx->header.ts_created;

        // Build JSON entry
        json_object *l_jobj_entry = json_object_new_object();
        json_object_object_add(l_jobj_entry, "tx_hash",
            json_object_new_string(l_is_base58 ?
                dap_enc_base58_encode_hash_to_str_static(&l_cur_hash) :
                dap_hash_fast_to_str_static(&l_cur_hash)));
        json_object_object_add(l_jobj_entry, "action", json_object_new_string(l_action));

        const char *l_change_coins = NULL;
        const char *l_change_str = dap_uint256_to_char(l_change, &l_change_coins);
        json_object_object_add(l_jobj_entry, "change_datoshi", json_object_new_string(l_change_str));
        json_object_object_add(l_jobj_entry, "change_coins", json_object_new_string(l_change_coins));

        const char *l_balance_coins = NULL;
        const char *l_balance_str = dap_uint256_to_char(l_cur_value, &l_balance_coins);
        json_object_object_add(l_jobj_entry, "balance_datoshi", json_object_new_string(l_balance_str));
        json_object_object_add(l_jobj_entry, "balance_coins", json_object_new_string(l_balance_coins));

        if(l_ts)
        {
            char l_ts_str[DAP_TIME_STR_SIZE] = {};
            dap_time_to_str_rfc822(l_ts_str, DAP_TIME_STR_SIZE, l_ts);
            json_object_object_add(l_jobj_entry, "ts_created", json_object_new_string(l_ts_str));
        }

        json_object_array_add(l_jobj_history, l_jobj_entry);
        l_filtered_count++;
        l_prev_value = l_cur_value;

        // Move to next TX in chain
        if(!l_cur_item || l_cond_idx < 0 || (uint32_t)l_cond_idx >= l_cur_item->cache_data.n_outs)
            break;
        if(dap_hash_fast_is_blank(&l_cur_item->cache_data.tx_hash_spent_fast[l_cond_idx]))
            break;
        l_cur_hash = l_cur_item->cache_data.tx_hash_spent_fast[l_cond_idx];
    }

    // Add first TX info
    json_object_object_add(l_jobj_ret, "tx_first",
        json_object_new_string(l_is_base58 ?
            dap_enc_base58_encode_hash_to_str_static(&l_first_tx_hash) :
            dap_hash_fast_to_str_static(&l_first_tx_hash)));
    json_object_object_add(l_jobj_ret, "history", l_jobj_history);
    json_object_object_add(l_jobj_ret, "total_entries", json_object_new_uint64(l_filtered_count));
    json_object_object_add(l_jobj_ret, "total_chain_length", json_object_new_uint64(l_entry_count));

    if(*a_json_arr_reply && json_object_is_type(*a_json_arr_reply, json_type_array))
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);

    return 0;
}

int com_tx_cond(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    enum _subcmd { SUBCMD_CREATE, SUBCMD_REFILL, SUBCMD_REMOVE, SUBCMD_UNSPENT_FIND, SUBCMD_INFO, SUBCMD_LIST, SUBCMD_HISTORY };
    enum _subcmd l_cmd = 0;

    if (a_argv[1]) {
        if (!dap_strcmp(a_argv[1], "create")) {
            l_cmd = SUBCMD_CREATE;
        } else if (!dap_strcmp(a_argv[1], "refill")) {
            l_cmd = SUBCMD_REFILL;
        } else if (!dap_strcmp(a_argv[1], "remove")) {
            l_cmd = SUBCMD_REMOVE;
        } else if (!dap_strcmp(a_argv[1], "unspent_find")) {
            l_cmd = SUBCMD_UNSPENT_FIND;
        } else if (!dap_strcmp(a_argv[1], "info")) {
            l_cmd = SUBCMD_INFO;
        } else if (!dap_strcmp(a_argv[1], "list")) {
            l_cmd = SUBCMD_LIST;
        } else if (!dap_strcmp(a_argv[1], "history")) {
            l_cmd = SUBCMD_HISTORY;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD,
                "Invalid subcommand '%s'. Use: tx_cond create | refill | remove | unspent_find | info | list | history", a_argv[1]);
            return DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD;
        }
    } else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD,
            "Subcommand required. Use: tx_cond create | refill | remove | unspent_find | info | list | history");
        return DAP_CHAIN_NODE_CLI_FUND_ERR_UNKNOWN_SUBCMD;
    }

    switch (l_cmd) {
        case SUBCMD_CREATE:
            return _cmd_tx_cond_create(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_REFILL:
            return _cmd_tx_cond_refill(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_REMOVE:
            return _cmd_tx_cond_remove(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_UNSPENT_FIND:
            return _cmd_tx_cond_unspent_find(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_INFO:
            return _cmd_tx_cond_info(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_LIST:
            return _cmd_tx_cond_list(a_argc, a_argv, a_str_reply, a_version);
        case SUBCMD_HISTORY:
            return _cmd_tx_cond_history(a_argc, a_argv, a_str_reply, a_version);
    }
    return -1;
}

static dap_list_t* s_hashes_parse_str_list(const char * a_hashes_str)
{
    dap_list_t *l_ret_list = NULL;
    char * l_hashes_tmp_ptrs = NULL;
    char * l_hash_str_dup = strdup(a_hashes_str);
    if (!l_hash_str_dup) {
        log_it(L_ERROR, "Memory allocation error in %s, line %d", __PRETTY_FUNCTION__, __LINE__);
        return NULL;
    }
    char *l_hash_str = strtok_r(l_hash_str_dup, ",", &l_hashes_tmp_ptrs);
    while(l_hash_str) {
        // trim whitespace in certificate's name
        l_hash_str = dap_strstrip(l_hash_str);// removes leading and trailing spaces
        // get certificate by name
        dap_hash_fast_t* l_hash = DAP_NEW_Z(dap_hash_fast_t);
        if (dap_chain_hash_fast_from_str(l_hash_str, l_hash)){
            log_it(L_ERROR, "Can't get hash from string. Continue.");
            DAP_DELETE(l_hash);
            continue;
        }
        l_ret_list = dap_list_append(l_ret_list, l_hash);
        l_hash_str = strtok_r(NULL, ",", &l_hashes_tmp_ptrs);
    }
    return DAP_DELETE(l_hash_str_dup), l_ret_list;
}

static int _cmd_tx_cond_remove(int a_argc, char ** a_argv, void **a_json_arr_reply, UNUSED_ARG int a_version)
{
    (void) a_argc;
    int arg_index = 1;
    const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
    const char * l_wallet_str = NULL;
    const char * l_value_fee_str = NULL;
    const char * l_net_name = NULL;
    const char * l_hashes_str = NULL;
    const char * l_srv_uid_str = NULL;
    uint256_t l_value_datoshi = {};    
    uint256_t l_value_fee = {};
    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_INVALID_PARAMETER_HEX,
                               "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_INVALID_PARAMETER_HEX;
    }

    // Wallet name 
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
    // fee
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_value_fee_str);
    // net
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    // tx cond hahses 
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-hashes", &l_hashes_str);
    // srv_uid
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-srv_uid", &l_srv_uid_str);

    if (!l_wallet_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_W, "com_txs_cond_remove requires parameter '-w'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_W;
    }
    if(!l_value_fee_str){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_FEE, "com_txs_cond_remove requires parameter '-fee'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_FEE;
    }
    if(!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_NET, "com_txs_cond_remove requires parameter '-net'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_NET;
    }
    if(!l_hashes_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_HASHES, "com_txs_cond_remove requires parameter '-hashes'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_HASHES;
    }
    if(!l_srv_uid_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_SRV_UID, "com_txs_cond_remove requires parameter '-srv_uid'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUIRES_PARAMETER_SRV_UID;
    }

    dap_chain_net_srv_uid_t l_srv_uid = {};
    l_srv_uid.uint64 = strtoll(l_srv_uid_str, NULL, 10);
    if (!l_srv_uid.uint64) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_SERVICE_UID, "Can't find service UID %s ", l_srv_uid_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_SERVICE_UID;
    }

    dap_chain_net_t * l_net = l_net_name ? dap_chain_net_by_name(l_net_name) : NULL;
    if(!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_NET, "Can't find net '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_NET;
    }
    dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path, NULL);
//    const char* l_sign_str = "";
    if(!l_wallet) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_OPEN_WALLET, "Can't open wallet '%s'", l_wallet_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_OPEN_WALLET;
    } 

    dap_enc_key_t *l_key_from = dap_chain_wallet_get_key(l_wallet, 0);
    dap_pkey_t *l_wallet_pkey = dap_pkey_from_enc_key(l_key_from);

    l_value_fee = dap_chain_balance_scan(l_value_fee_str);
    if(IS_ZERO_256(l_value_fee)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_RECOGNIZE_VALUE_FEE, "Can't recognize value '%s' as a number", l_value_fee_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_RECOGNIZE_VALUE_FEE;
    }

    const char *l_native_ticker = l_net->pub.native_ticker;
    if (!l_native_ticker){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_NATIVE_TICKER_IN_NET, "Can't find native ticker for net %s", l_net->pub.name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_NATIVE_TICKER_IN_NET;
    }
    dap_ledger_t *l_ledger = dap_ledger_by_net_name(l_net->pub.name);
    if (!l_ledger){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_LEDGER_FOR_NET, "Can't find ledger for net %s", l_net->pub.name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_FIND_LEDGER_FOR_NET;
    }
    // create empty transaction
    dap_chain_datum_tx_t *l_tx = dap_chain_datum_tx_create();
    if (!l_tx){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_CREATE_NEW_TX, "Can't create new tx");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_CREATE_NEW_TX;
    }

    dap_list_t *l_hashes_list = s_hashes_parse_str_list(l_hashes_str);
    if (!l_hashes_list){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUESTED_COND_TX_WITH_HASH_NOT_FOUND, "Requested conditional transaction with hash not found");
        dap_chain_datum_tx_delete(l_tx);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_REQUESTED_COND_TX_WITH_HASH_NOT_FOUND;
    }

    uint256_t l_cond_value_sum = {};
    dap_list_t *l_processed_final_hashes = NULL;  // Track processed final hashes to avoid duplicates
    size_t l_num_of_hashes = dap_list_length(l_hashes_list);
    log_it(L_INFO, "Found %zu hashes. Start returning funds from transactions.", l_num_of_hashes);
    for (dap_list_t *l_tmp = l_hashes_list; l_tmp; l_tmp = l_tmp->next)
    {
        dap_hash_fast_t *l_hash = (dap_hash_fast_t *)l_tmp->data;

        // Get final tx in chain (unspent only)
        dap_hash_fast_t l_final_hash = dap_ledger_get_final_chain_tx_hash(l_ledger, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, l_hash, true);
        dap_chain_datum_tx_t *l_final_tx = dap_ledger_tx_find_by_hash(l_ledger, &l_final_hash);
        if (!l_final_tx)
        {
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(l_hash, l_hash_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
            log_it(L_WARNING, "Can't find final unspent TX for hash %s. Continue.", l_hash_str);
            continue;
        }

        // Check if this final hash was already processed (avoid duplicates when multiple input hashes resolve to same final TX)
        bool l_already_processed = false;
        for (dap_list_t *l_check = l_processed_final_hashes; l_check; l_check = l_check->next)
        {
            if (dap_hash_fast_compare(&l_final_hash, (dap_hash_fast_t *)l_check->data))
            {
                l_already_processed = true;
                break;
            }
        }
        if (l_already_processed)
        {
            log_it(L_DEBUG, "Final TX %s already processed, skipping duplicate", dap_hash_fast_to_str_static(&l_final_hash));
            continue;
        }

        const char *l_tx_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_ledger, &l_final_hash);
        if (!l_tx_ticker)
        {
            log_it(L_WARNING, "Can't get tx ticker");
            continue;
        }
        if (strcmp(l_native_ticker, l_tx_ticker))
        {
            log_it(L_WARNING, "Tx must be in native ticker");
            continue;
        }

        // Get out_cond from final tx
        int l_final_cond_idx = 0;
        dap_chain_tx_out_cond_t *l_final_tx_out_cond = dap_chain_datum_tx_out_cond_get(
            l_final_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY, &l_final_cond_idx);
        if (!l_final_tx_out_cond)
        {
            log_it(L_WARNING, "Final TX has no conditional output with subtype SRV_PAY");
            continue;
        }
        if (l_final_tx_out_cond->header.srv_uid.uint64 != l_srv_uid.uint64)
        {
            log_it(L_WARNING, "Final TX srv_uid mismatch");
            continue;
        }
        if (IS_ZERO_256(l_final_tx_out_cond->header.value))
        {
            log_it(L_WARNING, "Final TX has zero value");
            continue;
        }

        // Get first (owner) tx to verify ownership
        dap_hash_fast_t l_owner_tx_hash = dap_ledger_get_first_chain_tx_hash(l_ledger, l_final_tx, l_final_tx_out_cond->header.subtype);
        dap_chain_datum_tx_t *l_owner_tx = dap_hash_fast_is_blank(&l_owner_tx_hash)
            ? l_final_tx
            : dap_ledger_tx_find_by_hash(l_ledger, &l_owner_tx_hash);
        if (!l_owner_tx)
        {
            log_it(L_WARNING, "Can't find owner TX");
            continue;
        }
        dap_chain_tx_sig_t *l_owner_tx_sig = (dap_chain_tx_sig_t *)dap_chain_datum_tx_item_get(l_owner_tx, NULL, NULL, TX_ITEM_TYPE_SIG, NULL);
        dap_sign_t *l_owner_sign = dap_chain_datum_tx_item_sign_get_sig((dap_chain_tx_sig_t *)l_owner_tx_sig);
        if (!l_owner_sign)
        {
            log_it(L_WARNING, "Can't get owner sign");
            continue;
        }
        if (!dap_pkey_compare_with_sign(l_wallet_pkey, l_owner_sign))
        {
            log_it(L_WARNING, "Only owner can return funds from tx cond");
            continue;
        }

        // Check for overflow BEFORE adding in_cond
        uint256_t l_new_sum = {};
        if (SUM_256_256(l_cond_value_sum, l_final_tx_out_cond->header.value, &l_new_sum))
        {
            log_it(L_ERROR, "Integer overflow in conditional value sum calculation");
            continue;
        }

        // Add in_cond to new tx
        dap_chain_datum_tx_add_in_cond_item(&l_tx, &l_final_hash, l_final_cond_idx, 0);
        l_cond_value_sum = l_new_sum;

        // Remember this final hash to avoid duplicates
        dap_hash_fast_t *l_final_hash_copy = DAP_DUP(&l_final_hash);
        if (l_final_hash_copy)
            l_processed_final_hashes = dap_list_append(l_processed_final_hashes, l_final_hash_copy);
    }
    dap_list_free_full(l_hashes_list, free);
    dap_list_free_full(l_processed_final_hashes, free);

    if (IS_ZERO_256(l_cond_value_sum))
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_UNSPENT_COND_TX_IN_HASH_LIST_FOR_WALLET,
                               "No unspent conditional transactions in hashes list for wallet %s. Check input parameters.", l_wallet_str);
        dap_chain_datum_tx_delete(l_tx);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_UNSPENT_COND_TX_IN_HASH_LIST_FOR_WALLET;
    }

    uint256_t l_net_fee = {};
    dap_chain_addr_t l_addr_fee = {};
    bool l_net_fee_used = dap_chain_net_tx_get_fee(l_net->pub.id, &l_net_fee, &l_addr_fee);
    uint256_t l_total_fee = l_value_fee;
    if (l_net_fee_used && SUM_256_256(l_total_fee, l_net_fee, &l_total_fee))
    {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_SUM_COND_OUTPUTS_MUST_GREATER_THAN_FEES_SUM,
                               "Integer overflow in fee calculation");
        dap_chain_datum_tx_delete(l_tx);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_SUM_COND_OUTPUTS_MUST_GREATER_THAN_FEES_SUM;
    }

    if (compare256(l_total_fee, l_cond_value_sum) >= 0 ){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_SUM_COND_OUTPUTS_MUST_GREATER_THAN_FEES_SUM,
                               "Sum of conditional outputs must be greater than fees sum.");
        dap_chain_datum_tx_delete(l_tx);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_SUM_COND_OUTPUTS_MUST_GREATER_THAN_FEES_SUM;
    }

    uint256_t l_coin_back = {};
    SUBTRACT_256_256(l_cond_value_sum, l_total_fee, &l_coin_back);
    dap_chain_addr_t *l_wallet_addr = dap_chain_wallet_get_addr(l_wallet, l_net->pub.id);
    // return coins to owner
    if (dap_chain_datum_tx_add_out_ext_item(&l_tx, l_wallet_addr, l_coin_back, l_native_ticker) == -1) {
        dap_chain_datum_tx_delete(l_tx);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_RETURNING_COINS_OUTPUT,
                               "Can't create new TX. Something went wrong.\n");
        log_it(L_ERROR, "Can't add returning coins output");
        DAP_DELETE(l_wallet_addr);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_RETURNING_COINS_OUTPUT-22;
    }
     DAP_DELETE(l_wallet_addr);
    // Network fee
    if (l_net_fee_used &&
            dap_chain_datum_tx_add_out_ext_item(&l_tx, &l_addr_fee, l_net_fee, l_native_ticker) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_NETWORK_FEE_OUTPUT, "Can't create new TX. Something went wrong.\n");
        log_it(L_ERROR, "Cant add network fee output");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_NETWORK_FEE_OUTPUT;
    }
    // Validator's fee
    if (dap_chain_datum_tx_add_fee_item(&l_tx, l_value_fee) == -1) {
        dap_chain_datum_tx_delete(l_tx);
        dap_chain_wallet_close(l_wallet);
        DAP_DEL_Z(l_wallet_pkey);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_VALIDATORS_FEE_OUTPUT, "Can't create new TX. Something went wrong.\n");
        log_it(L_ERROR, "Cant add validator's fee output");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_VALIDATORS_FEE_OUTPUT;
    }

    // add 'sign' items
    dap_enc_key_t *l_owner_key = dap_chain_wallet_get_key(l_wallet, 0);
    if(dap_chain_datum_tx_add_sign_item(&l_tx, l_owner_key) != 1) {
        dap_chain_datum_tx_delete(l_tx);
        dap_enc_key_delete(l_owner_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_SIGN_OUTPUT, "Can't create new TX. Something went wrong.\n");
        log_it( L_ERROR, "Can't add sign output");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_NOT_ADD_SIGN_OUTPUT;
    }

    dap_chain_wallet_close(l_wallet);
    DAP_DEL_Z(l_wallet_pkey);

    size_t l_tx_size = dap_chain_datum_tx_get_size(l_tx);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, l_tx_size);
    dap_chain_datum_tx_delete(l_tx);
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_TX);
    if (!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_FIND_DEFAULT_CHAIN_WITH_TX_FOR_NET,
                               "Can't create new TX. Something went wrong.\n");
        DAP_DELETE(l_datum);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_CAN_FIND_DEFAULT_CHAIN_WITH_TX_FOR_NET;
    }
    // Processing will be made according to autoprocess policy
    char *l_hash_str = dap_chain_mempool_datum_add(l_datum, l_chain, "hex");
    DAP_DELETE(l_datum);

    if (l_hash_str) {
        json_object *l_jobj_ret = json_object_new_object();
        json_object *l_jobj_tx_status = json_object_new_boolean(true);
        json_object *l_jobj_tx_hash = json_object_new_string(l_hash_str);
        json_object_object_add(l_jobj_ret, "tx_create", l_jobj_tx_status);
        json_object_object_add(l_jobj_ret, "hash", l_jobj_tx_hash);
        DAP_DELETE(l_hash_str);
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_OK;
    }
    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_OTHER_ERROR, "Can't create new TX. Something went wrong.");
    return DAP_CHAIN_NODE_CLI_COM_TX_COND_REMOVE_OTHER_ERROR;
}

typedef struct tx_check_args {
    dap_chain_datum_tx_t *tx;
    dap_hash_fast_t tx_hash;
} tx_check_args_t;

void s_tx_is_srv_pay_check (dap_chain_net_t* a_net, dap_chain_datum_tx_t *a_tx, dap_hash_fast_t *a_tx_hash, void *a_arg)
{
    UNUSED(a_net);
    dap_list_t **l_tx_list_ptr = a_arg;
    if (dap_chain_datum_tx_out_cond_get(a_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY , NULL)){
        tx_check_args_t *l_arg = DAP_NEW_Z(tx_check_args_t);
        l_arg->tx = a_tx;
        l_arg->tx_hash = *a_tx_hash;
        *l_tx_list_ptr = dap_list_append(*l_tx_list_ptr, l_arg);
    }
       
}

static int _cmd_tx_cond_unspent_find(int a_argc, char **a_argv, void **a_json_arr_reply, UNUSED_ARG int a_version)
{
    (void) a_argc;
    int arg_index = 1;
    const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
    const char * l_wallet_str = NULL;
    const char * l_net_name = NULL;
    const char * l_srv_uid_str = NULL;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_HEX,
                               "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_HEX;
    }

    // Public certifiacte of condition owner
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_str);
    // net
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    // srv_uid
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-srv_uid", &l_srv_uid_str);

    if (!l_wallet_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_W,
                               "com_txs_cond_remove requires parameter '-w'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_W;
    }
    if(!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_NET,
                               "com_txs_cond_remove requires parameter '-net'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_NET;
    }
    if(!l_srv_uid_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_SRV_UID,
                               "com_txs_cond_remove requires parameter '-srv_uid'");
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_INVALID_PARAMETER_SRV_UID;
    }

    dap_chain_net_srv_uid_t l_srv_uid = {};
    l_srv_uid.uint64 = strtoll(l_srv_uid_str, NULL, 10);
    if (!l_srv_uid.uint64) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_SERVICE_UID,
                               "Can't find service UID %s ", l_srv_uid_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_SERVICE_UID;
    }

    dap_chain_net_t * l_net = l_net_name ? dap_chain_net_by_name(l_net_name) : NULL;
    if(!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_NET,
                               "Can't find net '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_NET;
    }

    dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_str, c_wallets_path, NULL);
    if(!l_wallet) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_OPEN_WALLET, "Can't open wallet '%s'", l_wallet_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_OPEN_WALLET;
    } 

    dap_enc_key_t *l_key_from = dap_chain_wallet_get_key(l_wallet, 0);
    dap_pkey_t *l_wallet_pkey = dap_pkey_from_enc_key(l_key_from);

    const char *l_native_ticker = l_net->pub.native_ticker;
    if (!l_native_ticker){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_NATIVE_TICKER_IN_NET,
                               "Can't find native ticker for net %s", l_net->pub.name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_NATIVE_TICKER_IN_NET;
    }
    dap_ledger_t *l_ledger = dap_ledger_by_net_name(l_net->pub.name);
    if (!l_ledger){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_LEDGER_FOR_NET, "Can't find ledger for net %s", l_net->pub.name);
        return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_CAN_NOT_FIND_LEDGER_FOR_NET;
    }

    json_object *l_jobj_tx_list_cond_outs = json_object_new_array();
    size_t l_tx_count = 0;
    uint256_t l_total_value = {};

    // Was an unconditional dap_chain_net_get_tx_all() full ledger scan (P.25), building a
    // dap_list_t of every SRV_PAY-cond TX in the net before filtering by owner/srv_uid/ticker
    // one at a time - identical in spirit to _cmd_tx_cond_list's original full-scan path, which
    // is now backed by the same srv_pay owner-indexed cache. Try that cache first here too. The
    // cache is keyed by the hash dap_sign_get_pkey_hash() computes from the tx's own signature
    // at cache-populate time (s_srv_pay_ledger_tx_notify) - dap_chain_wallet_get_pkey_hash() is
    // the matching wallet-side helper (used by the sibling tx_cond list command for the same
    // lookup), NOT the generic dap_pkey_get_hash(): for ECDSA keys the two differ, since
    // dap_enc_key_get_pkey_hash() (which wallet_get_pkey_hash calls) hashes ECDSA pubkeys with a
    // different function than the plain SHA3 dap_pkey_get_hash() uses.
    dap_hash_fast_t l_owner_pkey_hash = {};
    bool l_have_owner_hash = !dap_chain_wallet_get_pkey_hash(l_wallet, &l_owner_pkey_hash);
    srv_pay_cache_list_t *l_cache_list = l_have_owner_hash ? dap_chain_srv_pay_cache_get(l_net, &l_owner_pkey_hash) : NULL;

    if (l_cache_list && l_cache_list->count > 0) {
        for (size_t i = 0; i < l_cache_list->count; i++) {
            srv_pay_cache_entry_t *l_entry = l_cache_list->entries[i];
            if (!l_entry || l_entry->is_removed || l_entry->srv_uid != l_srv_uid.uint64 ||
                    IS_ZERO_256(l_entry->value) || dap_strcmp(l_entry->ticker, l_native_ticker))
                continue;
            if (dap_ledger_tx_hash_is_used_out_item(l_ledger, &l_entry->tail_hash, l_entry->prev_cond_idx, NULL))
                continue;

            char *l_remain_coins_str = dap_chain_balance_to_coins(l_entry->value);
            char *l_remain_datoshi_str = dap_chain_balance_print(l_entry->value);
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(&l_entry->tail_hash, l_hash_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
            json_object *l_jobj_remain = json_object_new_object();
            json_object_object_add(l_jobj_remain, "coins", json_object_new_string(l_remain_coins_str));
            json_object_object_add(l_jobj_remain, "datoshi", json_object_new_string(l_remain_datoshi_str));
            DAP_DEL_MULTY(l_remain_coins_str, l_remain_datoshi_str);
            json_object *l_jobj_tx = json_object_new_object();
            json_object_object_add(l_jobj_tx, "hash", json_object_new_string(l_hash_str));
            json_object_object_add(l_jobj_tx, "remain", l_jobj_remain);
            json_object_object_add(l_jobj_tx, "ticker", json_object_new_string(l_native_ticker));
            json_object_array_add(l_jobj_tx_list_cond_outs, l_jobj_tx);
            l_tx_count++;
            SUM_256_256(l_total_value, l_entry->value, &l_total_value);
        }
        dap_chain_srv_pay_cache_list_free(l_cache_list);
    } else {
        dap_chain_srv_pay_cache_list_free(l_cache_list);
        dap_list_t *l_tx_list = NULL;
        dap_chain_net_get_tx_all(l_net, TX_SEARCH_TYPE_NET, s_tx_is_srv_pay_check, &l_tx_list);
        for (dap_list_t *it = l_tx_list; it; it = it->next) {
            tx_check_args_t *l_data_tx = (tx_check_args_t*)it->data;
            dap_chain_datum_tx_t *l_tx = l_data_tx->tx;
            int l_prev_cond_idx = 0;
            dap_chain_tx_out_cond_t *l_out_cond = dap_chain_datum_tx_out_cond_get(l_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_SRV_PAY , &l_prev_cond_idx);
            if (!l_out_cond || l_out_cond->header.srv_uid.uint64 != l_srv_uid.uint64 || IS_ZERO_256(l_out_cond->header.value))
                continue;

            if (dap_ledger_tx_hash_is_used_out_item(l_ledger, &l_data_tx->tx_hash, l_prev_cond_idx, NULL)) {
                continue;
            }

            const char *l_tx_ticker = dap_ledger_tx_get_token_ticker_by_hash(l_ledger, &l_data_tx->tx_hash);
            if (!l_tx_ticker) {
                continue;
            }
            if (strcmp(l_native_ticker, l_tx_ticker)) {
                continue;
            }

            // Check sign
            dap_hash_fast_t l_owner_tx_hash = dap_ledger_get_first_chain_tx_hash(l_ledger, l_data_tx->tx, l_out_cond->header.subtype);
            dap_chain_datum_tx_t *l_owner_tx = dap_hash_fast_is_blank(&l_owner_tx_hash)
                ? l_tx
                : dap_ledger_tx_find_by_hash(l_ledger, &l_owner_tx_hash);

            if (!l_owner_tx)
                continue;
            dap_chain_tx_sig_t *l_owner_tx_sig = (dap_chain_tx_sig_t *)dap_chain_datum_tx_item_get(l_owner_tx, NULL, NULL, TX_ITEM_TYPE_SIG, NULL);
            dap_sign_t *l_owner_sign = dap_chain_datum_tx_item_sign_get_sig((dap_chain_tx_sig_t *)l_owner_tx_sig);


            if (!dap_pkey_compare_with_sign(l_wallet_pkey, l_owner_sign)) {
                continue;
            }

            char *l_remain_datoshi_str = NULL;
            char *l_remain_coins_str = NULL;
            char l_hash_str[DAP_CHAIN_HASH_FAST_STR_SIZE];
            dap_chain_hash_fast_to_str(&l_data_tx->tx_hash, l_hash_str, DAP_CHAIN_HASH_FAST_STR_SIZE);
            l_remain_coins_str = dap_chain_balance_to_coins(l_out_cond->header.value);
            l_remain_datoshi_str = dap_chain_balance_print(l_out_cond->header.value);
            json_object *l_jobj_hash = json_object_new_string(l_hash_str);
            json_object *l_jobj_remain = json_object_new_object();
            json_object *l_jobj_remain_coins = json_object_new_string(l_remain_coins_str);
            json_object *l_jobj_remain_datoshi = json_object_new_string(l_remain_datoshi_str);
            DAP_DEL_MULTY(l_remain_coins_str, l_remain_datoshi_str);
            json_object_object_add(l_jobj_remain, "coins", l_jobj_remain_coins);
            json_object_object_add(l_jobj_remain, "datoshi", l_jobj_remain_datoshi);
            json_object *l_jobj_native_ticker = json_object_new_string(l_native_ticker);
            json_object *l_jobj_tx = json_object_new_object();
            json_object_object_add(l_jobj_tx, "hash", l_jobj_hash);
            json_object_object_add(l_jobj_tx, "remain", l_jobj_remain);
            json_object_object_add(l_jobj_tx, "ticker", l_jobj_native_ticker);
            json_object_array_add(l_jobj_tx_list_cond_outs, l_jobj_tx);
            l_tx_count++;
            SUM_256_256(l_total_value, l_out_cond->header.value, &l_total_value);
        }
        dap_list_free_full(l_tx_list, NULL);
    }
    char *l_total_coins_str = dap_chain_balance_to_coins(l_total_value);
    char *l_total_datoshi_str = dap_chain_balance_print(l_total_value);
    json_object *l_jobj_total = json_object_new_object();
    json_object *l_jobj_total_datoshi = json_object_new_string(l_total_datoshi_str);
    json_object *l_jobj_total_coins = json_object_new_string(l_total_coins_str);
    DAP_DEL_MULTY(l_total_coins_str, l_total_datoshi_str);
    json_object *l_jobj_native_ticker = json_object_new_string(l_native_ticker);
    json_object_object_add(l_jobj_total, "datoshi", l_jobj_total_datoshi);
    json_object_object_add(l_jobj_total, "coins", l_jobj_total_coins);
    json_object_object_add(l_jobj_total, "ticker", l_jobj_native_ticker);
    json_object_object_add(l_jobj_total, "tx_count", json_object_new_uint64(l_tx_count));
    json_object *l_jobj_ret = json_object_new_object();
    json_object_object_add(l_jobj_ret, "transactions_out_cond", l_jobj_tx_list_cond_outs);
    json_object_object_add(l_jobj_ret, "total", l_jobj_total);
    json_object_array_add(*a_json_arr_reply, l_jobj_ret);
    DAP_DEL_Z(l_wallet_pkey);
    dap_chain_wallet_close(l_wallet);
    return DAP_CHAIN_NODE_CLI_COM_TX_COND_UNSPEND_FIND_OK;
}
typedef enum cmd_mempool_add_ca_error_list{
    COM_MEMPOOL_ADD_CA_ERROR_NET_NOT_FOUND = DAP_JSON_RPC_ERR_CODE_METHOD_ERR_START,
    COM_MEMPOOL_ADD_CA_ERROR_NO_CAINS_FOR_CA_DATUM_IN_NET,
    COM_MEMPOOL_ADD_CA_ERROR_REQUIRES_PARAMETER_CA_NAME,
    COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_FIND_CERTIFICATE,
    COM_MEMPOOL_ADD_CA_ERROR_CORRUPTED_CERTIFICATE_WITHOUT_KEYS,
    COM_MEMPOOL_ADD_CA_ERROR_CERTIFICATE_HAS_PRIVATE_KEY_DATA,
    COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_SERIALIZE,
    COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_PLACE_CERTIFICATE
}cmd_mempool_add_ca_error_list_t;
/**
 * @brief _cmd_mempool_add_ca
 * @details Place public CA into the mempool
 * @param a_net
 * @param a_chain
 * @param a_cert
 * @param a_str_reply
 * @return
 */
int _cmd_mempool_add_ca(dap_chain_net_t *a_net, dap_chain_t *a_chain, dap_cert_t *a_cert, void **a_str_reply)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    if (!a_net || !a_chain || !a_cert){
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_NET_NOT_FOUND, "The network or certificate attribute was not passed.");
        return COM_MEMPOOL_ADD_CA_ERROR_NET_NOT_FOUND;
    }
    dap_chain_t *l_chain = NULL;
    // Chech for chain if was set or not
    if (!a_chain){
       // If wasn't set - trying to auto detect
        l_chain = dap_chain_net_get_chain_by_chain_type(a_net, CHAIN_TYPE_CA);
        if (!l_chain) { // If can't auto detect
            // clean previous error code
            dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_NO_CAINS_FOR_CA_DATUM_IN_NET,
                                   "No chains for CA datum in network \"%s\"", a_net->pub.name);
            return COM_MEMPOOL_ADD_CA_ERROR_NO_CAINS_FOR_CA_DATUM_IN_NET;
        }
    }
    if(!a_cert->enc_key){
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_CORRUPTED_CERTIFICATE_WITHOUT_KEYS,
                               "Corrupted certificate \"%s\" without keys certificate", a_cert->name);
        return COM_MEMPOOL_ADD_CA_ERROR_CORRUPTED_CERTIFICATE_WITHOUT_KEYS;
    }

    if (a_cert->enc_key->priv_key_data_size || a_cert->enc_key->priv_key_data){
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_CERTIFICATE_HAS_PRIVATE_KEY_DATA,
                               "Certificate \"%s\" has private key data. Please export public only key certificate without private keys", a_cert->name);
        return COM_MEMPOOL_ADD_CA_ERROR_CERTIFICATE_HAS_PRIVATE_KEY_DATA;
    }

    // Serialize certificate into memory
    uint32_t l_cert_serialized_size = 0;
    byte_t * l_cert_serialized = dap_cert_mem_save(a_cert, &l_cert_serialized_size);
    if(!l_cert_serialized){
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_SERIALIZE,
                               "Can't serialize in memory certificate \"%s\"", a_cert->name);
        return COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_SERIALIZE;
    }
    // Now all the chechs passed, forming datum for mempool
    dap_chain_datum_t * l_datum = dap_chain_datum_create( DAP_CHAIN_DATUM_CA, l_cert_serialized , l_cert_serialized_size);
    DAP_DELETE( l_cert_serialized);
    if(!l_datum){
        dap_json_rpc_error_add(*a_json_arr_reply, COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_SERIALIZE,
                               "Can't produce datum from certificate \"%s\"", a_cert->name);
        return COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_SERIALIZE;
    }

    // Finaly add datum to mempool
    char *l_hash_str = dap_chain_mempool_datum_add(l_datum, l_chain, "hex");
    DAP_DELETE(l_datum);
    if (l_hash_str) {
        char *l_msg = dap_strdup_printf("Datum %s was successfully placed to mempool", l_hash_str);
        if (!l_msg) {
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object *l_obj_message = json_object_new_string(l_msg);
        DAP_DELETE(l_msg);
        DAP_DELETE(l_hash_str);
        if (!l_obj_message) {
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_array_add(*a_json_arr_reply, l_obj_message);
        return 0;
    } else {
        char *l_msg = dap_strdup_printf("Can't place certificate \"%s\" to mempool", a_cert->name);
        if (!l_msg) {
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object *l_obj_msg = json_object_new_string(l_msg);
        DAP_DELETE(l_msg);
        if (!l_obj_msg) {
            dap_json_rpc_allocation_error(*a_json_arr_reply);
            return DAP_JSON_RPC_ERR_CODE_MEMORY_ALLOCATED;
        }
        json_object_array_add(*a_json_arr_reply, l_obj_msg);
        return COM_MEMPOOL_ADD_CA_ERROR_CAN_NOT_PLACE_CERTIFICATE;
    }
}

/**
 * @brief com_chain_ca_copy
 * @details copy public CA into the mempool
 * @param a_argc
 * @param a_argv
 * @param a_arg_func
 * @param a_str_reply
 * @return
 */
int com_chain_ca_copy( int a_argc,  char ** a_argv, void **a_str_reply, int a_version)
{
    int l_argc = a_argc + 1;
    char **l_argv = DAP_NEW_Z_COUNT(char*, l_argc);
    l_argv[0] = "mempool";
    l_argv[1] = "add_ca";
    for (int i = 1; i < a_argc; i++)
        l_argv[i + 1] = a_argv[i];
    int ret = com_mempool(l_argc, l_argv, a_str_reply, a_version);
    DAP_DEL_Z(l_argv);
    return ret;
}


/**
 * @brief com_chain_ca_pub
 * @details place public CA into the mempool
 * @param a_argc
 * @param a_argv
 * @param a_arg_func
 * @param a_str_reply
 * @return
 */
int com_chain_ca_pub( int a_argc,  char ** a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object ** a_json_arr_reply = (json_object **) a_str_reply;
    int arg_index = 1;
    // Read params
    const char * l_ca_name = NULL;
    dap_chain_net_t * l_net = NULL;
    dap_chain_t * l_chain = NULL;

    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-ca_name", &l_ca_name);
    dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &arg_index,a_argc, a_argv, &l_chain, &l_net, CHAIN_TYPE_CA);

    dap_cert_t * l_cert = dap_cert_find_by_name( l_ca_name );
    if( l_cert == NULL ){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_FIND_CERT_ERR,
                                       "Can't find \"%s\" certificate", l_ca_name );
        return -DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_FIND_CERT_ERR;
    }


    if( l_cert->enc_key == NULL ){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CORRUPTED_CERT_ERR,
                                       "Corrupted certificate \"%s\" without keys certificate", l_ca_name );
        return -DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CORRUPTED_CERT_ERR;
    }

    // Create empty new cert
    dap_cert_t * l_cert_new = dap_cert_new(l_ca_name);
    if(!l_cert_new)
        return -9;
    l_cert_new->enc_key = dap_enc_key_new( l_cert->enc_key->type);
    if(!l_cert_new->enc_key) {
        DAP_DELETE(l_cert_new);
        return -10;
    }

    // Copy only public key
    l_cert_new->enc_key->pub_key_data = DAP_NEW_Z_SIZE(uint8_t,
                                                      l_cert_new->enc_key->pub_key_data_size =
                                                      l_cert->enc_key->pub_key_data_size );
    if(!l_cert_new->enc_key->pub_key_data) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        DAP_DELETE(l_cert_new->enc_key);
        DAP_DELETE(l_cert_new);
        return -11;
    }
    memcpy(l_cert_new->enc_key->pub_key_data, l_cert->enc_key->pub_key_data,l_cert->enc_key->pub_key_data_size);

    // Serialize certificate into memory
    uint32_t l_cert_serialized_size = 0;
    byte_t * l_cert_serialized = dap_cert_mem_save( l_cert_new, &l_cert_serialized_size );
    if(!l_cert_serialized){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_SERIALIZE_MEMORY_CERT_ERR,
                                       "Can't serialize in memory certificate" );
        return -DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_SERIALIZE_MEMORY_CERT_ERR;
    }
    // Now all the chechs passed, forming datum for mempool
    dap_chain_datum_t * l_datum = dap_chain_datum_create( DAP_CHAIN_DATUM_CA, l_cert_serialized , l_cert_serialized_size);
    DAP_DELETE(l_cert_serialized);
    if(!l_datum){
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_PRODUCE_CERT_ERR,
                                       "Can't serialize in memory certificate" );
        return -DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_PRODUCE_CERT_ERR;
    }

    // Finaly add datum to mempool
    char *l_hash_str = dap_chain_mempool_datum_add(l_datum, l_chain, "hex");
    DAP_DELETE(l_datum);
    if (l_hash_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_OK,
                                       "Datum %s was successfully placed to mempool", l_hash_str);
        DAP_DELETE(l_hash_str);
        return 0;
    } else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_PLACE_CERT_ERR,
                                       "Can't place certificate \"%s\" to mempool", l_ca_name);
        return -DAP_CHAIN_NODE_CLI_COM_CHAIN_CA_PUB_CANT_PLACE_CERT_ERR;
    }
}

/**
 * @brief Create transaction from json file
 * com_tx_create command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_tx_create_json(int a_argc, char ** a_argv, void **a_json_arr_reply, UNUSED_ARG int a_version)
{
    int l_arg_index = 1;
    const char *l_net_name = NULL; // optional parameter
    const char *l_chain_name = NULL; // optional parameter
    const char *l_json_file_path = NULL;
    const char *l_json_str = NULL;

    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-net", &l_net_name); // optional parameter
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-chain", &l_chain_name); // optional parameter
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-json", &l_json_file_path);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-tx_obj", &l_json_str);

    if(!l_json_file_path && !l_json_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_JSON,
                               "Command requires one of parameters '-json <json file path> or -tx_obj <string>'");
        return DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_JSON;
    } 

    // Open json file
    struct json_object *l_json = NULL;
    if (l_json_file_path){
        l_json = json_object_from_file(l_json_file_path);
        if(!l_json) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE,
                                "Can't open json file: %s", json_util_get_last_err());
            return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE;
        }
    } else if (l_json_str) {
        l_json = json_tokener_parse(l_json_str);
        if(!l_json) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE,
                                "Can't parse input JSON-string", json_util_get_last_err());
            return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE;
        }
    }
    if(!json_object_is_type(l_json, json_type_object)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_WRONG_JSON_FORMAT, "Wrong json format");
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_WRONG_JSON_FORMAT;
    }

    
    // Read network from json file
    if(!l_net_name) {
        struct json_object *l_json_net = json_object_object_get(l_json, "net");
        if(l_json_net && json_object_is_type(l_json_net, json_type_string)) {
            l_net_name = json_object_get_string(l_json_net);
        }
        if(!l_net_name) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_NET,
                                   "Command requires parameter '-net' or set net in the json file");
            json_object_put(l_json);
            return DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_NET;
        }
    }
    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if(!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_NET_BY_NAME, "Not found net by name '%s'", l_net_name);
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_NET_BY_NAME;
    }
    
    // Read chain from json file
    if(!l_chain_name) {
        struct json_object *l_json_chain = json_object_object_get(l_json, "chain");
        if(l_json_chain && json_object_is_type(l_json_chain, json_type_string)) {
            l_chain_name = json_object_get_string(l_json_chain);
        }
    }
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_name(l_net, l_chain_name);
    if(!l_chain) {
        l_chain = dap_chain_net_get_chain_by_chain_type(l_net, CHAIN_TYPE_TX);
    }
    if(!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_CHAIN_BY_NAME,
                               "Chain name '%s' not found, try use parameter '-chain' or set chain in the json file", l_chain_name);
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_CHAIN_BY_NAME;
    }
    
    json_object *l_jobj_errors = json_object_new_array();
    size_t l_items_ready = 0, l_items_count = 0;
    dap_chain_datum_tx_t *l_tx = NULL;
    int l_ret = 0;
    if((l_ret = dap_chain_net_tx_create_by_json(l_json, l_net, l_jobj_errors, &l_tx, &l_items_count, &l_items_ready)) != DAP_CHAIN_NET_TX_CREATE_JSON_OK) {
        dap_json_rpc_error_add(*a_json_arr_reply, l_ret,
                               "Can't create transaction from json file");
        //json_object_put(l_json);
        return l_ret;
    }

    json_object *l_jobj_ret = json_object_new_object();

    if(l_items_ready < l_items_count) {
        json_object *l_tx_create = json_object_new_boolean(false);
        json_object *l_jobj_valid_items = json_object_new_uint64(l_items_ready);
        json_object *l_jobj_total_items = json_object_new_uint64(l_items_count);
        json_object_object_add(l_jobj_ret, "tx_create", l_tx_create);
        json_object_object_add(l_jobj_ret, "valid_items", l_jobj_valid_items);
        json_object_object_add(l_jobj_ret, "total_items", l_jobj_total_items);
        json_object_object_add(l_jobj_ret, "errors", l_jobj_errors);
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);
        DAP_DELETE(l_tx);
        return DAP_CHAIN_NET_TX_CREATE_JSON_INVALID_ITEMS;
    }
    json_object_put(l_jobj_errors);

    // Pack transaction into the datum
    dap_chain_datum_t *l_datum_tx = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, dap_chain_datum_tx_get_size(l_tx));
    size_t l_datum_tx_size = dap_chain_datum_size(l_datum_tx);
    DAP_DELETE(l_tx);

    // Add transaction to mempool
    char *l_gdb_group_mempool_base_tx = dap_chain_net_get_gdb_group_mempool_new(l_chain);// get group name for mempool
    dap_hash_str_t l_tx_hash_str_tmp = dap_get_data_hash_str(l_datum_tx->data, l_datum_tx->header.data_size);
    char *l_tx_hash_str = l_tx_hash_str_tmp.s;
    bool l_placed = !dap_global_db_set(l_gdb_group_mempool_base_tx, l_tx_hash_str, l_datum_tx, l_datum_tx_size, false, NULL, NULL);

    DAP_DEL_Z(l_datum_tx);
    DAP_DELETE(l_gdb_group_mempool_base_tx);
    if(!l_placed) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_ADD_TRANSACTION_TO_MEMPOOL,
                               "Can't add transaction to mempool");
        return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_ADD_TRANSACTION_TO_MEMPOOL;
    }
    // Completed successfully
    json_object *l_jobj_tx_create = json_object_new_boolean(true);
    json_object *l_jobj_hash = json_object_new_string(l_tx_hash_str);
    json_object *l_jobj_total_items = json_object_new_uint64(l_items_ready);
    json_object_object_add(l_jobj_ret, "tx_create", l_jobj_tx_create);
    json_object_object_add(l_jobj_ret, "hash", l_jobj_hash);
    json_object_object_add(l_jobj_ret, "total_items", l_jobj_total_items);
    json_object_array_add(*a_json_arr_reply, l_jobj_ret);
    return DAP_CHAIN_NET_TX_CREATE_JSON_OK;
}

/**
 * @brief Create transaction from json file
 * com_json_datum_mempool_put command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_mempool_add(int a_argc, char ** a_argv, void **a_json_arr_reply, UNUSED_ARG int a_version)
{
    int l_arg_index = 1;
    const char *l_net_name = NULL; // optional parameter
    const char *l_chain_name = NULL; // optional parameter
    const char *l_json_file_path = NULL;
    const char *l_json_str = NULL;

    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-net", &l_net_name); // optional parameter
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-chain", &l_chain_name); // optional parameter
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-json", &l_json_file_path);
    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-tx_obj", &l_json_str);

    if(!l_json_file_path && !l_json_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_JSON,
                               "Command requires one of parameters '-json <json file path> or -tx_obj <string>'");
        return DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_JSON;
    } 

    // Open json file
    struct json_object *l_json = NULL;
    if (l_json_file_path){
        l_json = json_object_from_file(l_json_file_path);
        if(!l_json) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE,
                                "Can't open json file: %s", json_util_get_last_err());
            return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE;
        }
    } else if (l_json_str) {
        l_json = json_tokener_parse(l_json_str);
        if(!l_json) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE,
                                "Can't parse input JSON-string", json_util_get_last_err());
            return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_OPEN_JSON_FILE;
        }
    }
    if(!json_object_is_type(l_json, json_type_object)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_WRONG_JSON_FORMAT, "Wrong json format");
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_WRONG_JSON_FORMAT;
    }

    
    // Read network from json file
    if(!l_net_name) {
        struct json_object *l_json_net = json_object_object_get(l_json, "net");
        if(l_json_net && json_object_is_type(l_json_net, json_type_string)) {
            l_net_name = json_object_get_string(l_json_net);
        }
        if(!l_net_name) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_NET,
                                   "Command requires parameter '-net' or set net in the json file");
            json_object_put(l_json);
            return DAP_CHAIN_NET_TX_CREATE_JSON_REQUIRE_PARAMETER_NET;
        }
    }
    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if(!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_NET_BY_NAME, "Not found net by name '%s'", l_net_name);
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_NET_BY_NAME;
    }
    
    // Read chain from json file
    if(!l_chain_name) {
        struct json_object *l_json_chain = json_object_object_get(l_json, "chain");
        if(l_json_chain && json_object_is_type(l_json_chain, json_type_string)) {
            l_chain_name = json_object_get_string(l_json_chain);
        }
    }
    dap_chain_t *l_chain = dap_chain_net_get_chain_by_name(l_net, l_chain_name);
    if(!l_chain) {
        l_chain = dap_chain_net_get_chain_by_chain_type(l_net, CHAIN_TYPE_TX);
    }
    if(!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_CHAIN_BY_NAME,
                               "Chain name '%s' not found, try use parameter '-chain' or set chain in the json file", l_chain_name);
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_NOT_FOUNT_CHAIN_BY_NAME;
    }
    
    json_object *l_jobj_arr_errors = json_object_new_array();
    size_t l_items_ready = 0, l_items_count = 0;
    dap_chain_datum_tx_t *l_tx = NULL;
    int l_ret = 0;
    l_ret = dap_chain_tx_datum_from_json(l_json, l_net, l_jobj_arr_errors, &l_tx, &l_items_count, &l_items_ready);

    json_object *l_jobj_ret = json_object_new_object();

    if(l_items_ready < l_items_count || l_ret) {
        json_object *l_tx_create = json_object_new_boolean(false);
        json_object *l_jobj_valid_items = json_object_new_uint64(l_items_ready);
        json_object *l_jobj_total_items = json_object_new_uint64(l_items_count);
        json_object_object_add(l_jobj_ret, "tx_create", l_tx_create);
        json_object_object_add(l_jobj_ret, "valid_items", l_jobj_valid_items);
        json_object_object_add(l_jobj_ret, "total_items", l_jobj_total_items);
        json_object_object_add(l_jobj_ret, "errors", l_jobj_arr_errors);

        if (l_tx) DAP_DELETE(l_tx);
        if (l_ret)
            dap_json_rpc_error_add(*a_json_arr_reply, l_ret,
                                   "Can't create transaction from json file");
        json_object_array_add(*a_json_arr_reply, l_jobj_ret);
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_INVALID_ITEMS;
    }
    json_object_put(l_jobj_arr_errors);

    // Pack transaction into the datum
    dap_chain_datum_t *l_datum_tx = dap_chain_datum_create(DAP_CHAIN_DATUM_TX, l_tx, dap_chain_datum_tx_get_size(l_tx));
    size_t l_datum_tx_size = dap_chain_datum_size(l_datum_tx);
    if (l_tx) DAP_DELETE(l_tx);

    // Add transaction to mempool
    char *l_gdb_group_mempool_base_tx = dap_chain_net_get_gdb_group_mempool_new(l_chain);// get group name for mempool
    dap_hash_str_t l_tx_hash_str_tmp = dap_get_data_hash_str(l_datum_tx->data, l_datum_tx->header.data_size);
    char *l_tx_hash_str = l_tx_hash_str_tmp.s;
    bool l_placed = !dap_global_db_set(l_gdb_group_mempool_base_tx, l_tx_hash_str, l_datum_tx, l_datum_tx_size, false, NULL, NULL);

    DAP_DEL_Z(l_datum_tx);
    DAP_DELETE(l_gdb_group_mempool_base_tx);
    if(!l_placed) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_ADD_TRANSACTION_TO_MEMPOOL,
                               "Can't add transaction to mempool");
        json_object_put(l_json);
        return DAP_CHAIN_NET_TX_CREATE_JSON_CAN_NOT_ADD_TRANSACTION_TO_MEMPOOL;
    }
    // Completed successfully
    json_object *l_jobj_tx_create = json_object_new_boolean(true);
    json_object *l_jobj_hash = json_object_new_string(l_tx_hash_str);
    json_object *l_jobj_total_items = json_object_new_uint64(l_items_ready);
    json_object_object_add(l_jobj_ret, "tx_create", l_jobj_tx_create);
    json_object_object_add(l_jobj_ret, "hash", l_jobj_hash);
    json_object_object_add(l_jobj_ret, "total_items", l_jobj_total_items);
    json_object_array_add(*a_json_arr_reply, l_jobj_ret);
    json_object_put(l_json);
    return DAP_CHAIN_NET_TX_CREATE_JSON_OK;
}

// Arbitrage transaction creation moved to dap_chain_node_cli_cmd_arbitrage module

/**
 * @brief Create transaction
 * com_tx_create command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_tx_create(int a_argc, char **a_argv, void **a_json_arr_reply, UNUSED_ARG int a_version)
{
    int arg_index = 1;
//    int cmd_num = 1;
//    const char *value_str = NULL;
    const char *addr_base58_to = NULL;
    const char * l_fee_str = NULL;
    const char * l_value_str = NULL;
    const char * l_from_wallet_name = NULL;
    const char * l_wallet_fee_name = NULL;
    const char * l_token_ticker = NULL;
    const char * l_net_name = NULL;
    const char * l_chain_name = NULL;
    const char * l_emission_chain_name = NULL;
    const char * l_tx_num_str = NULL;
    const char *l_emission_hash_str = NULL;
    const char *l_cert_str = NULL;
    const char *l_time_str = NULL;
    const char *l_from_addr_str = NULL;
    bool l_is_arbitrage = false;
    dap_cert_t *l_cert = NULL;
    dap_enc_key_t *l_priv_key = NULL;
    dap_chain_hash_fast_t l_emission_hash = {};
    size_t l_tx_num = 0;
    dap_chain_wallet_t * l_wallet_fee = NULL;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_HASH_INVALID, "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_HASH_INVALID;
    }

    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    dap_chain_net_t * l_net = dap_chain_net_by_name(l_net_name);
    if (l_net == NULL) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NET_NOT_FOUND, "not found net by name '%s'", l_net_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NET_NOT_FOUND;
    }

    uint256_t *l_value = NULL;
    uint256_t l_value_fee = {};
    dap_chain_addr_t **l_addr_to = NULL;
    size_t l_addr_el_count = 0;
    size_t l_value_el_count = 0;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-from_wallet", &l_from_wallet_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-from_addr", &l_from_addr_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-wallet_fee", &l_wallet_fee_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-from_emission", &l_emission_hash_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-chain_emission", &l_emission_chain_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-chain", &l_chain_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx_num", &l_tx_num_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-cert", &l_cert_str);
    const char *l_certs_str = NULL;  // For multiple certificates (arbitrage transactions)
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-certs", &l_certs_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-lock_before", &l_time_str);
    
    // Check for arbitrage flag
    l_is_arbitrage = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-arbitrage", NULL);


    if(l_tx_num_str)
        l_tx_num = strtoul(l_tx_num_str, NULL, 10);

    // Validator's fee
    if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-fee", &l_fee_str)) {
        if (!l_fee_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_FEE, "tx_create requires parameter '-fee'");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_FEE;
        }
        l_value_fee = dap_chain_balance_scan(l_fee_str);
    }
    if (IS_ZERO_256(l_value_fee) && (!l_emission_hash_str || (l_fee_str && strcmp(l_fee_str, "0")))) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_FEE_IS_UINT256, "tx_create requires parameter '-fee' to be valid uint256");
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_FEE_IS_UINT256;
    }

    // Cert-only arbitrage: tx_create -arbitrage -from_addr <addr> -token <tok> -value <val> -certs <cert> [-fee <fee>]
    if (l_is_arbitrage && l_from_addr_str && !l_from_wallet_name && !l_emission_hash_str) {
        if (!l_certs_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION,
                                   "Arbitrage with -from_addr requires -certs parameter (arbitrator certificates)");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION;
        }
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_token_ticker);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_str);
        if (!l_token_ticker || !l_value_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION,
                                   "Arbitrage requires -token and -value parameters");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION;
        }
        if (!dap_ledger_token_ticker_check(l_net->pub.ledger, l_token_ticker)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_TOKEN_NOT_DECLARATED_IN_NET,
                                   "Ticker '%s' is not declared on network '%s'", l_token_ticker, l_net_name);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_TOKEN_NOT_DECLARATED_IN_NET;
        }
        dap_chain_addr_t *l_target_addr = dap_chain_addr_from_str(l_from_addr_str);
        if (!l_target_addr || dap_chain_addr_check_sum(l_target_addr)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_SOURCE_ADDRESS_INVALID,
                                   "Invalid target address in -from_addr: %s", l_from_addr_str);
            DAP_DEL_Z(l_target_addr);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_SOURCE_ADDRESS_INVALID;
        }
        uint256_t l_arb_value = dap_chain_balance_scan(l_value_str);
        if (IS_ZERO_256(l_arb_value)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE,
                                   "Invalid -value for arbitrage");
            DAP_DELETE(l_target_addr);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE;
        }
        dap_chain_t *l_arb_chain = l_chain_name
            ? dap_chain_net_get_chain_by_name(l_net, l_chain_name)
            : dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_TX);
        if (!l_arb_chain) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NOT_FOUND_CHAIN,
                                   "Chain not found");
            DAP_DELETE(l_target_addr);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NOT_FOUND_CHAIN;
        }
        char *l_tx_hash_str = dap_chain_arbitrage_cli_create(
            l_arb_chain, l_net, l_target_addr, l_token_ticker,
            l_arb_value, l_value_fee, l_hash_out_type, l_certs_str,
            (json_object **)a_json_arr_reply);
        DAP_DELETE(l_target_addr);
        {
            json_object *l_jobj_result = json_object_new_object();
            int l_ret;
            if (l_tx_hash_str) {
                json_object_object_add(l_jobj_result, "transfer", json_object_new_string("Ok"));
                json_object_object_add(l_jobj_result, "hash", json_object_new_string(l_tx_hash_str));
                DAP_DELETE(l_tx_hash_str);
                l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_OK;
            } else {
                json_object_object_add(l_jobj_result, "transfer", json_object_new_string("False"));
                l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION;
            }
            json_object_array_add(*a_json_arr_reply, l_jobj_result);
            return l_ret;
        }
    }

    if((!l_from_wallet_name && !l_emission_hash_str)||(l_from_wallet_name && l_emission_hash_str)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_WALLET_OR_FROM_EMISSION,
                               "tx_create requires one of parameters '-from_wallet', '-from_emission', or '-arbitrage -from_addr'");
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_WALLET_OR_FROM_EMISSION;
    }

    const char *c_wallets_path = dap_chain_wallet_get_path(g_config);

    dap_chain_t *l_chain = NULL;
    if (l_chain_name) {
        l_chain = dap_chain_net_get_chain_by_name(l_net, l_chain_name);
    } else {
        l_chain = dap_chain_net_get_default_chain_by_chain_type(l_net,CHAIN_TYPE_TX);
    }

    if(!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NOT_FOUND_CHAIN,
                               "not found chain name '%s', try use parameter '-chain' or set default datum type in chain configuration file",
                l_chain_name);
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NOT_FOUND_CHAIN;
    }

    dap_chain_t *l_emission_chain = NULL;
    if (l_emission_hash_str) {
        if (dap_chain_hash_fast_from_str(l_emission_hash_str, &l_emission_hash)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_EMISSION,
                                   "tx_create requires parameter '-from_emission' "
                                   "to be valid string containing hash in hex or base58 format");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_EMISSION;
        }
        if (l_emission_chain_name) {
            l_emission_chain = dap_chain_net_get_chain_by_name(l_net, l_emission_chain_name);
        } else {
            l_emission_chain = dap_chain_net_get_default_chain_by_chain_type(l_net,CHAIN_TYPE_EMISSION);
        }
        if (!l_emission_chain) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_CHAIN_EMISSION,
                                   "tx_create requires parameter '-chain_emission' "
                                   "to be a valid chain name or set default datum type in chain configuration file");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_FROM_CHAIN_EMISSION;
        }

        if (l_wallet_fee_name){
            l_wallet_fee = dap_chain_wallet_open(l_wallet_fee_name, c_wallets_path, NULL);
            if (!l_wallet_fee) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_WALLET_FEE,
                                       "Wallet %s does not exist", l_wallet_fee_name);
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_WALLET_FEE;
            }
            l_priv_key = dap_chain_wallet_get_key(l_wallet_fee, 0);
        } else if (l_cert_str) {
            l_cert = dap_cert_find_by_name(l_cert_str);
            if (!l_cert) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CERT_IS_INVALID, "Certificate %s is invalid", l_cert_str);
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CERT_IS_INVALID;
            }
            l_priv_key = l_cert->enc_key;
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_CERT_OR_WALLET_FEE,
                                              "tx_create requires parameter '-cert' or '-wallet_fee' for create base tx for emission");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_CERT_OR_WALLET_FEE;
        }
    } else {
        size_t l_time_el_count = 0;
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-token", &l_token_ticker);
        if (!l_token_ticker) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_TOKEN, "tx_create requires parameter '-token'");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_TOKEN;
        }
        if (!dap_ledger_token_ticker_check(l_net->pub.ledger, l_token_ticker)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_TOKEN_NOT_DECLARATED_IN_NET,
                                   "Ticker '%s' is not declared on network '%s'.", l_token_ticker, l_net_name);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_TOKEN_NOT_DECLARATED_IN_NET;
        }
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-to_addr", &addr_base58_to);
        dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-value", &l_value_str);
        // For arbitrage transactions, -to_addr is optional (will be replaced with fee address)
        if (!addr_base58_to && !l_is_arbitrage) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_TO_ADDR, "tx_create requires parameter '-to_addr'");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_TO_ADDR;
        }
        if (!l_value_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE, "tx_create requires parameter '-value' to be valid uint256 value");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE;
        }
        // For arbitrage, use default values if -to_addr not provided
        l_addr_el_count = addr_base58_to ? dap_str_symbol_count(addr_base58_to, ',') + 1 : 1;
        l_value_el_count = dap_str_symbol_count(l_value_str, ',') + 1;
        if (l_time_str)
            l_time_el_count = dap_str_symbol_count(l_time_str, ',') + 1;

        if ((l_addr_el_count != l_value_el_count) || (l_time_str && l_time_el_count != l_value_el_count)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE, "num of '-to_addr', '-value' and '-lock_before' should be equal");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE;
        }

        l_value = DAP_NEW_Z_COUNT(uint256_t, l_value_el_count);
        if (!l_value) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_MEMORY_ERR, c_error_memory_alloc);
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_MEMORY_ERR;
        }
        char **l_value_array = dap_strsplit(l_value_str, ",", l_value_el_count);
        if (!l_value_array) {
            DAP_DELETE(l_value);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR, "Can't read '-to_addr' arg");
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
        }
        for (size_t i = 0; i < l_value_el_count; ++i) {
            l_value[i] = dap_chain_balance_scan(l_value_array[i]);
            if(IS_ZERO_256(l_value[i])) {
                DAP_DEL_MULTY(l_value_array, l_value);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE, "tx_create requires parameter '-value' to be valid uint256 value");
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_REQUIRE_PARAMETER_VALUE_OR_INVALID_FORMAT_VALUE;
            }
        }
        dap_strfreev(l_value_array);
    
        l_addr_to = DAP_NEW_Z_COUNT(dap_chain_addr_t *, l_addr_el_count);
        if (!l_addr_to) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            DAP_DELETE(l_value);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_MEMORY_ERR, c_error_memory_alloc);
            return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_MEMORY_ERR;
        }
        // For arbitrage TX without -to_addr, initialize with NULL (will be replaced with fee address by arbitrage module)
        for (size_t i = 0; i < l_addr_el_count; ++i) {
            l_addr_to[i] = NULL;
        }
        // For arbitrage TX with -to_addr or normal TX, parse -to_addr addresses
        if (addr_base58_to) {
            char **l_addr_base58_to_array = dap_strsplit(addr_base58_to, ",", l_addr_el_count);
            if (!l_addr_base58_to_array) {
                DAP_DEL_MULTY(l_addr_to, l_value);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR, "Can't read '-to_addr' arg");
                return DAP_CHAIN_NODE_CLI_COM_GLOBAL_DB_PARAM_ERR;
            }
            for (size_t i = 0; i < l_addr_el_count; ++i) {
                l_addr_to[i] = dap_chain_addr_from_str(l_addr_base58_to_array[i]);
                if(!l_addr_to[i]) {
                    DAP_DEL_ARRAY(l_addr_to, i);
                    DAP_DEL_MULTY(l_addr_to, l_value);
                    dap_strfreev(l_addr_base58_to_array);
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_DESTINATION_ADDRESS_INVALID, "destination address is invalid");
                    return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_DESTINATION_ADDRESS_INVALID;
                }
            }
            dap_strfreev(l_addr_base58_to_array);
        }
        // For arbitrage without -to_addr, l_addr_to will be filled with fee address in arbitrage module
    }

    int l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_OK;
    if (l_emission_hash_str) {
        char *l_tx_hash_str = NULL;
        if (!l_priv_key) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NO_PRIVATE_KEY_DEFINED, "No private key defined for creating the underlying "
                                                   "transaction no '-wallet_fee' or '-cert' parameter specified.");
            l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_NO_PRIVATE_KEY_DEFINED;
        }
        l_tx_hash_str = dap_chain_mempool_base_tx_create(l_chain, &l_emission_hash, l_emission_chain->id,
                                                         uint256_0, NULL, NULL, // Get this params from emission itself
                                                         l_priv_key, l_hash_out_type, l_value_fee);
        json_object *l_jobj_emission = json_object_new_object();
        json_object *l_jobj_emi_status = NULL;
        json_object *l_jobj_emi_hash = NULL;
        if (l_tx_hash_str) {
            l_jobj_emi_status = json_object_new_string("Ok");
            l_jobj_emi_hash = json_object_new_string(l_tx_hash_str);
            DAP_DELETE(l_tx_hash_str);
            json_object_object_add(l_jobj_emission, "emission", l_jobj_emi_status);
            json_object_object_add(l_jobj_emission, "hash", l_jobj_emi_hash);
        } else {
            l_jobj_emi_status = json_object_new_string("False");
            json_object_object_add(l_jobj_emission, "emission", l_jobj_emi_status);
            json_object *l_jobj_msg = json_object_new_string("Can't place TX datum in mempool, examine log files\n");
            json_object_object_add(l_jobj_emission, "message", l_jobj_msg);
            l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_ADD_DATUM_IN_MEMPOOL;
        }
        json_object_array_add(*a_json_arr_reply, l_jobj_emission);
        DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
        DAP_DEL_MULTY(l_addr_to, l_value);
        if (l_wallet_fee) {
            dap_chain_wallet_close(l_wallet_fee);
            dap_enc_key_delete(l_priv_key);
        }
        return l_ret;        
    }

    dap_chain_wallet_t * l_wallet = dap_chain_wallet_open(l_from_wallet_name, c_wallets_path, NULL);
    json_object *l_jobj_result = json_object_new_object();

    if(!l_wallet) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WALLET_DOES_NOT_EXIST,
                               "wallet %s does not exist", l_from_wallet_name);
        DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
        DAP_DEL_MULTY(l_addr_to, l_value);
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WALLET_DOES_NOT_EXIST;
    } else {
        const char *l_wallet_check_str = dap_chain_wallet_check_sign(l_wallet);
        if (dap_strcmp(l_wallet_check_str, "") != 0) {
            json_object *l_obj_wgn_str = json_object_new_string(l_wallet_check_str);
            json_object_object_add(l_jobj_result, "warning", l_obj_wgn_str);
        }
    }
    const dap_chain_addr_t *l_addr_from = (const dap_chain_addr_t *) dap_chain_wallet_get_addr(l_wallet, l_net->pub.id);

    if(!l_addr_from) {
        dap_chain_wallet_close(l_wallet);
        dap_enc_key_delete(l_priv_key);
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_SOURCE_ADDRESS_INVALID, "source address is invalid");
        json_object_put(l_jobj_result);
        DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
        DAP_DEL_MULTY(l_addr_to, l_value);
        return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_SOURCE_ADDRESS_INVALID;
    }

    for (size_t i = 0; i < l_addr_el_count; ++i) {
        // Skip validation for arbitrage TX - addresses are replaced by arbitrage module
        if (l_is_arbitrage && !l_addr_to[i])
            continue;
        if (dap_chain_addr_compare(l_addr_to[i], l_addr_from)) {
            dap_chain_wallet_close(l_wallet);
            dap_enc_key_delete(l_priv_key);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_EQ_SOURCE_DESTINATION_ADDRESS, "The transaction cannot be directed to the same address as the source.");
            json_object_put(l_jobj_result);
            DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
            DAP_DEL_MULTY(l_addr_to, l_value);
            DAP_DELETE(l_addr_from);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_EQ_SOURCE_DESTINATION_ADDRESS;
        }
    }

    for (size_t i = 0; i < l_addr_el_count; ++i) {
        // Skip validation for arbitrage TX without -to_addr - addresses are replaced by arbitrage module
        if (l_is_arbitrage && !l_addr_to[i])
            continue;
        if (!dap_chain_addr_is_blank(l_addr_to[i]) && l_addr_to[i]->net_id.uint64 != l_net->pub.id.uint64) {
            bool l_found = false;
            for (size_t j = 0; j < l_net->pub.bridged_networks_count; ++j) {
                if (l_net->pub.bridged_networks[j].uint64 == l_addr_to[i]->net_id.uint64) {
                    l_found = true;
                    break;
                }
            }
            if (!l_found) {
                dap_string_t *l_allowed_list = dap_string_new("");
                dap_string_append_printf(l_allowed_list, "0x%016"DAP_UINT64_FORMAT_X, l_net->pub.id.uint64);
                for (size_t j = 0; j < l_net->pub.bridged_networks_count; ++j)
                    dap_string_append_printf(l_allowed_list, ", 0x%016"DAP_UINT64_FORMAT_X, l_net->pub.bridged_networks[j].uint64);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_DESTINATION_NETWORK_IS_UNREACHEBLE,
                                    "Destination network ID=0x%"DAP_UINT64_FORMAT_x
                                    " is unreachable. List of available network IDs:\n%s"
                                    " Please, change network name or wallet address",
                                    l_addr_to[i]->net_id.uint64, l_allowed_list->str);
                dap_string_free(l_allowed_list, true);
                json_object_put(l_jobj_result);
                DAP_DELETE(l_addr_from);
                DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
                DAP_DEL_MULTY(l_addr_to, l_value);
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_DESTINATION_NETWORK_IS_UNREACHEBLE;
            }
        }
    }
    dap_time_t *l_time_unlock = NULL;
    if (l_time_str) {
        l_time_unlock = DAP_NEW_Z_COUNT(dap_time_t, l_value_el_count);
        if (!l_time_unlock) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_MEMORY_ERR, "Can't allocate memory");
            DAP_DELETE(l_addr_from);
            DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
            DAP_DEL_MULTY(l_addr_to, l_value);
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_MEMORY_ERR;
        }
        char **l_time_unlock_array = dap_strsplit(l_time_str, ",", l_value_el_count);
        if (!l_time_unlock_array) {
            DAP_DELETE(l_addr_from);
            DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
            DAP_DEL_MULTY(l_addr_to, l_value, l_time_unlock);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WRONG_TIME_FORMAT, "Can't read '-lock_before' arg");
            return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WRONG_TIME_FORMAT;
        }
        for (size_t i = 0; i < l_value_el_count; ++i) {
            if (l_time_unlock_array[i] && !dap_strcmp(l_time_unlock_array[i], "0")) {
                l_time_unlock[i] = 0;
                continue;
            }
            if (!(l_time_unlock[i] = dap_time_from_str_simplified(l_time_unlock_array[i])) && !(l_time_unlock[i] = dap_time_from_str_rfc822(l_time_unlock_array[i]))) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WRONG_TIME_FORMAT, "Wrong time format. Parameter -lock_before must be in format \"Day Month Year HH:MM:SS Timezone\" e.g. \"19 August 2024 22:00:00 +0300\"");
                DAP_DELETE(l_addr_from);
                DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
                DAP_DEL_MULTY(l_addr_to, l_value, l_time_unlock); 
                dap_strfreev(l_time_unlock_array);      
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_WRONG_TIME_FORMAT;
            }
        }
        dap_strfreev(l_time_unlock_array);
    }

    json_object *l_jobj_transfer_status = NULL;
    json_object *l_jobj_tx_hash = NULL;

    l_priv_key = dap_chain_wallet_get_key(l_wallet, 0);
    if(l_tx_num){
        l_ret = dap_chain_mempool_tx_create_massive(l_chain, l_priv_key, l_addr_from,
                                                  l_addr_to[0], l_token_ticker, l_value[0], l_value_fee, l_tx_num);
        l_jobj_transfer_status = json_object_new_string((l_ret == 0) ? "Ok" : (l_ret == -2) ? "False, not enough funds for transfer" : "False");
        json_object_object_add(l_jobj_result, "transfer", l_jobj_transfer_status);
        if (l_ret != 0) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION,
                                   "Can't create massive transaction: %s",
                                   (l_ret == -2) ? "not enough funds for transfer" : "creation failed");
        }
    } else {
        char *l_tx_hash_str = NULL;
        
        // If arbitrage flag is set, use arbitrage module
        if (l_is_arbitrage) {
            json_object **l_json_arr_reply = (json_object **)a_json_arr_reply;
            l_tx_hash_str = dap_chain_arbitrage_cli_create_tx(
                l_chain, l_net, l_wallet, l_priv_key, l_addr_from, l_addr_to,
                l_token_ticker, l_value, l_value_fee, l_hash_out_type, l_addr_el_count,
                l_time_unlock, l_certs_str, l_json_arr_reply, l_jobj_result);
            
            if (!l_tx_hash_str) {
                // Error already added to a_json_arr_reply by dap_chain_arbitrage_cli_create_tx
                dap_chain_wallet_close(l_wallet);
                dap_enc_key_delete(l_priv_key);
                json_object_put(l_jobj_result);
                DAP_DELETE(l_addr_from);
                DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
                DAP_DEL_MULTY(l_addr_to, l_value);
                return DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION;
            }
        } else {
            // Normal transaction
            l_tx_hash_str = dap_chain_mempool_tx_create(l_chain, l_priv_key, l_addr_from, (const dap_chain_addr_t **)l_addr_to,
                                                        l_token_ticker, l_value, l_value_fee, l_hash_out_type, l_addr_el_count, l_time_unlock);
        }
        
        if (l_tx_hash_str) {
            l_jobj_transfer_status = json_object_new_string("Ok");
            l_jobj_tx_hash = json_object_new_string(l_tx_hash_str);
            json_object_object_add(l_jobj_result, "transfer", l_jobj_transfer_status);
            json_object_object_add(l_jobj_result, "hash", l_jobj_tx_hash);
            DAP_DELETE(l_tx_hash_str);
        } else {
            l_jobj_transfer_status = json_object_new_string("False");
            json_object_object_add(l_jobj_result, "transfer", l_jobj_transfer_status);
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION,
                                   "Can't create transaction. Possible reasons: insufficient funds, blocked UTXOs, "
                                   "or insufficient fee. Check node logs for details.");
            l_ret = DAP_CHAIN_NODE_CLI_COM_TX_CREATE_CAN_NOT_CREATE_TRANSACTION;
        }
    }
    json_object_array_add(*a_json_arr_reply, l_jobj_result);
    DAP_DELETE(l_addr_from);
    DAP_DEL_ARRAY(l_addr_to, l_addr_el_count);
    DAP_DEL_MULTY(l_addr_to, l_value);
    dap_chain_wallet_close(l_wallet);
    dap_enc_key_delete(l_priv_key);
    return l_ret;
}


/**
 * @brief com_tx_verify
 * Verifing transaction
 * tx_verify command
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_tx_verify(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    const char * l_tx_hash_str = NULL;
    dap_chain_net_t * l_net = NULL;
    dap_chain_t * l_chain = NULL;
    int l_arg_index = 1;

    dap_cli_server_cmd_find_option_val(a_argv, l_arg_index, a_argc, "-tx", &l_tx_hash_str);
    if(!l_tx_hash_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_REQUIRE_PARAMETER_TX, "tx_verify requires parameter '-tx'");
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_REQUIRE_PARAMETER_TX;
    }
    dap_chain_node_cli_cmd_values_parse_net_chain_for_json(*a_json_arr_reply, &l_arg_index, a_argc, a_argv, &l_chain, &l_net,
                                                           CHAIN_TYPE_TX);
    if (!l_net || !l_chain) {
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_NET_CHAIN_UNDEFINED;
    }
    dap_hash_fast_t l_tx_hash;
    char *l_hex_str_from58 = NULL;
    if (dap_chain_hash_fast_from_hex_str(l_tx_hash_str, &l_tx_hash)) {
        l_hex_str_from58 = dap_enc_base58_to_hex_str_from_str(l_tx_hash_str);
        if (dap_chain_hash_fast_from_hex_str(l_hex_str_from58, &l_tx_hash)) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_INVALID_TX_HASH, "Invalid tx hash format, need hex or base58");
            DAP_DEL_Z(l_hex_str_from58);
            return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_INVALID_TX_HASH;
        }
    }
    size_t l_datum_size = 0;
    char *l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(l_chain);
    dap_chain_datum_t *l_datum = (dap_chain_datum_t*)dap_global_db_get_sync(l_gdb_group, l_hex_str_from58 ? l_hex_str_from58 : l_tx_hash_str, &l_datum_size, NULL, NULL);
    DAP_DELETE(l_gdb_group);
    DAP_DEL_Z(l_hex_str_from58);
    if (!l_datum) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_SPECIFIED_TX_NOT_FOUND, "Specified tx not found");
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_SPECIFIED_TX_NOT_FOUND;
    }
    if (l_datum->header.type_id != DAP_CHAIN_DATUM_TX){
        char *l_str_err = dap_strdup_printf("Based on the specified hash, the type %s was found and not a transaction.",
                                            dap_chain_datum_type_id_to_str(l_datum->header.type_id));
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_HASH_IS_NOT_TX_HASH, "%s", l_str_err);
        DAP_DELETE(l_str_err);
        DAP_DELETE(l_datum);
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_HASH_IS_NOT_TX_HASH;
    }
    dap_chain_datum_tx_t *l_tx = (dap_chain_datum_tx_t*)l_datum->data;
    int l_ret = dap_ledger_tx_add_check(l_net->pub.ledger, l_tx, l_datum->header.data_size, &l_tx_hash);
    json_object *l_obj_ret = json_object_new_object();
    json_object *l_obj_hash = json_object_new_string(l_tx_hash_str);
    json_object_object_add(l_obj_ret, "hash", l_obj_hash);
    json_object *l_jobj_verfiy = NULL;
    json_object *l_jobj_error = NULL;
    if (l_ret) {
        l_jobj_verfiy = json_object_new_boolean(false);
        l_jobj_error = json_object_new_object();
        json_object *l_jobj_err_str = json_object_new_string(dap_ledger_check_error_str(l_ret));
        json_object *l_jobj_err_code = json_object_new_int64(l_ret);
        json_object_object_add(l_jobj_error, "code", l_jobj_err_code);
        json_object_object_add(l_jobj_error, "message", l_jobj_err_str);
        json_object_object_add(l_obj_ret, "verify", l_jobj_verfiy);
        json_object_object_add(l_obj_ret, "error", l_jobj_error);
        json_object_array_add(*a_json_arr_reply, l_obj_ret);
        DAP_DELETE(l_datum);
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_TX_NOT_VERIFY;
    } else {
        l_jobj_verfiy = json_object_new_boolean(true);
        l_jobj_error = json_object_new_null();
        json_object_object_add(l_obj_ret, "verify", l_jobj_verfiy);
        json_object_object_add(l_obj_ret, "error", l_jobj_error);
        json_object_array_add(*a_json_arr_reply, l_obj_ret);
        DAP_DELETE(l_datum);
        return DAP_CHAIN_NODE_CLI_COM_TX_VERIFY_OK;
    }
}


/**
 * @brief com_tx_history
 * tx_history command
 * Transaction history for an address
 * @param a_argc
 * @param a_argv
 * @param a_str_reply
 * @return int
 */
int com_tx_history(int a_argc, char ** a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;
    const char *l_addr_base58 = NULL;
    const char *l_wallet_name = NULL;
    const char *l_net_str = NULL;
    const char *l_chain_str = NULL;
    const char *l_tx_hash_str = NULL;
    const char *l_tx_srv_str = NULL;
    const char *l_tx_act_str = NULL;
    const char *l_limit_str = NULL;
    const char *l_offset_str = NULL;
    const char *l_head_str = NULL;

    dap_chain_t * l_chain = NULL;
    dap_chain_net_t * l_net = NULL;

    const char * l_hash_out_type = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-H", &l_hash_out_type);
    if(!l_hash_out_type)
        l_hash_out_type = "hex";
    if(dap_strcmp(l_hash_out_type,"hex") && dap_strcmp(l_hash_out_type,"base58")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR,
                                "Invalid parameter -H, valid values: -H <hex | base58>");
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR;

    }

    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-addr", &l_addr_base58);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-w", &l_wallet_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-chain", &l_chain_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-tx", &l_tx_hash_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-srv", &l_tx_srv_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-act", &l_tx_act_str);
    
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-limit", &l_limit_str);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-offset", &l_offset_str);
    bool l_head = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-head", &l_head_str) ? true : false;
    size_t l_limit = l_limit_str ? strtoul(l_limit_str, NULL, 10) : 1000;
    size_t l_offset = l_offset_str ? strtoul(l_offset_str, NULL, 10) : 0;

    //default is ALL/ANY
    dap_chain_tx_tag_action_type_t l_action = l_tx_act_str ? dap_ledger_tx_action_str_to_action_t(l_tx_act_str):
                                     DAP_CHAIN_TX_TAG_ACTION_ALL;                    

    bool l_brief = (dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "-brief") != -1) ? true : false;

    bool l_is_tx_all = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-all", NULL);
    bool l_is_tx_count = dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-count", NULL);

    if (!l_addr_base58 && !l_wallet_name && !l_tx_hash_str && !l_is_tx_all && !l_is_tx_count) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR,
                                "tx_history requires parameter '-addr' or '-w' or '-tx'");
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR;
    }

    if (!l_net_str && !l_addr_base58&& !l_is_tx_all) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR,
                                "tx_history requires parameter '-net' or '-addr'");
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_PARAM_ERR;
    }

    dap_chain_hash_fast_t l_tx_hash;
    if (l_tx_hash_str && dap_chain_hash_fast_from_str(l_tx_hash_str, &l_tx_hash) != 0) {
        
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_HASH_REC_ERR, "tx hash not recognized");
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_HASH_REC_ERR;
    }
    
    // Select chain network
    if (!l_addr_base58 && l_net_str) {
        l_net = dap_chain_net_by_name(l_net_str);
        if (!l_net) { // Can't find such network
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_PARAM_ERR,
                                    "tx_history requires parameter '-net' to be valid chain network name");
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_PARAM_ERR;
        }
    }
    // Get chain address
    dap_chain_addr_t *l_addr = NULL;
    if (l_addr_base58) {
        if (l_tx_hash_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_INCOMPATIBLE_PARAMS_ERR,
                                                        "Incompatible params '-addr' & '-tx'");
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_INCOMPATIBLE_PARAMS_ERR;
        }
        l_addr = dap_chain_addr_from_str(l_addr_base58);
        if (!l_addr) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_WALLET_ADDR_ERR,
                                                        "Wallet address not recognized");
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_WALLET_ADDR_ERR;
        }
        if (l_net) {
            if (l_net->pub.id.uint64 != l_addr->net_id.uint64) {
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_ID_NET_ADDR_DIF_ERR,
                                        "Network ID with '-net' param and network ID with '-addr' param are different");
                DAP_DELETE(l_addr);
                return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_ID_NET_ADDR_DIF_ERR;
            }
        } else
            l_net = dap_chain_net_by_id(l_addr->net_id);
    }
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_ERR, "Network not found");
        return DAP_DELETE(l_addr), DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_ERR;
    }
    if (l_wallet_name) {
        const char *c_wallets_path = dap_chain_wallet_get_path(g_config);
        dap_chain_wallet_t *l_wallet = dap_chain_wallet_open(l_wallet_name, c_wallets_path, NULL);
        if (l_wallet) {
            const char *l_sign_str = dap_chain_wallet_check_sign(l_wallet);
            //TODO add warning about deprecated signs
            dap_chain_addr_t *l_addr_tmp = dap_chain_wallet_get_addr(l_wallet, l_net->pub.id);
            if (l_addr) {
                if (!dap_chain_addr_compare(l_addr, l_addr_tmp)) {
                    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_ADDR_WALLET_DIF_ERR,
                                            "Address with '-addr' param and address with '-w' param are different");
                    DAP_DELETE(l_addr);
                    DAP_DELETE(l_addr_tmp);
                    return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_ADDR_WALLET_DIF_ERR;
                }
                DAP_DELETE(l_addr_tmp);
            } else
                l_addr = l_addr_tmp;
            dap_chain_wallet_close(l_wallet);
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_WALLET_ERR,
                                    "The wallet %s is not activated or it doesn't exist", l_wallet_name);
            DAP_DELETE(l_addr);
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_WALLET_ERR;
        }
    }
    // Select chain, if any
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_ERR, "Could not determine the network from which to "
                                                       "extract data for the tx_history command to work.");
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_NET_ERR;
    }
    if (l_chain_str)
        l_chain = dap_chain_net_get_chain_by_name(l_net, l_chain_str);
    else
        l_chain = dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_TX);

    if(!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_CHAIN_PARAM_ERR,
                                "tx_history requires parameter '-chain' to be valid chain name in chain net %s."
                                " You can set default datum type in chain configuration file", l_net_str);
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_CHAIN_PARAM_ERR;
    }
    // Serialized-reply cache: address and '-all' histories are served from it between
    // blocks; the atom callback invalidates the class on every accepted block.
    char l_th_cache_key[768] = {0};
    if (l_addr && l_addr->addr_type != DAP_CHAIN_ADDR_TYPE_SHARED) {
        snprintf(l_th_cache_key, sizeof(l_th_cache_key), "%s|%s|%s|addr|%zu|%zu|%d|%d|%s|%s|%s|%d",
                 dap_chain_addr_to_str_static(l_addr), l_net->pub.name, l_chain->name,
                 l_limit, l_offset, l_head ? 1 : 0, l_brief ? 1 : 0,
                 l_tx_srv_str ? l_tx_srv_str : "-", l_tx_act_str ? l_tx_act_str : "-",
                 l_hash_out_type, a_version);
    } else if (!l_addr && l_is_tx_all) {
        // Pages wholly inside the already-indexed history are stable: new blocks
        // append after them and their tx_num does not move. Only the tail page
        // (or an unlimited listing) depends on the tip and is invalidated per block.
        size_t l_total = l_chain->callback_count_tx(l_chain);
        bool l_covers_tip = (l_limit == 0 || l_offset + l_limit >= l_total);
        snprintf(l_th_cache_key, sizeof(l_th_cache_key), "%s|%s|%s|%zu|%zu|%d|%d|%s|%s|%s|%d",
                 l_covers_tip ? "all-tip" : "all-hist",
                 l_net->pub.name, l_chain->name, l_limit, l_offset, l_head ? 1 : 0, l_brief ? 1 : 0,
                 l_tx_srv_str ? l_tx_srv_str : "-", l_tx_act_str ? l_tx_act_str : "-",
                 l_hash_out_type, a_version);
    }
    if (l_th_cache_key[0]) {
        char *l_th_hit = dap_rpc_cache_get(dap_rpc_cache_class_get("tx_history"), l_th_cache_key, NULL);
        if (l_th_hit) {
            if (l_addr)
                DAP_DELETE(l_addr);
            dap_cli_cmd_reply_set_raw_json(l_th_hit);
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;
        }
    }
    // response
    json_object * json_obj_out = NULL;
    if (l_tx_hash_str) {
         // history tx hash
        json_obj_out = dap_db_history_tx(*a_json_arr_reply, &l_tx_hash, l_chain, l_hash_out_type, l_net, a_version);
        if (!json_obj_out) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_TX_ERR,
                                    "something went wrong in tx_history");
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_TX_ERR;
        }
    } else if (l_addr && l_addr->addr_type == DAP_CHAIN_ADDR_TYPE_SHARED) {
        dap_hash_fast_t l_cur_hash = l_addr->data.hash_fast;
        json_obj_out = json_object_new_array();
        for (;;) {
            dap_chain_datum_tx_t *l_tx = dap_ledger_tx_find_by_hash(l_net->pub.ledger, &l_cur_hash);
            if (!l_tx)
                break;
            json_object *l_jobj_tx = dap_db_history_tx(*a_json_arr_reply, &l_cur_hash, l_chain, l_hash_out_type, l_net, a_version);
            if (l_jobj_tx)
                json_object_array_add(json_obj_out, l_jobj_tx);
            int l_cond_idx = 0;
            dap_chain_tx_out_cond_t *l_cond = dap_chain_datum_tx_out_cond_get(l_tx, DAP_CHAIN_TX_OUT_COND_SUBTYPE_WALLET_SHARED, &l_cond_idx);
            if (!l_cond)
                break;
            dap_hash_fast_t l_spender = {};
            if (dap_ledger_tx_hash_is_used_out_item(l_net->pub.ledger, &l_cur_hash, l_cond_idx, &l_spender))
                l_cur_hash = l_spender;
            else
                break;
        }
        json_object_array_add(*a_json_arr_reply, json_obj_out);
        DAP_DELETE(l_addr);
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;
    } else if (l_addr) {
        // history addr and wallet
        // In wallets_cache=all mode the per-address history is served from
        // the cache; without it dap_db_history_addr() walks the whole chain.
        // While the cache is still being built that walk would run for every
        // such request, so refuse with "index warming" (503 + Retry-After).
        if (dap_chain_wallet_cache_cold_reply_unavailable()) {
            char l_reason[128] = "";
            if (!dap_chain_wallet_cache_is_warm(l_net->pub.id, l_reason, sizeof(l_reason))) {
                dap_cli_cmd_reply_set_unavailable(5);
                dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_INDEX_WARMING,
                                       "Address history index is warming up, retry later: %s", l_reason);
                DAP_DELETE(l_addr);
                return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_INDEX_WARMING;
            }
        }
        json_object * json_obj_summary = json_object_new_object();
        if (!json_obj_summary) {
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_MEMORY_ERR;
        }
        json_obj_out = dap_db_history_addr(*a_json_arr_reply, l_addr, l_chain, l_hash_out_type, dap_chain_addr_to_str_static(l_addr), json_obj_summary, l_limit, l_offset, l_brief, l_tx_srv_str, l_action, l_head, a_version);
        if (!json_obj_out) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_ADDR_ERR,
                                    "something went wrong in tx_history");
            json_object_put(json_obj_summary);
            DAP_DELETE(l_addr);
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_ADDR_ERR;
        }        
        json_object_array_add(*a_json_arr_reply, json_obj_out);        
        json_object_array_add(*a_json_arr_reply, json_obj_summary);
        if (l_th_cache_key[0] && dap_rpc_cache_is_enabled()) {
            const char *l_th_ser = json_object_to_json_string_ext(*a_json_arr_reply, JSON_C_TO_STRING_PLAIN);
            if (l_th_ser)
                dap_rpc_cache_put(dap_rpc_cache_class_get("tx_history"), l_th_cache_key, l_th_ser, 0);
        }
        DAP_DELETE(l_addr);
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;        
    } else if (l_is_tx_all) {
        // history all
        json_object * json_obj_summary = json_object_new_object();
        if (!json_obj_summary) {
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_MEMORY_ERR;
        }
        json_object* json_arr_history_all = dap_db_history_tx_all(*a_json_arr_reply, l_chain, l_net, l_hash_out_type, json_obj_summary,
                                                                l_limit, l_offset, l_brief, l_tx_srv_str, l_action, l_head, a_version);
        if (!json_arr_history_all) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_ALL_ERR,
                                    "something went wrong in tx_history");
            return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_DAP_DB_HISTORY_ALL_ERR;
        }

        json_object_array_add(*a_json_arr_reply, json_arr_history_all);
        json_object_array_add(*a_json_arr_reply, json_obj_summary);
        if (l_th_cache_key[0] && dap_rpc_cache_is_enabled()) {
            const char *l_th_ser = json_object_to_json_string_ext(*a_json_arr_reply, JSON_C_TO_STRING_PLAIN);
            if (l_th_ser)
                dap_rpc_cache_put(dap_rpc_cache_class_get("tx_history"), l_th_cache_key, l_th_ser, 0);
        }
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;
    } else if (l_is_tx_count) {
        json_object * json_count_obj= json_object_new_object();
        json_object_object_add(json_count_obj, a_version == 1 ? "Number of transaction" : "total_tx_count", json_object_new_uint64(l_chain->callback_count_tx(l_chain)));
        json_object_array_add(*a_json_arr_reply, json_count_obj);
        return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;
    }
    json_object_array_add(*a_json_arr_reply, json_obj_out ? json_obj_out : json_object_new_string("empty"));
    return DAP_CHAIN_NODE_CLI_COM_TX_HISTORY_OK;
}


/**
 * @brief stats command
 *
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_stats(int argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    enum {
        CMD_NONE, CMD_STATS_CPU, CMD_STATS_CACHE
    };
    int arg_index = 1;
    int cmd_num = CMD_NONE;
    // find  add parameter ('cpu')
    if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(argc, arg_index + 1), "cpu", NULL)) {
        cmd_num = CMD_STATS_CPU;
    } else if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(argc, arg_index + 1), "cache", NULL)) {
        cmd_num = CMD_STATS_CACHE;
    }
    switch (cmd_num) {
    case CMD_NONE:
    default:
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                        "format of command: stats cpu | stats cache");
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    case CMD_STATS_CACHE: {
        char l_buf[4096] = {0};
        dap_rpc_cache_stats(l_buf, sizeof(l_buf));
        // JSON replies are collected through a_json_arr_reply (the executor serializes
        // that tree); dap_cli_server_cmd_set_reply_text() would replace it with a plain
        // string and the serializer would dereference it as an object.
        json_object *l_obj_cache = json_object_new_object();
        json_object_object_add(l_obj_cache, a_version == 1 ? "RPC cache" : "rpc_cache",
                               json_object_new_string(l_buf));
        json_object_array_add(*a_json_arr_reply, l_obj_cache);
        break;
    }
    case CMD_STATS_CPU:
#if (defined DAP_OS_UNIX) || (defined __WIN32)
    {
        dap_cpu_monitor_init();
        dap_usleep(500000);
        json_object* json_arr_cpu_out = json_object_new_array();        
        char *l_str_delimiter;
        char *l_str_cpu_num;
        dap_cpu_stats_t s_cpu_stats = dap_cpu_get_stats();
        for (uint32_t n_cpu_num = 0; n_cpu_num < s_cpu_stats.cpu_cores_count; n_cpu_num++) {
            json_object* json_obj_cpu = json_object_new_object();
            l_str_cpu_num = dap_strdup_printf("CPU-%d", n_cpu_num);
            l_str_delimiter = dap_strdup_printf("%f%%", s_cpu_stats.cpus[n_cpu_num].load);
            json_object_object_add(json_obj_cpu, l_str_cpu_num, json_object_new_string(l_str_delimiter));
            json_object_array_add(json_arr_cpu_out, json_obj_cpu);
            DAP_DELETE(l_str_cpu_num);
            DAP_DELETE(l_str_delimiter);
        }
        json_object* json_obj_total = json_object_new_object();
        l_str_delimiter = dap_strdup_printf("%f%%", s_cpu_stats.cpu_summary.load);
        json_object_object_add(json_obj_total, a_version == 1 ? "Total" : "total", json_object_new_string(l_str_delimiter));
        json_object_array_add(json_arr_cpu_out, json_obj_total);
        DAP_DELETE(l_str_delimiter);
        json_object_array_add(*a_json_arr_reply, json_arr_cpu_out);
        break;
    }
#else
        dap_cli_server_cmd_set_reply_text(a_str_reply, "only Linux or Windows environment supported");
        return -1;
#endif // DAP_OS_UNIX
    }
    return DAP_CHAIN_NODE_CLI_COM_STATS_OK;
}

/**
 * @brief com_chain_cache
 * chain cache show | verify | save | drop state|rpc [-net N] [-chain C] [-class name|all]
 * Manages the chain-state layer (block cache/sidecar/datum index) as opposed to
 * 'stats cache', which reports the serialized RPC reply cache.
 */
int com_chain_cache(int a_argc, char **a_argv, void **a_str_reply, int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    // The CLI passes a text buffer for commands missing from the JSON command
    // list: dereferencing the NULL array there was a live SEGV.
    if (!a_json_arr_reply || !*a_json_arr_reply) {
        log_it(L_WARNING, "chain cache: the command is not in the CLI JSON command list, "
                          "add it to s_json_cmds_build()");
        return -1;
    }
    int arg_index = 1;
    if (a_argc < 3 || dap_strcmp(a_argv[1], "cache")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "format of command: chain cache { show | verify | save | drop state|rpc } "
                "-net <net> [-chain <chain>] [-class <name|all>]");
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    const char *l_sub = a_argv[2];
    const char *l_drop_what = NULL;
    if (!dap_strcmp(l_sub, "drop")) {
        if (a_argc < 4) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                    "chain cache drop requires 'state' or 'rpc'");
            return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
        }
        l_drop_what = a_argv[3];
        arg_index = 3;
    } else if (dap_strcmp(l_sub, "show") && dap_strcmp(l_sub, "verify")
            && dap_strcmp(l_sub, "save") && dap_strcmp(l_sub, "rebuild")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "unknown chain cache subcommand '%s'", l_sub);
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    const char *l_net_name = NULL, *l_chain_name = NULL, *l_class = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-net", &l_net_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-chain", &l_chain_name);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-class", &l_class);

    // Destructive subcommands are administrative. They are enabled by default for the local
    // CLI (the operator at the node), but a remote/RPC caller must not inherit that default:
    // without an explicit [chain_cache] allow_management setting remote callers are denied.
    // Setting true explicitly opens them to every caller the transport already permits;
    // setting false disables them everywhere.
    bool l_manage = !dap_strcmp(l_sub, "rebuild")
            || (l_drop_what && (!dap_strcmp(l_drop_what, "state") || !dap_strcmp(l_drop_what, "datums")));
    if (l_manage) {
        dap_config_item_type_t l_manage_cfg = dap_config_get_item_type(g_config, "chain_cache", "allow_management");
        bool l_manage_explicit = l_manage_cfg != DAP_CONFIG_ITEM_UNKNOWN;
        bool l_manage_allowed = l_manage_explicit
                ? dap_config_get_item_bool_default(g_config, "chain_cache", "allow_management", false)
                : dap_cli_server_cmd_caller_is_local();
        if (!l_manage_allowed) {
            dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                    l_manage_explicit
                        ? "chain cache %s is disabled by [chain_cache] allow_management=false"
                        : "chain cache %s is available for the local CLI only by default: "
                          "set [chain_cache] allow_management=true to allow remote/RPC callers",
                    l_sub);
            return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
        }
    }
    if (!dap_strcmp(l_sub, "rebuild")
            && dap_cli_server_cmd_check_option(a_argv, arg_index, a_argc, "-yes") == -1) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "chain cache rebuild re-applies every block; confirm with '-yes'");
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    // RPC-class drop does not need a network/chain.
    if (l_drop_what && !dap_strcmp(l_drop_what, "rpc")) {
        if (l_class && dap_strcmp(l_class, "all"))
            dap_rpc_cache_invalidate_name(l_class);
        else
            dap_rpc_cache_invalidate_all();
        char l_buf[128];
        snprintf(l_buf, sizeof(l_buf), "rpc reply cache dropped: %s",
                 l_class ? l_class : "all");
        json_object *l_obj = json_object_new_object();
        json_object_object_add(l_obj, a_version == 1 ? "RPC cache" : "rpc_cache",
                               json_object_new_string(l_buf));
        json_object_array_add(*a_json_arr_reply, l_obj);
        return 0;
    }
    if (!l_net_name) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "chain cache %s requires '-net <net>'", l_sub);
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_name);
    if (!l_net) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "network '%s' not found", l_net_name);
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    dap_chain_t *l_chain = l_chain_name
            ? dap_chain_net_get_chain_by_name(l_net, l_chain_name)
            : dap_chain_net_get_default_chain_by_chain_type(l_net, CHAIN_TYPE_TX);
    if (!l_chain) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "chain not found (net %s, chain %s)", l_net_name, l_chain_name ? l_chain_name : "default");
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    char l_buf[4096] = {0};
    int l_rc;
    if (!dap_strcmp(l_sub, "show"))
        l_rc = dap_chain_cs_blocks_state_info(l_chain, l_buf, sizeof(l_buf));
    else if (!dap_strcmp(l_sub, "verify"))
        l_rc = dap_chain_cs_blocks_state_verify(l_chain, l_buf, sizeof(l_buf));
    else if (!dap_strcmp(l_sub, "save"))
        l_rc = dap_chain_cs_blocks_state_flush(l_chain);
    else if (!dap_strcmp(l_drop_what, "state"))
        l_rc = dap_chain_cs_blocks_state_drop(l_chain);
    else if (!dap_strcmp(l_drop_what, "datums"))
        l_rc = dap_chain_cs_blocks_state_drop_datums(l_chain);
    else if (!dap_strcmp(l_sub, "rebuild"))
        l_rc = dap_chain_cs_blocks_state_rebuild(l_chain);
    else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR,
                "chain cache drop supports 'state' or 'rpc'");
        return -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR;
    }
    if (!l_buf[0]) {
        const char *l_note = "";
        if (!l_rc && !dap_strcmp(l_sub, "drop") && l_drop_what && !dap_strcmp(l_drop_what, "state"))
            l_note = "; sidecar removed, restart the node to rescan and rebuild the chain state cache";
        else if (!l_rc && !dap_strcmp(l_sub, "drop") && l_drop_what && !dap_strcmp(l_drop_what, "datums"))
            l_note = "; datum index cleared (rebuilt on next scan or by 'chain cache rebuild -yes')";
        else if (!l_rc && !dap_strcmp(l_sub, "rebuild"))
            l_note = "; datum index rebuilt from the live block cache";
        snprintf(l_buf, sizeof(l_buf), "%s %s/%s: %s%s", l_sub, l_net->pub.name, l_chain->name,
                 l_rc == -2 && !dap_strcmp(l_sub, "save")
                    ? "no index open yet (chain scan has not started)" : l_rc ? "failed" : "ok",
                 l_rc ? "" : l_note);
    }
    json_object *l_obj = json_object_new_object();
    json_object_object_add(l_obj, a_version == 1 ? "Chain cache" : "chain_cache",
                           json_object_new_string(l_buf));
    json_object_array_add(*a_json_arr_reply, l_obj);
    return l_rc ? -DAP_CHAIN_NODE_CLI_COM_STATS_WRONG_FORMAT_ERR : 0;
}

/**
 * @brief com_exit
 *
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_exit(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    UNUSED(a_argc);
    UNUSED(a_argv);
    UNUSED(a_str_reply);
    //dap_events_stop_all();
    exit(0);
    return 0;
}

/**
 * @brief com_print_log Print log info
 * print_log [ts_after <timestamp >] [limit <line numbers>]
 * @param argc
 * @param argv
 * @param arg_func
 * @param str_reply
 * @return int
 */
int com_print_log(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    int arg_index = 1;
    const char * l_str_ts_after = NULL;
    const char * l_str_limit = NULL;
    int64_t l_ts_after = 0;
    long l_limit = 0;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "ts_after", &l_str_ts_after);
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "limit", &l_str_limit);

    l_ts_after = (l_str_ts_after) ? strtoll(l_str_ts_after, 0, 10) : -1;
    l_limit = (l_str_limit) ? strtol(l_str_limit, 0, 10) : -1;

    if(l_ts_after < 0 || !l_str_ts_after) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_REQUIRES_PARAMETER_AFTER, 
                                                                        "requires valid parameter 'l_ts_after'");
        return -DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_REQUIRES_PARAMETER_AFTER;
    }
    if(l_limit <= 0) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_REQUIRES_PARAMETER_LIMIT, 
                                                                        "requires valid parameter 'limit'");
        return -DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_REQUIRES_PARAMETER_LIMIT;
    }

    // get logs from list
    char *l_str_ret = dap_log_get_item(l_ts_after, (int) l_limit);
    if(!l_str_ret) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_NO_LOGS, 
                                                                        "no logs");
        return -DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_NO_LOGS;
    }
    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_OK, 
                                                        "%s", l_str_ret);
    DAP_DELETE(l_str_ret);
    return DAP_CHAIN_NODE_CLI_COM_PRINT_LOG_OK;
}

/**
 * @brief cmd_gdb_export
 * action for cellframe-node-cli gdb_export command
 * @param argc
 * @param argv
 * @param arg_func
 * @param a_str_reply
 * @return
 */
int cmd_gdb_export(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    int arg_index = 1;
    const char *l_filename = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "filename", &l_filename);
    if (!l_filename) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "gdb_export requires parameter 'filename'");
        return -1;
    }
    const char *l_gdb_path = dap_config_get_item_str(g_config, "global_db", "path");
    if (!l_gdb_path) {
        log_it(L_ERROR, "Can't find gdb path in config file");
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't find gdb path in the config file");
        return -1;
    }
    if (!opendir(l_gdb_path)) {
        log_it(L_ERROR, "Can't open db directory");
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Can't open db directory");
        return -1;
    }
    char l_path[MAX_PATH + 1];
    snprintf(l_path, sizeof(l_path), "%s/%s.json", l_gdb_path, l_filename);

    const char *l_groups_str = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, arg_index, a_argc, "-groups", &l_groups_str);
    char *l_group_str = NULL, *l_ctx = NULL;
    dap_list_t *l_parsed_groups_list = NULL;
    if (l_groups_str) {
        char *l_tmp_str = dap_strdup(l_groups_str);
        l_group_str = strtok_r(l_tmp_str, ",", &l_ctx);
        for (; l_group_str; l_group_str = strtok_r(NULL, ",", &l_ctx)) {
            l_parsed_groups_list = dap_list_prepend(l_parsed_groups_list, dap_strdup(l_group_str));
        }
        DAP_DEL_Z(l_tmp_str);
    }
    struct json_object *l_json = json_object_new_array();
    dap_list_t *l_groups_list = l_parsed_groups_list
            ? l_parsed_groups_list
            : dap_global_db_driver_get_groups_by_mask("*");
    for (dap_list_t *l_list = l_groups_list; l_list; l_list = dap_list_next(l_list)) {
        size_t l_store_obj_count = 0;
        char *l_group_name = (char *)l_list->data;

        dap_store_obj_t *l_store_obj = dap_global_db_get_all_raw_sync(l_group_name, &l_store_obj_count);

        if (!l_store_obj_count) {
            log_it(L_INFO, "Group %s is empty or not found", l_group_name);
            continue;
        } else {
            log_it(L_INFO, "Exporting group %s, number of records: %zu", l_group_name, l_store_obj_count);
        }

        struct json_object *l_json_group = json_object_new_array();
        struct json_object *l_json_group_inner = json_object_new_object();
        json_object_object_add(l_json_group_inner, "group", json_object_new_string(l_group_name));

        for (size_t i = 0; i < l_store_obj_count; ++i) {
            size_t l_out_size = DAP_ENC_BASE64_ENCODE_SIZE((int64_t)l_store_obj[i].value_len) + 1;
            dap_sign_t *l_sign = l_store_obj[i].sign;
            size_t l_sign_size = DAP_ENC_BASE64_ENCODE_SIZE(dap_sign_get_size(l_sign))+1;
            char *l_value_enc_str = DAP_NEW_Z_SIZE(char, l_out_size);
            char *l_sign_str = DAP_NEW_Z_SIZE(char, l_sign_size);
            if(!l_value_enc_str || !l_sign_str) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                DAP_DEL_Z(l_sign_str);
                DAP_DEL_Z(l_value_enc_str);
                return -1;
            }
            dap_enc_base64_encode(l_store_obj[i].value, l_store_obj[i].value_len, l_value_enc_str, DAP_ENC_DATA_TYPE_B64);
            dap_enc_base64_encode(l_sign, dap_sign_get_size(l_sign), l_sign_str, DAP_ENC_DATA_TYPE_B64);
            struct json_object *jobj = json_object_new_object();
            json_object_object_add(jobj, "key",     json_object_new_string(l_store_obj[i].key));
            json_object_object_add(jobj, "value",   json_object_new_string(l_value_enc_str));
            json_object_object_add(jobj, "value_len", json_object_new_int64((int64_t)l_store_obj[i].value_len));
            json_object_object_add(jobj, "flags", json_object_new_uint64((uint64_t)l_store_obj[i].flags));
            json_object_object_add(jobj, "sign", json_object_new_string(l_sign_str));
            json_object_object_add(jobj, "timestamp", json_object_new_int64((int64_t)l_store_obj[i].timestamp));
            json_object_object_add(jobj, "crc", json_object_new_uint64(l_store_obj[i].crc));
            json_object_array_add(l_json_group, jobj);

            DAP_DELETE(l_value_enc_str);
        }
        json_object_object_add(l_json_group_inner, "records", l_json_group);
        json_object_array_add(l_json, l_json_group_inner);
        dap_store_obj_free(l_store_obj, l_store_obj_count);
    }
    if (l_parsed_groups_list)
        dap_list_free_full(l_groups_list, NULL);
    if (json_object_to_file(l_path, l_json) == -1) {
#if JSON_C_MINOR_VERSION<15
        log_it(L_CRITICAL, "Couldn't export JSON to file, error code %d", errno );
        dap_cli_server_cmd_set_reply_text (a_str_reply, "Couldn't export JSON to file, error code %d", errno );
#else
        log_it(L_CRITICAL, "Couldn't export JSON to file, err '%s'", json_util_get_last_err());
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s", json_util_get_last_err());
#endif
         json_object_put(l_json);
         return -1;
    }
    dap_cli_server_cmd_set_reply_text(a_str_reply, "Global DB export in file %s", l_path);
    json_object_put(l_json);
    dap_cli_server_cmd_set_reply_text(a_str_reply, "Global DB export in file %s", l_path);
    return 0;
}

// Use strict JSON parsing so the integer accessors never see clamped values.
static json_object *s_gdb_import_read(const char *a_path)
{
    FILE *l_file = fopen(a_path, "rb");
    if (!l_file)
        return log_it(L_ERROR, "Cannot open GDB import file %s: %s", a_path, dap_strerror(errno)), NULL;
    off_t l_size = fseeko(l_file, 0, SEEK_END) ? -1 : ftello(l_file);
    json_object *l_json = NULL;
    if (l_size <= 0 || l_size >= INT_MAX || fseeko(l_file, 0, SEEK_SET))
        log_it(L_ERROR, "Invalid GDB import file size: %s", a_path);
    else {
        char *l_data = DAP_NEW_Z_SIZE(char, (size_t)l_size + 1);
        json_tokener *l_tokener = json_tokener_new();
        if (l_data && l_tokener && fread(l_data, 1, (size_t)l_size, l_file) == (size_t)l_size &&
                fgetc(l_file) == EOF && !ferror(l_file) && !memchr(l_data, '\0', (size_t)l_size)) {
            json_tokener_set_flags(l_tokener, JSON_TOKENER_STRICT);
            l_json = json_tokener_parse_ex(l_tokener, l_data, (int)l_size + 1);
            if (json_tokener_get_error(l_tokener) != json_tokener_success) {
                log_it(L_ERROR, "Invalid GDB import JSON: %s",
                       json_tokener_error_desc(json_tokener_get_error(l_tokener)));
                json_object_put(l_json);
                l_json = NULL;
            }
        } else
            log_it(L_ERROR, "Cannot read GDB import JSON from %s", a_path);
        if (l_tokener)
            json_tokener_free(l_tokener);
        DAP_DELETE(l_data);
    }
    fclose(l_file);
    return l_json;
}

static bool s_gdb_import_uint(json_object *a_obj, uint64_t a_max, uint64_t *a_out)
{
    if (!json_object_is_type(a_obj, json_type_int) || json_object_get_int64(a_obj) < 0)
        return false;
    *a_out = json_object_get_uint64(a_obj);
    return *a_out <= a_max;
}

static const char *s_gdb_import_name(json_object *a_obj, size_t a_max, unsigned char a_min_char)
{
    if (!json_object_is_type(a_obj, json_type_string))
        return NULL;
    size_t l_len = json_object_get_string_len(a_obj);
    if (!l_len || l_len > a_max)
        return NULL;
    const char *l_name = json_object_get_string(a_obj);
    for (size_t i = 0; i < l_len; ++i)
        if ((unsigned char)l_name[i] < a_min_char || (unsigned char)l_name[i] > 0x7e)
            return NULL;
    return l_name;
}

// The shared decoder stops at the first non-alphabet character without reporting
// an error. Check the entire standard-base64 string and its decoded size first.
static bool s_gdb_import_b64_size(json_object *a_obj, size_t *a_size)
{
    if (!json_object_is_type(a_obj, json_type_string))
        return false;
    const char *l_str = json_object_get_string(a_obj);
    size_t l_len = json_object_get_string_len(a_obj);
    if (l_len % 4)
        return false;
    size_t l_end = l_len;
    while (l_end && l_len - l_end < 2 && l_str[l_end - 1] == '=')
        --l_end;
    for (size_t i = 0; i < l_end; ++i) {
        unsigned char c = l_str[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                c == '+' || c == '/'))
            return false;
    }
    *a_size = l_len / 4 * 3 - (l_len - l_end);
    return true;
}

static bool s_gdb_import_record(json_object *a_record, const char *a_group, dap_store_obj_t *a_obj)
{
    if (!json_object_is_type(a_record, json_type_object))
        return false;
    const char *l_key = s_gdb_import_name(json_object_object_get(a_record, "key"),
                                        DAP_GLOBAL_DB_KEY_SIZE_MAX - 1, 0x20);
    json_object *l_value = json_object_object_get(a_record, "value");
    size_t l_value_size;
    uint64_t l_value_len, l_ts;
    if (!l_key || !s_gdb_import_b64_size(l_value, &l_value_size) ||
            !s_gdb_import_uint(json_object_object_get(a_record, "value_len"), SIZE_MAX, &l_value_len) ||
            l_value_len != l_value_size ||
            !s_gdb_import_uint(json_object_object_get(a_record, "timestamp"), INT64_MAX, &l_ts) || !l_ts)
        return false;

    json_object *l_flags = NULL, *l_crc = NULL, *l_sign = NULL;
    bool l_has_flags = json_object_object_get_ex(a_record, "flags", &l_flags);
    bool l_has_crc = json_object_object_get_ex(a_record, "crc", &l_crc);
    bool l_has_sign = json_object_object_get_ex(a_record, "sign", &l_sign);
    bool l_signed_format = l_has_flags || l_has_crc || l_has_sign;
    uint64_t l_flags_value = 0;
    size_t l_sign_size = 0;
    if (l_signed_format &&
            (!s_gdb_import_uint(l_flags, UINT8_MAX, &l_flags_value) ||
             (l_flags_value & ~(uint64_t)(DAP_GLOBAL_DB_RECORD_DEL | DAP_GLOBAL_DB_RECORD_PINNED)) ||
             !s_gdb_import_uint(l_crc, UINT64_MAX, &a_obj->crc) || !a_obj->crc ||
             !s_gdb_import_b64_size(l_sign, &l_sign_size) || l_sign_size <= sizeof(dap_sign_t)))
        return false;

    a_obj->group = dap_strdup(a_group);
    a_obj->key = dap_strdup(l_key);
    a_obj->timestamp = l_ts >> 32 ? l_ts : dap_nanotime_from_sec(l_ts); // legacy seconds
    a_obj->flags = (uint8_t)l_flags_value;
    if (!a_obj->group || !a_obj->key)
        return false;
    if (l_value_size) {
        a_obj->value = DAP_NEW_SIZE(byte_t, l_value_size);
        if (!a_obj->value || dap_enc_base64_decode(json_object_get_string(l_value), json_object_get_string_len(l_value),
                                                   a_obj->value, DAP_ENC_DATA_TYPE_B64) != l_value_size)
            return false;
    }
    a_obj->value_len = l_value_size;

    if (l_signed_format) {
        a_obj->sign = DAP_NEW_SIZE(dap_sign_t, l_sign_size);
        return a_obj->sign &&
               dap_enc_base64_decode(json_object_get_string(l_sign), json_object_get_string_len(l_sign),
                                     a_obj->sign, DAP_ENC_DATA_TYPE_B64) == l_sign_size &&
               !dap_sign_verify_size(a_obj->sign, l_sign_size) && dap_sign_get_size(a_obj->sign) == l_sign_size;
    }
    dap_cert_t *l_cert = dap_cert_find_by_name(DAP_STREAM_NODE_ADDR_CERT_NAME);
    if (!l_cert || !l_cert->enc_key)
        return log_it(L_ERROR, "Cannot sign legacy GDB import record: no node certificate"), false;
    a_obj->sign = dap_store_obj_sign(a_obj, l_cert->enc_key, &a_obj->crc);
    return a_obj->sign && a_obj->crc;
}

static bool s_gdb_import_group(json_object *a_group)
{
    if (!json_object_is_type(a_group, json_type_object))
        return false;
    const char *l_name = s_gdb_import_name(json_object_object_get(a_group, "group"),
                                         DAP_GLOBAL_DB_GROUP_NAME_SIZE_MAX, 0x21);
    json_object *l_records = json_object_object_get(a_group, "records");
    // MDBX keeps its internal catalog in this reserved table, not a GDB group.
    if (!l_name || !strcmp(l_name, "MDBX$MASTER") || !json_object_is_type(l_records, json_type_array))
        return false;
    size_t l_count = json_object_array_length(l_records);
    if (!l_count)
        return true;
    if (l_count > SIZE_MAX / sizeof(dap_store_obj_t))
        return false;
    dap_store_obj_t *l_objs = DAP_NEW_Z_SIZE(dap_store_obj_t, l_count * sizeof(*l_objs));
    if (!l_objs)
        return log_it(L_ERROR, "%s", c_error_memory_alloc), false;
    bool l_ok = true;
    for (size_t i = 0; i < l_count; ++i) {
        if (!s_gdb_import_record(json_object_array_get_idx(l_records, i), l_name, l_objs + i)) {
            log_it(L_ERROR, "Invalid GDB import record %zu in group %s", i + 1, l_name);
            l_ok = false;
            break;
        }
    }
    if (l_ok) {
        int l_rc = dap_global_db_driver_apply_group_atomic(l_objs, l_count);
        if (l_rc) {
            log_it(L_ERROR, "GDB import failed for group %s (driver error %d)", l_name, l_rc);
            l_ok = false;
        } else
            log_it(L_INFO, "Imported %zu records of group %s", l_count, l_name);
    }
    dap_store_obj_free(l_objs, l_count);
    return l_ok;
}

int cmd_gdb_import(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    const char *l_filename = NULL;
    dap_cli_server_cmd_find_option_val(a_argv, 1, a_argc, "filename", &l_filename);
    if (!l_filename || !*l_filename || strpbrk(l_filename, "/\\:")) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GDB_IMPORT_REQUIRES_PARAMETER_FILENAME,
                              "gdb_import requires a filename without directory components");
        return -DAP_CHAIN_NODE_CLI_COM_GDB_IMPORT_REQUIRES_PARAMETER_FILENAME;
    }
    const char *l_gdb_path = dap_config_get_item_str(g_config, "global_db", "path");
    if (!l_gdb_path) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GDB_IMPORT_CANT_FIND_GDB_PATH_ERR,
                              "Can't find gdb path in the config file");
        return -DAP_CHAIN_NODE_CLI_COM_GDB_IMPORT_CANT_FIND_GDB_PATH_ERR;
    }
    char l_path[MAX_PATH + 1];
    int l_len = snprintf(l_path, sizeof(l_path), "%s/%s.json", l_gdb_path, l_filename);
    if (l_len < 0 || (size_t)l_len >= sizeof(l_path)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GENERAL_ERR, "GDB import path is too long");
        return -1;
    }
    json_object *l_json = s_gdb_import_read(l_path);
    if (!json_object_is_type(l_json, json_type_array)) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GENERAL_ERR,
                              "GDB import requires a readable JSON array of groups");
        json_object_put(l_json);
        return -1;
    }
    bool l_import_failed = false;
    for (size_t i = 0, l_groups_count = json_object_array_length(l_json); i < l_groups_count; ++i) {
        if (!s_gdb_import_group(json_object_array_get_idx(l_json, i))) {
            log_it(L_ERROR, "GDB import rejected group entry %zu", i + 1);
            l_import_failed = true;
        }
    }
    json_object_put(l_json);
    if (l_import_failed) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_GENERAL_ERR,
                              "GDB import finished with errors, see the node log");
        return -1;
    }
    return 0;
}

dap_list_t *s_go_all_nets_offline()
{
    dap_list_t *l_net_returns = NULL;
    for (dap_chain_net_t *it = dap_chain_net_iter_start(); it; it = dap_chain_net_iter_next(it)) {
        if ( dap_chain_net_stop(it) )
            l_net_returns = dap_list_append(l_net_returns, it);
    }
    return l_net_returns;
}

typedef struct _pvt_net_nodes_list {
    dap_chain_net_t *net;
    dap_global_db_obj_t *group_nodes;
    size_t count_nodes;
} _pvt_net_nodes_list_t;

int cmd_remove(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    //default init
    const char		*return_message	=	NULL;
    const char		*l_gdb_path		=	NULL;
//    const char		*l_chains_path	=	NULL;
    const char		*l_net_str		=	NULL;
    dap_chain_net_t	*l_net			=	NULL;
    int 			all				=	0;

    //for enum
    uint8_t			error			=	0;
    uint8_t			successful		=	0;

    //enum for errors
    enum {
        GDB_FAIL_PATH				=	0x00000001,
        CHAINS_FAIL_PATH			=	0x00000002,
        COMMAND_NOT_CORRECT			=	0x00000004,
        NET_NOT_VALID				=	0x00000008
    };

    //enum for successful
    enum {
        REMOVED_GDB					=	0x00000001,
        REMOVED_CHAINS				=	0x00000002
    };

    //check path's from config file
    if (dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "-gdb") >= 0
    &&	(NULL == (l_gdb_path = dap_config_get_item_str(g_config, "global_db", "path")))){
        error |= GDB_FAIL_PATH;
    }
//    if (dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "-chains") >= 0
//    &&	(NULL == (l_chains_path = dap_config_get_item_str(g_config, "resources", "dap_chains_path")))) {
//        error |= CHAINS_FAIL_PATH;
//    }

    dap_list_t *l_net_returns = NULL;
    //perform deletion according to the specified parameters, if the path is specified
    if (l_gdb_path) {
        l_net_returns = s_go_all_nets_offline();
        dap_list_t *l_gdb_nodes_list = NULL;
        for (dap_chain_net_t *it = dap_chain_net_iter_start(); it; it = dap_chain_net_iter_next(it)) {
            _pvt_net_nodes_list_t *l_gdb_groups = DAP_NEW(_pvt_net_nodes_list_t);
            if (!l_gdb_groups) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                dap_list_free(l_net_returns);
                return -1;
            }
            l_gdb_groups->net = it;
            l_gdb_groups->group_nodes = dap_global_db_get_all_sync(l_gdb_groups->net->pub.gdb_nodes, &l_gdb_groups->count_nodes);
            l_gdb_nodes_list = dap_list_append(l_gdb_nodes_list, l_gdb_groups);
        }

        dap_list_t *l_group_list = dap_global_db_driver_get_groups_by_mask("*");
        for (dap_list_t *l_list = l_group_list; l_list; l_list = dap_list_next(l_list)) {
            dap_global_db_erase_table_sync((const char *)(l_list->data));
        }
        dap_list_free_full(l_group_list, NULL);
        uint32_t l_version = DAP_GLOBAL_DB_VERSION;
        if ( (error = dap_global_db_set_sync(DAP_GLOBAL_DB_LOCAL_GENERAL, "gdb_version", &l_version, sizeof(l_version), false)) )
            log_it(L_ERROR, "Can't add information about gdb_version");

        for (dap_list_t *ptr = l_gdb_nodes_list; ptr; ptr = dap_list_next(ptr)) {
            _pvt_net_nodes_list_t *l_tmp = (_pvt_net_nodes_list_t*)ptr->data;
            for (size_t i = 0; i < l_tmp->count_nodes; i++) {
                dap_global_db_obj_t l_obj = l_tmp->group_nodes[i];
                dap_global_db_set_sync(l_tmp->net->pub.gdb_nodes, l_obj.key, l_obj.value, l_obj.value_len, false);
            }
            dap_global_db_objs_delete(l_tmp->group_nodes, l_tmp->count_nodes);
        }
        dap_list_free_full(l_gdb_nodes_list, NULL);
        if (!error)
            successful |= REMOVED_GDB;
    }

    if (dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "-chains") != -1) {
        dap_cli_server_cmd_find_option_val(a_argv, 1, a_argc, "-net", &l_net_str);
        all = dap_cli_server_cmd_check_option(a_argv, 1, a_argc, "-all");

        if	(NULL == l_net_str && all >= 0) {
            if (NULL == l_gdb_path)
                l_net_returns = s_go_all_nets_offline();
            for (dap_chain_net_t *it = dap_chain_net_iter_start(); it; it = dap_chain_net_iter_next(it)) {
                dap_chain_net_purge(it);
            }
            if (!error)
                successful |= REMOVED_CHAINS;
        } else if (NULL != l_net_str && all < 0) {
            if (NULL != (l_net = dap_chain_net_by_name(l_net_str))) {
                if (NULL == l_gdb_path && dap_chain_net_stop(l_net))
                    l_net_returns = dap_list_append(l_net_returns, l_net);
            } else {
                error |= NET_NOT_VALID;
            }
            dap_chain_net_purge(l_net);
            if (!error)
                successful |= REMOVED_CHAINS;

        } else {
            error |= COMMAND_NOT_CORRECT;
        }
    }

    //handling errors
    if (error & GDB_FAIL_PATH
    ||	error & CHAINS_FAIL_PATH) {
        return_message = "The node configuration file does not specify the path to the database and/or chains.\n"
                         "Please check the cellframe-node.cfg file in the [resources] item for subitems:\n"
                         "dap_global_db_path=<PATH>\n"
                         "dap_chains_path=<PATH>";
    } else if (error & COMMAND_NOT_CORRECT) {
        return_message = "You need to make a decision whether to remove all chains or a chain from a specific network.\n"
                         "You cannot use two keys '-net' and '-all' at the same time.\n"
                         "Be careful, the '-all' option will delete ALL CHAINS and won't ask you for permission!";
    } else if (error & NET_NOT_VALID) {
        return_message = "The specified network was not found.\n"
                         "The list of available networks can be viewed using the command:"
                         "'net list'";
    }
    json_object* json_obj_out;
    char *l_out_mes;
    if (error) {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_REMOVE_GENERAL_ERR, "Error when deleting, because:\n%s", return_message);
    }
    else if (successful) {
        json_obj_out = json_object_new_object();
        l_out_mes = dap_strdup_printf("Successful removal: %s", successful & REMOVED_GDB && successful & REMOVED_CHAINS ? "gdb, chains" : successful & REMOVED_GDB ? "gdb" : successful & REMOVED_CHAINS ? "chains" : "");
        json_object_object_add(json_obj_out, "status", json_object_new_string(l_out_mes));
        DAP_DELETE(l_out_mes);
        json_object_array_add(*a_json_arr_reply,json_obj_out);
    } else {
        dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_REMOVE_NOTHING_TO_DEL_ERR, 
                                                    "Nothing to delete. Check if the command is correct.\nUse flags: -gdb or/and -chains [-net <net_name> | -all]\n"
                                                    "Be careful, the '-all' option will delete ALL CHAINS and won't ask you for permission!");
    }

    for (dap_list_t *it = l_net_returns; it; it = it->next)
        dap_chain_net_start((dap_chain_net_t *)it->data);
    dap_list_free(l_net_returns);

    return error;
}


/*
 * block code signer
 */
/*
 * enum for dap_chain_sign_file
 */
typedef enum {
    SIGNER_ALL_FLAGS             = 0x1f,
    SIGNER_FILENAME              = 1 << 0,   // flag - full filename
    SIGNER_FILENAME_SHORT        = 1 << 1,   // flag - filename without extension
    SIGNER_FILESIZE              = 1 << 2,   // flag - size of file
    SIGNER_DATE                  = 1 << 3,   // flag - date
    SIGNER_MIME_MAGIC            = 1 << 4,   // flag - mime magic
    SIGNER_COUNT                 = 5         // count flags
} dap_sign_signer_file_t;

static int s_sign_file(const char *a_filename, dap_sign_signer_file_t a_flags, const char *a_cert_name,
                       dap_sign_t **a_signed, dap_chain_hash_fast_t *a_hash);
static int s_signer_cmd(int a_arg_index, int a_argc, char **a_argv, void **a_str_reply);
static int s_check_cmd(int a_arg_index, int a_argc, char **a_argv, void **a_str_reply);
struct opts {
    char *name;
    uint32_t cmd;
};

#define BUILD_BUG(condition) ((void)sizeof(char[1-2*!!(condition)]))

int com_signer(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    enum {
        CMD_NONE, CMD_SIGN, CMD_CHECK
    };

    int arg_index = 1;
    int cmd_num = CMD_NONE;

    struct opts l_opts[] = {
    { "sign", CMD_SIGN },
    { "check", CMD_CHECK }
    };

    size_t l_len_opts = sizeof(l_opts) / sizeof(struct opts);
    for (size_t i = 0; i < l_len_opts; i++) {
        if (dap_cli_server_cmd_find_option_val(a_argv, arg_index, dap_min(a_argc, arg_index + 1), l_opts[i].name, NULL)) {
            cmd_num = l_opts[i].cmd;
            break;
        }
    }

    if(cmd_num == CMD_NONE) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "command %s not recognized", a_argv[1]);
        return -1;
    }
    switch (cmd_num) {
    case CMD_SIGN:
        return s_signer_cmd(arg_index, a_argc, a_argv, a_str_reply);
        break;
    case CMD_CHECK:
        return s_check_cmd(arg_index, a_argc, a_argv, a_str_reply);
        break;
    }

    return -1;
}

static int s_get_key_from_file(const char *a_file, const char *a_mime, const char *a_cert_name, dap_sign_t **a_sign);

static int s_check_cmd(int a_arg_index, int a_argc, char **a_argv, void **a_str_reply)
{
    int l_ret = 0;

    enum {OPT_FILE, OPT_HASH, OPT_NET, OPT_MIME, OPT_CERT,
          OPT_COUNT};
    struct opts l_opts_check[] = {
    { "-file", OPT_FILE },
    { "-hash", OPT_HASH },
    { "-net", OPT_NET },
    { "-mime", OPT_MIME },
    { "-cert", OPT_CERT }
    };

    BUILD_BUG((sizeof(l_opts_check)/sizeof(struct opts)) != OPT_COUNT);

    char *l_str_opts_check[OPT_COUNT] = {0};
    for (int i = 0; i < OPT_COUNT; i++) {
        dap_cli_server_cmd_find_option_val(a_argv, a_arg_index, a_argc, l_opts_check[i].name, (const char **) &l_str_opts_check[i]);
    }

    if (!l_str_opts_check[OPT_CERT]) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s need to be selected", l_opts_check[OPT_CERT].name);
        return -1;
    }
    if (l_str_opts_check[OPT_HASH] && l_str_opts_check[OPT_FILE]) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "you can select is only one from (file or hash)");
        return -1;
    }

    dap_chain_net_t *l_network = dap_chain_net_by_name(l_str_opts_check[OPT_NET]);
    if (!l_network) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "%s network not found", l_str_opts_check[OPT_NET]);
        return -1;
    }


    dap_chain_t *l_chain = dap_chain_net_get_chain_by_chain_type(l_network, CHAIN_TYPE_SIGNER);
    if (!l_chain) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Not found datum signer in network %s", l_str_opts_check[OPT_NET]);
        return -1;
    }
    int found = 0;

    dap_sign_t *l_sign = NULL;
    dap_chain_datum_t *l_datum = NULL;
    char *l_gdb_group = NULL;

    l_gdb_group = dap_chain_net_get_gdb_group_mempool_new(l_chain);
    if (!l_gdb_group) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Not found network group for chain: %s", l_chain->name);
        l_ret = -1;
        goto end;
    }

    dap_chain_hash_fast_t l_hash_tmp;

    if (l_str_opts_check[OPT_HASH]) {
        dap_chain_hash_fast_from_str(l_str_opts_check[OPT_HASH], &l_hash_tmp);
    }


    if (l_str_opts_check[OPT_FILE]) {
        if ( s_get_key_from_file(l_str_opts_check[OPT_FILE], l_str_opts_check[OPT_MIME], l_str_opts_check[OPT_CERT], &l_sign) ) {
            l_ret = -1;
            goto end;
        }

        l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_SIGNER, l_sign->pkey_n_sign, l_sign->header.sign_size);
        if (!l_datum) {
            dap_cli_server_cmd_set_reply_text(a_str_reply, "not created datum");
            l_ret = -1;
            goto end;
        }

        dap_chain_datum_calc_hash(l_datum, &l_hash_tmp);
    }

    dap_chain_atom_iter_t *l_iter = NULL;
    dap_chain_cell_t *l_cell_tmp = NULL;
    dap_chain_cell_t *l_cell = NULL;
    size_t l_atom_size = 0, l_datums_count = 0;

    HASH_ITER(hh, l_chain->cells, l_cell, l_cell_tmp) {
        l_iter = l_cell->chain->callback_atom_iter_create(l_cell->chain, l_cell->id, NULL);
        dap_chain_atom_ptr_t l_atom = l_cell->chain->callback_atom_find_by_hash(l_iter, &l_hash_tmp, &l_atom_size);
        dap_chain_datum_t **l_datums = l_cell->chain->callback_atom_get_datums(l_atom, l_atom_size, &l_datums_count);
        for (size_t i = 0; i < l_datums_count; i++) {
            dap_chain_datum_t *l_datum = l_datums[i];
            dap_hash_fast_t l_hash;
            dap_chain_datum_calc_hash(l_datum, &l_hash);
            if (!memcmp(l_hash_tmp.raw, l_hash.raw, DAP_CHAIN_HASH_FAST_SIZE)) {
                dap_cli_server_cmd_set_reply_text(a_str_reply, "found!");
                found = 1;
                break;
            }
        }
        DAP_DEL_Z(l_datums);
        l_cell->chain->callback_atom_iter_delete(l_iter);
    }

end:

    DAP_DEL_Z(l_gdb_group);

    if (!found) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "not found!");
    }

    return l_ret;
}

static char **s_parse_items(const char *a_str, char a_delimiter, int *a_count, const int a_only_digit)
{
    int l_count_temp = *a_count = 0;
    int l_len_str = strlen(a_str);
    if (l_len_str == 0) return NULL;
    char *s, *l_temp_str;
    s = l_temp_str = dap_strdup(a_str);

    int l_buf = 0;
    for (int i = 0; i < l_len_str; i++) {
        if (s[i] == a_delimiter && !l_buf) {
            s[i] = 0;
            continue;
        }
        if (s[i] == a_delimiter && l_buf) {
            s[i] = 0;
            l_buf = 0;
            continue;
        }
        if (!dap_is_alpha(s[i]) && l_buf) {
            s[i] = 0;
            l_buf = 0;
            continue;
        }
        if (!dap_is_alpha(s[i]) && !l_buf) {
            s[i] = 0;
            continue;
        }
        if (a_only_digit) {
            if (dap_is_digit(s[i])) {
                l_buf++;
                if (l_buf == 1) l_count_temp++;
                continue;
            }
        } else if (dap_is_alpha(s[i])) {
            l_buf++;
            if (l_buf == 1) l_count_temp++;
            continue;
        }
        if (!dap_is_alpha(s[i])) {
            l_buf = 0;
            s[i] = 0;
            continue;
        }
    }

    s = l_temp_str;
    if (l_count_temp == 0) {
        DAP_DELETE(l_temp_str);
        return NULL;
    }

    char **lines = DAP_CALLOC(l_count_temp, sizeof (void *));
    if (!lines) {
        log_it(L_ERROR, "Memoru allocation error in s_parse_items");
        DAP_DELETE(l_temp_str);
        return NULL;
    }
    for (int i = 0; i < l_count_temp; i++) {
        while (*s == 0) s++;
        lines[i] = strdup(s);
        s = strchr(s, '\0');
        s++;
    }

    DAP_DELETE(l_temp_str);
    *a_count = l_count_temp;
    return lines;
}

static int s_get_key_from_file(const char *a_file, const char *a_mime, const char *a_cert_name, dap_sign_t **a_sign)
{
    char **l_items_mime = NULL;
    int l_items_mime_count = 0;
    uint32_t l_flags_mime = 0;

    if (a_mime)
        l_items_mime = s_parse_items(a_mime, ',', &l_items_mime_count, 0);

    if (l_items_mime && l_items_mime_count > 0) {
        struct opts l_opts_flags[] = {
        { "SIGNER_ALL_FLAGS", SIGNER_ALL_FLAGS },
        { "SIGNER_FILENAME", SIGNER_FILENAME },
        { "SIGNER_FILENAME_SHORT", SIGNER_FILENAME_SHORT },
        { "SIGNER_FILESIZE", SIGNER_FILESIZE },
        { "SIGNER_DATE", SIGNER_DATE },
        { "SIGNER_MIME_MAGIC", SIGNER_MIME_MAGIC }
        };
        int l_len_opts_flags = sizeof(l_opts_flags) / sizeof (struct opts);
        for (int i = 0; i < l_len_opts_flags; i++) {
            for (int isub = 0; isub < l_items_mime_count; isub++) {
                if (!strncmp (l_opts_flags[i].name, l_items_mime[isub], strlen(l_items_mime[isub]) + 1)) {
                    l_flags_mime |= l_opts_flags[i].cmd;
                    break;
                }
            }
        }
        DAP_DEL_ARRAY(l_items_mime, l_items_mime_count);
        }
        DAP_DELETE(l_items_mime);
    if (l_flags_mime == 0)
        l_flags_mime = SIGNER_ALL_FLAGS;
    dap_chain_hash_fast_t l_hash;
    return s_sign_file(a_file, l_flags_mime, a_cert_name, a_sign, &l_hash);
}

static int s_signer_cmd(int a_arg_index, int a_argc, char **a_argv, void **a_str_reply)
{
    enum {
        OPT_FILE, OPT_MIME, OPT_NET, OPT_CHAIN, OPT_CERT,
        OPT_COUNT
    };
    struct opts l_opts_signer[] = {
    { "-file", OPT_FILE },
    { "-mime", OPT_MIME },
    { "-net", OPT_NET },
    { "-chain", OPT_CHAIN },
    { "-cert", OPT_CERT }
    };

    BUILD_BUG((sizeof(l_opts_signer)/sizeof(struct opts)) != OPT_COUNT);

    a_arg_index++;

    char *l_opts_sign[OPT_COUNT] = {0};
    for (int i = 0; i < OPT_COUNT; i++) {
        dap_cli_server_cmd_find_option_val(a_argv, a_arg_index, a_argc, l_opts_signer[i].name, (const char **) &l_opts_sign[i]);
    }

    if (!l_opts_sign[OPT_CERT])
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "%s need to be selected", l_opts_signer[OPT_CERT].name), -1;

    dap_chain_net_t *l_network = dap_chain_net_by_name(l_opts_sign[OPT_NET]);
    if ( !l_network )
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "%s network not found", l_opts_sign[OPT_NET]), -1;

    dap_chain_t *l_chain = dap_chain_net_get_chain_by_name(l_network, l_opts_sign[OPT_CHAIN]);
    if (!l_chain)
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "%s chain not found", l_opts_sign[OPT_CHAIN]), -1;

    dap_sign_t *l_sign = NULL;
    if ( s_get_key_from_file(l_opts_sign[OPT_FILE], l_opts_sign[OPT_MIME], l_opts_sign[OPT_CERT], &l_sign) )
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "%s cert not found", l_opts_sign[OPT_CERT]), -1;

    dap_chain_datum_t * l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_SIGNER, l_sign->pkey_n_sign, l_sign->header.sign_size);
    if (!l_datum)
        return dap_cli_server_cmd_set_reply_text(a_str_reply, "not created datum"), -1;
    dap_cli_server_cmd_set_reply_text(a_str_reply, "hash: %s", dap_get_data_hash_str(l_datum->data, l_datum->header.data_size).s);
    return DAP_DELETE(l_datum), l_chain->callback_add_datums(l_chain, &l_datum, 1);
}



/*
SIGNER_ALL_FLAGS             = 0 << 0,
SIGNER_FILENAME              = 1 << 0,   // flag - full filename
SIGNER_FILENAME_SHORT        = 1 << 1,   // flag - filename without extension
SIGNER_FILESIZE              = 1 << 2,   // flag - size of file
SIGNER_DATE                  = 1 << 3,   // flag - date
SIGNER_MIME_MAGIC            = 1 << 4,   // flag - mime magic
SIGNER_COUNT
*/

static char *s_strdup_by_index (const char *a_file, const int a_index);
static dap_tsd_t *s_alloc_metadata (const char *a_file, const int a_meta);
static uint8_t *s_concat_hash_and_mimetypes (dap_chain_hash_fast_t *a_chain, dap_list_t *a_meta_list, size_t *a_fullsize);

/*
 * dap_sign_file - sign a file with flags.
 * flags - (SIGNER_FILENAME, SIGNER_FILENAME_SHORT, SIGNER_FILESIZE, SIGNER_DATE, SIGNER_MIME_MAGIC) or SIGNER_ALL_FLAGS
 * example
 * int ret = dap_sign_file ("void.png", SIGNER_ALL_FLAGS); it's sign file with all mime types.
 * example
 * int ret = dap_sign_file ("void.png", SIGNER_FILENAME | SIGNER_FILESIZE | SIGNER_DATE);
 */
/**
 * @brief dap_chain_sign_file
 * @param a_chain
 * @param a_filename
 * @param a_flags
 * @return
 */
static int s_sign_file(const char *a_filename, dap_sign_signer_file_t a_flags, const char *a_cert_name,
                       dap_sign_t **a_signed, dap_chain_hash_fast_t *a_hash)
{
    size_t l_size = 0;
    char *l_buffer = dap_file_get_contents2(a_filename, &l_size);
    uint32_t l_shift = 1;
    int l_count_meta = 0;
    if (a_flags == SIGNER_ALL_FLAGS) {
        l_count_meta = SIGNER_COUNT;
        a_flags = SIGNER_FILENAME | SIGNER_FILENAME_SHORT | SIGNER_FILESIZE | SIGNER_DATE | SIGNER_MIME_MAGIC;
    }

    do {
        if (a_flags <= 0) break;

        for (int i = 0; i < SIGNER_COUNT; i++) {
            if (l_shift | a_flags) l_count_meta++;
            l_shift <<= 1;
        }
    } while (0);

    l_shift = 1;
    dap_list_t *l_std_list = NULL;

    for (int i = 0; i < l_count_meta; i++) {
        if (l_shift | a_flags) {
            dap_tsd_t *l_item = s_alloc_metadata(a_filename, l_shift & a_flags);
            if (l_item) {
                l_std_list = dap_list_append(l_std_list, l_item);
            }
        }
        l_shift <<= 1;
    }

    if (!dap_hash_fast(l_buffer, (size_t)l_size, a_hash)) {
        dap_list_free_full(l_std_list, NULL);
        DAP_DELETE(l_buffer);
        return -6;
    }

    size_t l_full_size_for_sign;
    uint8_t *l_data = s_concat_hash_and_mimetypes(a_hash, l_std_list, &l_full_size_for_sign);
    dap_list_free_full(l_std_list, NULL);
    if (!l_data) {
        DAP_DELETE(l_buffer);
        return -7;
    }
    dap_cert_t *l_cert = dap_cert_find_by_name(a_cert_name);
    if (!l_cert) {
        DAP_DELETE(l_buffer);
        return -8;
    }
    *a_signed = dap_sign_create(l_cert->enc_key, l_data, l_full_size_for_sign);
    if (*a_signed == NULL) {
        DAP_DELETE(l_buffer);
        return -9;
    }

    return DAP_DELETE(l_buffer), 0;
}

static byte_t *s_concat_meta (dap_list_t *a_meta, size_t *a_fullsize)
{
    if (a_fullsize)
        *a_fullsize = 0;

    int l_part = 256;
    int l_power = 1;
    byte_t *l_buf = DAP_CALLOC(l_part * l_power++, 1);
    if (!l_buf) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    size_t l_counter = 0;
    size_t l_part_power = l_part;
    int l_index = 0;

    for ( dap_list_t* l_iter = dap_list_first(a_meta); l_iter; l_iter = l_iter->next){
        if (!l_iter->data) continue;
        dap_tsd_t * l_tsd = (dap_tsd_t *) l_iter->data;
        l_index = l_counter;
        l_counter += strlen((char *)l_tsd->data);
        if (l_counter >= l_part_power) {
            l_part_power = l_part * l_power++;
            byte_t *l_buf_new = DAP_REALLOC_RET_VAL_IF_FAIL(l_buf, l_part_power, NULL, l_buf);
            l_buf = l_buf_new;
        }
        memcpy (&l_buf[l_index], l_tsd->data, strlen((char *)l_tsd->data));
    }

    if (a_fullsize)
        *a_fullsize = l_counter;

    return l_buf;
}

static uint8_t *s_concat_hash_and_mimetypes (dap_chain_hash_fast_t *a_chain_hash, dap_list_t *a_meta_list, size_t *a_fullsize)
{
    if (!a_fullsize) return NULL;
    byte_t *l_buf = s_concat_meta (a_meta_list, a_fullsize);
    if (!l_buf)
        return NULL;

    size_t l_len_meta_buf = *a_fullsize;
    *a_fullsize += sizeof (a_chain_hash->raw) + 1;
    uint8_t *l_fullbuf = DAP_NEW_Z_SIZE_RET_VAL_IF_FAIL(uint8_t, *a_fullsize, NULL, l_buf);
    memcpy( dap_mempcpy(l_fullbuf, a_chain_hash->raw, sizeof(a_chain_hash->raw)), l_buf, l_len_meta_buf );
    DAP_DELETE(l_buf);

    return l_fullbuf;
}


static char *s_strdup_by_index (const char *a_file, const int a_index)
{
    char *l_buf = DAP_CALLOC(a_index + 1, 1);
    if (!l_buf) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    strncpy (l_buf, a_file, a_index);
    return l_buf;
}

static dap_tsd_t *s_alloc_metadata (const char *a_file, const int a_meta)
{
    switch (a_meta) {
        case SIGNER_FILENAME:
            return dap_tsd_create_string(SIGNER_FILENAME, a_file);
            break;
        case SIGNER_FILENAME_SHORT:
            {
                char *l_filename_short = NULL;
                if ((l_filename_short = strrchr(a_file, '.')) != 0) {
                    int l_index_of_latest_point = l_filename_short - a_file;
                    l_filename_short = s_strdup_by_index (a_file, l_index_of_latest_point);
                    if (!l_filename_short) return NULL;
                    dap_tsd_t *l_ret = dap_tsd_create_string(SIGNER_FILENAME_SHORT, l_filename_short);
                    free (l_filename_short);
                    return l_ret;
                }
            }
            break;
        case SIGNER_FILESIZE:
            {
                struct stat l_st;
                stat (a_file, &l_st);
                return dap_tsd_create_string(SIGNER_FILESIZE, dap_itoa(l_st.st_size));
            }
            break;
        case SIGNER_DATE:
            {
                struct stat l_st;
                stat (a_file, &l_st);
                char *l_ctime = ctime(&l_st.st_ctime);
                char *l = NULL;
                if ((l = strchr(l_ctime, '\n')) != 0) *l = 0;
                return dap_tsd_create_string(SIGNER_DATE, l_ctime);
            }
            break;
        #ifndef DAP_OS_ANDROID
        case SIGNER_MIME_MAGIC:
            {
                /*magic_t l_magic = magic_open(MAGIC_MIME);
                if (l_magic == NULL) return NULL;
                if (magic_load (l_magic, NULL)) {
                    magic_close(l_magic);
                    return NULL;
                }
                const char *l_str_magic_file = NULL;
                dap_tsd_t *l_ret = NULL;
                do {
                        l_str_magic_file = magic_file (l_magic, a_file);
                    if (!l_str_magic_file) break;
                    l_ret = dap_tsd_create_string(SIGNER_MIME_MAGIC, l_str_magic_file);
                } while (0);
                magic_close (l_magic);
                return l_ret;*/
                return dap_tsd_create_string(SIGNER_MIME_MAGIC, "application/octet-stream");
            }
            break;
        #endif
        default:
            return NULL;
    }
    return NULL;
}

struct json_object *wallet_list_json_collect(int a_version){
    struct json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string("WalletList"));
    struct json_object *l_j_wallets = json_object_new_array();
    s_wallet_list(dap_chain_wallet_get_path(g_config), l_j_wallets, NULL, a_version);
    json_object_object_add(l_json, "wallets", l_j_wallets);
    return l_json;
}


struct json_object *wallets_info_json_collect(int a_version) {
    struct json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string("WalletsInfo"));
    struct json_object *l_json_wallets = json_object_new_object();
    struct json_object *l_wallet_list = wallet_list_json_collect(a_version);
    struct json_object *l_wallet_list_arr = json_object_object_get(l_wallet_list, "wallets");
    size_t l_count = json_object_array_length(l_wallet_list_arr);
    for (size_t i = 0; i < l_count; i++) {
        struct json_object *l_json_wallet = json_object_array_get_idx(l_wallet_list_arr, i),
                *l_json_wallet_name = json_object_object_get(l_json_wallet, "Wallet");
        if ( !l_json_wallet_name )
            continue;
        char *l_tmp = (char*)json_object_get_string(l_json_wallet_name), *l_dot_pos = strstr(l_tmp, ".dwallet"), tmp = '\0';
        if (l_dot_pos) {
            tmp = *l_dot_pos;
            *l_dot_pos = '\0';
        }
        json_object_object_add(l_json_wallets, l_tmp, dap_chain_wallet_info_to_json(l_tmp, dap_chain_wallet_get_path(g_config)));
        if (tmp)
            *l_dot_pos = tmp;
    }
    json_object_object_add(l_json, "wallets", l_json_wallets);
    json_object_put(l_wallet_list);
    return l_json;
}

void dap_notify_new_client_send_info(dap_events_socket_t *a_es, UNUSED_ARG void *a_arg) {
    int l_version = dap_config_get_item_int32_default(g_config, "cli-server", "version", 1);
    struct json_object *l_json_nets = dap_chain_net_list_json_collect(l_version);
    dap_events_socket_write_f_mt(a_es->worker, a_es->uuid, "%s\r\n", json_object_to_json_string(l_json_nets));
    json_object_put(l_json_nets);
    struct json_object *l_json_nets_info = dap_chain_nets_info_json_collect(l_version);
    dap_events_socket_write_f_mt(a_es->worker, a_es->uuid, "%s\r\n", json_object_to_json_string(l_json_nets_info));
    json_object_put(l_json_nets_info);
    struct json_object *l_json_wallets = wallet_list_json_collect(l_version);
    dap_events_socket_write_f_mt(a_es->worker, a_es->uuid, "%s\r\n", json_object_to_json_string(l_json_wallets));
    json_object_put(l_json_wallets);
    struct json_object *l_json_wallets_info = wallets_info_json_collect(l_version);
    dap_events_socket_write_f_mt(a_es->worker, a_es->uuid, "%s\r\n", json_object_to_json_string(l_json_wallets_info));
    json_object_put(l_json_wallets_info);
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        struct json_object *l_json_net_states = dap_chain_net_states_json_collect(l_net, l_version);
        dap_events_socket_write_f_mt(a_es->worker, a_es->uuid, "%s\r\n", json_object_to_json_string(l_json_net_states));
        json_object_put(l_json_net_states);
    }
}

static void s_new_wallet_info_notify(const char *a_wallet_name)
{
    struct json_object *l_json = json_object_new_object();
    json_object_object_add(l_json, "class", json_object_new_string("WalletInfo"));
    struct json_object *l_json_wallet_info = json_object_new_object();
    json_object_object_add(l_json_wallet_info, a_wallet_name, dap_chain_wallet_info_to_json(a_wallet_name, dap_chain_wallet_get_path(g_config)));
    json_object_object_add(l_json, "wallet", l_json_wallet_info);
    dap_notify_server_send_mt(json_object_get_string(l_json));
    json_object_put(l_json);
}

static void s_stage_connected_callback(dap_client_t* a_client, void * a_arg) {
    dap_chain_node_client_t *l_node_client = DAP_CHAIN_NODE_CLIENT(a_client);
    UNUSED(a_arg);
    if(l_node_client) {
        pthread_mutex_lock(&l_node_client->wait_mutex);
        l_node_client->state = NODE_CLIENT_STATE_ESTABLISHED;
        pthread_cond_signal(&l_node_client->wait_cond);
        pthread_mutex_unlock(&l_node_client->wait_mutex);
    }
}

static void s_stage_connected_error_callback(dap_client_t* a_client, void * a_arg) {
    dap_chain_node_client_t *l_node_client = DAP_CHAIN_NODE_CLIENT(a_client);
    UNUSED(a_arg);
    if(l_node_client) {
        pthread_mutex_lock(&l_node_client->wait_mutex);
        l_node_client->state = NODE_CLIENT_STATE_ERROR;
        pthread_cond_signal(&l_node_client->wait_cond);
        pthread_mutex_unlock(&l_node_client->wait_mutex);
    }
}

int com_exec_cmd(int argc, char **argv, void **reply, int a_version) {
    json_object ** a_json_arr_reply = (json_object **) reply;
    if (!dap_json_rpc_exec_cmd_inited()) {
        dap_json_rpc_error_add(*a_json_arr_reply, -1, "Json-rpc module doesn't inited, check confings");
        return -1;
    }

    const char * l_cmd_arg_str = NULL, * l_addr_str = NULL, * l_net_str = NULL;
    int arg_index = 1;
    dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-cmd", &l_cmd_arg_str);
    dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-addr", &l_addr_str);
    dap_cli_server_cmd_find_option_val(argv, arg_index, argc, "-net", &l_net_str);
    if (!l_cmd_arg_str || ! l_addr_str || !l_net_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, -2, "Command exec_cmd require args -cmd, -addr, -net");
        return -2;
    }
    dap_chain_net_t* l_net = NULL;
    l_net = dap_chain_net_by_name(l_net_str);
    if (!l_net){
        dap_json_rpc_error_add(*a_json_arr_reply, -3, "Can't find net %s", l_net_str);
        return -3;
    }

    dap_json_rpc_params_t * params = dap_json_rpc_params_create();
    char *l_cmd_str = dap_strdup(l_cmd_arg_str);
    for(int i = 0; l_cmd_str[i] != '\0'; i++) {
        if (l_cmd_str[i] == ',')
            l_cmd_str[i] = ';';
    }
    dap_json_rpc_params_add_data(params, l_cmd_str, TYPE_PARAM_STRING);
    uint64_t l_id_response = dap_json_rpc_response_get_new_id();
    char ** l_cmd_arr_str = dap_strsplit(l_cmd_str, ";", -1);
    dap_json_rpc_request_t *l_request = dap_json_rpc_request_creation(l_cmd_arr_str[0], params, l_id_response, a_version);
    dap_strfreev(l_cmd_arr_str);
    dap_chain_node_addr_t l_node_addr;
    dap_chain_node_addr_from_str(&l_node_addr, l_addr_str);

    dap_chain_node_info_t *node_info = node_info_read_and_reply(l_net, &l_node_addr, NULL);
    if(!node_info) {
        log_it(L_DEBUG, "Can't find node with addr: %s", l_addr_str);
        dap_json_rpc_error_add(*a_json_arr_reply, -6, "Can't find node with addr: %s", l_addr_str);
        return -6;
    }
    int timeout_ms = 5000; //5 sec = 5000 ms
    dap_chain_node_client_t * l_node_client = dap_chain_node_client_create(l_net, node_info, NULL, NULL);

    //handshake
    l_node_client->client = dap_client_new(s_stage_connected_error_callback, l_node_client);
    l_node_client->client->_inheritor = l_node_client;
    dap_client_set_uplink_unsafe(l_node_client->client, &l_node_client->info->address, node_info->ext_host, node_info->ext_port);
    dap_client_pvt_t * l_client_internal = DAP_CLIENT_PVT(l_node_client->client);
    dap_client_go_stage(l_node_client->client, STAGE_ENC_INIT, s_stage_connected_callback);
    //wait handshake
    int res = dap_chain_node_client_wait(l_node_client, NODE_CLIENT_STATE_ESTABLISHED, timeout_ms);
    if (res) {
        log_it(L_ERROR, "No response from node");
        dap_json_rpc_error_add(*a_json_arr_reply, -8, "No reponse from node");
        dap_chain_node_client_close_mt(l_node_client);
        DAP_DEL_Z(node_info);
        return -8;
    }

    //send request
    json_object * l_response = NULL;
    dap_json_rpc_request_send(l_client_internal, l_request, &l_response, NULL);

    if (l_response) {
        json_object_array_add(*a_json_arr_reply, l_response);
    } else {
        json_object_array_add(*a_json_arr_reply, json_object_new_string("Empty reply"));
    }
    DAP_DEL_Z(node_info);
    dap_json_rpc_request_free(l_request);
    return 0;
}

static dap_chain_datum_decree_t *s_decree_policy_execute(dap_chain_net_t *a_net, dap_chain_policy_t *a_policy)
{
    dap_return_val_if_pass(!a_net || !a_policy, NULL);
    // create updating decree
    size_t l_total_tsd_size = sizeof(dap_tsd_t) + dap_chain_policy_get_size(a_policy);

    dap_chain_t *l_chain = dap_chain_net_get_chain_by_chain_type(a_net, CHAIN_TYPE_DECREE);
    if (!l_chain) {
        log_it(L_ERROR, "No chain supported decree datum type");
        return NULL;
    }

    dap_chain_datum_decree_t *l_decree = dap_chain_datum_decree_new(a_net->pub.id, l_chain->id, *dap_chain_net_get_cur_cell(a_net), l_total_tsd_size);
    if (!l_decree) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return NULL;
    }
    l_decree->header.sub_type = DAP_CHAIN_DATUM_DECREE_COMMON_SUBTYPE_POLICY;
    dap_tsd_write((byte_t*)l_decree->data_n_signs, DAP_CHAIN_DATUM_DECREE_TSD_TYPE_POLICY_EXECUTE, a_policy, dap_chain_policy_get_size(a_policy));

    return l_decree;
}

// Put the decree to mempool
static char *s_decree_policy_put(dap_chain_datum_decree_t *a_decree, dap_chain_net_t *a_net)
{
    size_t l_decree_size = dap_chain_datum_decree_get_size(a_decree);
    dap_chain_datum_t *l_datum = dap_chain_datum_create(DAP_CHAIN_DATUM_DECREE, a_decree, l_decree_size);
    dap_chain_t *l_chain = dap_chain_net_get_default_chain_by_chain_type(a_net, CHAIN_TYPE_DECREE);
    if (!l_chain)
        l_chain =  dap_chain_net_get_chain_by_chain_type(a_net, CHAIN_TYPE_DECREE);
    if (!l_chain) {
        log_it(L_ERROR, "No chain supported decree datum type");
        return NULL;
    }
    // Processing will be made according to autoprocess policy
    char *l_ret = dap_chain_mempool_datum_add(l_datum, l_chain, "hex");
    DAP_DELETE(l_datum);
    return l_ret;
}

int com_policy(int argc, char **argv, void **reply, int a_version) {
    json_object ** a_json_arr_reply = (json_object **) reply;
    char **l_deactivate_array = NULL;
    const char
        *l_num_str = NULL,
        *l_net_str = NULL,
        *l_deactivate_str = NULL,
        *l_chain_str = NULL,
        *l_ts_start_str = NULL,
        *l_block_start_str = NULL,
        *l_certs_str = NULL;
    size_t
        l_deactivate_count = 0,
        l_certs_count = 0;
    dap_cert_t **l_certs = NULL;
    uint64_t l_flags = 0;
    bool l_execute = false;

    enum { CMD_NONE = 0, CMD_ACTIVATE, CMD_DEACTIVATE, CMD_FIND, CMD_LIST };  
    int l_arg_index = 1;

    int l_cmd = CMD_NONE;
    if (dap_cli_server_cmd_find_option_val(argv, 1, 2, "activate", NULL))
        l_cmd = CMD_ACTIVATE;
    else if (dap_cli_server_cmd_find_option_val(argv, 1, 2, "deactivate", NULL))
            l_cmd = CMD_DEACTIVATE;
    else if (dap_cli_server_cmd_find_option_val(argv, 1, 2, "find", NULL))
        l_cmd = CMD_FIND;
    else if (dap_cli_server_cmd_find_option_val(argv, 1, 2, "list", NULL))
        l_cmd = CMD_LIST;

    if (l_cmd == CMD_NONE) {
        dap_json_rpc_error_add(*a_json_arr_reply, -4, "Unknown subcommand");
        return -4;
    }

    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-net", &l_net_str);

    if (!l_net_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, -3, "Command policy require args -net");
        return -4;
    }
    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_str);
    if (!l_net){
        dap_json_rpc_error_add(*a_json_arr_reply, -3, "Can't find net %s", l_net_str);
        return -4;
    }

    if (l_cmd == CMD_LIST) {
        json_object *l_answer = dap_chain_policy_list(l_net->pub.id, a_version);
        json_object_array_add(*a_json_arr_reply, l_answer);
        return 0;
    }

    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-num", &l_num_str);
    if (!l_num_str) {
        dap_json_rpc_error_add(*a_json_arr_reply, -7, "Command policy require args -num");
        return -7;
    }

    dap_chain_policy_t *l_policy = NULL;
    uint64_t l_policy_num = 0;
    if (l_cmd == CMD_DEACTIVATE) {
        l_deactivate_array = dap_strsplit(l_num_str, ",", 0);
        l_policy = dap_chain_policy_create_deactivate(l_deactivate_array, dap_str_countv(l_deactivate_array));
        dap_strfreev(l_deactivate_array);
        if (!l_policy) {
            dap_json_rpc_error_add(*a_json_arr_reply, -17, "Can't create deactivate policy object");
            return -17;
        }
    } else {
        // Accept "0x..." as well as decimal: the registry documents its numbers in
        // hex (DAP_CHAIN_POLICY_* = 0xN) and policy list/find print them that way, so
        // an operator copying "0xB" from the docs must not silently get 0 (which the
        // next check would reject as "should be not equal 0") or, worse, an unrelated
        // number.
        l_policy_num = strtoull(l_num_str, NULL, 0);
        if (!l_policy_num) {
            dap_json_rpc_error_add(*a_json_arr_reply, -16, "Policy num sould be not equal 0");
            return -16;
        }
    }

    if (l_cmd == CMD_FIND) {
        json_object *l_answer = dap_chain_policy_activate_json_collect(l_net->pub.id, l_policy_num);
        if (l_answer) {
            // "active" is retained for compatibility but compares the node's WALL
            // clock, which is what dap_chain_policy_is_activated() uses - it can
            // disagree with what the validators actually enforce. The rule itself
            // compares against the ledger's blockchain time, so report that verdict
            // as well and let callers use it to decide whether the rule is in force
            // on the chain (and not just on this node's clock).
            json_object_object_add(l_answer, "active", json_object_new_string(dap_chain_policy_is_activated(l_net->pub.id, l_policy_num) ? "true" : "false"));
            dap_time_t l_ts_start = 0;
            bool l_has_policy = dap_chain_policy_get_ts_start(l_net->pub.id, l_policy_num, &l_ts_start);
            dap_time_t l_chain_ts = l_net->pub.ledger ? dap_ledger_get_blockchain_time(l_net->pub.ledger) : 0;
            json_object_object_add(l_answer, "active_by_chain_time",
                                   json_object_new_string(l_has_policy && l_ts_start && l_ts_start <= l_chain_ts ? "true" : "false"));
            json_object_object_add(l_answer, "chain_time", json_object_new_int64(l_chain_ts));
            json_object_array_add(*a_json_arr_reply, l_answer);
        } else {
            json_object_array_add(*a_json_arr_reply, json_object_new_string("Detailed information not exist"));
        }
        return 0;
    }

    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-chain", &l_chain_str);
    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-ts_start", &l_ts_start_str);
    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-block_start", &l_block_start_str);
    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-deactivate", &l_deactivate_str);
    dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "-certs", &l_certs_str);
    l_execute = dap_cli_server_cmd_find_option_val(argv, l_arg_index, argc, "execute", NULL);

    if (l_execute) {
        if (!l_certs_str) {
            dap_json_rpc_error_add(*a_json_arr_reply, -4, "Command 'execute' requires parameter -certs");
            return -4;
        }
        dap_cert_parse_str_list(l_certs_str, &l_certs, &l_certs_count);
        if (!l_certs || !l_certs_count) {
            dap_json_rpc_error_add(*a_json_arr_reply, -5, "Specified certificates not found");
            return -5;
        }
    }
    if (l_cmd == CMD_ACTIVATE) {
        if (dap_chain_policy_is_exist(l_net->pub.id, l_policy_num)) {
            dap_json_rpc_error_add(*a_json_arr_reply, -15, "Specified policy num already exist");
            return -15;
        }
        int64_t l_ts_start = 0;
        uint64_t l_block_start = 0;
        dap_chain_id_t l_chain_id = {};
        if (l_ts_start_str) {
            l_ts_start = dap_time_from_str_custom(l_ts_start_str, "%d/%m/%y-%H:%M:%S");
            if (!l_ts_start) {
                dap_json_rpc_error_add(*a_json_arr_reply, -13, "Can't read ts_start \"%s\"", l_ts_start_str);
                return -13;
            }
        }

        if (l_block_start_str) {
            l_block_start = strtoull(l_block_start_str, NULL, 10);
            if (l_block_start) {
                if (!l_chain_str) {
                    dap_json_rpc_error_add(*a_json_arr_reply, -8, "Command policy create with -block_start require args -chain");
                    return -8;
                }
                dap_chain_t *l_chain = dap_chain_net_get_chain_by_name(l_net, l_chain_str);
                if (!l_chain) {
                    dap_json_rpc_error_add(*a_json_arr_reply, -9, "%s Chain not found", l_chain_str);
                    return -9;
                }
                l_chain_id.uint64 = l_chain->id.uint64;
            }
        }
        l_policy = dap_chain_policy_create_activate(l_policy_num, l_ts_start, l_block_start, l_chain_id, 0);
        if (!l_policy) {
            dap_json_rpc_error_add(*a_json_arr_reply, -18, "Can't create activate policy object");
            return -18;
        }
    }

    // if cmd none - only print preaparing result
    if (!l_execute) {
        json_object *l_answer = dap_chain_policy_json_collect(l_policy);
        if (!l_answer) {
            dap_json_rpc_error_add(*a_json_arr_reply, -15, "Can't collect policy info");
            DAP_DELETE(l_policy);
            return -15;
        }
        char l_time[DAP_TIME_STR_SIZE] = {};
        dap_time_to_str_rfc822(l_time, DAP_TIME_STR_SIZE - 1, dap_time_now());
        json_object_object_add(l_answer, a_version == 1 ? "Current time" : "current_time", json_object_new_string(l_time));
        json_object_object_add(l_answer, a_version == 1 ? "Notification" : "notification", json_object_new_string("It's policy draft, check and use 'execute' command to apply"));
        if (l_answer) {
            json_object_array_add(*a_json_arr_reply, l_answer);
        } else {
            dap_json_rpc_error_add(*a_json_arr_reply, -11, "Policy draft creation failed");
            DAP_DELETE(l_policy);
            return -11;
        }
        DAP_DELETE(l_policy);
        return 0;
    }

    dap_chain_datum_decree_t *l_decree = s_decree_policy_execute(l_net, l_policy);
    DAP_DELETE(l_policy);
    size_t l_total_signs_success = 0;
    l_decree = dap_chain_datum_decree_sign_in_cycle(l_certs, l_decree, l_certs_count, &l_total_signs_success);

    if (!l_decree || l_total_signs_success == 0){
        dap_json_rpc_error_add(*a_json_arr_reply, -11, "Decree creation failed. Successful count of certificate signing is 0");
            return -11;
    }

    char *l_decree_hash_str = NULL;;
    if (!(l_decree_hash_str = s_decree_policy_put(l_decree, l_net))) {
        dap_json_rpc_error_add(*a_json_arr_reply, -12, "Policy decree error");
        return -12;
    }
    DAP_DELETE(l_decree);

    char l_approve_str[128];
    snprintf(l_approve_str, sizeof(l_approve_str), "Policy decree %s successfully created", l_decree_hash_str);
    json_object_array_add(*a_json_arr_reply, json_object_new_string(l_approve_str));
    DAP_DELETE(l_decree_hash_str);

    return 0;
}

/**
 * @brief com_token_emit_sign
 * @param a_argc
 * @param a_argv
 * @param a_str_reply
 * @param a_version
 * @return
 */
int com_token_emit_sign(int a_argc, char **a_argv, void **a_str_reply, UNUSED_ARG int a_version)
{
    (void)a_argc;
    (void)a_argv;
    json_object **a_json_arr_reply = (json_object **)a_str_reply;
    dap_json_rpc_error_add(*a_json_arr_reply, DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_H_PARAM_ERR,
                           "Command 'token_emit_sign' is deprecated. Please use 'token_emit sign -emission ...' instead.");
    return -DAP_CHAIN_NODE_CLI_COM_TOKEN_EMIT_H_PARAM_ERR;
}
