/*
 * Authors:
 * Dmitriy A. Gerasimov <naeper@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net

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

#pragma once

#include <limits.h>
#include "dap_common.h"
#include "dap_list.h"
#include "dap_chain_common.h"
#include "dap_chain.h"
#include "dap_client.h"


typedef struct dap_chain_net dap_chain_net_t;

typedef struct dap_chain_node_info_old {
    struct {
        dap_chain_node_addr_t address;        
        dap_chain_cell_id_t cell_id;
        uint32_t links_number;
        struct in_addr ext_addr_v4;
        struct in6_addr ext_addr_v6;
        uint16_t ext_port; // Port thats node listening
        char alias[240];
        dap_chain_node_addr_t owner_address;
        uint64_t blocks_events; /* truncated alias len */
    } DAP_ALIGN_PACKED hdr;
    dap_chain_node_addr_t links[]; // dap_chain_addr_t
} DAP_ALIGN_PACKED dap_chain_node_info_old_t;

typedef struct dap_chain_node_info {
    dap_chain_node_addr_t address;
    dap_chain_cell_id_t cell_id;
    char alias[64];
    uint16_t ext_port;
    uint8_t ext_host_len;
    char ext_host[];
} DAP_ALIGN_PACKED dap_chain_node_info_t;
// using to easy sorting and formin in balancer
typedef struct dap_chain_node_states_info {
    dap_link_info_t link_info;
    dap_chain_node_role_t role;
    uint64_t events_count;
    uint64_t atoms_count;
    uint32_t downlinks_count;
    dap_nanotime_t timestamp;
} dap_chain_node_states_info_t;

typedef dap_stream_node_addr_t dap_chain_node_addr_t;
#define dap_chain_node_addr_str_check dap_stream_node_addr_str_check
#define dap_chain_node_addr_from_str dap_stream_node_addr_from_str
#define dap_chain_node_addr_is_blank dap_stream_node_addr_is_blank

#ifdef __cplusplus
extern "C" {
#endif
/**
 * Calculate size of struct dap_chain_node_info_t
 */
DAP_STATIC_INLINE size_t dap_chain_node_info_get_size(dap_chain_node_info_t *a_node_info)
{
    return !a_node_info ? 0 : sizeof(dap_chain_node_info_t) + a_node_info->ext_host_len + 1;
}
/**
 * Validate an untrusted node-info record before reading ext_host from it.
 * Checks the fixed header, that the declared host length fits in the buffer,
 * and that the host is NUL-terminated at ext_host_len.
 */
DAP_STATIC_INLINE bool dap_chain_node_info_record_valid(const void *a_data, size_t a_size)
{
    if (!a_data || a_size < sizeof(dap_chain_node_info_t))
        return false;
    const dap_chain_node_info_t *l_info = (const dap_chain_node_info_t *)a_data;
    size_t l_need = sizeof(dap_chain_node_info_t) + (size_t)l_info->ext_host_len + 1;
    return a_size >= l_need && l_info->ext_host[l_info->ext_host_len] == '\0';
}
// Same contract plus exact record size: what dap_chain_node_info_read() stores.
DAP_STATIC_INLINE bool dap_chain_node_info_record_exact_valid(const void *a_data, size_t a_size)
{
    if (!dap_chain_node_info_record_valid(a_data, a_size))
        return false;
    return dap_chain_node_info_get_size((dap_chain_node_info_t *)a_data) == a_size;
}
dap_chain_node_addr_t * dap_chain_node_alias_find(dap_chain_net_t * l_net,const char *alias);
bool dap_chain_node_alias_register(dap_chain_net_t *a_net, const char *a_alias, dap_chain_node_addr_t *a_addr);
bool dap_chain_node_alias_delete(dap_chain_net_t * l_net,const char *alias);

int dap_chain_node_info_save(dap_chain_net_t * l_net,dap_chain_node_info_t *node_info);
int dap_chain_node_info_del(dap_chain_net_t * l_net,dap_chain_node_info_t *node_info);
dap_chain_node_info_t* dap_chain_node_info_read(dap_chain_net_t *l_net, dap_chain_node_addr_t *address);

int dap_chain_node_init();
int dap_chain_node_list_clean_init();
bool dap_chain_node_mempool_need_process(dap_chain_t *a_chain, dap_chain_datum_t *a_datum);
bool dap_chain_node_mempool_process(dap_chain_t *a_chain, dap_chain_datum_t *a_datum, const char *a_datum_hash_str, int * a_ret);
void dap_chain_node_mempool_process_all(dap_chain_t *a_chain, bool a_force);
bool dap_chain_node_mempool_autoproc_init();
inline static void dap_chain_node_mempool_autoproc_deinit() {}
dap_list_t *dap_chain_node_get_states_list_sort(dap_chain_net_t *a_net, dap_chain_node_addr_t *a_ignored, size_t a_ignored_count);
// Peer ranking used by balancer/local link selection: ordinary nodes are
// preferred over root/root_master entry points (roots sort last regardless of
// freshness counters), then newer/more complete/less loaded peers win.
int dap_chain_node_states_info_compare(const dap_chain_node_states_info_t *a_first,
                                       const dap_chain_node_states_info_t *a_second);
dap_string_t *dap_chain_node_states_info_read(dap_chain_net_t *a_net, dap_stream_node_addr_t a_addr);

#ifdef __cplusplus
}
#endif