/*
 * Authors:
 * Dmitrii Gerasimov <naeper@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * Cellframe https://cellframe.net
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

#include <stdio.h>
#include <strings.h>

#include "dap_chain_net_srv_order.h"
#include "dap_chain_state_cache.h"
#include "dap_hash.h"
#include "dap_enc_base58.h"
#include "dap_enc_base64.h"
#include "dap_global_db.h"
#include "dap_chain_net_srv_countries.h"
#include "dap_chain_net_srv_stake_pos_delegate.h"
#include "dap_chain_policy.h"
#include "dap_chain_ledger.h"

#define LOG_TAG "dap_chain_net_srv_order"

/*
Continent codes :
AF : Africa			geonameId=6255146
AS : Asia			geonameId=6255147
EU : Europe			geonameId=6255148
NA : North America		geonameId=6255149
OC : Oceania			geonameId=6255151
SA : South America		geonameId=6255150
AN : Antarctica			geonameId=6255152
 */

char *s_server_continents[]={
        "None",
        "Africa",
        "Europe",
        "North America",
        "South America",
        "Southeast Asia",
        "Asia",
        //"Near East",
        "Oceania",
        "Antarctica"
 };

struct dap_order_notify {
    dap_chain_net_t *net;
    dap_store_obj_callback_notify_t callback;
    void *cb_arg;
};

// Orders whose embedded signature did not verify (rule 0xD). Kept visible so an
// operator can tell a forged order apart from a formatting bug.
static _Atomic uint64_t s_orders_rejected_by_signature;

/**
 * @brief dap_chain_net_srv_order_init
 * @return
 */
// One-time migration: order books used to live in the GlobalDB. The local state
// (carried by the snapshot) is the store now; existing orders must survive the
// switch, so an empty local group is seeded from its GDB counterpart.
static void s_orders_import_from_gdb(void)
{
    const char *l_masks[] = { "*.service.orders", "*.orders" };
    for (size_t m = 0; m < sizeof(l_masks) / sizeof(*l_masks); ++m) {
        dap_list_t *l_groups = dap_global_db_driver_get_groups_by_mask(l_masks[m]);
        for (dap_list_t *l_it = l_groups; l_it; l_it = l_it->next) {
            const char *l_group = (const char *)l_it->data;
            if (dap_chain_state_cache_count(l_group))
                continue; // already carried by the snapshot
            size_t l_count = 0;
            dap_global_db_obj_t *l_objs = dap_global_db_get_all_sync(l_group, &l_count);
            for (size_t i = 0; i < l_count; ++i)
                dap_chain_state_cache_set(l_group, l_objs[i].key, l_objs[i].value, l_objs[i].value_len);
            if (l_objs)
                dap_global_db_objs_delete(l_objs, l_count);
            if (l_count)
                log_it(L_NOTICE, "Order books: imported %zu order(s) from %s into local state",
                       l_count, l_group);
        }
        dap_list_free_full(l_groups, NULL);
    }
}

int dap_chain_net_srv_order_init()
{
    s_orders_import_from_gdb();
    return dap_chain_srv_order_pin_init();
}

/**
 * @brief dap_chain_net_srv_order_deinit
 */
void dap_chain_net_srv_order_deinit()
{

}

int dap_chain_srv_order_pin_init() {
    dap_list_t *l_group_list = dap_global_db_driver_get_groups_by_mask("*.service.orders");
    dap_cert_t *l_cert = dap_cert_find_by_name("node-addr");
    if (!l_cert)
        return -1;
    
    for (dap_list_t *l_list = l_group_list; l_list && dap_global_db_group_match_mask((char*)l_list->data, "*pinned"); l_list = dap_list_next(l_list)) {
        size_t l_ret_count;
        dap_store_obj_t  * l_ret = dap_global_db_get_all_raw_sync((char*)l_list->data, &l_ret_count);
        if (!l_ret) {
            log_it(L_WARNING, "Error: group %s is empty", (char*)l_list->data);
            continue;
        }
        
        for(size_t i = 0; i < l_ret_count; i++) {
            const dap_chain_net_srv_order_t *l_order = dap_chain_net_srv_order_check(l_ret[i].key, l_ret[i].value, l_ret[i].value_len);
            if (!l_order)
                continue;
            if (!dap_strcmp(dap_stream_node_addr_to_str_static(dap_stream_node_addr_from_cert(l_cert)), dap_stream_node_addr_to_str_static(l_order->node_addr))) {
                dap_global_db_pin_sync(l_ret[i].group, l_ret[i].key);
                log_it(L_DEBUG, "Pin *.service.orders obj %s group, %s key", l_ret[i].group, l_ret[i].key);
            }
        }
        // DAP_DELETE(l_order); order delete in dap_store_obj_free
        dap_store_obj_free(l_ret, l_ret_count);
    }
    dap_list_free_full(l_group_list, NULL);
    return 0;
}

uint64_t dap_chain_net_srv_order_get_size(const dap_chain_net_srv_order_t *a_order)
{
    if (!a_order || a_order->version != 3)
        return 0;
    dap_sign_t *l_sign = (dap_sign_t *)(a_order->ext_n_sign + a_order->ext_size);
    uint64_t l_sign_size = l_sign->header.type.type == SIG_TYPE_NULL ? sizeof(dap_sign_type_t) : dap_sign_get_size(l_sign);
    uint64_t l_size_without_sign = (uint64_t)sizeof(dap_chain_net_srv_order_t) + a_order->ext_size;
    return l_size_without_sign + l_sign_size < l_size_without_sign ? 0 : l_size_without_sign + l_sign_size;
}

const dap_chain_net_srv_order_t *dap_chain_net_srv_order_check(const char *a_order_hash_str, const byte_t *a_order, size_t a_order_size)
{
    const dap_chain_net_srv_order_t *l_order = (const dap_chain_net_srv_order_t *)a_order;
    dap_return_val_if_fail(l_order && a_order_size >= sizeof(dap_chain_net_srv_order_t) + sizeof(dap_sign_t) &&
                           l_order->version == 3 && l_order->direction <= SERV_DIR_SELL, NULL);
    // ext_size is attacker-controlled and used as the signed-range length below:
    // reject anything that does not leave room for the sign inside the buffer.
    if (a_order_size < sizeof(dap_chain_net_srv_order_t) + l_order->ext_size + sizeof(dap_sign_t))
        return NULL;
    size_t l_order_size = dap_chain_net_srv_order_get_size(l_order);
    if (l_order_size != a_order_size)
        return NULL;
    dap_hash_fast_t l_hash, l_hash_real;
    dap_hash_fast(a_order, a_order_size, &l_hash_real);
    if (dap_chain_hash_fast_from_str(a_order_hash_str, &l_hash))
        return NULL;
    if (memcmp(&l_hash, &l_hash_real, sizeof(dap_hash_fast_t)))
        return NULL;
    // The hash above only proves the bytes are the ones named by the key. It says
    // nothing about who produced them: the whole order body (price, node address,
    // tax, the delegated key that later rides an on-chain conditional tx) is
    // attacker-supplied unless the embedded signature is verified over it.
    // Rule 0xD, off until its decree is applied - see dap_chain_policy.h.
    if (!dap_chain_net_srv_order_signature_rules_active(l_order))
        return l_order;
    if (!dap_chain_net_srv_order_verify_sign(l_order)) {
        log_it(L_WARNING, "Order %s rejected: embedded signature does not verify over the order body",
               dap_hash_fast_to_str_static(&l_hash_real));
        s_orders_rejected_by_signature++;
        return NULL;
    }
    return l_order;
}

int dap_chain_net_srv_order_verify_sign(const dap_chain_net_srv_order_t *a_order)
{
    if (!a_order || a_order->version != 3)
        return 0;
    dap_sign_t *l_sign = (dap_sign_t *)(a_order->ext_n_sign + a_order->ext_size);
    if (l_sign->header.type.type == SIG_TYPE_NULL)
        return 0;   // explicitly unsigned order
    // The producer signed exactly the fixed header plus the extension bytes
    // (dap_chain_net_srv_order_compose). dap_sign_verify_all validates the sign
    // header's own sizes against the buffer, so a crafted header cannot make this
    // read out of bounds.
    size_t l_sign_size = dap_sign_get_size(l_sign);
    if (!l_sign_size)
        return 0;
    size_t l_signed_size = sizeof(dap_chain_net_srv_order_t) + a_order->ext_size;
    return !dap_sign_verify_all(l_sign, l_sign_size, a_order, l_signed_size);
}

bool dap_chain_net_srv_order_signature_rules_active(const dap_chain_net_srv_order_t *a_order)
{
    (void)a_order;
    // The rule is a decree, resolved per network: orders carry no net id, so the
    // check is done against every initialized network - an order is trusted only
    // where the decree is in force. A single-network node is the normal case.
    for (dap_chain_net_t *l_net = dap_chain_net_iter_start(); l_net; l_net = dap_chain_net_iter_next(l_net)) {
        if (l_net->pub.ledger && dap_chain_net_srv_order_signature_cutoff_in_force(l_net))
            return true;
    }
    return false;
}

bool dap_chain_net_srv_order_signature_cutoff_in_force(dap_chain_net_t *a_net)
{
    if (!a_net || !a_net->pub.ledger)
        return false;
    dap_time_t l_since = 0;
    if (!dap_chain_policy_get_ts_start(a_net->pub.id, DAP_CHAIN_POLICY_SRV_ORDER_SIGNATURE_CUTOFF, &l_since) || !l_since)
        return false;   // no decree applied yet: pre-fix semantics
    return l_since <= dap_ledger_get_blockchain_time(a_net->pub.ledger);
}

uint64_t dap_chain_net_srv_order_rejected_by_signature_count(void)
{
    return atomic_load(&s_orders_rejected_by_signature);
}

/**
 * @brief dap_chain_net_srv_order_get_region_continent
 * @param a_continent_num [in]
 * @param a_region [in]
 */
bool dap_chain_net_srv_order_set_continent_region(dap_chain_net_srv_order_t **a_order, uint8_t a_continent_num, const char *a_region)
{
    dap_chain_net_srv_order_t *l_order = *a_order;
    if(!l_order || (!a_continent_num && !a_region))
        return false;
    uint8_t l_continent_num_prev = 0;
    char *l_region_prev = NULL;
    dap_chain_net_srv_order_get_continent_region(*a_order, &l_continent_num_prev, &l_region_prev);
    uint32_t l_ext_size = 1 + sizeof(uint8_t);
    if(a_region)
        l_ext_size += strlen(a_region) + 1;
    else if(l_region_prev)
        l_ext_size += strlen(l_region_prev) + 1;

    l_order = DAP_REALLOC(l_order, sizeof(dap_chain_net_srv_order_t) + l_ext_size);
    l_order->ext_n_sign[0] =0x52;
    if(a_continent_num > 0)
        memcpy(l_order->ext_n_sign + 1, &a_continent_num, sizeof(uint8_t));
    else
        memcpy(l_order->ext_n_sign + 1, &l_continent_num_prev, sizeof(uint8_t));
    if(a_region)
        memcpy(l_order->ext_n_sign + 1 + sizeof(uint8_t), a_region, strlen(a_region) + 1);
    else if(l_region_prev)
        memcpy(l_order->ext_n_sign + 1 + sizeof(uint8_t), l_region_prev, strlen(l_region_prev) + 1);
    l_order->ext_size = l_ext_size;
    *a_order = l_order;
    DAP_DELETE(l_region_prev);
    return true;
}

/**
 * @brief dap_chain_net_srv_order_get_region_continent
 * @param a_continent_num [out]
 * @param a_region [out]
 */
bool dap_chain_net_srv_order_get_continent_region(const dap_chain_net_srv_order_t *a_order_static, uint8_t *a_continent_num, char **a_region)
{
    if(!a_order_static || !a_order_static->ext_size || a_order_static->ext_n_sign[0]!=0x52)
        return false;
    if(a_continent_num) {
       if((uint8_t)a_order_static->ext_n_sign[1]!=0xff)
           memcpy(a_continent_num, a_order_static->ext_n_sign + 1, sizeof(uint8_t));
        else
           a_continent_num = 0;
    }
    if(a_region) {
        if (a_order_static->ext_size > 1 + sizeof(uint8_t)) {
            size_t l_size = a_order_static->ext_size - sizeof(uint8_t) - 1;
            *a_region = DAP_NEW_SIZE(char, l_size);
            if (!*a_region) {
                log_it(L_CRITICAL, "%s", c_error_memory_alloc);
                return false;
            }
            memcpy(*a_region, a_order_static->ext_n_sign + 1 + sizeof(uint8_t), l_size);
        } else {
            *a_region = NULL;
        }
    }
    return true;
}

/**
 * @brief dap_chain_net_srv_order_get_country_code
 * @param a_order
 */
const char* dap_chain_net_srv_order_get_country_code(dap_chain_net_srv_order_t *a_order)
{
    char *l_region = NULL;
    if (!dap_chain_net_srv_order_get_continent_region(a_order, NULL, &l_region))
        return NULL;
    int l_countries = sizeof(s_server_countries)/sizeof(char*);
    for (int i = 0; i < l_countries; i+=4) {
        if(l_region && (!strcasecmp(l_region, s_server_countries[i+1]) || !strcasecmp(l_region, s_server_countries[i+2]))){
            const char *l_country_code = s_server_countries[i];
            DAP_DELETE(l_region);
            return l_country_code;
        }
    }
    DAP_DELETE(l_region);
    return NULL;
}

/**
 * @brief dap_chain_net_srv_order_continents_count
 */
size_t dap_chain_net_srv_order_continents_count(void)
{
    size_t l_count = sizeof(s_server_continents) / sizeof(char*);
    return l_count;
}

/**
 * @brief dap_chain_net_srv_order_get_continent_str
 */
const char* dap_chain_net_srv_order_continent_to_str(int8_t a_num)
{
    return a_num < (int8_t)dap_chain_net_srv_order_continents_count() ? s_server_continents[a_num] : NULL;
}

/**
 * @brief dap_chain_net_srv_order_get_continent_num
 */
int8_t dap_chain_net_srv_order_continent_to_num(const char *a_continent_str)
{
    int8_t l_count = dap_chain_net_srv_order_continents_count();
    // convert to to upper case
    char *l_continent_str = dap_strup(a_continent_str, -1);
    for(int8_t i = 1; i < l_count; i++) {
        // convert to to upper case
        char *l_server_continents = dap_strup(s_server_continents[i], -1);
        // compare strings in upper case
        if(!dap_strcmp(l_continent_str, l_server_continents)) {
            DAP_DELETE(l_server_continents);
            DAP_DELETE(l_continent_str);
            return i;
        }
        DAP_DELETE(l_server_continents);
    }
    DAP_DELETE(l_continent_str);
    // none
    return 0;
}

char * dap_chain_net_srv_order_create(
        dap_chain_net_t * a_net,
        dap_chain_net_srv_order_direction_t a_direction,
        dap_chain_net_srv_uid_t a_srv_uid, // Service UID
        dap_chain_node_addr_t a_node_addr, // Node address that servs the order (if present)
        dap_chain_hash_fast_t a_tx_cond_hash, // Hash index of conditioned transaction attached with order
        uint256_t *a_price, //  service price in datoshi, for SERV_CLASS_ONCE ONCE for the whole service, for SERV_CLASS_PERMANENT  for one unit.
        dap_chain_net_srv_price_unit_uid_t a_price_unit, // Unit of service (seconds, megabytes, etc.) Only for SERV_CLASS_PERMANENT
        const char a_price_ticker[DAP_CHAIN_TICKER_SIZE_MAX],
        dap_time_t a_expires, // TS when the service expires
        const uint8_t *a_ext,
        uint32_t a_ext_size,
        uint64_t a_units,
        const char *a_region,
        int8_t a_continent_num,
        dap_enc_key_t *a_key
        )
{
    dap_chain_net_srv_order_t *l_order = dap_chain_net_srv_order_compose(a_net, a_direction, a_srv_uid, a_node_addr, a_tx_cond_hash, a_price,
                                                                         a_price_unit, a_price_ticker, a_expires, a_ext, a_ext_size, a_units,
                                                                         a_region, a_continent_num, a_key);
    if (!l_order)
        return NULL;
    char *l_ret = dap_chain_net_srv_order_save(a_net, l_order, false);
    DAP_DELETE(l_order);
    return l_ret;
}

dap_chain_net_srv_order_t *dap_chain_net_srv_order_compose(dap_chain_net_t *a_net,
        dap_chain_net_srv_order_direction_t a_direction,
        dap_chain_net_srv_uid_t a_srv_uid, // Service UID
        dap_chain_node_addr_t a_node_addr, // Node address that servs the order (if present)
        dap_chain_hash_fast_t a_tx_cond_hash, // Hash index of conditioned transaction attached with order
        uint256_t *a_price, //  service price in datoshi, for SERV_CLASS_ONCE ONCE for the whole service, for SERV_CLASS_PERMANENT  for one unit.
        dap_chain_net_srv_price_unit_uid_t a_price_unit, // Unit of service (seconds, megabytes, etc.) Only for SERV_CLASS_PERMANENT
        const char a_price_ticker[DAP_CHAIN_TICKER_SIZE_MAX],
        dap_time_t a_expires, // TS when the service expires
        const uint8_t *a_ext,
        uint32_t a_ext_size,
        uint64_t a_units,
        const char *a_region,
        int8_t a_continent_num,
        dap_enc_key_t *a_key
        )
{
    UNUSED(a_expires);
     // Order must have network & sign
    if (!a_net) {
        log_it(L_WARNING, "Order mast have a network");
        return NULL;
    }
    if (!a_key) {
        log_it(L_WARNING, "The key with which the order should be signed is not specified.");
        return NULL;
    }
    dap_chain_net_srv_order_t *l_order;
    if (a_ext_size) {
        l_order = (dap_chain_net_srv_order_t *)DAP_NEW_Z_SIZE(void, sizeof(dap_chain_net_srv_order_t) + a_ext_size);
        if (!l_order) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return NULL;
        }
        memcpy(l_order->ext_n_sign, a_ext, a_ext_size);
        l_order->ext_size = a_ext_size;
    }
    else {
        l_order = DAP_NEW_Z(dap_chain_net_srv_order_t);
        if (!l_order) {
            log_it(L_CRITICAL, "%s", c_error_memory_alloc);
            return NULL;
        }
        dap_chain_net_srv_order_set_continent_region(&l_order, a_continent_num, a_region);
    }

    l_order->version = 3;
    l_order->srv_uid = a_srv_uid;
    l_order->direction = a_direction;
    l_order->ts_created = dap_time_now();

    if ( a_node_addr.uint64)
        l_order->node_addr.uint64 = a_node_addr.uint64;

    l_order->tx_cond_hash = a_tx_cond_hash;
    l_order->price = *a_price;
    l_order->price_unit.uint32 = a_price_unit.uint32;

    if ( a_price_ticker)
        strncpy(l_order->price_ticker, a_price_ticker, DAP_CHAIN_TICKER_SIZE_MAX - 1);
    l_order->units = a_units;
    dap_sign_t *l_sign = dap_sign_create(a_key, l_order, sizeof(dap_chain_net_srv_order_t) + l_order->ext_size);
    if (!l_sign) {
        DAP_DELETE(l_order);
        return NULL;
    }
    size_t l_sign_size = dap_sign_get_size(l_sign); // sign data
    l_order = DAP_REALLOC(l_order, sizeof(dap_chain_net_srv_order_t) + l_order->ext_size + l_sign_size);
    memcpy(l_order->ext_n_sign + l_order->ext_size, l_sign, l_sign_size);
    return l_order;
}

int dap_chain_net_srv_order_re_sign(dap_chain_net_srv_order_t **a_order, dap_enc_key_t *a_key)
{
    if (!a_order || !*a_order || !a_key)
        return -1;
    // The caller hands over a body-only buffer (both update paths reallocate to
    // sizeof(order) + ext_size, which drops the previous signature), so there is
    // nothing to strip here - and reading a signature that is no longer inside the
    // allocation would read past its end.
    dap_chain_net_srv_order_t *l_body = *a_order;
    if (l_body->ext_size > DAP_CHAIN_NET_SRV_ORDER_EXT_MAX)
        return -2;
    size_t l_body_size = sizeof(dap_chain_net_srv_order_t) + l_body->ext_size;
    dap_sign_t *l_sign = dap_sign_create(a_key, l_body, l_body_size);
    if (!l_sign)
        return -3;
    size_t l_sign_size = dap_sign_get_size(l_sign);
    dap_chain_net_srv_order_t *l_new = DAP_REALLOC(l_body, l_body_size + l_sign_size);
    if (!l_new) {
        DAP_DELETE(l_sign);
        return -4;
    }
    memcpy(l_new->ext_n_sign + l_new->ext_size, l_sign, l_sign_size);
    DAP_DELETE(l_sign);
    *a_order = l_new;
    log_it(L_DEBUG, "Order re-signed: body %zu bytes, sign %zu bytes", l_body_size, l_sign_size);
    return 0;
}

/**
 * @brief dap_chain_net_srv_order_update
 * @param a_net
 * @param a_order
 * @return
 */
char *dap_chain_net_srv_order_save(dap_chain_net_t *a_net, dap_chain_net_srv_order_t *a_order, bool a_common)
{
    if (!a_net || !a_order)
        return NULL;
    dap_chain_hash_fast_t l_order_hash;
    size_t l_order_size = dap_chain_net_srv_order_get_size(a_order);
    dap_hash_fast(a_order, l_order_size, &l_order_hash);
    char *l_order_hash_str = dap_chain_hash_fast_to_str_new(&l_order_hash);
    char *l_gdb_group_str = a_common ? dap_chain_net_srv_order_get_common_group(a_net)
                                     : dap_chain_net_srv_order_get_gdb_group(a_net);
    if (!l_gdb_group_str)
        return NULL;
    // Orders are replicated state: GlobalDB is the authority (remote nodes, the
    // fee cache and the ESBOCS validator all read it there). The chain-state KV
    // is a local, memory-only accelerator, so writing it alone made an order
    // vanish on restart and invisible to every other node.
    int l_rc = dap_global_db_set_sync(l_gdb_group_str, l_order_hash_str, a_order, l_order_size, false);
    if (!l_rc)
        dap_chain_state_cache_set(l_gdb_group_str, l_order_hash_str, a_order, l_order_size);
    DAP_DELETE(l_gdb_group_str);
    if (l_rc) {
        DAP_DELETE(l_order_hash_str);
        return NULL;
    }
    return l_order_hash_str;
}

/**
 * @brief dap_chain_net_srv_order_find_by_hash_str
 * @param a_net
 * @param a_hash_str
 * @return
 */
dap_chain_net_srv_order_t *dap_chain_net_srv_order_find_by_hash_str(dap_chain_net_t *a_net, const char *a_hash_str)
{
    for (int i = 0; a_net && a_hash_str && i < 2; i++) {
        char *l_gdb_group_str = i ? dap_chain_net_srv_order_get_gdb_group(a_net)
                                  : dap_chain_net_srv_order_get_common_group(a_net);
        size_t l_order_size = 0;
        const uint8_t *l_gdb_order = dap_chain_state_cache_get(l_gdb_group_str, a_hash_str, &l_order_size);
        bool l_from_gdb = false;
        if (!l_gdb_order) {
            // The local KV only holds what THIS node wrote or looked up; an
            // order replicated from a peer lives in GlobalDB alone.
            l_gdb_order = dap_global_db_get_sync(l_gdb_group_str, a_hash_str, &l_order_size, NULL, NULL);
            l_from_gdb = l_gdb_order != NULL;
        }
        DAP_DELETE(l_gdb_group_str);
        if (!l_gdb_order)
            continue;
        const dap_chain_net_srv_order_t *l_order = dap_chain_net_srv_order_check(a_hash_str, l_gdb_order, l_order_size);
        if (!l_order) {
            if (l_from_gdb)
                DAP_DELETE((void *)l_gdb_order);
            return NULL;    // present but rejected (bad size/hash, or signature rule 0xD)
        }
        if (l_order->ts_expires && l_order->ts_expires < dap_time_now()) {
            if (l_from_gdb)
                DAP_DELETE((void *)l_gdb_order);
            continue;       // expired: keep looking in the other group, do not hand it out
        }
        // The bytes above belong to the local store and stay valid only while its
        // lock is held. Callers free what they get, so return their own copy -
        // handing out the borrowed pointer made every caller free memory it did
        // not own (heap corruption / use-after-free).
        size_t l_copy_size = dap_chain_net_srv_order_get_size(l_order);
        dap_chain_net_srv_order_t *l_copy = DAP_DUP_SIZE((dap_chain_net_srv_order_t *)l_order,
                l_copy_size ? l_copy_size : l_order_size);
        if (l_from_gdb)
            DAP_DELETE((void *)l_gdb_order);
        return l_copy;
    }
    return NULL;
}

/**
 * @brief dap_chain_net_srv_order_find_all_by
 * @param a_net
 * @param a_srv_uid
 * @param a_srv_class
 * @param a_price_unit
 * @param a_price_min
 * @param a_price_max
 * @param a_output_orders
 * @param a_output_orders_count
 * @return
 */
int dap_chain_net_srv_order_find_all_by(dap_chain_net_t *a_net, const dap_chain_net_srv_order_direction_t a_direction,
                                        const dap_chain_net_srv_uid_t a_srv_uid,
                                        const dap_chain_net_srv_price_unit_uid_t a_price_unit, const char a_price_ticker[DAP_CHAIN_TICKER_SIZE_MAX],
                                        const uint256_t a_price_min, const uint256_t a_price_max,
                                        dap_list_t **a_output_orders, size_t *a_output_orders_count)
{
    if (!a_net || !a_output_orders || !a_output_orders_count)
        return -1;
    size_t l_output_orders_count = 0;
    *a_output_orders = NULL;

    dap_list_t* l_out_list = NULL;

    for (int i = 0; i < 2; i++) {
        char *l_gdb_group_str = i ? dap_chain_net_srv_order_get_gdb_group(a_net)
                                  : dap_chain_net_srv_order_get_common_group(a_net);
        size_t l_orders_count = 0;
        dap_global_db_obj_t *l_orders = dap_global_db_get_all_sync(l_gdb_group_str, &l_orders_count);
        log_it(L_DEBUG, "Loaded %zu orders", l_orders_count);
        const dap_chain_net_srv_order_t *l_order = NULL;
        for (size_t i = 0; i < l_orders_count; i++) {
            l_order = dap_chain_net_srv_order_check(l_orders[i].key, l_orders[i].value, l_orders[i].value_len);
            if (!l_order) {
                dap_chain_state_cache_del(l_gdb_group_str, l_orders[i].key);
                continue; // order is corrupted
            }

            if (l_order->ts_expires && l_order->ts_expires < dap_time_now())
                continue;

            // Check direction
            if (a_direction != SERV_DIR_UNDEFINED && l_order->direction != a_direction)
                continue;

            // Check srv uid
            if (a_srv_uid.uint64 && l_order->srv_uid.uint64 != a_srv_uid.uint64)
                continue;

            // check price unit
            if (a_price_unit.uint32 && a_price_unit.uint32 != l_order->price_unit.uint32)
                continue;

            // Check price minimum
            if (!IS_ZERO_256(a_price_min) && compare256(l_order->price, a_price_min) == -1)
                continue;

            // Check price maximum
            if (!IS_ZERO_256(a_price_max) && compare256(l_order->price, a_price_max) == 1)
                continue;

            // Check ticker
            if (a_price_ticker && strcmp( l_order->price_ticker, a_price_ticker))
                continue;

            size_t l_order_mem_size = dap_chain_net_srv_order_get_size(l_order);
            dap_chain_net_srv_order_t *l_output_order = DAP_DUP_SIZE((dap_chain_net_srv_order_t*)l_order, l_order_mem_size);
            if (!l_output_order) 
                return dap_global_db_objs_delete(l_orders, l_orders_count), log_it(L_CRITICAL, "%s", c_error_memory_alloc), -1;
                
            l_out_list = dap_list_append(l_out_list, l_output_order);
            l_output_orders_count++;
        }
        DAP_DELETE(l_gdb_group_str);
        dap_global_db_objs_delete(l_orders, l_orders_count);
    }
    *a_output_orders_count = l_output_orders_count;
    *a_output_orders = l_out_list;
    return 0;
}

/**
 * @brief dap_chain_net_srv_order_delete_by_hash_str
 * @param a_net
 * @param a_hash_str
 * @return
 */
int dap_chain_net_srv_order_delete_by_hash_str_sync(dap_chain_net_t *a_net, const char *a_hash_str)
{
    int l_ret = -2;
    for (int i = 0; a_net && a_hash_str && i < 2; i++) {
        char *l_gdb_group_str = i ? dap_chain_net_srv_order_get_gdb_group(a_net)
                                  : dap_chain_net_srv_order_get_common_group(a_net);

        l_ret = dap_global_db_del_sync(l_gdb_group_str, a_hash_str);
        dap_chain_state_cache_del(l_gdb_group_str, a_hash_str);
        DAP_DELETE(l_gdb_group_str);
    }
    return l_ret;
}

/**
 * @brief dap_chain_net_srv_order_dump_to_string
 * @param a_orders
 * @param a_str_out
 */
void dap_chain_net_srv_order_dump_to_string(const dap_chain_net_srv_order_t *a_order, dap_string_t *a_str_out,
                                            const char *a_hash_out_type, const char *a_native_ticker)
{
    if (a_order && a_str_out ){
        dap_chain_hash_fast_t l_hash;
        dap_hash_fast(a_order, dap_chain_net_srv_order_get_size(a_order), &l_hash);

        dap_string_append_printf(a_str_out, "== Order %s ==\n", dap_strcmp(a_hash_out_type,"hex")
            ? dap_enc_base58_encode_hash_to_str_static(&l_hash)
            : dap_chain_hash_fast_to_str_static(&l_hash));
        dap_string_append_printf(a_str_out, "  version:          %u\n", a_order->version );

        switch ( a_order->direction) {
        case SERV_DIR_UNDEFINED:    dap_string_append_printf(a_str_out, "  direction:        SERV_DIR_UNDEFINED\n" );   break;
        case SERV_DIR_SELL:         dap_string_append_printf(a_str_out, "  direction:        SERV_DIR_SELL\n" );        break;
        case SERV_DIR_BUY:          dap_string_append_printf(a_str_out, "  direction:        SERV_DIR_BUY\n" );         break;
        }
        char buf_time[DAP_TIME_STR_SIZE];
        dap_time_to_str_rfc822(buf_time, DAP_TIME_STR_SIZE, a_order->ts_created);
        dap_string_append_printf(a_str_out, "  created:          %s\n", buf_time);
        dap_string_append_printf(a_str_out, "  srv_uid:          0x%016"DAP_UINT64_FORMAT_X"\n", a_order->srv_uid.uint64 );

        const char *l_balance_coins, *l_balance = dap_uint256_to_char(a_order->price, &l_balance_coins);
        dap_string_append_printf(a_str_out, "  price:            %s (%s)\n", l_balance_coins, l_balance);
        dap_string_append_printf(a_str_out, "  price_token:      %s\n",  (*a_order->price_ticker) ? a_order->price_ticker: a_native_ticker);
        dap_string_append_printf(a_str_out, "  units:            %"DAP_UINT64_FORMAT_U"\n", a_order->units);
        if( a_order->price_unit.uint32 )
            dap_string_append_printf(a_str_out, "  price_unit:       %s\n", dap_chain_net_srv_price_unit_uid_to_str(a_order->price_unit) );
        if ( a_order->node_addr.uint64)
            dap_string_append_printf(a_str_out, "  node_addr:        "NODE_ADDR_FP_STR"\n", NODE_ADDR_FP_ARGS_S(a_order->node_addr) );

        char *l_region = NULL;
        uint8_t l_continent_num = 0;
        const char *l_continent_str = NULL;
        if(dap_chain_net_srv_order_get_continent_region(a_order, &l_continent_num, &l_region))
            l_continent_str = dap_chain_net_srv_order_continent_to_str(l_continent_num);
        dap_string_append_printf(a_str_out, "  node_location:    %s - %s\n", l_continent_str ? l_continent_str : "None" , l_region ? l_region : "None");
        DAP_DELETE(l_region);

        dap_string_append_printf(a_str_out, "  tx_cond_hash:     %s\n", dap_strcmp(a_hash_out_type, "hex")
            ? dap_enc_base58_encode_hash_to_str_static(&a_order->tx_cond_hash)
            : dap_chain_hash_fast_to_str_static(&a_order->tx_cond_hash) );
        char *l_ext_out = a_order->ext_size ? DAP_NEW_Z_SIZE(char, a_order->ext_size * 2 + 1) : NULL;
        if(l_ext_out) {
            dap_bin2hex(l_ext_out, a_order->ext_n_sign, a_order->ext_size);
            dap_string_append_printf(a_str_out, "  ext:              0x%s\n", l_ext_out);
        }
        else
            dap_string_append_printf(a_str_out, "  ext:              0x0\n");
        dap_sign_t *l_sign = (dap_sign_t*)((byte_t*)a_order->ext_n_sign + a_order->ext_size);
        dap_hash_fast_t l_sign_pkey = {0};
        dap_sign_get_pkey_hash(l_sign, &l_sign_pkey);
        dap_string_append_printf(a_str_out, "  pkey:             %s\n", dap_hash_fast_to_str_static(&l_sign_pkey));
        DAP_DELETE(l_ext_out);
    }
}

/**
 * @brief dap_chain_net_srv_order_dump_to_json
 * @param a_orders
 * @param a_str_out
 */
void dap_chain_net_srv_order_dump_to_json(const dap_chain_net_srv_order_t *a_order, json_object *a_json_obj_out,
                                            const char *a_hash_out_type, const char *a_native_ticker, int a_version)
{
    if (a_order && a_json_obj_out ){
        dap_chain_hash_fast_t l_hash;
        dap_hash_fast(a_order, dap_chain_net_srv_order_get_size(a_order), &l_hash);

        json_object_object_add(a_json_obj_out, "order", json_object_new_string(dap_strcmp(a_hash_out_type,"hex")
            ? dap_enc_base58_encode_hash_to_str_static(&l_hash)
            : dap_chain_hash_fast_to_str_static(&l_hash)));
        json_object_object_add(a_json_obj_out, "version", json_object_new_uint64(a_order->version));

        switch ( a_order->direction) {
        case SERV_DIR_UNDEFINED:    json_object_object_add(a_json_obj_out, "direction", json_object_new_string("SERV_DIR_UNDEFINED"));   break;
        case SERV_DIR_SELL:         json_object_object_add(a_json_obj_out, "direction", json_object_new_string("SERV_DIR_SELL"));        break;
        case SERV_DIR_BUY:          json_object_object_add(a_json_obj_out, "direction", json_object_new_string("SERV_DIR_BUY"));         break;
        }
        char buf_time[DAP_TIME_STR_SIZE];
        dap_time_to_str_rfc822(buf_time, DAP_TIME_STR_SIZE, a_order->ts_created);
        json_object_object_add(a_json_obj_out, "created", json_object_new_string(buf_time));
        //timestamp remove after sort
        json_object_object_add(a_json_obj_out, "timestamp", json_object_new_uint64(a_order->ts_created));
        char buf_srv_uid[64];
        snprintf(buf_srv_uid, sizeof(buf_srv_uid), "0x%016"DAP_UINT64_FORMAT_X"", a_order->srv_uid.uint64);
        json_object_object_add(a_json_obj_out, "srv_uid", json_object_new_string(buf_srv_uid));
        
        const char *l_balance_coins, *l_balance = dap_uint256_to_char(a_order->price, &l_balance_coins);
        json_object_object_add(a_json_obj_out, "created", json_object_new_string(buf_time));

        json_object_object_add(a_json_obj_out, a_version == 1 ? "price coins" : "price_coins", json_object_new_string(l_balance_coins));
        json_object_object_add(a_json_obj_out, a_version == 1 ? "price datoshi" : "price_datoshi", json_object_new_string(l_balance));
        json_object_object_add(a_json_obj_out, a_version == 1 ? "price token" : "price_token", (*a_order->price_ticker) ?
                                                              json_object_new_string(a_order->price_ticker) :
                                                              json_object_new_string(a_native_ticker));
                                                              
        json_object_object_add(a_json_obj_out, "units", json_object_new_string(dap_utoa(a_order->units)));

        if ( a_order->price_unit.uint32 )
            json_object_object_add(a_json_obj_out, a_version == 1 ? "price unit" : "price_unit", json_object_new_string(dap_chain_net_srv_price_unit_uid_to_str(a_order->price_unit)));
        if ( a_order->node_addr.uint64) {
            char *node_addr = dap_strdup_printf(""NODE_ADDR_FP_STR"", NODE_ADDR_FP_ARGS_S(a_order->node_addr));
            json_object_object_add(a_json_obj_out, "node_addr", json_object_new_string(node_addr));
            DAP_DELETE(node_addr);
        }

        char *l_region = NULL;
        uint8_t l_continent_num = 0;
        const char *l_continent_str = NULL;
        if(dap_chain_net_srv_order_get_continent_region(a_order, &l_continent_num, &l_region))
            l_continent_str = dap_chain_net_srv_order_continent_to_str(l_continent_num);

        char *node_location = dap_strdup_printf("%s - %s", l_continent_str ? l_continent_str : "None" , l_region ? l_region : "None");
        json_object_object_add(a_json_obj_out, "node_location", json_object_new_string(node_location));
        DAP_DELETE(node_location);

        DAP_DELETE(l_region);

        if (!dap_hash_fast_is_blank(&a_order->tx_cond_hash)){
            json_object_object_add(a_json_obj_out, "tx_cond_hash", json_object_new_string(dap_strcmp(a_hash_out_type, "hex")
                ? dap_enc_base58_encode_hash_to_str_static(&a_order->tx_cond_hash)
                : dap_chain_hash_fast_to_str_static(&a_order->tx_cond_hash)));
        }
        json_object_object_add(a_json_obj_out, "ext_size", json_object_new_uint64(a_order->ext_size));
        dap_sign_t *l_sign = (dap_sign_t*)((byte_t*)a_order->ext_n_sign + a_order->ext_size);
        dap_hash_fast_t l_sign_pkey = {0};
        dap_sign_get_pkey_hash(l_sign, &l_sign_pkey);
        json_object_object_add(a_json_obj_out, "pkey", json_object_new_string(dap_hash_fast_to_str_static(&l_sign_pkey)));
    }
}
