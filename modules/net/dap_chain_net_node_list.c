/*
* Authors:
* Dmitriy Gerasimov <naeper@demlabs.net>
* Roman Padenkov <roman.padenkov@demlabs.net>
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

#include "dap_chain_net_node_list.h"
#include "http_status_code.h"
#include "dap_chain_net_balancer.h"
#include "dap_client.h"
#include "dap_client_http.h"
#include "dap_net.h"
#include "rand/dap_rand.h"

#define LOG_TAG "dap_chain_net_node_list"

static void s_node_list_request_deinit(struct node_link_request *a_node_list_request);

enum RetCode {
    ADD_OK = 1,
    ERR_NO_SERVER,
    ERR_NOT_ADDED,
    ERR_HASH,
    ERR_HANDSHAKE,
    ERR_EXISTS,
    ERR_NOT_PINNER,
    DELETED_OK,
    ERR_WAIT_TIMEOUT,
    ERR_UNKNOWN
};

static int s_dap_chain_net_node_list_add(dap_chain_net_t *a_net, dap_chain_node_info_t *a_node_info) {
    return !dap_chain_node_info_save(a_net, a_node_info)
        ? ( log_it( L_DEBUG, "Add address " NODE_ADDR_FP_STR " '%s : %u' to nodelist",
                 NODE_ADDR_FP_ARGS_S(a_node_info->address),
                 a_node_info->ext_host, a_node_info->ext_port ), ADD_OK )
        : ( log_it( L_ERROR, "Address " NODE_ADDR_FP_STR " '%s : %u' not added",
                 NODE_ADDR_FP_ARGS_S(a_node_info->address),
                 a_node_info->ext_host, a_node_info->ext_port ), ERR_NOT_ADDED );
}

static int s_dap_chain_net_node_list_del(dap_chain_net_t *a_net, dap_chain_node_info_t *a_node_info) {
    return !dap_chain_node_info_del(a_net, a_node_info)
        ? ( log_it( L_DEBUG, "Delete address" NODE_ADDR_FP_STR " '%s : %u' from nodelist",
                 NODE_ADDR_FP_ARGS_S(a_node_info->address),
                 a_node_info->ext_host, a_node_info->ext_port ), DELETED_OK )
        : ( log_it( L_ERROR, "Address" NODE_ADDR_FP_STR " '%s : %u' not deleted",
                 NODE_ADDR_FP_ARGS_S(a_node_info->address),
                 a_node_info->ext_host, a_node_info->ext_port ), ERR_UNKNOWN );
}

/**
 * @brief server function, makes handshake and add node to node list
 *
 * @param dap_http_simple_t *a_http_simple, void *a_arg
 * @return void
 * send value
 * 1 - Node addr successfully added to node list
 * 2 - Can't add this addres to node list
 * 3 - Can't calculate hash for addr
 * 4 - Can't do handshake
 * 5 - Already exists
 * 6 - I'am not the pinner this node (only for update links count)
 * 7 - Node deleted
 */
void dap_chain_net_node_check_http_issue_link(dap_http_simple_t *a_http_simple, void *a_arg)
{
    log_it(L_DEBUG,"Proc enc http request");
    http_status_code_t *l_return_code = (http_status_code_t*)a_arg;    
    if ( strcmp(a_http_simple->http_client->url_path, DAP_NODE_LIST_URI_HASH) ) {
        log_it(L_ERROR, "Wrong path '%s' in the request to dap_chain_net_node_list module",
                        a_http_simple->http_client->url_path);
        *l_return_code = Http_Status_BadRequest;
        return;
    }
    int l_protocol_version = 0;
    char l_issue_method = 0;
    uint64_t addr = 0;
    uint16_t port = 0;
    const char l_net_token[] = "net=";
    if ( 4 != sscanf(a_http_simple->http_client->in_query_string, "version=%d,method=%c,addr=%"DAP_UINT64_FORMAT_U",port=%hu,net=",
                                                                  &l_protocol_version, &l_issue_method, &addr, &port) )
    {
        log_it( L_ERROR, "Bad request \"%s\"", a_http_simple->http_client->in_query_string );
        *l_return_code = Http_Status_BadRequest;
        return;
    }
    if (l_protocol_version != 1) {
        log_it(L_ERROR, "Unsupported protocol version/method in the request to dap_chain_net_node_list module");
        *l_return_code = Http_Status_MethodNotAllowed;
        return;
    }
    char *l_key = dap_strdup(dap_stream_node_addr_to_str_static( (dap_chain_node_addr_t){.uint64 = addr} ));
    if (!l_key || !*l_key) {
        log_it(L_ERROR, "Bad node address %"DAP_UINT64_FORMAT_U, addr);
        DAP_DELETE(l_key);
        *l_return_code = Http_Status_BadRequest;
        return;
    }
    char *l_net_str = strstr(a_http_simple->http_client->in_query_string, l_net_token);
    if (!l_net_str) {
        log_it(L_ERROR, "Net name token not found in the request to dap_chain_net_node_list module");
        DAP_DELETE(l_key);
        *l_return_code = Http_Status_NotFound;
        return;
    }
    l_net_str += strlen(l_net_token);
    log_it(L_DEBUG, "HTTP Node check parser retrieve netname %s", l_net_str);
    dap_chain_node_info_t *l_node_info;
    dap_chain_net_t *l_net = dap_chain_net_by_name(l_net_str);
    uint8_t l_response = ERR_UNKNOWN;
    switch (l_issue_method) {
    case 'a': {
        size_t l_host_len = dap_strlen(a_http_simple->es_hostaddr);
        if (l_host_len > UINT8_MAX) {
            log_it(L_ERROR, "Host name too long in node-list add request (%zu bytes)", l_host_len);
            *l_return_code = Http_Status_BadRequest;
            DAP_DELETE(l_key);
            return;
        }
        size_t l_host_size = l_host_len + 1;
        l_node_info = DAP_NEW_STACK_SIZE(dap_chain_node_info_t, sizeof(dap_chain_node_info_t) + l_host_size);
        *l_node_info = (dap_chain_node_info_t) {
            .address.uint64 = addr,
            .ext_port = port,
            .ext_host_len = (uint8_t)l_host_len
        };
        dap_strncpy(l_node_info->ext_host, a_http_simple->es_hostaddr, l_host_size);
        l_response = !dap_chain_net_balancer_handshake(l_node_info, l_net)
            ? s_dap_chain_net_node_list_add(l_net, l_node_info)
            : ( log_it(L_DEBUG, "Can't do handshake with %s [ %s : %u ]", l_key, l_node_info->ext_host, l_node_info->ext_port), ERR_HANDSHAKE );
        *l_return_code = Http_Status_OK;
    } break;

    case 'r': {
        if ( !(l_node_info = (dap_chain_node_info_t*)dap_global_db_get_sync(l_net->pub.gdb_nodes, l_key, NULL, NULL, NULL)) ) {
            log_it(L_DEBUG,"Address %s is not present in nodelist", l_key);
            l_response = ERR_NOT_ADDED;
        } else {
            if ( dap_strcmp(l_node_info->ext_host, a_http_simple->es_hostaddr) ) {
                l_response = ERR_NOT_PINNER;
                *l_return_code = Http_Status_Forbidden;
            } else {
                l_response = !dap_global_db_del_sync(l_net->pub.gdb_nodes, l_key)
                    ? ( log_it(L_DEBUG, "Node %s successfully deleted from nodelist", l_key), DELETED_OK )
                    : ( log_it(L_DEBUG, "Can't delete node %s from nodelist", l_key), ERR_EXISTS );
                *l_return_code = Http_Status_OK;
            }
            DAP_DELETE(l_node_info);
        }
    } break;

    default:
        DAP_DELETE(l_key);
        return *l_return_code = Http_Status_MethodNotAllowed, log_it(L_ERROR, "Unsupported protocol version/method");
    }
    DAP_DELETE(l_key);
    dap_http_simple_reply(a_http_simple, &l_response, sizeof(uint8_t));
}

static void s_net_node_link_prepare_success(void *a_response, size_t a_response_size, void *a_arg,
                                            http_status_code_t http_status_code) {
    (void)http_status_code;
    struct node_link_request *l_node_list_request = (struct node_link_request *)a_arg;
    if (!l_node_list_request)
        return;
    int l_response = (a_response && a_response_size >= sizeof(uint8_t))
            ? *(uint8_t *)a_response : ERR_UNKNOWN;
    bool l_abandoned = false;
#ifdef DAP_OS_WINDOWS
    EnterCriticalSection(&l_node_list_request->wait_crit_sec);
    l_node_list_request->response = l_response;
    l_node_list_request->completed = true;
    l_abandoned = l_node_list_request->abandoned;
    WakeConditionVariable(&l_node_list_request->wait_cond);
    LeaveCriticalSection(&l_node_list_request->wait_crit_sec);
#else
    pthread_mutex_lock(&l_node_list_request->wait_mutex);
    l_node_list_request->response = l_response;
    l_node_list_request->completed = true;
    l_abandoned = l_node_list_request->abandoned;
    pthread_cond_signal(&l_node_list_request->wait_cond);
    pthread_mutex_unlock(&l_node_list_request->wait_mutex);
#endif
    if (l_abandoned)
        s_node_list_request_deinit(l_node_list_request);
}

static void s_net_node_link_prepare_error(int a_error_code, void *a_arg){
    struct node_link_request *l_node_list_request = (struct node_link_request *)a_arg;
    if (!l_node_list_request)
        return;
    int l_response = a_error_code ? a_error_code : ERR_UNKNOWN;
    bool l_abandoned = false;
#ifdef DAP_OS_WINDOWS
    EnterCriticalSection(&l_node_list_request->wait_crit_sec);
    l_node_list_request->response = l_response;
#else
    pthread_mutex_lock(&l_node_list_request->wait_mutex);
    l_node_list_request->response = l_response;
#endif
    // Log before publishing completion: a waiter that sees completed may free
    // the request as soon as the lock is dropped.
    dap_chain_node_info_t *l_node_info = l_node_list_request->link_info;
    if (l_node_info)
        log_it(L_WARNING, "Link from  "NODE_ADDR_FP_STR" [ %s : %u ] prepare error with code %d",
               NODE_ADDR_FP_ARGS_S(l_node_info->address), l_node_info->ext_host,
               l_node_info->ext_port, a_error_code);
    else
        log_it(L_WARNING, "Node list HTTP request failed with code %d", a_error_code);
#ifdef DAP_OS_WINDOWS
    l_node_list_request->completed = true;
    l_abandoned = l_node_list_request->abandoned;
    WakeConditionVariable(&l_node_list_request->wait_cond);
    LeaveCriticalSection(&l_node_list_request->wait_crit_sec);
#else
    l_node_list_request->completed = true;
    l_abandoned = l_node_list_request->abandoned;
    pthread_cond_signal(&l_node_list_request->wait_cond);
    pthread_mutex_unlock(&l_node_list_request->wait_mutex);
#endif
    if (l_abandoned)
        s_node_list_request_deinit(l_node_list_request);
}

static struct node_link_request* s_node_list_request_init()
{
    struct node_link_request *l_node_list_request = DAP_NEW_Z(struct node_link_request);
    if (!l_node_list_request)
        return NULL;
#ifdef DAP_OS_WINDOWS
    InitializeCriticalSection(&l_node_list_request->wait_crit_sec);
    InitializeConditionVariable(&l_node_list_request->wait_cond);
#else
    pthread_mutex_init(&l_node_list_request->wait_mutex, NULL);
#ifdef DAP_OS_DARWIN
    pthread_cond_init(&l_node_list_request->wait_cond, NULL);
#else
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&l_node_list_request->wait_cond, &attr);    
#endif
#endif
    return l_node_list_request;
}

static void s_node_list_request_deinit (struct node_link_request *a_node_list_request)
{
    if (!a_node_list_request)
        return;
#ifdef DAP_OS_WINDOWS
    DeleteCriticalSection(&a_node_list_request->wait_crit_sec);
#else
    pthread_cond_destroy(&a_node_list_request->wait_cond);
    pthread_mutex_destroy(&a_node_list_request->wait_mutex);
#endif
    DAP_DEL_Z(a_node_list_request->link_info);
    DAP_DELETE(a_node_list_request);
}

static int dap_chain_net_node_list_wait(struct node_link_request *a_node_list_request, int a_timeout_ms) {
#ifdef DAP_OS_WINDOWS
    EnterCriticalSection(&a_node_list_request->wait_crit_sec);
    if (!a_node_list_request->response) {
        ULONGLONG l_deadline = GetTickCount64() + (ULONGLONG)a_timeout_ms;
        while (!a_node_list_request->response) {
            ULONGLONG l_now = GetTickCount64();
            if (l_now >= l_deadline)
                break;
            DWORD l_left = (DWORD)(l_deadline - l_now);
            if (!SleepConditionVariableCS(&a_node_list_request->wait_cond, &a_node_list_request->wait_crit_sec, l_left)
                    && GetLastError() != ERROR_TIMEOUT)
                break;
        }
    }
    int l_ret = a_node_list_request->response
            ? a_node_list_request->response : ERR_WAIT_TIMEOUT;
    LeaveCriticalSection(&a_node_list_request->wait_crit_sec);
    return l_ret;
#else
    pthread_mutex_lock(&a_node_list_request->wait_mutex);
    if (a_node_list_request->response) {
        int l_ret = a_node_list_request->response;
        pthread_mutex_unlock(&a_node_list_request->wait_mutex);
        return l_ret;
    }
#ifdef DAP_OS_DARWIN
    struct timespec l_cond_timeout = { .tv_sec = a_timeout_ms / 1000,
            .tv_nsec = (long)(a_timeout_ms % 1000) * 1000000L };
    int l_rc = 0;
    while (!a_node_list_request->response && l_rc != ETIMEDOUT) {
        l_rc = pthread_cond_timedwait_relative_np(&a_node_list_request->wait_cond,
                &a_node_list_request->wait_mutex, &l_cond_timeout);
    }
#else
    struct timespec l_cond_timeout = {};
    clock_gettime(CLOCK_MONOTONIC, &l_cond_timeout);
    unsigned long long l_add_ns = (unsigned long long)(a_timeout_ms % 1000) * 1000000ULL
            + (unsigned long long)l_cond_timeout.tv_nsec;
    l_cond_timeout.tv_sec += a_timeout_ms / 1000 + l_add_ns / 1000000000ULL;
    l_cond_timeout.tv_nsec = (long)(l_add_ns % 1000000000ULL);
    int l_rc = 0;
    while (!a_node_list_request->response && l_rc != ETIMEDOUT) {
        l_rc = pthread_cond_timedwait(&a_node_list_request->wait_cond,
                &a_node_list_request->wait_mutex, &l_cond_timeout);
    }
#endif
    int l_ret = a_node_list_request->response
            ? a_node_list_request->response : ERR_WAIT_TIMEOUT;
    pthread_mutex_unlock(&a_node_list_request->wait_mutex);
    return l_ret;
#endif
}

static void s_node_list_request_mark_not_scheduled(struct node_link_request *a_node_list_request)
{
#ifdef DAP_OS_WINDOWS
    EnterCriticalSection(&a_node_list_request->wait_crit_sec);
    a_node_list_request->completed = true;
    LeaveCriticalSection(&a_node_list_request->wait_crit_sec);
#else
    pthread_mutex_lock(&a_node_list_request->wait_mutex);
    a_node_list_request->completed = true;
    pthread_mutex_unlock(&a_node_list_request->wait_mutex);
#endif
}

static void s_node_list_request_release(struct node_link_request *a_node_list_request)
{
    if (!a_node_list_request)
        return;
    bool l_completed = false;
#ifdef DAP_OS_WINDOWS
    EnterCriticalSection(&a_node_list_request->wait_crit_sec);
    l_completed = a_node_list_request->completed;
    if (!l_completed)
        a_node_list_request->abandoned = true;
    LeaveCriticalSection(&a_node_list_request->wait_crit_sec);
#else
    pthread_mutex_lock(&a_node_list_request->wait_mutex);
    l_completed = a_node_list_request->completed;
    if (!l_completed)
        a_node_list_request->abandoned = true;
    pthread_mutex_unlock(&a_node_list_request->wait_mutex);
#endif
    if (l_completed)
        s_node_list_request_deinit(a_node_list_request);
}

static int s_cb_node_addr_compare(dap_list_t *a_list_elem, dap_list_t *a_addr_elem) {
    dap_chain_node_info_t *l_link_node_info = (dap_chain_node_info_t*)a_list_elem->data;
    dap_chain_node_addr_t *l_addr = (dap_chain_node_addr_t*)a_addr_elem->data;
    return l_addr->uint64 != l_link_node_info->address.uint64;
}

static int s_node_list_request_try(const char *a_host, uint16_t a_port,
                                   const char *a_path, bool a_sync)
{
    if (!a_host || !*a_host || !a_port)
        return ERR_NO_SERVER;
    struct node_link_request *l_request = s_node_list_request_init();
    if (!l_request) {
        log_it(L_CRITICAL, "%s", c_error_memory_alloc);
        return ERR_UNKNOWN;
    }
    int l_ret = ERR_NO_SERVER;
    if (dap_client_http_request(dap_worker_get_auto(), a_host, a_port,
                                "GET", "text/text", a_path, NULL, 0, NULL,
                                s_net_node_link_prepare_success, s_net_node_link_prepare_error,
                                l_request, NULL)) {
        // Always wait for the callback and release the context only after it
        // completed (a real timeout abandons it to the callback, never frees it
        // while the HTTP client still holds the pointer).
        (void)a_sync;
        l_ret = dap_chain_net_node_list_wait(l_request, 8000);
    } else {
        // Request was never scheduled: no callback will ever run, so release()
        // must free the context instead of handing it to a callback.
        s_node_list_request_mark_not_scheduled(l_request);
    }
    s_node_list_request_release(l_request);
    if (l_ret != ADD_OK && l_ret != ERR_EXISTS && l_ret != DELETED_OK) {
        switch (l_ret) {
        case ERR_NO_SERVER:
            log_it(L_WARNING, "No server");
            break;
        case ERR_NOT_ADDED:
            log_it(L_WARNING, "Didn't add your address node to node list");
            break;
        case ERR_HASH:
            log_it(L_WARNING, "Can't calculate hash for your addr");
            break;
        case ERR_HANDSHAKE:
            log_it(L_WARNING, "Can't do handshake for your node");
            break;
        default:
            log_it(L_WARNING, "Can't process node list HTTP request via %s:%u, error %d", a_host, a_port, l_ret);
            break;
        }
    }
    return l_ret;
}

static bool s_node_list_request_ok(int a_ret)
{
    return a_ret == ADD_OK || a_ret == ERR_EXISTS || a_ret == DELETED_OK;
}

struct s_node_list_cfg_ctx {
    const char *path;
    bool sync;
    size_t attempts;
    int ret;
};

static bool s_node_list_request_cfg_host_cb(const char *a_host, uint16_t a_port, void *a_arg)
{
    struct s_node_list_cfg_ctx *l_ctx = (struct s_node_list_cfg_ctx *)a_arg;
    ++l_ctx->attempts;
    l_ctx->ret = s_node_list_request_try(a_host, a_port, l_ctx->path, l_ctx->sync);
    return s_node_list_request_ok(l_ctx->ret);
}

int dap_chain_net_node_list_request(dap_chain_net_t *a_net, uint16_t a_port, bool a_sync, char a_cmd)
{
    if (!a_net)
        return -1;

    char *l_request = dap_strdup_printf( "%s/%s?version=1,method=%c,addr=%"DAP_UINT64_FORMAT_U",port=%hu,net=%s",
                                         DAP_UPLINK_PATH_NODE_LIST, DAP_NODE_LIST_URI_HASH, a_cmd,
                                         g_node_addr.uint64, a_port, a_net->pub.name );
    int l_ret = ERR_NO_SERVER;
    bool l_success = false;
    size_t l_attempts = 0;
    size_t l_seeds_count = 0;
    dap_stream_node_addr_t *l_seeds_addrs = dap_chain_net_get_authorized_nodes(a_net, &l_seeds_count);
    // Spread announcements across the root set instead of every node always
    // knocking on the same first root. If that root is down/blocked, the loop
    // continues through the remaining roots in the rotated order.
    size_t l_start = l_seeds_count ? (size_t)(dap_random_uint16() % l_seeds_count) : 0;
    for (size_t l_off = 0; l_off < l_seeds_count; ++l_off) {
        size_t i = (l_start + l_off) % l_seeds_count;
        dap_chain_node_info_t *l_remote = dap_chain_node_info_read(a_net, l_seeds_addrs + i);
        if (!l_remote)
            continue;
        ++l_attempts;
        l_ret = s_node_list_request_try(l_remote->ext_host, l_remote->ext_port, l_request, a_sync);
        DAP_DELETE(l_remote);
        if (s_node_list_request_ok(l_ret)) {
            l_success = true;
            break;
        }
    }
    if (!l_success && !l_seeds_count)
        log_it(L_NOTICE, "Node list request for net %s: no authorized root nodes in GlobalDB; trying configured permanent/seed hosts",
               a_net->pub.name);
    if (!l_success) {
        // Fallback: the node may know no root nodes in GlobalDB (fresh node or
        // a root list not replicated yet), but the network config still carries
        // bootstrap/permanent hosts that serve the node-list endpoint. Try them
        // before giving up with "No server".
        struct s_node_list_cfg_ctx l_ctx = {
            .path = l_request, .sync = a_sync, .attempts = l_attempts, .ret = l_ret
        };
        l_success = dap_chain_net_node_list_for_each_configured_host(a_net,
                s_node_list_request_cfg_host_cb, &l_ctx);
        l_attempts = l_ctx.attempts;
        l_ret = l_ctx.ret;
    }
    if (!l_attempts) {
        l_ret = ERR_NO_SERVER;
        log_it(L_WARNING, "Node list request failed for net %s: no authorized root nodes in GlobalDB and no configured permanent/seed hosts",
               a_net->pub.name);
    }
    DAP_DEL_MULTY(l_request, l_seeds_addrs);
    return l_ret;
}

// Check node existance with identical ip 
dap_chain_node_info_t* dap_chain_node_list_ip_check(dap_chain_node_info_t *a_node_info, dap_chain_net_t *a_net) {
    dap_return_val_if_fail(a_node_info && a_net, false);
    char l_group_name[64] = {0};
    bool l_ret = false;
    snprintf(l_group_name, sizeof(l_group_name), "%s.%s", a_net->pub.gdb_groups_prefix, "nodes.list");
    size_t l_count = 0;
    dap_global_db_obj_t* l_objs = dap_global_db_get_all_sync(l_group_name, &l_count);
    if (!l_objs)
        return NULL;
    for (size_t i = 0; i < l_count; i++) {
        if (!dap_chain_node_info_record_valid(l_objs[i].value, l_objs[i].value_len))
            continue;
        dap_chain_node_info_t *l_node_info = (dap_chain_node_info_t *)l_objs[i].value;
        if(!dap_strcmp(a_node_info->ext_host, l_node_info->ext_host)) {
            dap_chain_node_info_t* l_info = DAP_DUP_SIZE( l_objs[i].value, l_objs[i].value_len);
            dap_global_db_objs_delete(l_objs, l_count);
            return l_info;
        }
    }
    dap_global_db_objs_delete(l_objs, l_count);
    return NULL;
}

int dap_chain_net_node_list_init()
{
    return 0;
}

/*static int node_info_del_with_reply(dap_chain_net_t *a_net, dap_chain_node_info_t *a_node_info, const char *alias_str,
        void **a_str_reply)
{
    int l_res = -1;
    if ( !a_node_info->address.uint64 && !alias_str ) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "addr not found");
        return l_res;
    }
    // find addr by alias or addr_str
    dap_chain_node_addr_t *l_addr_by_alias = dap_chain_node_alias_find(a_net, alias_str);
    if ( alias_str && !l_addr_by_alias ) {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "alias not found");
        return l_res;
    }
    dap_chain_node_addr_t l_addr = l_addr_by_alias ? *l_addr_by_alias : a_node_info->address;
    char *a_key = dap_stream_node_addr_to_str_static(l_addr);
    if ( !(l_res = dap_global_db_del_sync(a_net->pub.gdb_nodes, a_key)) ) {
        dap_list_t *list_aliases = get_aliases_by_name(a_net, &l_addr), *l_el = list_aliases;
        while (l_el) {
            dap_chain_node_alias_delete(a_net, (const char*)l_el->data);
            l_el = l_el->next;
        }
        dap_list_free_full(list_aliases, NULL);
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Node deleted with all it's aliases");
    } else {
        dap_cli_server_cmd_set_reply_text(a_str_reply, "Node was not deleted from database");
    }
    DAP_DELETE(l_addr_by_alias);
    return l_res;
}*/
