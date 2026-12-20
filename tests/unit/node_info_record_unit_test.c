/*
 * Regression test for the pure validation helpers added with the node-list
 * hardening and the snapshot-anchor consistency check:
 *
 *   - dap_chain_node_info_record_valid(): an untrusted GlobalDB record must be
 *     rejected before ext_host is read (short buffer, ext_host_len past the
 *     buffer, missing terminating NUL); a valid record with trailing bytes is
 *     accepted and the exact-size variant rejects only trailing bytes.
 *   - dap_chain_cs_blocks_tip_matches(): a snapshot only anchors at the same
 *     block number AND the same hash; a fork switch at the same height is a
 *     mismatch.
 *   - dap_chain_net_node_list_for_each_configured_host(): the bootstrap
 *     fallback walks permanent_nodes_hosts, seed_nodes_hosts, bootstrap_hosts
 *     in order, skips entries without a port and stops when the callback says
 *     so.
 */

#include <stdio.h>
#include <string.h>

#include "dap_common.h"
#include "dap_config.h"
#include "dap_file_utils.h"
#include "dap_chain_node.h"
#include "dap_chain_net_node_list.h"
#include "dap_chain_cs_blocks.h"
#include "dap_test.h"

#define LOG_TAG "node_info_record_test"

static void s_check(bool a_got, bool a_expected, const char *a_what)
{
    if (a_got != a_expected) {
        dap_assert_PIF(false, a_what);
        return;
    }
    dap_pass_msg(a_what);
}

static void s_test_node_record_validation(void)
{
    uint8_t l_short[sizeof(dap_chain_node_info_t) - 1] = { 0 };
    s_check(dap_chain_node_info_record_valid(NULL, 0), false, "NULL record rejected");
    s_check(dap_chain_node_info_record_valid(l_short, sizeof(l_short)), false,
            "buffer shorter than the fixed header rejected");

    uint8_t l_buf[sizeof(dap_chain_node_info_t) + 64] = { 0 };
    dap_chain_node_info_t *l_info = (dap_chain_node_info_t *)l_buf;
    l_info->ext_host_len = 7;
    memcpy(l_info->ext_host, "1.2.3.4", 7);
    l_info->ext_host[7] = '\0';
    size_t l_exact = sizeof(dap_chain_node_info_t) + 8;
    s_check(dap_chain_node_info_record_valid(l_buf, l_exact), true, "valid exact record accepted");
    s_check(dap_chain_node_info_record_exact_valid(l_buf, l_exact), true,
            "exact validator accepts exact record");
    s_check(dap_chain_node_info_record_valid(l_buf, l_exact + 4), true,
            "valid record with trailing bytes accepted by the display/IP-check contract");
    s_check(dap_chain_node_info_record_exact_valid(l_buf, l_exact + 4), false,
            "exact reader rejects trailing bytes");

    s_check(dap_chain_node_info_record_valid(l_buf, l_exact - 1), false,
            "ext_host_len longer than the buffer rejected");
    l_info->ext_host[7] = 'X';
    s_check(dap_chain_node_info_record_valid(l_buf, l_exact), false,
            "missing terminating NUL rejected");
    l_info->ext_host[7] = '\0';
    l_info->ext_host_len = 255;
    s_check(dap_chain_node_info_record_valid(l_buf, l_exact), false,
            "host length 255 with a short buffer rejected");
    // Maximum encodable host (ext_host_len is uint8_t): 255 bytes + NUL.
    uint8_t l_max_buf[sizeof(dap_chain_node_info_t) + UINT8_MAX + 1] = { 0 };
    dap_chain_node_info_t *l_max = (dap_chain_node_info_t *)l_max_buf;
    l_max->ext_host_len = UINT8_MAX;
    memset(l_max->ext_host, 'h', UINT8_MAX);
    l_max->ext_host[UINT8_MAX] = '\0';
    s_check(dap_chain_node_info_record_valid(l_max_buf, sizeof(l_max_buf)), true,
            "255-byte host with terminator accepted");
    s_check(dap_chain_node_info_record_valid(l_max_buf, sizeof(l_max_buf) - 1), false,
            "255-byte host missing the last byte rejected");
    l_info->ext_host_len = 7;
    dap_pass_msg("node_record_validation");
}

static void s_test_tip_match(void)
{
    dap_chain_hash_fast_t l_a = {}, l_b = {};
    memset(&l_a, 0xAA, sizeof(l_a));
    memset(&l_b, 0xBB, sizeof(l_b));
    s_check(dap_chain_cs_blocks_tip_matches(100, &l_a, 100, &l_a), true,
            "same number and hash match");
    s_check(dap_chain_cs_blocks_tip_matches(100, &l_a, 101, &l_a), false,
            "different number is a mismatch");
    s_check(dap_chain_cs_blocks_tip_matches(100, &l_a, 100, &l_b), false,
            "same height different hash (fork) is a mismatch");
    s_check(dap_chain_cs_blocks_tip_matches(100, NULL, 100, &l_a), false,
            "NULL hash is a mismatch");
    s_check(dap_chain_cs_blocks_tip_state_matches(false, 0, NULL, false, 0, NULL), true,
            "no tip at capture and no tip now match (empty chain)");
    s_check(dap_chain_cs_blocks_tip_state_matches(false, 0, NULL, true, 1, &l_a), false,
            "tip appearing after an empty capture is a state move");
    s_check(dap_chain_cs_blocks_tip_state_matches(true, 100, &l_a, false, 0, NULL), false,
            "tip disappearing after capture is a state move");
    s_check(dap_chain_cs_blocks_tip_state_matches(true, 100, &l_a, true, 100, &l_a), true,
            "unchanged tip state matches");
    s_check(dap_chain_cs_blocks_tip_state_matches(true, 100, &l_a, true, 100, &l_b), false,
            "fork switch at the same height is a state move");
    dap_pass_msg("snapshot_tip_match");
}

typedef struct s_hosts_seen {
    char hosts[8][64];
    uint16_t ports[8];
    size_t count;
    size_t stop_after;   // 0 = never stop
} s_hosts_seen_t;

static bool s_collect_host(const char *a_host, uint16_t a_port, void *a_arg)
{
    s_hosts_seen_t *l_seen = (s_hosts_seen_t *)a_arg;
    if (l_seen->count < sizeof(l_seen->hosts) / sizeof(l_seen->hosts[0])) {
        snprintf(l_seen->hosts[l_seen->count], sizeof(l_seen->hosts[0]), "%s", a_host);
        l_seen->ports[l_seen->count] = a_port;
    }
    ++l_seen->count;
    return l_seen->stop_after && l_seen->count >= l_seen->stop_after;
}

static void s_test_configured_hosts(void)
{
    const char *l_tmp = "/tmp";
    char l_cfg_dir[256];
    snprintf(l_cfg_dir, sizeof(l_cfg_dir), "%s/node_info_record_unit_cfg", l_tmp);
    dap_rm_rf(l_cfg_dir);
    dap_mkdir_with_parents(l_cfg_dir);
    char l_cfg_path[320];
    snprintf(l_cfg_path, sizeof(l_cfg_path), "%s/test.cfg", l_cfg_dir);
    FILE *l_f = fopen(l_cfg_path, "w");
    dap_assert_PIF(l_f != NULL, "host iterator config written");
    fputs("[general]\n"
          "permanent_nodes_hosts=[10.0.0.1:9000, bad, 10.0.0.2, 10.0.0.5:0]\n"
          "seed_nodes_hosts=[10.0.0.3:9001]\n"
          "bootstrap_hosts=[10.0.0.4:9002, 10.0.0.6:9003]\n", l_f);
    fclose(l_f);
    dap_config_init(l_cfg_dir);
    dap_config_t *l_cfg = dap_config_open("test");
    dap_assert_PIF(l_cfg != NULL, "host iterator config opened");

    dap_chain_net_t l_net = {};
    l_net.pub.config = l_cfg;

    s_hosts_seen_t l_seen = {};
    bool l_stopped = dap_chain_net_node_list_for_each_configured_host(&l_net, s_collect_host, &l_seen);
    dap_assert_PIF(!l_stopped, "iterator did not stop without a stop request");
    dap_assert_PIF(l_seen.count == 4, "four valid configured hosts found (invalid/portless skipped)");
    dap_assert_PIF(strcmp(l_seen.hosts[0], "10.0.0.1") == 0 && l_seen.ports[0] == 9000,
                   "permanent_nodes_hosts tried first");
    dap_assert_PIF(strcmp(l_seen.hosts[1], "10.0.0.3") == 0 && l_seen.ports[1] == 9001,
                   "seed_nodes_hosts tried next");
    dap_assert_PIF(strcmp(l_seen.hosts[2], "10.0.0.4") == 0 && l_seen.ports[2] == 9002,
                   "bootstrap_hosts tried last");
    dap_assert_PIF(strcmp(l_seen.hosts[3], "10.0.0.6") == 0 && l_seen.ports[3] == 9003,
                   "all bootstrap entries visited");

    s_hosts_seen_t l_stop = { .stop_after = 2 };
    l_stopped = dap_chain_net_node_list_for_each_configured_host(&l_net, s_collect_host, &l_stop);
    dap_assert_PIF(l_stopped && l_stop.count == 2, "callback stops candidate iteration");

    dap_chain_net_t l_no_cfg = {};
    l_seen = (s_hosts_seen_t){};
    dap_assert_PIF(!dap_chain_net_node_list_for_each_configured_host(&l_no_cfg, s_collect_host, &l_seen)
                   && l_seen.count == 0, "no config yields no candidates");

    dap_config_close(l_cfg);
    dap_config_deinit();
    dap_rm_rf(l_cfg_dir);
    dap_pass_msg("configured_bootstrap_hosts");
}

static void s_test_role_and_peer_ranking(void)
{
    dap_chain_node_role_t l_root = { .enums = NODE_ROLE_ROOT };
    dap_chain_node_role_t l_root_master = { .enums = NODE_ROLE_ROOT_MASTER };
    dap_chain_node_role_t l_master = { .enums = NODE_ROLE_MASTER };
    dap_chain_node_role_t l_full = { .enums = NODE_ROLE_FULL };

    s_check(dap_chain_node_role_is_root(l_root), true, "root role is seed tier");
    s_check(dap_chain_node_role_is_root(l_root_master), true, "root_master role is seed tier");
    s_check(dap_chain_node_role_is_root(l_master), false, "master role is not seed tier");
    s_check(dap_chain_node_role_is_root(l_full), false, "full role is not seed tier");

    // A root entry point must sort after an ordinary peer even when it claims
    // much fresher counters and fewer downlinks: balancer/request selection
    // must prefer non-root peers first and use roots only as a fallback.
    dap_chain_node_states_info_t l_root_state = {
        .role = l_root, .events_count = 1000000, .atoms_count = 1000000,
        .downlinks_count = 0, .timestamp = 2000000000000000000ULL
    };
    dap_chain_node_states_info_t l_full_state = {
        .role = l_full, .events_count = 1, .atoms_count = 1,
        .downlinks_count = 100, .timestamp = 1000000000ULL
    };
    s_check(dap_chain_node_states_info_compare(&l_root_state, &l_full_state) > 0, true,
            "root entry point sorts after ordinary peer");
    s_check(dap_chain_node_states_info_compare(&l_full_state, &l_root_state) < 0, true,
            "ordinary peer sorts before root entry point");
    dap_chain_node_states_info_t l_rm_state = l_root_state;
    l_rm_state.role = l_root_master;
    s_check(dap_chain_node_states_info_compare(&l_rm_state, &l_full_state) > 0, true,
            "root_master entry point also sorts after ordinary peer");

    // Within the same tier, newer state with more events/atoms still wins.
    dap_chain_node_states_info_t l_full_newer = l_full_state;
    l_full_newer.events_count = 10;
    s_check(dap_chain_node_states_info_compare(&l_full_newer, &l_full_state) < 0, true,
            "ordinary peer with more events ranks first");
    dap_chain_node_states_info_t l_full_loaded = l_full_state;
    l_full_loaded.downlinks_count = 10;
    s_check(dap_chain_node_states_info_compare(&l_full_state, &l_full_loaded) > 0, true,
            "ordinary peer with fewer downlinks ranks first");

    // Permanent-link policy: non-root nodes skip configured root peers when a
    // non-root permanent peer exists; root-only networks keep the last resort.
    s_check(dap_chain_net_permanent_link_allowed(false, true, true), false,
            "non-root skips root permanent link when non-root peer exists");
    s_check(dap_chain_net_permanent_link_allowed(false, true, false), true,
            "non-root keeps root permanent link when it is the only option");
    s_check(dap_chain_net_permanent_link_allowed(false, false, false), true,
            "non-root keeps non-root permanent link");
    s_check(dap_chain_net_permanent_link_allowed(true, true, true), true,
            "root node keeps its configured permanent root links");
    dap_pass_msg("role_and_peer_ranking");
}

int main(void)
{
    dap_log_level_set(L_DEBUG);
    dap_print_module_name("Node record and snapshot-tip validation");

    s_test_node_record_validation();
    s_test_tip_match();
    s_test_configured_hosts();
    s_test_role_and_peer_ranking();

    printf("All node record/host/tip helper tests passed\n");
    return 0;
}
