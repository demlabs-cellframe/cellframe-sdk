/*
 * Integration test for the versioned protocol rules against a real test
 * network/GlobalDB (only ESBOCS chain creation is replaced by a minimal
 * test-only state constructor because the test build shortcuts the network
 * session setup).
 *
 * Covers:
 *   - a net without an ESBOCS chain has no version history: UINT64_MAX, every
 *     versioned rule applies unconditionally (existing non-ESBOCS behavior);
 *   - an ESBOCS chain with no decree is the pre-decree era: all rules off;
 *   - a height-activation decree turns the rules on exactly at its block;
 *   - a timestamp-only decree binds by the block's own timestamp (the
 *     position-aware query, not the current wall/chain time);
 *   - multiple version eras keep their own boundaries (v2 at 100, v3 at 200);
 *   - the ESBOCS state snapshot round-trips the era history, and a forged
 *     era count / truncated payload is rejected;
 *   - malformed node-list records in GlobalDB are skipped without reading past
 *     their buffer by both dap_chain_node_list_ip_check() and
 *     dap_chain_node_info_read(); a valid record is still returned.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>

#ifndef DAP_OS_WINDOWS
#include <unistd.h>
#include <utime.h>
#endif

#include "dap_common.h"
#include "dap_config.h"
#include "dap_file_utils.h"
#include "dap_enc.h"
#include "dap_chain.h"
#include "dap_chain_net.h"
#include "dap_chain_ledger.h"
#include "dap_chain_ledger_snapshot.h"
#include "dap_chain_cs.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_cs_dag.h"
#include "dap_chain_cs_dag_poa.h"
#include "dap_chain_cs_none.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_chain_net_node_list.h"
#include "dap_chain_node.h"
#include "dap_global_db.h"
#include "dap_string.h"
#include "dap_test.h"
#include "utlist.h"

#include "test_ledger_fixtures.h"

#define LOG_TAG "protocol_rules_integration_test"

static test_net_fixture_t *s_fixture = NULL;
static dap_config_t *s_config = NULL;
static dap_chain_t *s_esbocs_chain = NULL;
static char s_cfg_dir[512], s_gdb_dir[512], s_certs_dir[512];
static char s_esbocs_cfg_path[600];

static void s_expect(bool a_got, bool a_expected, const char *a_what)
{
    if (a_got != a_expected) {
        dap_assert_PIF(false, a_what);
        return;
    }
    dap_pass_msg(a_what);
}

static void s_expect_u64(uint64_t a_got, uint64_t a_expected, const char *a_what)
{
    if (a_got != a_expected) {
        dap_assert_PIF(false, a_what);
        return;
    }
    dap_pass_msg(a_what);
}

static void s_setup(void)
{
    dap_enc_init();
    const char *l_tmp = "/dev/shm";
    // Fall back to /tmp when /dev/shm is unavailable.
    if (!dap_dir_test(l_tmp))
        l_tmp = test_get_temp_dir();
    snprintf(s_cfg_dir, sizeof(s_cfg_dir), "%s/protocol_rules_integ_cfg", l_tmp);
    snprintf(s_gdb_dir, sizeof(s_gdb_dir), "%s/protocol_rules_integ_gdb", l_tmp);
    snprintf(s_certs_dir, sizeof(s_certs_dir), "%s/protocol_rules_integ_certs", l_tmp);
    dap_rm_rf(s_cfg_dir);
    dap_rm_rf(s_gdb_dir);
    dap_rm_rf(s_certs_dir);
    dap_mkdir_with_parents(s_cfg_dir);
    dap_mkdir_with_parents(s_certs_dir);

    char l_cfg_path[1024];
    snprintf(l_cfg_path, sizeof(l_cfg_path), "%s/test.cfg", s_cfg_dir);
    FILE *l_f = fopen(l_cfg_path, "w");
    dap_assert_PIF(l_f != NULL, "integration test config written");
    fprintf(l_f,
        "[general]\ndebug_mode=true\n"
        "[ledger]\nsnapshot_cache=false\n"
        "[global_db]\ndriver=%s\npath=%s\n"
        "[resources]\nca_folders=%s\n",
        getenv("PR_GDB_DRIVER") ? getenv("PR_GDB_DRIVER") : "mdbx", s_gdb_dir, s_certs_dir);
    fclose(l_f);

    dap_config_init(s_cfg_dir);
    s_config = dap_config_open("test");
    dap_assert_PIF(s_config != NULL, "integration test config opened");
    dap_common_init(NULL, NULL);
    dap_assert_PIF(test_env_init(s_cfg_dir, s_gdb_dir) == 0, "test environment initialized");

    dap_ledger_init();
    dap_chain_cs_blocks_init();
    dap_chain_cs_dag_init();
    dap_chain_cs_dag_poa_init();
    dap_chain_cs_esbocs_init();
    dap_nonconsensus_init();

    s_fixture = test_net_fixture_create("PrulesNet");
    dap_assert_PIF(s_fixture != NULL && s_fixture->net && s_fixture->ledger,
                   "network fixture created");

    // Create a third chain with the ESBOCS consensus on the same net. In test
    // builds s_callback_new stops after the blocks layer, so attach the minimal
    // ESBOCS state with the test-only constructor.
    dap_chain_net_id_t l_net_id = s_fixture->net->pub.id;
    s_esbocs_chain = dap_chain_create(s_fixture->net->pub.name, "protocol_rules_main",
                                      l_net_id, (dap_chain_id_t){ .uint64 = 2 });
    dap_assert_PIF(s_esbocs_chain != NULL, "ESBOCS test chain created");
    snprintf(s_esbocs_cfg_path, sizeof(s_esbocs_cfg_path), "%s/esbocs_chain.cfg", s_cfg_dir);
    l_f = fopen(s_esbocs_cfg_path, "w");
    dap_assert_PIF(l_f != NULL, "ESBOCS test chain config written");
    fputs("[chain]\nconsensus=esbocs\n", l_f);
    fclose(l_f);
    dap_config_t *l_chain_cfg = dap_config_open(s_esbocs_cfg_path);
    dap_assert_PIF(l_chain_cfg != NULL, "ESBOCS test chain config opened");
    int l_cs_rc = dap_chain_cs_create(s_esbocs_chain, l_chain_cfg);
    if (l_chain_cfg)
        dap_config_close(l_chain_cfg);
    dap_assert_PIF(l_cs_rc == 0, "ESBOCS consensus attached to test chain");
    dap_assert_PIF(dap_chain_esbocs_test_init_chain(s_esbocs_chain) == 0,
                   "minimal ESBOCS state attached");
    DL_APPEND(s_fixture->net->pub.chains, s_esbocs_chain);
}

static void s_teardown(void)
{
    if (s_fixture) {
        if (s_esbocs_chain) {
            DL_DELETE(s_fixture->net->pub.chains, s_esbocs_chain);
            // The production blocks/esbocs destructor pair frees the esbocs
            // pointer from both layers; clear the inner callback so the test
            // teardown frees the chain object once (the tiny test-only pvt is
            // reclaimed at process exit).
            dap_chain_cs_blocks_t *l_blocks = DAP_CHAIN_CS_BLOCKS(s_esbocs_chain);
            if (l_blocks)
                l_blocks->callback_delete = NULL;
            dap_chain_delete(s_esbocs_chain);
            s_esbocs_chain = NULL;
        }
        test_net_fixture_destroy(s_fixture);
        s_fixture = NULL;
    }
    test_env_deinit();
    if (s_config) { dap_config_close(s_config); s_config = NULL; }
    dap_config_deinit();
    dap_rm_rf(s_cfg_dir);
    dap_rm_rf(s_gdb_dir);
    dap_rm_rf(s_certs_dir);
}

static void s_test_non_esbocs_net_rules_unconditional(void)
{
    dap_chain_net_t l_net = {};
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(&l_net, 0), UINT64_MAX,
                 "net without ESBOCS has version UINT64_MAX");
    for (unsigned i = 0; i < DAP_CHAIN_RULE_COUNT; ++i)
        s_expect(dap_chain_net_protocol_rule_in_force_at(&l_net, (dap_chain_protocol_rule_t)i, 0),
                 true, "a net without ESBOCS applies every versioned rule");
    s_expect(dap_chain_net_protocol_rule_in_force_at(NULL, DAP_CHAIN_RULE_STRICT_SUMS, 0),
             false, "NULL net has no rule in force");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(NULL, 0), 0,
                 "NULL net has no versioned rules in force");
    // Public ESBOCS helpers must not cast another consensus's private state.
    s_expect_u64(dap_chain_esbocs_version_in_force_at(s_fixture->chain_main, 0), 0,
                 "non-ESBOCS chain returns version 0 from ESBOCS resolver");
    s_expect(dap_chain_esbocs_rule_in_force_at(s_fixture->chain_main,
                                               DAP_CHAIN_RULE_STRICT_SUMS, 0),
             false, "non-ESBOCS chain has no ESBOCS rule in force");
    dap_pass_msg("non_esbocs_net_unconditional");
}

static void s_test_esbocs_versions_and_rules(void)
{
    dap_chain_t *l_chain = s_esbocs_chain;
    dap_chain_net_t *l_net = s_fixture->net;
    // No decree yet: the pre-decree era, matching 5.7 nodes.
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 0), 0,
                 "ESBOCS chain without decree is version 0");
    for (unsigned i = 0; i < DAP_CHAIN_RULE_COUNT; ++i)
        s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, (dap_chain_protocol_rule_t)i, 0),
                 false, "pre-decree era: every versioned rule off");

    // Height-activated decree: rules switch exactly at block 100.
    dap_assert_PIF(dap_chain_esbocs_set_consensus_version_at(l_chain, 2, 100, 1700000000ULL) == 0,
                   "height consensus version decree applied");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 99), 0,
                 "block before activation height is still pre-decree");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 100), 2,
                 "activation block sees version 2");
    s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, DAP_CHAIN_RULE_STRICT_SUMS, 99),
             false, "rule off below activation height");
    s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, DAP_CHAIN_RULE_STRICT_SUMS, 100),
             true, "rule on at activation height");
    s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, DAP_CHAIN_RULE_COMMITTEE_METADATA, 100),
             true, "committee metadata rule on at activation height");
    s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, DAP_CHAIN_RULE_ACTIVE_STAKE_SIGNERS, 100),
             true, "active stake signers rule on at activation height");

    // A second decree (version 3) at a later height keeps the v2 boundary.
    dap_assert_PIF(dap_chain_esbocs_set_consensus_version_at(l_chain, 3, 200, 1700000100ULL) == 0,
                   "version 3 decree applied");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 100), 2,
                 "block 100 stays version 2 after later version 3 decree");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 150), 2,
                 "block 150 between boundaries stays version 2");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 200), 3,
                 "block 200 sees version 3");
    s_expect(dap_chain_net_protocol_rule_in_force_at(l_net, DAP_CHAIN_RULE_HAL_CHAIN_SCOPE, 150),
             true, "version 2 rules still bind between v2 and v3");

    // State snapshot round-trip: clear the live state, restore from the dumped
    // payload and verify the two era boundaries survived.
    dap_string_t *l_state = dap_string_new("");
    dap_assert_PIF(l_state != NULL, "state buffer allocated");
    dap_assert_PIF(dap_chain_esbocs_test_state_dump(l_chain, l_state) == 0,
                   "ESBOCS state dump succeeds");
    dap_assert_PIF(dap_chain_esbocs_remove_consensus_version(l_chain, 3) == 0 &&
                   dap_chain_esbocs_remove_consensus_version(l_chain, 2) == 0,
                   "live version history cleared before restore");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 250), 0,
                 "version history cleared");
    dap_assert_PIF(dap_chain_esbocs_test_state_load(l_chain, (const uint8_t *)l_state->str,
                                                    l_state->len) == 0,
                   "ESBOCS state restore succeeds");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 99), 0,
                 "restored history: block 99 pre-decree");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 100), 2,
                 "restored history: block 100 version 2");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 150), 2,
                 "restored history: block 150 version 2");
    s_expect_u64(dap_chain_net_protocol_version_in_force_at(l_net, 200), 3,
                 "restored history: block 200 version 3");
    // Forged era count in the fixed header (offset 64) must be refused.
    dap_assert_PIF(l_state->len >= 76, "state header is at least 76 bytes");
    uint32_t l_forged = 1000;
    memcpy(l_state->str + 64, &l_forged, sizeof(l_forged));
    dap_assert_PIF(dap_chain_esbocs_test_state_load(l_chain, (const uint8_t *)l_state->str,
                                                    l_state->len) < 0,
                   "forged version-era count rejected");
    // Truncated payload rejected without crashing.
    dap_assert_PIF(dap_chain_esbocs_test_state_load(l_chain, (const uint8_t *)l_state->str, 10) < 0,
                   "truncated state payload rejected");
    dap_string_free(l_state, true);

    // Clear for the timestamp test.
    dap_assert_PIF(dap_chain_esbocs_remove_consensus_version(l_chain, 3) == 0 &&
                   dap_chain_esbocs_remove_consensus_version(l_chain, 2) == 0,
                   "version history cleared for timestamp test");
    uint64_t l_ts = 1700000200ULL;
    dap_assert_PIF(dap_chain_esbocs_set_consensus_version_at(l_chain, 2, 0, l_ts) == 0,
                   "timestamp-only decree applied");
    s_expect_u64(dap_chain_esbocs_version_in_force_at_position(l_chain, 50, l_ts - 1), 0,
                 "block whose own timestamp precedes decree stays pre-decree");
    s_expect_u64(dap_chain_esbocs_version_in_force_at_position(l_chain, 50, l_ts), 2,
                 "block at the decree timestamp is version 2");
    s_expect(dap_chain_esbocs_rule_in_force_at_position(l_chain, DAP_CHAIN_RULE_STRICT_SUMS,
                                                        50, l_ts - 1),
             false, "rule off before timestamp-only boundary");
    s_expect(dap_chain_esbocs_rule_in_force_at_position(l_chain, DAP_CHAIN_RULE_STRICT_SUMS,
                                                        50, l_ts),
             true, "rule on at timestamp-only boundary");
    dap_pass_msg("esbocs_versions_rules_snapshot");
}


static bool s_dir_has_prefix_file(const char *a_dir, const char *a_prefix)
{
    DIR *l_d = opendir(a_dir);
    if (!l_d)
        return false;
    bool l_found = false;
    struct dirent *l_ent = NULL;
    while (!l_found && (l_ent = readdir(l_d)))
        l_found = l_ent->d_name[0] != '.' && strncmp(l_ent->d_name, a_prefix, strlen(a_prefix)) == 0;
    closedir(l_d);
    return l_found;
}

static void s_test_snapshot_file_io(void)
{
    dap_chain_t *l_chain = s_esbocs_chain;
    dap_ledger_t *l_ledger = s_fixture->ledger;
    char l_snap_dir[600], l_chain_dir[680];
    snprintf(l_snap_dir, sizeof(l_snap_dir), "%s/snapdir", s_cfg_dir);
    snprintf(l_chain_dir, sizeof(l_chain_dir), "%s/snapdir/chain", s_cfg_dir);
    dap_mkdir_with_parents(l_chain_dir);
    DAP_CHAIN_PVT(l_chain)->file_storage_dir = dap_strdup(l_chain_dir);
    char l_snap_path[720];
    snprintf(l_snap_path, sizeof(l_snap_path), "%s/ledger-snapshot.bin", l_snap_dir);

    dap_ledger_test_snapshot_mode_set(l_ledger, true);
    // Stale interrupted-save temp (mtime > 600s old) is cleaned; a fresh one
    // from a concurrent save is preserved.
    char l_old_tmp[760], l_fresh_tmp[760];
    snprintf(l_old_tmp, sizeof(l_old_tmp), "%s.tmp.999.1", l_snap_path);
    snprintf(l_fresh_tmp, sizeof(l_fresh_tmp), "%s.tmp.999.2", l_snap_path);
    FILE *l_tmp = fopen(l_old_tmp, "wb");
    if (l_tmp) { fputs("old", l_tmp); fclose(l_tmp); }
    l_tmp = fopen(l_fresh_tmp, "wb");
    if (l_tmp) { fputs("fresh", l_tmp); fclose(l_tmp); }
#ifndef DAP_OS_WINDOWS
    struct utimbuf l_old_time = { .actime = time(NULL) - 3600, .modtime = time(NULL) - 3600 };
    utime(l_old_tmp, &l_old_time);
#endif

    int l_rc = dap_ledger_snapshot_save(l_ledger, false);
    dap_assert_PIF(l_rc == 0, "empty-ledger snapshot save succeeds");
    dap_assert_PIF(!s_dir_has_prefix_file(l_snap_dir, "ledger-snapshot.bin.tmp.999.1"),
                   "stale temp snapshot cleaned");
    dap_assert_PIF(s_dir_has_prefix_file(l_snap_dir, "ledger-snapshot.bin.tmp.999.2"),
                   "fresh temp snapshot preserved");
#ifndef DAP_OS_WINDOWS
    unlink(l_fresh_tmp);
#endif

    FILE *l_file = fopen(l_snap_path, "rb");
    dap_assert_PIF(l_file != NULL, "snapshot file written");
    uint8_t l_hdr_raw[32] = {};
    size_t l_hdr_read = l_file ? fread(l_hdr_raw, 1, sizeof(l_hdr_raw), l_file) : 0;
    if (l_file)
        fclose(l_file);
    dap_assert_PIF(l_hdr_read == sizeof(l_hdr_raw), "snapshot header readable");
    uint32_t l_hdr_version = 0, l_hdr_size = 0;
    uint64_t l_hdr_net_id = 0;
    memcpy(&l_hdr_version, l_hdr_raw + 8, sizeof(l_hdr_version));
    memcpy(&l_hdr_size, l_hdr_raw + 12, sizeof(l_hdr_size));
    memcpy(&l_hdr_net_id, l_hdr_raw + 16, sizeof(l_hdr_net_id));
    dap_assert_PIF(memcmp(l_hdr_raw, "CFLEDGSN", 8) == 0, "snapshot magic matches");
    dap_assert_PIF(l_hdr_version == 4, "snapshot version is 4");
    dap_assert_PIF(l_hdr_net_id == s_fixture->net->pub.id.uint64,
                   "snapshot belongs to the net");
    dap_assert_PIF(l_hdr_size >= 32 && l_hdr_size <= 4096, "snapshot header size is sane");
    dap_assert_PIF(!s_dir_has_prefix_file(l_snap_dir, "ledger-snapshot.bin.tmp."),
                   "save leaves no temp file behind");

    // Skip-anchor API: set arms once, a second source cannot replace it,
    // consume disarms.
    dap_chain_hash_fast_t l_anchor_hash = {}, l_other_hash = {};
    memset(&l_anchor_hash, 0x5A, sizeof(l_anchor_hash));
    memset(&l_other_hash, 0xA5, sizeof(l_other_hash));
    dap_ledger_snapshot_skip_consume(l_ledger);
    dap_ledger_snapshot_skip_set(l_ledger, 123, &l_anchor_hash);
    uint64_t l_skip_num = 0;
    dap_chain_hash_fast_t l_skip_hash = {};
    dap_assert_PIF(dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash)
                   && l_skip_num == 123 && dap_hash_fast_compare(&l_skip_hash, &l_anchor_hash),
                   "skip anchor armed with the ledger snapshot");
    dap_ledger_snapshot_skip_set(l_ledger, 456, &l_other_hash);
    dap_assert_PIF(dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash)
                   && l_skip_num == 123 && dap_hash_fast_compare(&l_skip_hash, &l_anchor_hash),
                   "second skip source does not replace the snapshot anchor");
    dap_ledger_snapshot_skip_consume(l_ledger);
    dap_assert_PIF(!dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash),
                   "skip anchor consumed");
    // Loading the empty snapshot must succeed cleanly and not arm a skip.
    dap_assert_PIF(dap_ledger_snapshot_load(l_ledger) == 0,
                   "empty snapshot loads without error");
    dap_assert_PIF(!dap_ledger_snapshot_skip_get(l_ledger, &l_skip_num, &l_skip_hash),
                   "empty snapshot does not arm a chain-scan skip");

    // A corrupt file is ignored (fallback to normal load), not fatal.
    l_file = fopen(l_snap_path, "wb");
    if (l_file) { fputs("BAD", l_file); fclose(l_file); }
    dap_assert_PIF(dap_ledger_snapshot_load(l_ledger) == 0,
                   "corrupt snapshot is ignored cleanly");
    unlink(l_snap_path);
    dap_ledger_test_snapshot_mode_set(l_ledger, false);
    dap_pass_msg("snapshot_file_atomic_io_and_skip_anchor");
}

static dap_chain_node_info_t *s_make_node_info(dap_chain_node_addr_t a_addr, const char *a_host,
                                               size_t *a_size, bool a_terminate)
{
    size_t l_host_len = strlen(a_host);
    size_t l_size = sizeof(dap_chain_node_info_t) + l_host_len + 1;
    dap_chain_node_info_t *l_info = DAP_NEW_Z_SIZE(dap_chain_node_info_t, l_size);
    if (!l_info)
        return NULL;
    l_info->address = a_addr;
    l_info->ext_port = 8079;
    l_info->ext_host_len = (uint8_t)l_host_len;
    memcpy(l_info->ext_host, a_host, l_host_len);
    l_info->ext_host[l_host_len] = a_terminate ? '\0' : 'X';
    *a_size = l_size;
    return l_info;
}

static void s_test_malformed_node_records(void)
{
    dap_chain_net_t *l_net = s_fixture->net;
    // The fixture only registers the default local.* / global.* GlobalDB
    // clusters; point the net's node-list group under local.* for the test.
    const char *l_saved_prefix = l_net->pub.gdb_groups_prefix;
    l_net->pub.gdb_groups_prefix = "local";
    char l_group[256];
    snprintf(l_group, sizeof(l_group), "%s.nodes.list", l_net->pub.gdb_groups_prefix);
    dap_strncpy(l_net->pub.gdb_nodes, l_group, sizeof(l_net->pub.gdb_nodes) - 1);

    const char *l_host = "203.0.113.7";
    size_t l_qsize = 0;
    dap_chain_node_info_t *l_query = s_make_node_info((dap_chain_node_addr_t){ .uint64 = 0x7777 },
                                                      l_host, &l_qsize, true);
    dap_assert_PIF(l_query != NULL, "query record built");

    // Three malformed records all pretending to match the queried host:
    // too short for the fixed header, a host longer than the buffer, and a
    // non-terminated host.
    dap_chain_node_addr_t l_addr1 = { .uint64 = 0x1111 };
    dap_chain_node_addr_t l_addr2 = { .uint64 = 0x2222 };
    dap_chain_node_addr_t l_addr3 = { .uint64 = 0x3333 };
    uint8_t l_tiny[4] = { 'a', 'b', 'c', 'd' };
    size_t l_size2 = 0, l_size3 = 0;
    dap_chain_node_info_t *l_bad2 = s_make_node_info(l_addr2, l_host, &l_size2, true);
    dap_assert_PIF(l_bad2 != NULL, "second malformed record built");
    l_bad2->ext_host_len = 200;   // claims a host far past the allocation
    dap_chain_node_info_t *l_bad3 = s_make_node_info(l_addr3, l_host, &l_size3, false);
    dap_assert_PIF(l_bad3 != NULL, "third malformed record built");
    dap_assert_PIF(l_net->pub.gdb_nodes[0] != '\0', "net node-list group set");
    dap_assert_PIF(dap_global_db_set_sync(l_group, dap_stream_node_addr_to_str_static(l_addr1),
                                          l_tiny, sizeof(l_tiny), false) == 0,
                   "short malformed record seeded");
    dap_assert_PIF(dap_global_db_set_sync(l_group, dap_stream_node_addr_to_str_static(l_addr2),
                                          l_bad2, l_size2, false) == 0,
                   "overlong-host malformed record seeded");
    dap_assert_PIF(dap_global_db_set_sync(l_group, dap_stream_node_addr_to_str_static(l_addr3),
                                          l_bad3, l_size3, false) == 0,
                   "unterminated malformed record seeded");

    dap_chain_node_info_t *l_found = dap_chain_node_list_ip_check(l_query, l_net);
    dap_assert_PIF(l_found == NULL, "IP check skips all malformed records");
    if (l_found)
        DAP_DELETE(l_found);
    dap_assert_PIF(dap_chain_node_info_read(l_net, &l_addr1) == NULL,
                   "info_read rejects a record shorter than the header");
    dap_assert_PIF(dap_chain_node_info_read(l_net, &l_addr2) == NULL,
                   "info_read rejects a host longer than the record");
    dap_assert_PIF(dap_chain_node_info_read(l_net, &l_addr3) == NULL,
                   "info_read rejects an unterminated host");

    // A valid record on the same host is returned by both readers.
    dap_chain_node_addr_t l_good_addr = { .uint64 = 0x4444 };
    size_t l_good_size = 0;
    dap_chain_node_info_t *l_good = s_make_node_info(l_good_addr, l_host, &l_good_size, true);
    dap_assert_PIF(l_good != NULL, "valid record built");
    dap_assert_PIF(dap_global_db_set_sync(l_group, dap_stream_node_addr_to_str_static(l_good_addr),
                                          l_good, l_good_size, false) == 0,
                   "valid record seeded");
    l_found = dap_chain_node_list_ip_check(l_query, l_net);
    dap_assert_PIF(l_found != NULL && l_found->address.uint64 == l_good_addr.uint64
                   && strcmp(l_found->ext_host, l_host) == 0,
                   "IP check returns the valid record despite malformed neighbors");
    if (l_found)
        DAP_DELETE(l_found);
    l_found = dap_chain_node_info_read(l_net, &l_good_addr);
    dap_assert_PIF(l_found != NULL && l_found->address.uint64 == l_good_addr.uint64
                   && strcmp(l_found->ext_host, l_host) == 0,
                   "info_read returns the valid record");
    if (l_found)
        DAP_DELETE(l_found);

    DAP_DELETE(l_query);
    DAP_DELETE(l_good);
    DAP_DELETE(l_bad2);
    DAP_DELETE(l_bad3);
    l_net->pub.gdb_groups_prefix = l_saved_prefix;
    dap_pass_msg("malformed_node_records_skipped");
}

int main(void)
{
    dap_log_level_set(L_DEBUG);
    dap_print_module_name("Versioned protocol rules integration");
    s_setup();

    s_test_non_esbocs_net_rules_unconditional();
    s_test_esbocs_versions_and_rules();
    s_test_snapshot_file_io();
    s_test_malformed_node_records();

    s_teardown();
    printf("All protocol rule integration tests passed\n");
    return 0;
}
