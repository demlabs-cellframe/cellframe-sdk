/*
 * Regression test for the universal versioned protocol rule table.
 *
 * Every consensus-versioned behaviour asks dap_chain_protocol.h for a semantic
 * rule instead of comparing a version literal. The table is the single place a
 * future protocol change adds an entry; the resolver decides which consensus
 * version applies at a block position, preferring a decree's activation height
 * over its timestamp and keeping older era boundaries when a later version is
 * added.
 *
 * The pre-decree era (versions 0 and 1) must leave every rule off so a node
 * running next to 5.7 peers accepts their historical/ongoing blocks; version 2
 * turns all current rules on. A wrong answer in either direction forks the
 * network, so all branches are pinned here without a live consensus chain.
 */

#include <stdio.h>
#include <string.h>

#include "dap_common.h"
#include "dap_chain_protocol.h"
#include "dap_test.h"

#define LOG_TAG "protocol_rule_test"

#define TS_BASE 1700000000ULL

static void s_expect_bool(bool a_got, bool a_expected, const char *a_what)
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

static void test_rule_table(void)
{
    s_expect_u64(DAP_CHAIN_RULE_COUNT, 8, "rule table has the eight current rules");
    uint64_t l_min = UINT64_MAX;
    const char *l_names[DAP_CHAIN_RULE_COUNT] = {};
    for (unsigned i = 0; i < DAP_CHAIN_RULE_COUNT; ++i) {
        dap_chain_protocol_rule_t l_rule = (dap_chain_protocol_rule_t)i;
        const dap_chain_protocol_rule_info_t *l_info = dap_chain_protocol_rule_info(l_rule);
        dap_assert_PIF(l_info != NULL, "every rule has table info");
        dap_assert_PIF(l_info->name && l_info->name[0] != '\0', "every rule has a name");
        dap_assert_PIF(l_info->version >= 2, "rule versions start at the corrected era");
        for (unsigned j = 0; j < i; ++j)
            dap_assert_PIF(strcmp(l_names[j], l_info->name) != 0, "rule names are unique");
        l_names[i] = l_info->name;
        if (l_info->version < l_min)
            l_min = l_info->version;
    }
    s_expect_u64(dap_chain_protocol_min_version(), l_min, "min_version is derived from the table");

    dap_assert_PIF(dap_chain_protocol_rule_info((dap_chain_protocol_rule_t)DAP_CHAIN_RULE_COUNT) == NULL,
                   "rule enum == COUNT has no info");
    dap_assert_PIF(dap_chain_protocol_rule_info((dap_chain_protocol_rule_t)99) == NULL,
                   "out-of-range rule has no info");
    s_expect_u64(dap_chain_protocol_rule_version((dap_chain_protocol_rule_t)DAP_CHAIN_RULE_COUNT),
                 UINT64_MAX, "out-of-range rule version is UINT64_MAX");
    dap_pass_msg("rule_table_contract");
}

static void test_rule_activation_by_version(void)
{
    for (unsigned i = 0; i < DAP_CHAIN_RULE_COUNT; ++i) {
        dap_chain_protocol_rule_t l_rule = (dap_chain_protocol_rule_t)i;
        const char *l_name = dap_chain_protocol_rule_info(l_rule)->name;
        char l_msg[160];
        snprintf(l_msg, sizeof(l_msg), "%s off in pre-decree versions 0/1", l_name);
        s_expect_bool(dap_chain_protocol_rule_in_version(l_rule, 0), false, l_msg);
        snprintf(l_msg, sizeof(l_msg), "%s off in version 1", l_name);
        s_expect_bool(dap_chain_protocol_rule_in_version(l_rule, 1), false, l_msg);
        snprintf(l_msg, sizeof(l_msg), "%s on in version 2", l_name);
        s_expect_bool(dap_chain_protocol_rule_in_version(l_rule, 2), true, l_msg);
        snprintf(l_msg, sizeof(l_msg), "%s on in a later version", l_name);
        s_expect_bool(dap_chain_protocol_rule_in_version(l_rule, 3), true, l_msg);
    }
    s_expect_bool(dap_chain_protocol_rule_in_version((dap_chain_protocol_rule_t)99, 99), false,
                  "unknown rule never activates");
    dap_pass_msg("all_rules_pre_v2_off_v2_on");
}

static void test_scalar_fallback(void)
{
    // No recorded era history: the scalar version and boundary answer exactly
    // as the legacy scalar state did (old snapshot / single decree).
    s_expect_u64(dap_chain_protocol_version_in_force_at(0, 0, 0, NULL, 0, 500, TS_BASE),
                 0, "scalar: no decree -> version 0");
    s_expect_u64(dap_chain_protocol_version_in_force_at(1, 100, 0, NULL, 0, 500, TS_BASE),
                 0, "scalar: version 1 -> version 0 (pre-decree)");
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 100, 0, NULL, 0, 99, TS_BASE),
                 0, "scalar height boundary not reached");
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 100, 0, NULL, 0, 100, TS_BASE),
                 2, "scalar height boundary binds at the block");
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 0, TS_BASE, NULL, 0, 500, TS_BASE - 1),
                 0, "scalar timestamp boundary not reached");
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 0, TS_BASE, NULL, 0, 500, TS_BASE),
                 2, "scalar timestamp boundary reached");
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 0, 0, NULL, 0, 1, 0),
                 2, "scalar decree without boundary covers the whole chain");
    dap_pass_msg("scalar_fallback");
}

static void test_era_history(void)
{
    // v2 activates at block 100, v3 at block 200. A block between them must see
    // version 2, not the latest scalar version 3. A stray version-1 entry is
    // ignored (pre-decree).
    dap_chain_protocol_version_era_t l_height_eras[] = {
        { .version = 1, .height = 1,   .since = 0 },
        { .version = 2, .height = 100, .since = 0 },
        { .version = 3, .height = 200, .since = 0 },
    };
    size_t l_n = sizeof(l_height_eras) / sizeof(l_height_eras[0]);
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 0, TS_BASE),
                 0, "era: before the first boundary -> 0");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 99, TS_BASE),
                 0, "era: block 99 -> 0");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 100, TS_BASE),
                 2, "era: block 100 -> 2");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 150, TS_BASE),
                 2, "era: block 150 -> 2 (not retroactive 3)");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 200, TS_BASE),
                 3, "era: block 200 -> 3");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_height_eras, l_n, 5000, TS_BASE),
                 3, "era: block after 200 -> 3");

    // Timestamp-only boundary and a later height: the timestamp era applies
    // until the height era starts.
    dap_chain_protocol_version_era_t l_mixed_eras[] = {
        { .version = 2, .height = 0,   .since = TS_BASE },
        { .version = 3, .height = 250, .since = 0 },
    };
    l_n = sizeof(l_mixed_eras) / sizeof(l_mixed_eras[0]);
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 250, TS_BASE, l_mixed_eras, l_n, 100, TS_BASE - 1),
                 0, "era: timestamp not reached -> 0");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 250, TS_BASE, l_mixed_eras, l_n, 100, TS_BASE),
                 2, "era: timestamp reached -> 2");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 250, TS_BASE, l_mixed_eras, l_n, 249, TS_BASE + 500),
                 2, "era: below later height -> 2");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 250, TS_BASE, l_mixed_eras, l_n, 250, 0),
                 3, "era: height reached even with an old timestamp -> 3");

    // Zero-boundary era means "whole chain"; unsorted input still picks the
    // highest reached version.
    dap_chain_protocol_version_era_t l_unsorted[] = {
        { .version = 3, .height = 200, .since = 0 },
        { .version = 2, .height = 0,   .since = 0 },
        { .version = 4, .height = 300, .since = 0 },
    };
    l_n = sizeof(l_unsorted) / sizeof(l_unsorted[0]);
    s_expect_u64(dap_chain_protocol_version_in_force_at(4, 200, 0, l_unsorted, l_n, 1, 0),
                 2, "era: zero-boundary whole-chain entry covers block 1");
    s_expect_u64(dap_chain_protocol_version_in_force_at(4, 200, 0, l_unsorted, l_n, 250, 0),
                 3, "era: unsorted height entry applies at 250");
    s_expect_u64(dap_chain_protocol_version_in_force_at(4, 200, 0, l_unsorted, l_n, 300, 0),
                 4, "era: future version 4 applies at its own boundary");

    // A NULL era array with a non-zero count is treated as no history rather
    // than dereferenced (defensive contract of the public pure helper).
    s_expect_u64(dap_chain_protocol_version_in_force_at(2, 100, 0, NULL, 3, 100, TS_BASE),
                 2, "NULL era array with count falls back to scalar state");

    // When era history is present it is authoritative; the scalar latest
    // version cannot leak into a position below its own era boundary.
    dap_chain_protocol_version_era_t l_single[] = {
        { .version = 2, .height = 100, .since = 0 },
    };
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_single, 1, 99, TS_BASE),
                 0, "era: scalar version does not leak below era boundary");
    s_expect_u64(dap_chain_protocol_version_in_force_at(3, 100, 0, l_single, 1, 100, TS_BASE),
                 2, "era: era history answers the version in force");
    dap_pass_msg("era_history_selection");
}


static void test_rule_behavior_matrix(void)
{
    // Reward time cap: legacy keeps the historical uncapped rule; v2 applies
    // the cap only from the release-date lower bound.
    s_expect_bool(dap_chain_protocol_reward_time_cap_applies(false, TS_BASE + 1000, TS_BASE),
                  false, "pre-v2 reward time cap off even after release date");
    s_expect_bool(dap_chain_protocol_reward_time_cap_applies(true, TS_BASE - 1, TS_BASE),
                  false, "v2 reward cap off before the release-date lower bound");
    s_expect_bool(dap_chain_protocol_reward_time_cap_applies(true, TS_BASE, TS_BASE),
                  true, "v2 reward cap applies at the release-date boundary");
    s_expect_bool(dap_chain_protocol_reward_time_cap_applies(true, TS_BASE + 1000, TS_BASE),
                  true, "v2 reward cap applies after release date");

    // Voting answer index: the last reserved slot (index == count) is legal
    // pre-v2 and rejected from v2; indices 0..count-1 are always legal.
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(false, 0, 4), true,
                  "pre-v2 vote index 0 valid");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(false, 3, 4), true,
                  "pre-v2 last answer valid");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(false, 4, 4), true,
                  "pre-v2 reserved tally slot accepted");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(false, 5, 4), false,
                  "pre-v2 index past reserved slot rejected");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(true, 3, 4), true,
                  "v2 last answer valid");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(true, 4, 4), false,
                  "v2 reserved tally slot rejected");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(true, 5, 4), false,
                  "v2 index past options rejected");
    s_expect_bool(dap_chain_protocol_voting_answer_index_valid(true, 0, 0), false,
                  "v2 zero-option poll rejects every index");

    // START_SYNC key state: 1 active, 0 not delegated, -1 delegated inactive.
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(false, 1), true,
                  "pre-v2 active key accepted");
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(false, -1), true,
                  "pre-v2 inactive delegated key accepted (5.7 compatibility)");
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(false, 0), false,
                  "pre-v2 non-delegated key rejected");
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(true, 1), true,
                  "v2 active key accepted");
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(true, -1), false,
                  "v2 inactive delegated key rejected");
    s_expect_bool(dap_chain_protocol_start_sync_key_accepted(true, 0), false,
                  "v2 non-delegated key rejected");

    // Automatic penalty lift is the exact inverse of the directive rule.
    s_expect_bool(dap_chain_protocol_penalty_auto_lift(false), true,
                  "auto-lift enabled before directive penalty rule");
    s_expect_bool(dap_chain_protocol_penalty_auto_lift(true), false,
                  "auto-lift disabled once directive penalty rule binds");

    // HAL/HRL scope: global pre-v2, per-chain from v2, no-context always global.
    s_expect_bool(dap_chain_protocol_hal_scope_matches(false, 1, 2), true,
                  "pre-v2 HAL scope ignores chain difference");
    s_expect_bool(dap_chain_protocol_hal_scope_matches(true, 1, 2), false,
                  "v2 HAL scope rejects another chain's entry");
    s_expect_bool(dap_chain_protocol_hal_scope_matches(true, 1, 1), true,
                  "v2 HAL scope accepts same-chain entry");
    s_expect_bool(dap_chain_protocol_hal_scope_matches(true, 0, 2), true,
                  "v2 HAL scope with no datum chain context matches");
    s_expect_bool(dap_chain_protocol_hal_scope_matches(true, 1, 0), true,
                  "v2 HAL scope with unscoped entry matches");

    // Strict ticker-count sums: equal counts fine, mismatch only rejected v2.
    s_expect_bool(dap_chain_protocol_strict_sums_tickers_match(false, 2, 3), true,
                  "pre-v2 ticker count mismatch tolerated");
    s_expect_bool(dap_chain_protocol_strict_sums_tickers_match(true, 2, 3), false,
                  "v2 ticker count mismatch rejected");
    s_expect_bool(dap_chain_protocol_strict_sums_tickers_match(true, 2, 2), true,
                  "v2 equal ticker counts accepted");
    dap_pass_msg("rule_behavior_matrix");
}

int main(void)
{
    dap_log_level_set(L_DEBUG);
    dap_print_module_name("Versioned protocol rules");

    test_rule_table();
    test_rule_activation_by_version();
    test_scalar_fallback();
    test_era_history();
    test_rule_behavior_matrix();

    printf("All protocol rule tests passed\n");
    return 0;
}
