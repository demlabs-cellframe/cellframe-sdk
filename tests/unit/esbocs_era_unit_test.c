/*
 * Regression test for the consensus-era decision.
 *
 * Every rule that differs from the pre-decree (0/1) consensus version asks the
 * same question: does the corrected-check era bind for this block? The answer
 * decides whether a reward claim is capped, whether a vote may use the reserved
 * slot past the last answer, whether a HAL/HRL entry is scoped to its chain and
 * whether the ESBOCS strict-era checks run. A wrong answer in either direction
 * splits the network: too strict rejects history the older nodes accepted, too
 * lenient accepts what the upgraded ones reject.
 *
 * The decision is a pure function of the decree's bounds and the block being
 * judged, so all of its branches are pinned here:
 *
 *   - no version decree / version 1       -> pre-decree era everywhere;
 *   - version 2 no height, timestamp      -> corrected checks from that timestamp;
 *   - a block-height boundary             -> corrected checks exactly from that
 *                                            block, and it wins over the timestamp;
 *   - no block context (height 0)         -> still decided by the timestamp.
 */

#include <stdio.h>

#include "dap_common.h"
#include "dap_chain_common.h"
#include "dap_chain_cs_esbocs.h"
#include "dap_test.h"

#define LOG_TAG "esbocs_era_test"

#define V_NO_DECREE   0
#define V_PRE_RULES   1
#define V_RULES       2
#define H_ACTIVATE    1000
#define TS_BOUNDARY   1700000000

static void s_expect(bool a_got, bool a_expected, const char *a_what)
{
    if (a_got != a_expected) {
        dap_assert_PIF(false, a_what);
        return;
    }
    dap_pass_msg(a_what);
}

int main(void)
{
    dap_log_level_set(L_DEBUG);
    dap_print_module_name("ESBOCS consensus era");

    s_expect(dap_chain_protocol_min_version() == 2, true,
             "the first versioned protocol rules start at consensus version 2");
    s_expect(dap_chain_protocol_rule_version(DAP_CHAIN_RULE_ACTIVE_STAKE_SIGNERS) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_COMMITTEE_METADATA) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_STRICT_START_SYNC) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_DIRECTIVE_PENALTY_LIFT) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_REWARD_TIME_CAP) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_HAL_CHAIN_SCOPE) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_STRICT_SUMS) == 2 &&
             dap_chain_protocol_rule_version(DAP_CHAIN_RULE_VOTING_ANSWER_INDEX) == 2, true,
             "all rules in the versioned protocol table declare their introduction version");

    // No decree (or pre-fix version 1): the pre-decree era everywhere.
    s_expect(dap_chain_esbocs_era_decision(V_NO_DECREE, 0, 0, 500, 0), false,
             "no decree -> pre-decree era");
    s_expect(dap_chain_esbocs_era_decision(V_NO_DECREE, H_ACTIVATE, 0, 5000, 1800000000), false,
             "no decree with a height left over -> pre-decree era");
    s_expect(dap_chain_esbocs_era_decision(V_PRE_RULES, H_ACTIVATE, TS_BOUNDARY, 5000, 1900000000), false,
             "version 1 with a boundary -> pre-decree era");

    // A height boundary binds exactly from that block, and ignores the timestamp:
    // a block older than the decree's creation but above the height is new-era.
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, 0, H_ACTIVATE - 1, 1900000000), false,
             "block before the height -> pre-decree era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, 0, H_ACTIVATE, 1), true,
             "the activation block itself -> corrected era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, 0, H_ACTIVATE + 1, 1), true,
             "block after the height -> corrected era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, TS_BOUNDARY, H_ACTIVATE - 1, TS_BOUNDARY + 100), false,
             "height wins over a timestamp already passed");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, TS_BOUNDARY, H_ACTIVATE, 0), true,
             "height boundary binds at the activation block regardless of timestamp");

    // A decree without a height keeps the timestamp boundary.
    s_expect(dap_chain_esbocs_era_decision(V_RULES, 0, TS_BOUNDARY, 5000, TS_BOUNDARY - 1), false,
             "timestamp boundary not reached -> pre-decree era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, 0, TS_BOUNDARY, 5000, TS_BOUNDARY), true,
             "timestamp boundary reached -> corrected era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, 0, 0, 1, 0), true,
             "decree without any boundary -> whole chain is corrected era");

    // No block context (mempool, zerochain event): the caller passes the current
    // chain position; the decision must still be the boundary one.
    s_expect(dap_chain_esbocs_era_decision(V_RULES, H_ACTIVATE, 0, 0, 1900000000), false,
             "no block context below the height -> pre-decree era");
    s_expect(dap_chain_esbocs_era_decision(V_RULES, 0, TS_BOUNDARY, 0, TS_BOUNDARY + 1), true,
             "no block context past the timestamp -> corrected era");

    printf("All consensus era tests passed (15 checks)\n");
    return 0;
}
