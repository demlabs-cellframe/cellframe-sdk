# Versioned protocol rules + node-list record validation integration test
#
# Exercises the real net/ledger/GlobalDB fixture: pre-decree rules stay off, a
# height or timestamp decree activates them at the right chain position, era
# history survives the ESBOCS state snapshot, and malformed node records are
# skipped by both readers without an out-of-bounds read.

cmake_minimum_required(VERSION 3.10)

add_executable(protocol_rules_integration_test
    protocol_rules_integration_test.c
)

target_include_directories(protocol_rules_integration_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_CURRENT_SOURCE_DIR}/../../fixtures
)

target_link_libraries(protocol_rules_integration_test
    dap_test
    cellframe_test_fixtures
    dap_core
    dap_crypto
    dap_chain
    dap_chain_net
    dap_chain_common
    dap_chain_wallet
    dap_chain_cs_dag
    dap_chain_cs_dag_poa
    dap_chain_cs_esbocs
    dap_chain_cs_blocks
    dap_chain_cs_none
    dap_chain_net_srv_voting
    dap_chain_net_srv_stake
)

add_test(NAME protocol_rules_integration COMMAND protocol_rules_integration_test)

set_tests_properties(protocol_rules_integration PROPERTIES
    TIMEOUT 300
    LABELS "integration;protocol;consensus;node-list;snapshot"
)
