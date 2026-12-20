# Unit Tests for Cellframe SDK

# UTXO Blocking Unit Tests
add_executable(utxo_blocking_unit_test
    utxo_blocking_unit_test.c
)

target_include_directories(utxo_blocking_unit_test PRIVATE 
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(utxo_blocking_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
)

# Register with CTest
add_test(NAME utxo_blocking_unit COMMAND utxo_blocking_unit_test)

# Set test properties
set_tests_properties(utxo_blocking_unit PROPERTIES
    TIMEOUT 120
    LABELS "unit;utxo;blocking"
)

# CLI Backpressure Unit Tests (RPC overload hardening, see
# cellframe_node_rpc_overload_research_2026_09 / hotfix-performance-Sept-2026-0)
add_executable(cli_backpressure_unit_test
    cli_backpressure_unit_test.c
)

target_include_directories(cli_backpressure_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(cli_backpressure_unit_test
    dap_test
    dap_core
    dap_cli_server
)

add_test(NAME cli_backpressure_unit COMMAND cli_backpressure_unit_test)

set_tests_properties(cli_backpressure_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;cli;backpressure;rpc-overload"
)

# Mempool Spent-Outs Index Unit Tests (Stage B1, RPC overload hardening, see
# cellframe_node_rpc_overload_research_2026_09 / hotfix-performance-Sept-2026-0)
add_executable(mempool_spent_index_unit_test
    mempool_spent_index_unit_test.c
)

target_include_directories(mempool_spent_index_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_CURRENT_SOURCE_DIR}/../fixtures
)

target_link_libraries(mempool_spent_index_unit_test
    dap_test
    cellframe_test_fixtures
    dap_core
    dap_crypto
    dap_chain
    dap_chain_net
    dap_chain_common
    dap_chain_mempool
    dap_chain_cs_dag
    dap_chain_cs_dag_poa
    dap_chain_cs_none
)

add_test(NAME mempool_spent_index_unit COMMAND mempool_spent_index_unit_test)

set_tests_properties(mempool_spent_index_unit PROPERTIES
    TIMEOUT 120
    LABELS "unit;mempool;rpc-overload"
)

message(STATUS "Unit tests configured: utxo_blocking_unit_test, cli_backpressure_unit_test, mempool_spent_index_unit_test, dex_basic_unit_test")

# Standalone plain-HTTP JSON-RPC service ([rpc-server]): the access-control
# and command-index decisions, which are pure functions.
add_executable(rpc_service_unit_test
    rpc_service_unit_test.c
)

target_include_directories(rpc_service_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(rpc_service_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_cli_server
    dap_json_rpc
)

add_test(NAME rpc_service_unit COMMAND rpc_service_unit_test)

set_tests_properties(rpc_service_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;rpc;rpc-server"
)

# Microbenchmark of the shared command executor (CLI-server stage): prints us/request,
# keeps a regression signal on the executor overhead. Not an assertion test.
add_executable(rpc_executor_bench
    rpc_executor_bench.c
)

target_include_directories(rpc_executor_bench PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(rpc_executor_bench
    dap_test
    dap_core
    dap_cli_server
)

add_test(NAME rpc_executor_bench COMMAND rpc_executor_bench)

set_tests_properties(rpc_executor_bench PROPERTIES
    TIMEOUT 60
    LABELS "bench;rpc;executor"
)

# Service-order signature verification (policy rule 0xD): the order body is
# node-local and its embedded signature is the only binding to its author.
add_executable(order_signature_unit_test
    order_signature_unit_test.c
)

target_include_directories(order_signature_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(order_signature_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
    dap_chain_net
)

# The test exercises dap_chain_net_srv_order_* only, but that module lives in
# the service closure whose static archives reference each other
# (net -> net_srv -> chain_common -> net). Listing target names makes CMake
# append the transitive closure after the direct entries - the chain archives
# then land BEFORE the services that need them and the link fails with
# undefined dap_chain_addr_*/dap_chain_net_srv_*. LINK_GROUP is rejected here:
# the library targets themselves form a dependency cycle. So link the archives
# by path, inside a linker group: no transitive tail, every reference resolved.
set(ORDER_SIGNATURE_ARCHIVES
    $<TARGET_FILE:dap_chain_net_srv>
    $<TARGET_FILE:dap_chain_net_srv_voting>
    $<TARGET_FILE:dap_chain_mempool>
    $<TARGET_FILE:dap_chain_net_srv_xchange>
    $<TARGET_FILE:dap_chain_cs_none>
    $<TARGET_FILE:dap_stream_ch_chain_net>
    $<TARGET_FILE:dap_chain_cs_esbocs>
    $<TARGET_FILE:dap_stream_ch_chain_net_srv>
    $<TARGET_FILE:dap_chain_cs_blocks>
    $<TARGET_FILE:dap_chain_net_srv_dex>
    $<TARGET_FILE:dap_chain_net_srv_stake>
    $<TARGET_FILE:dap_chain_net>
    $<TARGET_FILE:dap_chain_wallet>
    $<TARGET_FILE:dap_chain>
    $<TARGET_FILE:dap_chain_common>
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR MINGW)
    target_link_libraries(order_signature_unit_test
        dap_test
        dap_core
        dap_crypto
        -Wl,--start-group ${ORDER_SIGNATURE_ARCHIVES} -Wl,--end-group
    )
else()
    target_link_libraries(order_signature_unit_test
        dap_test
        dap_core
        dap_crypto
        ${ORDER_SIGNATURE_ARCHIVES}
    )
endif()

add_test(NAME order_signature_unit COMMAND order_signature_unit_test)

set_tests_properties(order_signature_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;order;signature"
)

# Xchange service-fee contract: get_fee() must leave its out-parameters defined
# even when no fee is configured (a caller read the address unconditionally and
# compared uninitialized stack bytes - see xchange_fee_contract_test.c).
add_executable(xchange_fee_contract_test
    xchange_fee_contract_test.c
)

target_include_directories(xchange_fee_contract_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_SOURCE_DIR}/modules/service/xchange/include
)

target_link_libraries(xchange_fee_contract_test
    dap_test
    dap_core
    dap_chain_common
    dap_chain_net_srv_xchange
)

add_test(NAME xchange_fee_contract COMMAND xchange_fee_contract_test)

set_tests_properties(xchange_fee_contract PROPERTIES
    TIMEOUT 60
    LABELS "unit;xchange;regression"
)

# Chain-state KV: deleting a key and writing it again must not touch freed memory.
# The delete unlinked both uthash tables through one handle, so the by-name table
# kept a pointer to the freed entry and the next write to that name corrupted the
# heap (it crashed the DEX integration test - see chain_state_kv_uaf_test.c).
add_executable(chain_state_kv_uaf_test
    chain_state_kv_uaf_test.c
)

target_include_directories(chain_state_kv_uaf_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_SOURCE_DIR}/modules/chain/include
)

target_link_libraries(chain_state_kv_uaf_test
    dap_test
    dap_core
    dap_chain_common
    dap_chain
)

add_test(NAME chain_state_kv_uaf COMMAND chain_state_kv_uaf_test)

set_tests_properties(chain_state_kv_uaf PROPERTIES
    TIMEOUT 60
    LABELS "unit;state;regression"
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(chain_storage_unit_test chain_storage_unit_test.c)
    target_include_directories(chain_storage_unit_test PRIVATE ${CELLFRAME_TEST_INCLUDES})
    target_link_libraries(chain_storage_unit_test dap_test dap_core dap_crypto
        dap_chain_common dap_chain -Wl,--start-group ${ORDER_SIGNATURE_ARCHIVES} -Wl,--end-group)
    add_test(NAME chain_storage_unit COMMAND chain_storage_unit_test)
    set_tests_properties(chain_storage_unit PROPERTIES TIMEOUT 60 LABELS "unit;state;regression")
endif()

# Stake delegation duplicate guard vs replay: the guard is a live-operation
# check keyed off dap_chain_net_is_replay(); this test pins that it rejects
# duplicates in ONLINE, yields in LOADING/SYNC_CHAINS, and that the hard
# blank-argument check is never bypassed (see stake_replay_guard_unit_test.c).
add_executable(stake_replay_guard_unit_test
    stake_replay_guard_unit_test.c
)

target_include_directories(stake_replay_guard_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_SOURCE_DIR}/modules/service/stake/include
)

target_link_libraries(stake_replay_guard_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
    dap_chain_net
    dap_chain_net_srv_stake
)

add_test(NAME stake_replay_guard_unit COMMAND stake_replay_guard_unit_test)

set_tests_properties(stake_replay_guard_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;stake;regression"
)

# Replay failure classification: a rejection is either a local loss (the chain
# carries the parent, this ledger does not) or a verdict the whole chain shares,
# and the snapshot report is built on that split. This test pins the cases that
# were wrong in the field - the intra-transaction double spend, the reference to
# a parent no chain carries, the double-spend losers, the inherited verdict of a
# hard-reject-list entry and the safe default (see replay_fail_class_unit_test.c).
add_executable(replay_fail_class_unit_test
    replay_fail_class_unit_test.c
)

target_include_directories(replay_fail_class_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
    ${CMAKE_CURRENT_SOURCE_DIR}/../fixtures
)

target_link_libraries(replay_fail_class_unit_test
    dap_test
    cellframe_test_fixtures
    dap_core
    dap_crypto
    dap_chain
    dap_chain_common
    dap_chain_net
    dap_chain_cs_dag
    dap_chain_cs_dag_poa
    dap_chain_cs_none
)

add_test(NAME replay_fail_class_unit COMMAND replay_fail_class_unit_test)

set_tests_properties(replay_fail_class_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;ledger;replay;regression"
)

# Activation-interval parser for the consensus-version decree: the command turns
# "switch in 7 days" into an activation block height, and a misparse would schedule
# a consensus change at the wrong chain position (see esbocs_interval_unit_test.c).
add_executable(esbocs_interval_unit_test
    esbocs_interval_unit_test.c
)

target_include_directories(esbocs_interval_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(esbocs_interval_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
)

add_test(NAME esbocs_interval_unit COMMAND esbocs_interval_unit_test)

set_tests_properties(esbocs_interval_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;esbocs;consensus;regression"
)

# Consensus-era decision: the single answer every pre-v2-vs-corrected-check rule
# asks. Pure function, so every branch is pinned without a live consensus chain
# (see esbocs_era_unit_test.c).
add_executable(esbocs_era_unit_test
    esbocs_era_unit_test.c
)

target_include_directories(esbocs_era_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(esbocs_era_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
)

add_test(NAME esbocs_era_unit COMMAND esbocs_era_unit_test)

set_tests_properties(esbocs_era_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;esbocs;consensus;regression"
)

# Snapshot payload layout of the consensus state: a payload keeps the header size of
# the format version that wrote it, and reading an old one with the wrong size makes
# the whole snapshot unusable (see esbocs_state_unit_test.c).
add_executable(esbocs_state_unit_test
    esbocs_state_unit_test.c
)

target_include_directories(esbocs_state_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(esbocs_state_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
)

add_test(NAME esbocs_state_unit COMMAND esbocs_state_unit_test)

set_tests_properties(esbocs_state_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;esbocs;consensus;regression"
)


# Universal versioned protocol rule table: table contract, pre-v2-vs-v2 rule
# activation, scalar fallback and multi-era selection (see protocol_rule_unit_test.c).
add_executable(protocol_rule_unit_test
    protocol_rule_unit_test.c
)

target_include_directories(protocol_rule_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(protocol_rule_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_chain_common
)

add_test(NAME protocol_rule_unit COMMAND protocol_rule_unit_test)

set_tests_properties(protocol_rule_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;protocol;consensus;regression"
)

# Node-record validation, snapshot-tip hash match and configured bootstrap host
# iteration: the pure helpers behind the node-list hardening and snapshot race
# fix (see node_info_record_unit_test.c).
add_executable(node_info_record_unit_test
    node_info_record_unit_test.c
)

target_include_directories(node_info_record_unit_test PRIVATE
    ${CELLFRAME_TEST_INCLUDES}
)

target_link_libraries(node_info_record_unit_test
    dap_test
    dap_core
    dap_crypto
    dap_io
    dap_chain_common
)

add_test(NAME node_info_record_unit COMMAND node_info_record_unit_test)

set_tests_properties(node_info_record_unit PROPERTIES
    TIMEOUT 60
    LABELS "unit;node-list;snapshot;regression"
)
