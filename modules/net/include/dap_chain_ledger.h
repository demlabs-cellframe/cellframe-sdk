/*
 * Authors:
 * Dmitriy A. Gearasimov <gerasimov.dmitriy@demlabs.net>
 * Alexander Lysikov <alexander.lysikov@demlabs.net>
 * DeM Labs Inc.   https://demlabs.net
 * DeM Labs Open source community https://github.com/demlabsinc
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

#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "dap_common.h"
#include "dap_hash.h"
#include "dap_list.h"
#include "dap_math_ops.h"
#include "dap_chain_common.h"
#include "dap_chain_datum_token.h"
#include "dap_chain_datum_tx.h"
#include "dap_chain_datum_tx_in_ems.h"
#include "dap_chain_datum_tx_items.h"
#include "dap_chain_net.h"
#include "dap_chain_ledger_tx.h"
#include "dap_chain_ledger_item.h"

#define DAP_CHAIN_NET_SRV_TRANSFER_ID 0x09
#define DAP_CHAIN_NET_SRV_BLOCK_REWARD_ID 0x08
#define DAP_CHAIN_NET_SRV_EVENT_ID 0xA0

typedef struct dap_ledger {
    dap_chain_net_t *net;
    void *_internal;
} dap_ledger_t;

typedef struct dap_ledger_locked_out {
    dap_chain_addr_t addr;
    uint256_t value;
    char ticker[DAP_CHAIN_TICKER_SIZE_MAX];
    dap_time_t unlock_time;
    struct dap_ledger_locked_out *next;
} dap_ledger_locked_out_t;

/**
 * @brief Error codes for accepting a transaction to the ledger.
 */
typedef enum dap_ledger_check_error {
    DAP_LEDGER_CHECK_OK = 0,
    DAP_LEDGER_CHECK_INVALID_ARGS,
    DAP_LEDGER_CHECK_INVALID_SIZE,
    DAP_LEDGER_CHECK_ALREADY_CACHED,
    DAP_LEDGER_CHECK_PARSE_ERROR,
    DAP_LEDGER_CHECK_APPLY_ERROR,
    DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY,
    DAP_LEDGER_CHECK_INTEGER_OVERFLOW,
    DAP_LEDGER_CHECK_NOT_ENOUGH_VALID_SIGNS,
    DAP_LEDGER_CHECK_TICKER_NOT_FOUND,
    DAP_LEDGER_CHECK_ZERO_VALUE,
    DAP_LEDGER_CHECK_ADDR_FORBIDDEN,
    DAP_LEDGER_CHECK_WHITELISTED,
    /* TX check return codes */
    DAP_LEDGER_TX_CHECK_IN_EMS_ALREADY_USED,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_IN_EMS_ALREADY_USED,
    DAP_LEDGER_TX_CHECK_EMISSION_NOT_FOUND,
    DAP_LEDGER_TX_CHECK_TX_NO_VALID_INPUTS,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_INVALID_TOKEN,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_NO_OUT_COND_FOR_IN_EMS,
    DAP_LEDGER_TX_CHECK_NO_OUT_EXT_FOR_GIRDLED_IN_EMS,
    DAP_LEDGER_TX_CHECK_NO_OUT_ITEMS_FOR_BASE_TX,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_UNEXPECTED_VALUE,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_OTHER_TICKER_EXPECTED,
    DAP_LEDGER_TX_CHECK_OUT_ITEM_ALREADY_USED,
    DAP_LEDGER_TX_CHECK_PREV_TX_NOT_FOUND,
    DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_NOT_FOUND,
    DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_MISSTYPED,
    DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_LOCKED,
    DAP_LEDGER_TX_CHECK_PKEY_HASHES_DONT_MATCH,
    DAP_LEDGER_TX_CHECK_PREV_OUT_ALREADY_USED_IN_CURRENT_TX,
    DAP_LEDGER_TX_CHECK_NO_VERIFICATOR_SET,
    DAP_LEDGER_TX_CHECK_VERIFICATOR_CHECK_FAILURE,
    DAP_LEDGER_TX_CHECK_SUM_INS_NOT_EQUAL_SUM_OUTS,
    DAP_LEDGER_TX_CHECK_REWARD_ITEM_ALREADY_USED,
    DAP_LEDGER_TX_CHECK_REWARD_ITEM_ILLEGAL,
    // The claim may be perfectly valid, but this node cannot value the rewarded
    // block right now (its parent body is absent from the restored index). A
    // verdict must not be invented: the datum is a local loss, not a network one.
    DAP_LEDGER_TX_CHECK_REWARD_UNAVAILABLE,
    DAP_LEDGER_TX_CHECK_NO_MAIN_TICKER,
    DAP_LEDGER_TX_CHECK_UNEXPECTED_TOKENIZED_OUT,
    DAP_LEDGER_TX_CHECK_NOT_ENOUGH_FEE,
    DAP_LEDGER_TX_CHECK_NOT_ENOUGH_TAX,
    DAP_LEDGER_TX_CHECK_FOR_REMOVING_CANT_FIND_TX,
    DAP_LEDGER_TX_CHECK_TIMELOCK_ILLEGAL,
    DAP_LEDGER_TX_CHECK_EVENT_VERIFY_FAILURE,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_LEGACY_FORBIDDEN,
    DAP_LEDGER_TX_CHECK_OUT_ITEM_BLOCKED,
    DAP_LEDGER_TX_CHECK_ARBITRAGE_NOT_AUTHORIZED,
    /* Emisssion check return codes */
    DAP_LEDGER_EMISSION_CHECK_VALUE_EXCEEDS_CURRENT_SUPPLY,
    DAP_LEDGER_EMISSION_CHECK_LEGACY_FORBIDDEN,
    /* Token declaration/update return codes */
    DAP_LEDGER_TOKEN_ADD_CHECK_NOT_ENOUGH_UNIQUE_SIGNS,
    DAP_LEDGER_TOKEN_ADD_CHECK_LEGACY_FORBIDDEN,
    DAP_LEDGER_TOKEN_UPDATE_CHECK_IRREVERSIBLE_FLAGS_VIOLATION,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_INVALID_SUPPLY,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_INVALID_ADDR,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_ADDR_MISMATCH,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_PKEY_MISMATCH,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_FORBIDDEN,
    DAP_LEDGER_TOKEN_ADD_CHECK_TSD_OTHER_TICKER_EXPECTED,
    DAP_LEDGER_TX_CHECK_MULTIPLE_OUTS_TO_OTHER_NET,
    DAP_LEDGER_TX_CHECK_INVALID_ADDR_TYPE,
    /* Girdled stake-lock emission guards */
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_EMIT_FLAG_REQUIRED,
    DAP_LEDGER_TX_CHECK_STAKE_LOCK_GIRDLED_BASE_TX_CONFLICT,
    /* Local emergency, never a chain verdict: the ledger knows the previous
     * transaction but cannot produce its datum body (a snapshot started with an
     * incomplete index). Must never be reported as PREV_TX_NOT_FOUND - that one
     * is a shared network verdict, this one means OUR index is broken. */
    DAP_LEDGER_TX_CHECK_PREV_DATUM_UNAVAILABLE
} dap_ledger_check_error_t;

typedef struct dap_ledger_datum_iter {
    dap_chain_net_t *net;
    dap_chain_datum_tx_t *cur;
    dap_chain_hash_fast_t cur_hash;
    bool is_unspent;
    int ret_code;
    void *cur_ledger_tx_item;
} dap_ledger_datum_iter_t;

typedef struct dap_ledger_datum_iter_data {
    char token_ticker[DAP_CHAIN_TICKER_SIZE_MAX];
    uint32_t action;
    dap_chain_net_srv_uid_t uid;
    dap_hash_fast_t atom_hash;
} dap_ledger_datum_iter_data_t;

//Change this UUID to automatically reload ledger cache on next node startup
#define DAP_LEDGER_CACHE_RELOAD_ONCE_UUID "0c92b759-a565-448f-b8bd-99103dacf7fc"

// Checks the emission of the token, usualy on zero chain
#define DAP_LEDGER_CHECK_TOKEN_EMISSION     0x0001

// Check double spending in local cell
#define DAP_LEDGER_CHECK_LOCAL_DS           0x0002

// Check the double spending in all cells
#define DAP_LEDGER_CHECK_CELLS_DS           0x0100

#define DAP_LEDGER_CACHE_ENABLED            0x0200

#define DAP_LEDGER_MAPPED                   0x0400

#define DAP_LEDGER_THRESHOLD_ENABLED        0x0800

// UTXO blocking history display defaults
#define DAP_LEDGER_UTXO_HISTORY_DEFAULT_LIMIT   10      ///< Default number of history items to display in token info

// Error code for no previous transaction (for stay in mempool)
#define DAP_CHAIN_CS_VERIFY_CODE_TX_NO_PREVIOUS     DAP_LEDGER_TX_CHECK_PREV_TX_NOT_FOUND
// Error code for no emission for a transaction (for stay in mempool)
#define DAP_CHAIN_CS_VERIFY_CODE_TX_NO_EMISSION     DAP_LEDGER_TX_CHECK_EMISSION_NOT_FOUND
// Error code for not enough valid emission signs (for stay in mempool)
#define DAP_CHAIN_CS_VERIFY_CODE_NOT_ENOUGH_SIGNS   DAP_LEDGER_CHECK_NOT_ENOUGH_VALID_SIGNS
// Error code for shared funds tx already in mempool (for stay in mempool)
#define DAP_CHAIN_CS_VERIFY_CODE_SHARED_FUNDS_TX_IN_MEMPOOL -1200
// Error code for no decree for anchor (for stay in mempool)
#define DAP_CHAIN_CS_VERIFY_CODE_NO_DECREE          -1113

#define DAP_LEDGER_TOKENS_STR              "tokens"
#define DAP_LEDGER_EMISSIONS_STR           "emissions"
#define DAP_LEDGER_STAKE_LOCK_STR          "stake_lock"
#define DAP_LEDGER_TXS_STR                 "txs"
#define DAP_LEDGER_SPENT_TXS_STR           "spent_txs"
#define DAP_LEDGER_BALANCES_STR            "balances"

#ifdef __cplusplus
extern "C" {
#endif

DAP_STATIC_INLINE const char *dap_ledger_check_error_str(dap_ledger_check_error_t a_error)
{
    switch (a_error) {
    case DAP_LEDGER_CHECK_OK: return "No error";
    case DAP_LEDGER_CHECK_INVALID_ARGS: return "Invalid arguments";
    case DAP_LEDGER_CHECK_INVALID_SIZE: return "Incorrect size of datum or datum's content";
    case DAP_LEDGER_CHECK_ALREADY_CACHED: return "Datum already cached in ledger";
    case DAP_LEDGER_CHECK_PARSE_ERROR: return "Incorrect datum interrnal structure, can't pasre it";
    case DAP_LEDGER_CHECK_APPLY_ERROR: return "Datum can't be applied";
    case DAP_LEDGER_CHECK_NOT_ENOUGH_MEMORY: return "Not enough memory";
    case DAP_LEDGER_CHECK_INTEGER_OVERFLOW: return "Incorrect datum values relationship lead to integer overflow, can't process";
    case DAP_LEDGER_CHECK_NOT_ENOUGH_VALID_SIGNS: return "No enough valid signatures in datum";
    case DAP_LEDGER_CHECK_TICKER_NOT_FOUND: return "Can't find specified token ticker";
    case DAP_LEDGER_CHECK_ZERO_VALUE: return "Unacceptable zero value";
    case DAP_LEDGER_CHECK_ADDR_FORBIDDEN: return "Specified address is forbidden";
    case DAP_LEDGER_CHECK_WHITELISTED: return "Datum is in hard accept list";
    /* TX check return codes */
    case DAP_LEDGER_TX_CHECK_IN_EMS_ALREADY_USED: return "Double spend attempt for emission";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_IN_EMS_ALREADY_USED: return "Double spend attempt for stake-lock emission";
    case DAP_LEDGER_TX_CHECK_EMISSION_NOT_FOUND: return "Specified emission not found in ledger";
    case DAP_LEDGER_TX_CHECK_TX_NO_VALID_INPUTS: return "Transaction has no valid inputs, can't process";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_INVALID_TOKEN: return "Incorrect deledated token specified in stake-lock transaction";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_NO_OUT_COND_FOR_IN_EMS: return "Condtional output for stake-lock emission not found";
    case DAP_LEDGER_TX_CHECK_NO_OUT_EXT_FOR_GIRDLED_IN_EMS: return "Tokenized output for stake-lock girdled emission not found";
    case DAP_LEDGER_TX_CHECK_NO_OUT_ITEMS_FOR_BASE_TX: return "Output for basic transaction not found";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_UNEXPECTED_VALUE: return "Incorrect value for stake-lock emission, should be stake * rate";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_OTHER_TICKER_EXPECTED: return "Incorrect token ticker for stake-lock emission";
    case DAP_LEDGER_TX_CHECK_OUT_ITEM_ALREADY_USED: return "Double spend attempt for transaction output";
    case DAP_LEDGER_TX_CHECK_PREV_TX_NOT_FOUND: return "No previous transaction found";
    case DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_NOT_FOUND: return "Specified output number not found in previous transaction";
    case DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_MISSTYPED: return "Previuos transaction output has unknown type, possible ledger corruption";
    case DAP_LEDGER_TX_CHECK_PREV_OUT_ITEM_LOCKED: return "Trying to spend locked transaction output before unlock time";
    case DAP_LEDGER_TX_CHECK_PKEY_HASHES_DONT_MATCH: return "Trying to spend transaction output from wrongful wallet";
    case DAP_LEDGER_TX_CHECK_PREV_OUT_ALREADY_USED_IN_CURRENT_TX: return "Double spend attempt within single transaction";
    case DAP_LEDGER_TX_CHECK_NO_VERIFICATOR_SET: return "No verificator found for specified conditional ipnput";
    case DAP_LEDGER_TX_CHECK_VERIFICATOR_CHECK_FAILURE: return "Verificator check return error";
    case DAP_LEDGER_TX_CHECK_SUM_INS_NOT_EQUAL_SUM_OUTS: return "Sum of transaction outputs isn't equal to sum of its inputs";
    case DAP_LEDGER_TX_CHECK_REWARD_ITEM_ALREADY_USED: return "Double spend attempt for reward";
    case DAP_LEDGER_TX_CHECK_REWARD_ITEM_ILLEGAL: return "Wrongful reward item in transaction";
    case DAP_LEDGER_TX_CHECK_REWARD_UNAVAILABLE: return "Reward value is unavailable in the local ledger state";
    case DAP_LEDGER_TX_CHECK_NO_MAIN_TICKER: return "Can't calculate main ticker found for transaction";
    case DAP_LEDGER_TX_CHECK_UNEXPECTED_TOKENIZED_OUT: return "Tokenized out is forbidden for single-channel transactions";
    case DAP_LEDGER_TX_CHECK_NOT_ENOUGH_FEE: return "Not enough network fee for transaction processing";
    case DAP_LEDGER_TX_CHECK_NOT_ENOUGH_TAX: return "Not enough sovereign tax provided with current transaction";
    case DAP_LEDGER_TX_CHECK_FOR_REMOVING_CANT_FIND_TX: return "Can't find tx in ledger for removing.";
    case DAP_LEDGER_TX_CHECK_MULTIPLE_OUTS_TO_OTHER_NET: return "The transaction was rejected because it contains multiple outputs to other networks.";
    case DAP_LEDGER_TX_CHECK_TIMELOCK_ILLEGAL: return "Usage of timed locked out is forbidden for this tx";
    case DAP_LEDGER_TX_CHECK_EVENT_VERIFY_FAILURE: return "Event verification failure";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_LEGACY_FORBIDDEN: return "Legacy stakes are not accepted from mempool anymore!";
    case DAP_LEDGER_TX_CHECK_OUT_ITEM_BLOCKED: return "Transaction output is blocked in UTXO blocklist for this token";
    case DAP_LEDGER_TX_CHECK_ARBITRAGE_NOT_AUTHORIZED: return "Arbitrage transaction not authorized: invalid owner signature or arbitrage disabled for token";
    case DAP_LEDGER_TX_CHECK_INVALID_ADDR_TYPE: return "Standard output cannot target a non-regular address type";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_EMIT_FLAG_REQUIRED: return "Self-minting stake-lock condition must carry the EMIT flag";
    case DAP_LEDGER_TX_CHECK_STAKE_LOCK_GIRDLED_BASE_TX_CONFLICT: return "Self-minting stake-lock TX must not register itself as a base TX for a later mint";
    case DAP_LEDGER_TX_CHECK_PREV_DATUM_UNAVAILABLE: return "Previous transaction is known to the ledger but its datum is unavailable (ledger index degraded)";
    /* Emisssion check return codes */
    case DAP_LEDGER_EMISSION_CHECK_VALUE_EXCEEDS_CURRENT_SUPPLY: return "Value of emission execeeds current token supply";
    case DAP_LEDGER_EMISSION_CHECK_LEGACY_FORBIDDEN: return "Legacy type of emissions are present for old chains comliance only";
    /* Token declaration/update return codes */
    case DAP_LEDGER_TOKEN_ADD_CHECK_NOT_ENOUGH_UNIQUE_SIGNS: return "Not all token signs is unique";
    case DAP_LEDGER_TOKEN_ADD_CHECK_LEGACY_FORBIDDEN: return "Legacy type of tokens are present for old chains comliance only";
    case DAP_LEDGER_TOKEN_UPDATE_CHECK_IRREVERSIBLE_FLAGS_VIOLATION: return "Attempt to unset irreversible flags (UTXO_BLOCKING_DISABLED, UTXO_ARBITRAGE_TX_DISABLED, UTXO_DISABLE_ADDRESS_SENDER_BLOCKING, UTXO_DISABLE_ADDRESS_RECEIVER_BLOCKING)";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_INVALID_SUPPLY: return "Specified supply must be greater than current one";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_INVALID_ADDR: return "Specified address has invalid format";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_ADDR_MISMATCH: return "Specified address can't be processed cause double (for adding) or absent (for removing)";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_PKEY_MISMATCH: return "Specified public key or its hash can't be processed cause double (for adding) or absent (for removing)";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_FORBIDDEN: return "Specified TSD section type is not allowed in datum token of specified type";
    case DAP_LEDGER_TOKEN_ADD_CHECK_TSD_OTHER_TICKER_EXPECTED: return "Incorrect token ticker for delegated token";
    default: return "Unknown error";
    }
}


typedef int (*dap_ledger_verificator_callback_t)(dap_ledger_t *a_ledger, dap_chain_tx_out_cond_t *a_tx_out_cond, dap_chain_datum_tx_t *a_tx_in, bool a_owner, bool a_check_for_apply);
typedef void (*dap_ledger_updater_callback_t)(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx_in, dap_hash_fast_t *a_tx_in_hash, dap_chain_tx_out_cond_t *a_prev_cond);
typedef void (*dap_ledger_delete_callback_t)(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx_in, dap_chain_tx_out_cond_t *a_prev_cond);
// Callback types moved to dap_chain_ledger_tx.h to avoid circular dependencies

typedef struct dap_chain_net dap_chain_net_t;
typedef int (*dap_chain_ledger_voting_callback_t)(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx, dap_hash_fast_t *a_tx_hash, bool a_apply);
typedef bool (*dap_chain_ledger_voting_delete_callback_t)(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_type, dap_chain_datum_tx_t *a_tx);
typedef bool (*dap_ledger_tag_check_callback_t)(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, dap_chain_datum_tx_item_groups_t *a_items_grp, dap_chain_tx_tag_action_type_t *a_action);
typedef struct json_object *(*dap_ledger_srv_tx_to_json_callback_t)(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx,
                                                                     dap_hash_fast_t *a_tx_hash, const dap_chain_addr_t *a_addr,
                                                                     const char *a_hash_out_type);



int dap_ledger_init();
void dap_ledger_deinit();

dap_ledger_t *dap_ledger_create(dap_chain_net_t *a_net, uint16_t a_flags);

// Remove dap_ledger_t structure
void dap_ledger_handle_free(dap_ledger_t *a_ledger);

// Load ledger from mempool
//int dap_ledger_load(const char *a_net_name, const char *a_chain_name);

void dap_ledger_set_local_cell_id(dap_ledger_t *a_ledger, dap_chain_cell_id_t a_local_cell_id);

int dap_ledger_cache_reset(dap_ledger_t *a_ledger);

DAP_STATIC_INLINE char *dap_ledger_get_gdb_group(dap_ledger_t *a_ledger, const char *a_suffix)
{
    return a_ledger && *a_ledger->net->pub.name && a_suffix
            ? dap_strdup_printf("local.ledger-cache.%s.%s", a_ledger->net->pub.name, a_suffix)
            : NULL;
}

/**
 * Add new transaction to the cache
 *
 * return 1 OK, -1 error
 */
int dap_ledger_tx_add(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, dap_hash_fast_t *a_tx_hash, bool a_from_threshold, dap_ledger_datum_iter_data_t *a_datum_index_data);
int dap_ledger_tx_load(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, dap_chain_hash_fast_t *a_tx_hash, dap_ledger_datum_iter_data_t *a_datum_index_data);
/**
 * @brief Attach the datum body to a snapshot-restored ledger item WITHOUT running
 *        any check, and report whether the ledger carries the transaction at all.
 *
 *        With a complete snapshot the ledger already holds the verdict for every
 *        transaction of the covered blocks, so re-applying such a datum can only
 *        reproduce the decision taken when the snapshot was written, while the
 *        checks it runs (HAL/HRL, token permissions, signatures, double-spend
 *        lookups) are exactly what a cache start exists to avoid. The scan still
 *        owes the restored items their datum bodies, and this is that step.
 *
 * @return true when the item is in the ledger (its body is attached now if it was
 *         missing), false when the ledger does not carry this transaction.
 */
bool dap_ledger_tx_attach_restored(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, dap_chain_hash_fast_t *a_tx_hash);
int dap_ledger_tx_remove(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, dap_hash_fast_t *a_tx_hash);

int dap_ledger_tx_add_check(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, size_t a_datum_size, dap_hash_fast_t *a_datum_hash);

/**
 * Check token ticker existance
 *
 */

dap_chain_datum_token_t *dap_ledger_token_ticker_check(dap_ledger_t * a_ledger, const char *a_token_ticker);

/**
 * Add new token datum
 *
 */

int dap_ledger_token_add(dap_ledger_t *a_ledger, byte_t *a_token, size_t a_token_size, dap_time_t a_creation_time);
// Restores a declaration that this ledger itself persisted (snapshot section or the
// GlobalDB token cache): the signature was verified before that record was written,
// so only the structural checks run here - see the definition for why re-verifying
// rejected every legacy declaration on restore.
int dap_ledger_token_restore(dap_ledger_t *a_ledger, byte_t *a_token, size_t a_token_size, dap_time_t a_creation_time);
int dap_ledger_token_load(dap_ledger_t *a_ledger, byte_t *a_token, size_t a_token_size, dap_time_t a_creation_time);
int dap_ledger_token_add_check(dap_ledger_t *a_ledger, byte_t *a_token, size_t a_token_size);
json_object *dap_ledger_token_info(dap_ledger_t *a_ledger, size_t a_limit, size_t a_offset, int a_version, int a_history_limit);
json_object *dap_ledger_token_info_by_name(dap_ledger_t *a_ledger, const char *a_token_ticker, int a_version, int a_history_limit);

// Get all token-declarations
dap_list_t* dap_ledger_token_decl_all(dap_ledger_t *a_ledger);

json_object *dap_ledger_threshold_info(dap_ledger_t *a_ledger, size_t a_limit, size_t a_offset, dap_hash_fast_t *a_threshold_hash, bool a_head, int a_version);
json_object *dap_ledger_balance_info(dap_ledger_t *a_ledger, size_t a_limit, size_t a_offset, bool a_head, int a_version);

size_t dap_ledger_token_get_auth_signs_valid(dap_ledger_t *a_ledger, const char *a_token_ticker);
size_t dap_ledger_token_get_auth_signs_total(dap_ledger_t *a_ledger, const char *a_token_ticker);
dap_list_t *dap_ledger_token_get_auth_pkeys_hashes(dap_ledger_t *a_ledger, const char *a_token_ticker);
uint256_t dap_ledger_token_get_emission_rate(dap_ledger_t *a_ledger, const char *a_token_ticker);
uint32_t dap_ledger_token_get_flags(dap_ledger_t *a_ledger, const char *a_token_ticker);

/**
 * Add token emission datum
 */
int dap_ledger_token_emission_add(dap_ledger_t *a_ledger, byte_t *a_token_emission, size_t a_token_emission_size, dap_hash_fast_t *a_emission_hash);
int dap_ledger_token_emission_load(dap_ledger_t *a_ledger, byte_t *a_token_emission, size_t a_token_emission_size, dap_hash_fast_t *a_token_emission_hash);

// Checking a new transaction before adding to the cache
int dap_ledger_token_emission_add_check(dap_ledger_t *a_ledger, byte_t *a_token_emission, size_t a_token_emission_size, dap_chain_hash_fast_t *a_emission_hash);

/* Add stake-lock item */
int dap_ledger_emission_for_stake_lock_item_add(dap_ledger_t *a_ledger, const dap_chain_hash_fast_t *a_tx_hash);

dap_chain_datum_token_emission_t *dap_ledger_token_emission_find(dap_ledger_t *a_ledger, const dap_chain_hash_fast_t *a_token_emission_hash);

/**
 * @brief Get first emission hash for token
 * @param a_ledger Ledger instance
 * @param a_token_ticker Token ticker
 * @param a_emission_hash Output parameter for emission hash
 * @return true if emission found, false otherwise
 */
bool dap_ledger_token_get_first_emission_hash(dap_ledger_t *a_ledger, const char *a_token_ticker, dap_chain_hash_fast_t *a_emission_hash);

const char* dap_ledger_tx_get_token_ticker_by_hash(dap_ledger_t *a_ledger,dap_chain_hash_fast_t *a_tx_hash);

void dap_ledger_addr_get_token_ticker_all_deprecated(dap_ledger_t *a_ledger, dap_chain_addr_t * a_addr,
        char *** a_tickers, size_t * a_tickers_size);

void dap_ledger_addr_get_token_ticker_all(dap_ledger_t *a_ledger, dap_chain_addr_t * a_addr,
        char *** a_tickers, size_t * a_tickers_size);

const char *dap_ledger_get_description_by_ticker(dap_ledger_t *a_ledger, const char *a_token_ticker);

bool dap_ledger_tx_poa_signed(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx);

//TX service-tags
bool dap_ledger_deduct_tx_tag(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, char **a_service_name, dap_chain_net_srv_uid_t *uid, dap_chain_tx_tag_action_type_t *action);
const char *dap_ledger_tx_action_str(dap_chain_tx_tag_action_type_t a_tag);
dap_chain_tx_tag_action_type_t dap_ledger_tx_action_str_to_action_t(const char *a_str);
const char *dap_ledger_tx_tag_str_by_uid(dap_chain_net_srv_uid_t a_service_uid);

bool dap_ledger_tx_service_info(dap_ledger_t *a_ledger, dap_hash_fast_t *a_tx_hash, 
                                dap_chain_net_srv_uid_t *a_uid, char **a_service_name,  dap_chain_tx_tag_action_type_t *a_action);


int dap_ledger_service_add(dap_chain_net_srv_uid_t a_uid, char *tag_str, dap_ledger_tag_check_callback_t a_callback);
int dap_ledger_service_tx_to_json_set(dap_chain_net_srv_uid_t a_uid, dap_ledger_srv_tx_to_json_callback_t a_callback);
struct json_object *dap_ledger_service_tx_to_json(dap_chain_net_srv_uid_t a_uid, dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx,
                                                   dap_hash_fast_t *a_tx_hash, const dap_chain_addr_t *a_addr, const char *a_hash_out_type);

dap_chain_token_ticker_str_t dap_ledger_tx_calculate_main_ticker_(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx, int *a_ledger_rc);
#define dap_ledger_tx_calculate_main_ticker(l, tx, rc) dap_ledger_tx_calculate_main_ticker_(l, tx, rc).s

/**
 * Delete all transactions from the cache
 */
void dap_ledger_purge(dap_ledger_t *a_ledger, bool a_preserve_db);

/**
 * Return number transactions from the cache
 */
unsigned dap_ledger_count(dap_ledger_t *a_ledger);
uint64_t dap_ledger_count_from_to(dap_ledger_t * a_ledger, dap_nanotime_t a_ts_from, dap_nanotime_t a_ts_to);

/**
 * Check whether used 'out' items
 */
bool dap_ledger_tx_hash_is_used_out_item(dap_ledger_t *a_ledger, dap_chain_hash_fast_t *a_tx_hash, int a_idx_out, dap_hash_fast_t *a_out_spender);

bool dap_ledger_tx_is_used_out_item(dap_ledger_t *a_ledger, dap_ledger_datum_iter_t *a_iter, int a_idx_out, dap_hash_fast_t *a_out_spender);
/**
 * Retun true if reward was collected before
 */
bool dap_ledger_is_used_reward(dap_ledger_t *a_ledger, dap_hash_fast_t *a_block_hash, dap_hash_fast_t *a_sign_pkey_hash);

/**
 * Calculate balance of addr
 *
 */
uint256_t dap_ledger_calc_balance(dap_ledger_t *a_ledger, const dap_chain_addr_t *a_addr,
        const char *a_token_ticker);

uint256_t dap_ledger_calc_balance_full(dap_ledger_t *a_ledger, const dap_chain_addr_t *a_addr,
            const char *a_token_ticker);

dap_ledger_locked_out_t *dap_ledger_get_locked_values(dap_ledger_t *a_ledger, dap_chain_addr_t *a_addr);

/**
 * Get transaction in the cache by hash
 *
 * return transaction, or NULL if transaction not found in the cache
 */
dap_chain_datum_tx_t *dap_ledger_tx_find_datum_by_hash( dap_ledger_t *a_ledger, const dap_chain_hash_fast_t *a_tx_hash,
                                                        dap_ledger_tx_item_t **a_item_out, bool a_unspent_only );

// Whether the ledger already tracks this transaction (datum attached or not).
// Restored items carry no datum until it is attached lazily, so the datum lookup
// above cannot answer this.
bool dap_ledger_tx_is_known(dap_ledger_t *a_ledger, const dap_hash_fast_t *a_tx_hash);

#define dap_ledger_tx_find_by_hash(a_ledger, a_tx_hash) \
    dap_ledger_tx_find_datum_by_hash(a_ledger, a_tx_hash, NULL, false)
#define dap_ledger_tx_unspent_find_by_hash(a_ledger, a_tx_hash) \
    dap_ledger_tx_find_datum_by_hash(a_ledger, a_tx_hash, NULL, true)
    
dap_hash_fast_t dap_ledger_get_final_chain_tx_hash(dap_ledger_t *a_ledger, dap_chain_tx_item_type_t a_cond_type, dap_chain_hash_fast_t *a_tx_hash, bool a_unspent_only);
dap_hash_fast_t dap_ledger_get_first_chain_tx_hash(dap_ledger_t *a_ledger, dap_chain_datum_tx_t * a_tx, dap_chain_tx_out_cond_subtype_t a_cond_type);
dap_hash_fast_t dap_ledger_get_first_chain_tx_hash_ex(dap_ledger_t *a_ledger, dap_chain_datum_tx_t *a_tx,
                                                      dap_chain_tx_out_cond_subtype_t a_cond_type,
                                                      dap_chain_tx_out_cond_t **a_out_cond);

 // Get the transaction in the cache by the addr in out item
dap_chain_datum_tx_t* dap_ledger_tx_find_by_addr(dap_ledger_t *a_ledger, const char *a_token,
                                                 const dap_chain_addr_t *a_addr, dap_chain_hash_fast_t *a_tx_first_hash, bool a_unspent_only);

dap_list_t *dap_ledger_get_list_tx_outs_unspent_by_addr(dap_ledger_t *a_ledger, const char *a_token,
        const dap_chain_addr_t *a_addr, const uint256_t *a_limit, uint256_t *a_out_value,
        bool a_cond_only, dap_chain_tx_out_cond_subtype_t a_cond_subtype, bool a_mempool_check,
        bool a_skip_blocklist);

// One unspent output of an address, with the details a per-address index needs
// to store it (not just hash+index). a_out_type is a TX_ITEM_TYPE_* value,
// a_ts_unlock the OUT_STD unlock time (0 when the output has none).
typedef void (*dap_ledger_unspent_out_cb_t)(void *a_arg, const dap_chain_hash_fast_t *a_tx_hash,
        uint32_t a_out_idx, uint8_t a_out_type, dap_time_t a_ts_unlock,
        const char *a_token_ticker, const uint256_t *a_value);

// Walks the ledger's in-memory index once and reports every unspent output of
// a_addr (optionally filtered by token). One in-memory pass, no disk I/O: this
// is the primitive for filling a per-address cache after a miss, so the next
// lookup - including an empty one - is answered from that cache instead of
// scanning the ledger again. Returns the number of outputs reported.
uint64_t dap_ledger_foreach_unspent_out_by_addr(dap_ledger_t *a_ledger, const char *a_token,
        const dap_chain_addr_t *a_addr, dap_ledger_unspent_out_cb_t a_cb, void *a_arg);

bool dap_ledger_tx_check_recipient(dap_ledger_t* a_ledger, dap_chain_hash_fast_t* a_tx_prev_hash, dap_chain_addr_t *a_addr);

// Get all transactions from the cache with the specified out_cond items
dap_list_t* dap_ledger_tx_cache_find_out_cond_all(dap_ledger_t *a_ledger, dap_chain_net_srv_uid_t a_srv_uid);

// Count cached transactions carrying the given service tag (works on
// snapshot-restored items without datums; the tag is part of the cached record)
uint64_t dap_ledger_tx_cache_count_by_service_tag(dap_ledger_t *a_ledger, dap_chain_net_srv_uid_t a_srv_uid);

dap_chain_tx_out_cond_t *dap_ledger_out_cond_unspent_find_by_addr(dap_ledger_t *a_ledger, const char *a_token, dap_chain_tx_out_cond_subtype_t a_subtype,
                                                                  const dap_chain_addr_t *a_addr, dap_chain_hash_fast_t *a_tx_first_hash, int *a_out_idx);

// Get the list of 'out' items from previous transactions with summary value >= than a_value_need
// Put this summary value to a_value_transfer

DAP_STATIC_INLINE dap_list_t *dap_ledger_get_list_tx_outs_with_val_mempool_check(dap_ledger_t *a_ledger, const char *a_token_ticker, const dap_chain_addr_t *a_addr_from,
                                                       uint256_t a_value_need, uint256_t *a_value_transfer, bool a_mempool_check)
{
    return dap_ledger_get_list_tx_outs_unspent_by_addr(a_ledger, a_token_ticker, a_addr_from, &a_value_need, a_value_transfer, false, 0, a_mempool_check, false);
}

/**
 * @brief UTXO selection bypassing blocklist (for arbitrage transactions) with ledger fallback
 */
DAP_STATIC_INLINE dap_list_t *dap_ledger_get_list_tx_outs_with_val_skip_blocklist(dap_ledger_t *a_ledger, const char *a_token_ticker, const dap_chain_addr_t *a_addr_from,
                                                       uint256_t a_value_need, uint256_t *a_value_transfer)
{
    return dap_ledger_get_list_tx_outs_unspent_by_addr(a_ledger, a_token_ticker, a_addr_from, &a_value_need, a_value_transfer, false, 0, true, true);
}

DAP_STATIC_INLINE dap_list_t *dap_ledger_get_list_tx_outs_mempool_check(dap_ledger_t *a_ledger, const char *a_token_ticker, const dap_chain_addr_t *a_addr_from,
                                        uint256_t *a_value_transfer, bool a_mempool_check)
{
    return dap_ledger_get_list_tx_outs_unspent_by_addr(a_ledger, a_token_ticker, a_addr_from, NULL, a_value_transfer, false, 0, a_mempool_check, false);
}

DAP_STATIC_INLINE dap_list_t *dap_ledger_get_list_tx_outs_with_val(dap_ledger_t *a_ledger, const char *a_token_ticker, const dap_chain_addr_t *a_addr_from,
                                                       uint256_t a_value_need, uint256_t *a_value_transfer)
{
    return dap_ledger_get_list_tx_outs_with_val_mempool_check(a_ledger, a_token_ticker, a_addr_from, a_value_need, a_value_transfer, true);
}
DAP_STATIC_INLINE dap_list_t *dap_ledger_get_list_tx_outs(dap_ledger_t *a_ledger, const char *a_token_ticker, const dap_chain_addr_t *a_addr_from,
                                        uint256_t *a_value_transfer)
{
    return dap_ledger_get_list_tx_outs_mempool_check(a_ledger, a_token_ticker, a_addr_from, a_value_transfer, true);
}

dap_list_t *dap_ledger_get_list_tx_cond_outs(dap_ledger_t *a_ledger, dap_chain_tx_out_cond_subtype_t a_subtype, const char *a_token_ticker,  const dap_chain_addr_t *a_addr_from);
bool dap_ledger_check_condition_owner(dap_ledger_t *a_ledger, dap_hash_fast_t *a_tx_hash, dap_chain_tx_out_cond_subtype_t a_cond_subtype, int a_out_idx, dap_sign_t *a_owner_sign);
// Add new verificator callback with associated subtype. Returns 1 if callback replaced, overwise returns 0
int dap_ledger_verificator_add(dap_chain_tx_out_cond_subtype_t a_subtype, dap_ledger_verificator_callback_t a_callback,
                                     dap_ledger_updater_callback_t a_callback_added, dap_ledger_delete_callback_t a_callback_deleted);
// Add new verificator callback for voting. Returns 1 if callback replaced, overwise returns 0
int dap_chain_ledger_voting_verificator_add(dap_chain_ledger_voting_callback_t a_callback, dap_chain_ledger_voting_delete_callback_t a_callback_delete);
// Getting a list of transactions from the ledger.
dap_list_t * dap_ledger_get_txs(dap_ledger_t *a_ledger, size_t a_count, size_t a_page, bool a_reverse, bool a_unspent_only);

//bool dap_ledger_fee_verificator(dap_ledger_t* a_ledger, dap_chain_tx_out_cond_t* a_cond, dap_chain_datum_tx_t* a_tx, bool a_owner);

dap_ledger_datum_iter_t *dap_ledger_datum_iter_create(dap_chain_net_t *a_net);
void dap_ledger_datum_iter_delete(dap_ledger_datum_iter_t *a_iter);
dap_chain_datum_tx_t *dap_ledger_datum_iter_get_first(dap_ledger_datum_iter_t *a_iter);
dap_chain_datum_tx_t *dap_ledger_datum_iter_get_next(dap_ledger_datum_iter_t *a_iter);
dap_chain_datum_tx_t *dap_ledger_datum_iter_get_last(dap_ledger_datum_iter_t *a_iter);

void dap_ledger_tx_add_notify(dap_ledger_t *a_ledger, dap_ledger_tx_add_notify_t a_callback, void *a_arg);
void dap_ledger_bridged_tx_notify_add(dap_ledger_t *a_ledger, dap_ledger_bridged_tx_notify_t a_callback, void *a_arg);
/**
 * @brief Add notification callback for event transactions
 * @param a_ledger Ledger instance
 * @param a_callback Callback function to be called when a new event is added
 * @param a_arg User data to be passed to the callback
 */
void dap_ledger_event_notify_add(dap_ledger_t *a_ledger, dap_ledger_event_notify_t a_callback, void *a_arg);
int dap_ledger_srv_callback_decree_add(dap_ledger_t *a_ledger, dap_chain_net_srv_uid_t a_srv_uid, dap_ledger_srv_callback_decree_t a_callback);
int dap_ledger_srv_callback_event_verify_add(dap_ledger_t *a_ledger, dap_chain_net_srv_uid_t a_srv_uid, dap_ledger_srv_callback_event_verify_t a_callback);

bool dap_ledger_datum_is_blacklisted(dap_ledger_t *a_ledger, dap_hash_fast_t a_hash);
/**
 * @brief Set the chain whose datums the hard accept/reject lists are consulted for,
 *        or 0 for "no chain context" (net-wide, the mempool case).
 *
 * The lists are configured per chain (chain-0.cfg.d, main.cfg.d) and mean "this
 * datum does not belong to THAT chain". The ledger keeps them in one net-wide
 * table, so the lookup needs to know which chain currently asks.
 */
void dap_ledger_hal_scope_set(uint64_t a_chain_id);
uint64_t dap_ledger_hal_scope_get(void);

bool dap_ledger_cache_enabled(dap_ledger_t *a_ledger);
void dap_ledger_set_cache_tx_check_callback(dap_ledger_t *a_ledger, dap_ledger_cache_tx_check_callback_t a_callback);
dap_chain_tx_out_cond_t* dap_chain_ledger_get_tx_out_cond_linked_to_tx_in_cond(dap_ledger_t *a_ledger, dap_chain_tx_in_cond_t *a_in_cond);
int dap_ledger_load_end(dap_ledger_t *a_ledger);
dap_time_t dap_ledger_get_blockchain_time(dap_ledger_t *a_ledger);
// True when the strict girdled-mint rules are in force at the ledger's current blockchain time
bool dap_ledger_stake_strict_mint_in_force(dap_ledger_t *a_ledger);

// Rule 0xB: is the DEX/XCHANGE order-creation check exempt from the input-verifier
// suppression? Plus counters describing what the suppression did.
bool dap_ledger_dex_order_gate_in_force(dap_ledger_t *a_ledger);
uint64_t dap_ledger_dex_gate_suppressed_count(void);
uint64_t dap_ledger_dex_gate_unlocked_count(void);

dap_chain_tx_event_t *dap_ledger_event_find(dap_ledger_t *a_ledger, dap_hash_fast_t *a_tx_hash);
dap_list_t *dap_ledger_event_get_list_ex(dap_ledger_t *a_ledger, const char *a_group_name, bool a_need_lock);
DAP_STATIC_INLINE dap_list_t *dap_ledger_event_get_list(dap_ledger_t *a_ledger, const char *a_group_name)
{
    return dap_ledger_event_get_list_ex(a_ledger, a_group_name, true);
}


/**
 * @brief Check if a public key is allowed for creating events
 * @param a_ledger The ledger instance
 * @param a_pkey_hash Hash of the public key to check
 * @return 0 if allowed, -1 if not allowed
 */
 int dap_ledger_event_pkey_check(dap_ledger_t *a_ledger, dap_hash_fast_t *a_pkey_hash);

 /**
  * @brief Add a public key to the allowed list for creating events
  * @param a_ledger The ledger instance
  * @param a_pkey_hash Hash of the public key to add
  * @return 0 on success, -1 on error
  */
 int dap_ledger_event_pkey_add(dap_ledger_t *a_ledger, dap_hash_fast_t *a_pkey_hash);
 
 /**
  * @brief Remove a public key from the allowed list for creating events
  * @param a_ledger The ledger instance
  * @param a_pkey_hash Hash of the public key to remove
  * @return 0 on success, -1 on error or if not found
  */
 int dap_ledger_event_pkey_rm(dap_ledger_t *a_ledger, dap_hash_fast_t *a_pkey_hash);
 
 /**
  * @brief Get a list of all allowed public keys for creating events
  * @param a_ledger The ledger instance
  * @return dap_list_t* List of dap_hash_fast_t* pointers to allowed public key hashes, NULL if empty or on error
  */
 dap_list_t *dap_ledger_event_pkey_list(dap_ledger_t *a_ledger);
 
#ifdef __cplusplus
}
#endif
