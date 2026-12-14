#include "dap_chain_cell.h"
#include "dap_chain_cs.h"
#include "dap_chain_cs_blocks.h"
#include "dap_chain_state.h"
#include "dap_crc64.h"
#include "dap_test.h"

#include <dirent.h>
#include <unistd.h>

#define LOG_TAG "chain_storage_unit_test"

static void s_write_index(const char *a_path, const dap_chain_state_rec_t *a_records, size_t a_count,
        size_t a_committed, uint64_t a_net_id, bool a_bad_crc, size_t a_torn_bytes)
{
    dap_chain_state_hdr_t l_header = {
        .magic = { 'C', 'F', 'C', 'H', 'N', 'S', 'T', '2' },
        .version = DAP_CHAIN_STATE_VERSION, .header_size = sizeof(l_header),
        .net_id = a_net_id, .records_count = a_committed,
        .last_block_num = a_committed, .last_block_hash = a_records[a_committed - 1].hash,
        .records_crc64 = crc64((const uint8_t *)a_records, a_committed * sizeof(*a_records))
    };
    l_header.crc64 = crc64((const uint8_t *)&l_header, sizeof(l_header)) ^ a_bad_crc;
    FILE *l_file = fopen(a_path, "wb");
    dap_assert(l_file && fwrite(&l_header, sizeof(l_header), 1, l_file) == 1, "write sidecar header fixture");
    dap_assert(fwrite(a_records, sizeof(*a_records), a_count, l_file) == a_count, "write complete records");
    if (a_torn_bytes)
        dap_assert(fwrite(a_records, 1, a_torn_bytes, l_file) == a_torn_bytes, "write torn tail");
    dap_assert(!fclose(l_file), "close sidecar fixture");
}

static bool s_count_one(void *a_arg, const dap_chain_state_rec_t *a_rec)
{
    ++*(size_t *)a_arg;
    return a_rec->num < 1;
}

static void s_sidecar(dap_chain_t *a_chain)
{
    dap_chain_state_t *l_state = dap_chain_state_create(a_chain, (dap_chain_cell_id_t){});
    char *l_path = dap_chain_state_path(l_state);
    dap_chain_state_scan_t l_scan;
    char l_reason[96];
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_ABSENT, "missing sidecar is not corruption");
    dap_assert(!mkdir(l_path, 0700), "use a nonregular sidecar path as I/O fixture");
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_IO, "unreadable sidecar is not corruption");
    dap_chain_state_disable_writes(l_state);
    dap_chain_state_drop(l_state, false);
    dap_assert(!rmdir(l_path), "automatic cleanup preserves an unreadable sidecar");
    dap_chain_state_destroy(l_state);
    l_state = dap_chain_state_create(a_chain, (dap_chain_cell_id_t){});

    dap_chain_state_rec_t l_records[3] = {};
    for (size_t i = 0; i < 3; ++i) {
        l_records[i].num = i + 1;
        l_records[i].size = 32;
        l_records[i].offset = dap_chain_cell_first_atom_offset() + i * 40;
        dap_hash_fast(&i, sizeof(i), &l_records[i].hash);
        if (i)
            l_records[i].prev_hash = l_records[i - 1].hash;
    }
    s_write_index(l_path, l_records, 3, 2, a_chain->net_id.uint64, false, 17);
    size_t l_visits = 0;
    dap_assert(!dap_chain_state_scan(l_state, 2, s_count_one, &l_visits, &l_scan, l_reason, sizeof(l_reason))
               && l_visits == 1 && l_scan.anchor_count == 2 && l_scan.last.num == 3
               && dap_hash_fast_compare(&l_scan.anchor.hash, &l_records[1].hash),
               "visitor stop does not stop validation; interior anchor and complete crash tail survive");
    dap_assert(!dap_chain_state_adopt_file(l_state, &l_scan), "adopt validated prefix without rereading it");
    dap_chain_state_note_block(l_state, 3, 3, 0, l_records[2].size,
            l_records[2].offset, &l_records[2].hash, &l_records[2].prev_hash, true, 0);
    dap_assert(!dap_chain_state_flush(l_state, true), "flush rebuilt tail");
    dap_chain_state_destroy(l_state);
    l_state = dap_chain_state_create(a_chain, (dap_chain_cell_id_t){});
    dap_assert(!dap_chain_state_scan(l_state, 3, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               && l_scan.header.records_count == 3 && dap_hash_fast_compare(&l_scan.last.hash, &l_records[2].hash),
               "second startup reaches the same tip after trimming and reappending");

    s_write_index(l_path, l_records, 1, 2, a_chain->net_id.uint64, false, 9);
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INVALID, "loss within the committed prefix is not a compatible tail");
    s_write_index(l_path, l_records, 3, 3, a_chain->net_id.uint64 + 1, false, 0);
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INCOMPATIBLE, "valid index for another network is incompatible");
    s_write_index(l_path, l_records, 3, 3, a_chain->net_id.uint64, true, 0);
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INVALID, "header CRC mismatch is corruption");
    l_records[2].num = 4;
    s_write_index(l_path, l_records, 3, 2, a_chain->net_id.uint64, false, 0);
    dap_assert(dap_chain_state_scan(l_state, 2, s_count_one, &l_visits, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INVALID && !l_scan.header.records_count,
               "an invalid late record cannot yield a valid or partial index");
    l_records[2].num = 3;
    s_write_index(l_path, l_records, 3, 3, a_chain->net_id.uint64, false, 0);
    FILE *l_file = fopen(l_path, "r+b");
    dap_assert(l_file && !fseeko(l_file, sizeof(dap_chain_state_hdr_t) + offsetof(dap_chain_state_rec_t, ts), SEEK_SET)
               && fputc(42, l_file) == 42 && !fclose(l_file), "alter a byte within the CRC-covered prefix");
    dap_assert(dap_chain_state_scan(l_state, 0, NULL, NULL, &l_scan, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INVALID, "record CRC mismatch is corruption");
    dap_chain_state_destroy(l_state);
    dap_assert(!unlink(l_path), "remove sidecar fixture");
    DAP_DELETE(l_path);
}

static void s_startup_repair(dap_chain_t *a_chain)
{
    dap_assert(!dap_chain_cs_type_create("blocks", a_chain, NULL), "set up block index restore");
    // Reward accounting must never guess: a block this node does not hold has an
    // UNAVAILABLE value, which callers turn into "do not claim now". Returning the
    // un-scaled base amount here used to let a wrong claim pass the ledger check.
    dap_hash_fast_t l_unknown_block = {};
    l_unknown_block.raw[0] = 0xef;
    l_unknown_block.raw[1] = 0xbe;
    l_unknown_block.raw[2] = 0xad;
    l_unknown_block.raw[3] = 0xde;
    uint256_t l_reward_probe = uint256_1;
    dap_assert(!a_chain->callback_calc_reward(a_chain, &l_unknown_block, NULL, &l_reward_probe)
               && IS_ZERO_256(l_reward_probe),
               "an absent block yields UNAVAILABLE reward, not a fabricated amount");
    dap_chain_cell_t *l_cell = dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){});
    dap_assert(l_cell, "open canonical cell for restore fixtures");
    char l_cell_path[MAX_PATH];
    snprintf(l_cell_path, sizeof(l_cell_path), "%s", l_cell->file_storage_path);
    dap_chain_state_rec_t l_records[3] = {};
    for (size_t i = 0; i < 3; ++i) {
        uint64_t l_body[] = { i * 2 + 1, i * 2 + 2 };
        l_records[i].num = i + 1;
        l_records[i].size = sizeof(l_body);
        l_records[i].offset = dap_chain_cell_first_atom_offset() + i * (sizeof(l_body) + sizeof(uint64_t));
        dap_hash_fast(l_body, sizeof(l_body), &l_records[i].hash);
        if (i)
            l_records[i].prev_hash = l_records[i - 1].hash;
        dap_assert(dap_chain_cell_file_append(l_cell, l_body, sizeof(l_body)) > 0, "append canonical fixture block");
    }
    dap_chain_state_t *l_state = dap_chain_state_create(a_chain, (dap_chain_cell_id_t){});
    char *l_path = dap_chain_state_path(l_state);
    dap_chain_state_destroy(l_state);
    s_write_index(l_path, l_records, 3, 3, a_chain->net_id.uint64, false, 0);
    char l_reason[128] = {};
    dap_assert(dap_chain_cs_blocks_stage_sidecar(a_chain, 2, &l_records[0].hash, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INCOMPATIBLE && strstr(l_reason, "anchor") && !access(l_path, F_OK),
               "a valid sidecar with an internal anchor mismatch is refused, not quarantined");
    dap_assert(!dap_chain_cs_blocks_index_was_restored(a_chain) && !a_chain->callback_count_atom(a_chain),
               "the wrong anchor never publishes a partially staged cache");
    a_chain->callback_purge(a_chain);
    l_cell = dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){});
    dap_assert(l_cell, "reopen the same canonical cell");
    s_write_index(l_path, l_records, 3, 3, a_chain->net_id.uint64, true, 0);
    dap_assert(dap_chain_cs_blocks_stage_sidecar(a_chain, 2, &l_records[1].hash, l_reason, sizeof(l_reason))
               == DAP_CHAIN_STATE_INVALID && access(l_path, F_OK) && errno == ENOENT,
               "bad CRC quarantines the derived index after validation");
    dap_assert(!a_chain->callback_count_atom(a_chain), "quarantine does not alter canonical cache readiness");
    DIR *l_dir = opendir(dap_chain_get_path(a_chain));
    dap_assert(l_dir, "open temporary storage for quarantine check");
    size_t l_quarantines = 0;
    struct dirent *l_entry;
    while ((l_entry = readdir(l_dir))) {
        if (!strstr(l_entry->d_name, ".dchaincell.state.quarantined-"))
            continue;
        ++l_quarantines;
        char l_q[MAX_PATH];
        snprintf(l_q, sizeof(l_q), "%s/%s", dap_chain_get_path(a_chain), l_entry->d_name);
        dap_assert(!unlink(l_q), "quarantined file is kept separately");
    }
    closedir(l_dir);
    dap_assert(l_quarantines == 1, "exactly one corrupt sidecar was quarantined");

    a_chain->callback_purge(a_chain);
    l_cell = dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){});
    dap_assert(l_cell, "reopen the same canonical cell again");
    s_write_index(l_path, l_records, 3, 2, a_chain->net_id.uint64, false, 7);
    dap_assert(!dap_chain_cs_blocks_stage_sidecar(a_chain, 2, &l_records[1].hash, l_reason, sizeof(l_reason)),
               "the correct internal anchor stages despite the interrupted tail");
    dap_assert(!a_chain->callback_count_atom(a_chain), "staging leaves the live cache unpublished");
    dap_assert(!unlink(l_path), "remove fixture after staging");
    dap_assert(!dap_chain_cs_blocks_stage_sidecar(a_chain, 2, &l_records[1].hash, l_reason, sizeof(l_reason)),
               "the preflight reuses the staged cache instead of rereading the file");
    a_chain->callback_delete(a_chain);
    dap_assert(!unlink(l_cell_path), "canonical cell remained available after sidecar repair");
    DAP_DELETE(l_path);
}

static dap_chain_atom_verify_res_t s_accept_atom(dap_chain_t *a_chain, dap_chain_atom_ptr_t a_atom,
        size_t a_size, dap_chain_hash_fast_t *a_hash, bool a_new)
{
    (void)a_chain;
    (void)a_atom;
    (void)a_hash;
    (void)a_new;
    dap_assert(a_size == sizeof(uint64_t), "only the complete canonical atom is delivered");
    return ATOM_ACCEPT;
}

static void s_canonical_cell(dap_chain_t *a_chain)
{
    char l_path[MAX_PATH];
    snprintf(l_path, sizeof(l_path), "%s/0.dchaincell", dap_chain_get_path(a_chain));
    const uint8_t l_original[] = { 0x01, 0x23, 0x00, 0xfe };
    FILE *l_file = fopen(l_path, "wb");
    dap_assert(l_file && fwrite(l_original, sizeof(l_original), 1, l_file) == 1 && !fclose(l_file), "write short cell");
    for (size_t i = 0; i < 2; ++i) {
        dap_assert(!dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){}) && !a_chain->cells,
                   "short nonempty canonical cell is never registered");
        uint8_t l_got[sizeof(l_original)];
        l_file = fopen(l_path, "rb");
        dap_assert(l_file && fread(l_got, sizeof(l_got), 1, l_file) == 1 && fgetc(l_file) == EOF
                   && !memcmp(l_original, l_got, sizeof(l_got)) && !fclose(l_file),
                   "original remains at the canonical path with exactly the same bytes");
    }
    dap_assert(!unlink(l_path), "remove short cell fixture");
    dap_chain_cell_t *l_cell = dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){});
    dap_assert(l_cell && !dap_chain_cell_load(a_chain, l_cell), "missing canonical cell can still initialize");
    uint64_t l_body = 42, l_len = sizeof(l_body);
    dap_assert(dap_chain_cell_file_append(l_cell, &l_body, sizeof(l_body)) > 0, "append a complete atom");
    off_t l_complete_size = ftello(l_cell->file_storage);
    dap_assert(fwrite(&l_len, sizeof(l_len), 1, l_cell->file_storage) == 1
               && fputc(42, l_cell->file_storage) == 42 && !fflush(l_cell->file_storage), "append a partial atom");
    a_chain->callback_atom_add = s_accept_atom;
    struct stat l_stat;
    dap_assert(!dap_chain_cell_load(a_chain, l_cell) && !stat(l_path, &l_stat) && l_stat.st_size == l_complete_size,
               "a compatible torn canonical append is trimmed, not the complete prefix");
    l_len = 0;
    dap_assert(fwrite(&l_len, sizeof(l_len), 1, l_cell->file_storage) == 1 && !fflush(l_cell->file_storage),
               "write a malformed complete size field");
    dap_assert(dap_chain_cell_load(a_chain, l_cell) < 0 && !stat(l_path, &l_stat)
               && l_stat.st_size == l_complete_size + (off_t)sizeof(l_len),
               "malformed canonical data is refused without truncation");
    dap_chain_cell_delete(l_cell);
    dap_assert(!unlink(l_path), "remove initialized cell fixture");
}

// A fresh chain has a cell that holds only its header. The first live atom is
// appended at EOF, and the consensus layer must bind the body that was written,
// not a pointer taken from the start of the mapping: the append cursor and the
// body offset are the append path's to publish.
static void s_first_atom_mapped(dap_chain_t *a_chain)
{
    a_chain->is_mapped = true;
    dap_chain_cell_t *l_cell = dap_chain_cell_create_fill(a_chain, (dap_chain_cell_id_t){});
    dap_assert(l_cell, "create an empty mapped cell");
    char l_path[MAX_PATH];
    snprintf(l_path, sizeof(l_path), "%s", l_cell->file_storage_path);
    dap_assert(!dap_chain_cell_load(a_chain, l_cell), "load a header-only mapped cell");
    uint64_t l_body = 0x1122334455667788ull;
    dap_assert(dap_chain_cell_file_append(l_cell, &l_body, sizeof(l_body)) > 0,
               "append the first atom to the empty mapped cell");
    const uint8_t *l_view = dap_chain_cell_last_atom_view(l_cell, sizeof(l_body));
    dap_assert(l_view && !memcmp(l_view, &l_body, sizeof(l_body)),
               "the first atom body view is the appended body, not the file header");
    dap_assert(l_cell->last_atom_body_offset == dap_chain_cell_first_atom_offset(),
               "first mapped atom body starts right after the header and length prefix");
    l_body = 0x8877665544332211ull;
    dap_assert(dap_chain_cell_file_append(l_cell, &l_body, sizeof(l_body)) > 0,
               "append a second atom");
    l_view = dap_chain_cell_last_atom_view(l_cell, sizeof(l_body));
    dap_assert(l_view && !memcmp(l_view, &l_body, sizeof(l_body)),
               "the next append moves the published body position");
    dap_chain_cell_delete(l_cell);
    dap_assert(!unlink(l_path) || errno == ENOENT, "remove the mapped cell fixture");
    a_chain->is_mapped = false;
}

int main(void)
{
    dap_common_init(LOG_TAG, NULL);
    char l_dir[] = "/tmp/cf-chain-storage-XXXXXX";
    dap_assert(mkdtemp(l_dir), "create temporary chain storage");
    dap_chain_pvt_t l_pvt = { .file_storage_dir = l_dir };
    dap_chain_t l_chain = { .name = "storage-test", .net_id.uint64 = 123, ._pvt = &l_pvt,
        .cell_rwlock = PTHREAD_RWLOCK_INITIALIZER };
    s_first_atom_mapped(&l_chain);
    s_sidecar(&l_chain);
    s_canonical_cell(&l_chain);
    dap_assert(!dap_chain_cs_blocks_init(), "register blocks consensus and cache");
    s_startup_repair(&l_chain);
    dap_chain_cs_blocks_deinit();
    dap_assert(!rmdir(l_dir), "no replacement or quarantine was left for the short canonical cell");
    pthread_rwlock_destroy(&l_chain.cell_rwlock);
    dap_common_deinit();
    return 0;
}
