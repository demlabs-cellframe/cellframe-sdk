# cellframe-sdk Changelog

All changes relative to the SDK state pinned by the cellframe-node `master`
branch (the 5.7 line). Entries shipped with cellframe-node 5.8 (release-5.8).

The 5.8 SDK pins are a **superset** of the pins the 5.7 line uses: every SDK
fix that landed on the 5.7 side (wallet-cache hotfixes, the GIL deadlock fix,
the UAF batch) is an ancestor of the 5.8 pins as well - the 5.7 line has
nothing SDK-side that 5.8 lacks.

## [Shipped with cellframe-node 5.8] - 2026-12-03

The 5.8 line is built around one goal: **a 5.8 node replays the 5.7 history to
the same ledger the 5.7 fleet reached live** - nothing a 5.7 recipient was
credited is lost, and no double spend the network never enforced is invented.
On top of it, the load path moves from "replay everything" to "restore a
verified state and watch the tail".

### Added

#### Union ledger (5.7-compatible replay)

- `[ledger] accept_double_spend_list` - grandfathered double spends: listed
  transactions are applied as the 5.7 ledger has them (credit without a second
  deduction; only the loser of an in-chain race).
- `[ledger] replay_retry_list` - deferred replay of datums the canonical walk
  rejected as children of a later-arriving parent (code 24). Applied after the
  walk, in dependency rounds (block-number order the arrival-ordered cell file
  does not keep); `Replay retry: N of M applied, K left` is reported per chain.
- `[ledger] hard_accept_list` - per-chain force-accept of datums the network
  itself credited while the replay's local rules (in/out sums and the like)
  rejected them.
- `[ledger] hard_reject_list` keeps full force over these lists, so policy
  rejections are never resurrected by the union lists.
- Replay failure classification: "our loss" (a parent the chain carries was not
  applied) vs "chain-wide verdict" (the datum is unsatisfiable for everyone) -
  only the first arms the snapshot anchor holdback, the second is reported and
  the anchor stays at the tip. A cascade under a policy-rejected transaction is
  classified under the same verdict, keeping the report honest.
- Replay order merge (`[ledger] replay_merged_order`): on a from-scratch load
  the zerochain token/emission datums are deferred and released at main's
  block time; replay is reproducible and block-attributed.
- Per-transaction diagnostics: a rejected datum's items and signature
  public-key hashes are traced on demand.

#### Ledger snapshot cache (flat-file state cache)

- New `[ledger] snapshot_cache` subsystem: periodic flat-file dumps of the
  in-memory ledger (transaction cache with spent-outs bookkeeping and every
  account balance) anchored to a chain position; no GlobalDB interaction, so a
  full replay cannot overflow the node's GDB limit. Atomic save (unique tmp +
  rename, EINTR retry), versioned header, mmap payload.
- Section registry (v3, growing to v4): services persist their state as named
  sections - `ledger_state` (complete ledger state), `esbocs_state`,
  `net_params`, `stake` (delegated-key registry and decree-set parameters),
  `anchors` (decree rollbacks), `decrees` (approval state), `tokens` (datum
  registry), `wallet` (unspent outs per address, history), `wallet_txs`,
  `dex` (governance state), `policy`, `poll votes`, `emissions` with used-out
  marks, `service_groups` (stake/dex order books, shared wallets). Unknown
  sections are skipped by size, so a newer snapshot still loads on an older
  node; every section is scoped to its network.
- `ledger_state` marks the snapshot a **complete** ledger state: with
  `snapshot_full_apply` (default true) the service-side replay of restored
  transactions (polls/votes, events, rewards, conditional-service
  notifications) is skipped - a restored ledger is a state, not a queue of
  datums. A section that did not restore withdraws the complete-state claim.
- `blocks_index` section: the block index the snapshot was written from, so a
  start with a missing/refused chain-state sidecar (a fork switch drops it)
  needs no rescan.
- Atom links for restored transactions (v4): lazy datum attach from the
  snapshot instead of a chain walk; a snapshot is never saved while the ledger
  is being rebuilt, mid-load, or losing token declarations.

#### Chain-state index and no-scan start

- Persistent chain-state sidecar, versions v2-v5: a full linear block index
  with continuity validation (contiguous index covering the anchor; a
  truncated file or an index starting above the anchor is refused with an
  explanation), then datum counts, absolute file offsets with lazy body reads,
  the chain TX counter, and thin-restore support for non-mapped chains.
- No-scan fast path: restore the block index from the sidecar (or the
  snapshot's `blocks_index`) instead of walking the cell; the loader resumes
  at the tail. Requires a complete snapshot and explicit opt-in; the restored
  index rebuilds the datum index from the snapshot atom links, not by replay.
- Thin block-cache entries everywhere (body ownership tracked per entry),
  lazy `ensure()` for index-restored entries, per-chain block index iterators.
- Loader diagnostics: the per-cell accept/fork/reject split and the first
  continuity rejects (used to diagnose a KelVPN file break).

#### DAG event index

- Persistent per-chain event index: a no-rescan startup for DAG chains, an O(1)
  event ordinal instead of `HASH_COUNT` per event, index bodies promoted from
  a threshold, continuity validation (file size + last hash), a window remap
  for events crossing the mmap boundary, and the pre-fix 16-byte entry format
  still readable. A DAG restore requires a complete ledger snapshot like the
  blocks index.

#### Fork compaction

- `block compact` CLI and the offline runner: a `compact.request` next to the
  cell file is consumed on the next node start, before the loader threads
  exist; the rewrite keeps the main branch (by heights over the prev-graph)
  and every atom carrying a datum named in the union lists, keeps the original
  as `0.dchaincell.precompact`, and drops the chain state + snapshot so the
  same start rebuilds both from the compacted file.

#### ESBOCS consensus era switch

- `[esbocs] legacy_5_7_mode`: a transition-era switch that keeps the 5.7
  acceptance rules until the network is ready; the strict rules return by
  decree at a block height.
- `consensus_version` decree with an activation height (`-activate_in` /
  `-activate_block`), a strict-era one-way door, and the era decision as one
  pure function (`dap_chain_esbocs_era_decision`) pinned by a unit test. The
  boundary comes from the decree, not from block metadata.
- `esbocs_state` v3: consensus version, its boundary and the activation height
  persist as state (not a decree replay) and survive cache starts; the payload
  is addressed by the header size of its own format version.

#### RPC reply cache

- Universal serialized-response cache engine for RPC: block dump, wallet
  outputs and tx history, DEX ohlc/volume/orders/orderbook (with a min_fill
  LRU), and O(1) block number seeks with a cursor-based block list. Chain-event
  and address-scoped invalidation; the cache is disabled when the RPC server
  is off; consumers skip building the payload when the cache is disabled. Its
  configuration moved into `[rpc-server]`.

#### Chain cache CLI management

- `chain cache { show | verify | save | drop state|datums|rpc | rebuild }` with
  a management gate (`[chain_cache] allow_management`), a chain-type guard and
  a datum-index rebuild that suppresses snapshot saves while it re-applies.

#### Local state store

- Shared-wallet state and the DEX order books / history journal left the
  GlobalDB for the chain-state cache (binary pkey sets, no string formatting on
  the hot path); the DEX history journal is persistent across restarts.

### Changed

- **Kicked validators can be lifted again** (`START_SYNC` accept rule): in
  legacy mode the peers accept the sync message of a delegated-but-inactive
  key (the 5.7 rule), so the miss counter drops and the LIFT directive is
  reachable - a routine 10-25 min reload no longer costs the full 72 h
  penalty. Inactive keys stay out of candidate selection: liveness
  bookkeeping only, not block production. The era-aware signer stake check
  in the block verificator, the lenient first-signer path before the
  consensus boundary and the emergency-block exemption from the
  committee-metadata requirement keep the legacy line acceptable.
- **The reward time-gap cap does not judge history**: blocks that predate the
  cap are accepted as 5.7 accepted them; the cap applies from the era that
  introduced it.
- **Blocklist reading restored for the 5.7 era**
  (`[ledger] blocklist_zero_era_blocks`): entries with a zero activation time
  judge history the way the 5.7 fleet did.
- **`min_validators_count` is era-dependent**; the in/out sum check and the
  voting index rule bind from the era that introduced them, not retroactively.
- **Ledger cache**: the GlobalDB transaction/balance cache (cache_enabled, now
  on by default, with a reset command and an integration test) is no longer
  the load path's state source - the snapshot cache is. The GDB cache path
  stays as the compatibility fallback; it no longer hangs the loader on a
  failed group read and survives storage-full conditions.
- **Wallet cache**: one coalesced bulk pass per network load instead of a
  thread per address (a stuck "bulk in progress" marker is fixed), an address
  restored from the snapshot index does not restart a full pass, no warming
  backlog after a snapshot restart, fills from the ledger index instead of a
  full scan, history iterator safe against cache mutation, chain-event
  invalidation, and wallet outputs revalidate their address cache against the
  wallet file (a foreign-network address is rejected before any scan).
- **Network reloads** happen on a timer (the CLI answer survives the restart),
  one reload per network at a time; anchor verification and decree teardown
  are NULL-safe.
- Thin caches and transient body parsing throughout: block bodies stay out of
  the process on single-pass datum walks; the loader trims its volume.

### Fixed

- **Security (Oct-2026 batch)**: the arbitrage auth bypass and the unbacked
  m-token mint paths are closed; the cert-only arbitrage claim path is ported;
  policy rules 0x8 (shared-wallet minimum), 0xB (order-creation gate) and 0xD
  (embedded order signature) are enforced; UTXO blocklist regression pair and
  an out_idx bounds test added.
- **ESBOCS intake hardening**: message intake and block metadata are
  bounds-checked; submitter/replay bypasses closed; committee signing rights
  enforced; the inactive-stake bypass on START_SYNC closed for the strict era.
- **Wallet files**: a salted iterated KDF (format v3), 0600 file mode, no empty
  passwords; the v3 salt-aware rewind works on all platforms.
- **Memory safety**: use-after-free in reply caches, a double free in the
  ledger cache buffers, an out-of-bounds free in `dap_ledger_tx_remove`
  (SIGSEGV in `__libc_free`), a NULL net deref in `wallet outputs -addr`,
  NULL checks for peer-supplied chain ids, TSD item payload validation.
- **The main-chain sync no longer deadlocks**: the chain rwlock is
  recursion-safe (nested acquisition) and a double unlock in the block find
  path is gone; a live atom's cache entry owns its body.
- **Ledger security**: cache-restored transactions that no chain contains are
  dropped at load end; the balance restore is locked.
- Anchors: a stake approval is reverted only when it was applied; the anchor
  state (decree rollbacks) persists in the snapshot.
- Stake: the registry weights are recomputed after a snapshot restore; an
  empty registry restored next to real stake history is refused; the cache
  lock is released on every rejection path; duplicate-guard skip while
  replaying.
- Decrees: unknown decrees are kept and journalled; approvals persist as
  state.
- Tokens: the token datum registry persists and is rebuilt on demand after a
  no-scan start; a snapshot that would lose token declarations is never
  written; an unknown ticker is guarded.
- Snapshot validation: a header whose payload start is past the file end, a
  truncated payload and a snapshot losing token declarations are refused;
  the payload is mapped (not heap-read) and the pending datum-links array
  grows geometrically.
- `dap_ledger_load_end()` is idempotent; removing a transaction that never
  entered the ledger is a no-op.
- Portability: MinGW/Windows, 32-bit Android and gcc/clang build fixes across
  chain-cell, chain-state, DAG and snapshot paths.

### Tests

- New/extended unit and regression tests: the era decision, replay failure
  classification, CLI backpressure (empty 429 = BUSY), ledger cache resume,
  DAG watermark continuity, stake replay in replay mode, cert-only arbitrage
  CLI, snapshot refusals, deterministic DEX fixtures, UTXO blocklist
  regression pair, out_idx bounds, the executor microbench as a ctest target,
  and the fork-shape guard in number seek.

---

*Older entries for the 3.x/5.x line before the 5.7->5.8 split live in the
cellframe-node CHANGELOG.*
