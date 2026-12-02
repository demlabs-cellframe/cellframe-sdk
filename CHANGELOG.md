# cellframe-sdk Changelog

All changes relative to the SDK state pinned by the cellframe-node `master`
branch (the 5.7 line). Entries shipped with cellframe-node 5.8 (release-5.8).

## [Shipped with cellframe-node 5.8] - 2026-12-03

The 5.8 line is built around one goal: **a 5.8 node replays the 5.7 history to
the same ledger the 5.7 fleet reached live** - nothing a 5.7 recipient was
credited is lost, and no double spend the network never enforced is invented.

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
  the anchor stays at the tip.
- Replay order merge (`[ledger] replay_merged_order`): on a from-scratch load
  the zerochain token/emission datums are deferred and released at main's
  block time; replay is reproducible and block-attributed.

#### Ledger snapshot cache (flat-file state cache)

- New `[ledger] snapshot_cache` subsystem: periodic flat-file dumps of the
  in-memory ledger (transaction cache with spent-outs bookkeeping and every
  account balance) anchored to a chain position; no GlobalDB interaction, so a
  full replay cannot overflow the node's GDB limit. Atomic save (tmp+rename),
  versioned header, mmap load.
- Section registry (v3): services persist their state as named sections
  (`ledger_state` complete-state, `esbocs_state`, `net_params`, `stake`,
  `anchors`, `decrees`, `tokens`, `wallet`, `dex`, `policy`, `service_groups`)
  with `early`/`full` flags; unknown sections are skipped by size, so a newer
  snapshot still loads on an older node.
- `ledger_state` marks the snapshot a **complete** ledger state: with
  `snapshot_full_apply` the service-side replay of restored transactions
  (polls/votes, events, rewards, conditional-service notifications) is skipped
  - a restored ledger is a state, not a queue of datums.
- `blocks_index` section: the block index the snapshot was written from, so a
  start with a missing/refused chain-state sidecar (a fork switch drops it)
  needs no rescan.
- Per-network scoping of every section; a section that did not restore
  withdraws the complete-state claim; a snapshot is never saved while the
  ledger is being rebuilt.

#### Chain-state index and no-scan start

- Persistent chain-state sidecar with continuity validation (contiguous index
  covering the anchor; a truncated file or an index starting above the anchor
  is refused with an explanation), adopted instead of truncated on the first
  live block.
- Datum index (hash -> atom) with lazy attach: a snapshot start attaches the
  datum bytes to restored cache items; it does not replay them.
- Thin block-cache entries everywhere (body ownership tracked per entry);
  loader diagnostics for the accept/fork/reject split and the first continuity
  rejects.

#### DAG event index

- Persistent per-chain event index: a no-rescan startup for DAG chains, an O(1)
  event ordinal instead of `HASH_COUNT` per event, index bodies promoted from
  a threshold, continuity validation (file size + last hash) and the pre-fix
  16-byte entry format still readable.

#### Fork compaction

- `block compact` CLI and the offline runner: a `compact.request` next to the
  cell file is consumed on the next node start, before the loader threads
  exist; the rewrite keeps the main branch (by heights over the prev-graph)
  and every atom carrying a datum named in the union lists, keeps the original
  as `0.dchaincell.precompact`, and drops the chain state + snapshot so the
  same start rebuilds both from the compacted file.

#### ESBOCS consensus

- `[esbocs] legacy_5_7_mode`: a transition-era switch that keeps the 5.7
  acceptance rules until the network is ready; the strict rules return by
  decree at a block height.
- `consensus_version` decree with an activation height
  (`-activate_in` / `-activate_block`); the era decision is one pure function
  (`dap_chain_esbocs_era_decision`) pinned by a unit test.
- `esbocs_state` v3: consensus version, its boundary and the activation height
  persist as state (not a decree replay) and survive cache starts.

### Changed

- **Kicked validators can be lifted again** (`START_SYNC` accept rule): in
  legacy mode the peers accept the sync message of a delegated-but-inactive
  key (the 5.7 rule), so the miss counter drops and the LIFT directive is
  reachable - a routine 10-25 min reload no longer costs the full 72 h
  penalty. Inactive keys stay out of candidate selection: liveness
  bookkeeping only, not block production.
- **The reward time-gap cap does not judge history**: blocks that predate the
  cap are accepted as 5.7 accepted them; the cap applies from the era that
  introduced it.
- **Blocklist reading restored for the 5.7 era**
  (`[ledger] blocklist_zero_era_blocks`): entries with a zero activation time
  judge history the way the 5.7 fleet did.
- **`min_validators_count` is era-dependent**.
- The in/out sum check and the voting index rule bind from the era that
  introduced them, not retroactively.
- Thin caches and transient body parsing throughout: block bodies stay out of
  the process on single-pass datum walks, the wallet cache resolves addresses
  from the ledger index instead of a full scan, and the loader trims its
  volume.

### Fixed

- The main-chain sync no longer deadlocks: the chain rwlock is
  recursion-safe (nested acquisition) and a double unlock in the block find
  path is gone.
- Security: the arbitrage auth bypass and the unbacked m-token mint paths are
  closed; the cert-only arbitrage claim path is ported; policy rules 0x8
  (shared-wallet minimum), 0xB (order-creation gate) and 0xD (embedded order
  signature) are enforced.
- Anchors: a stake approval is reverted only when it was applied; the anchor
  state (decree rollbacks) persists in the snapshot.
- Stake: the registry weights are recomputed after a snapshot restore; an
  empty registry restored next to real stake history is refused; the cache
  lock is released on every rejection path.
- Decrees: unknown decrees are kept and journalled; approvals persist as
  state.
- Tokens: the token datum registry persists and is rebuilt on demand after a
  no-scan start; a snapshot that would lose token declarations is never
  written.
- Snapshot validation: a header whose payload start is past the file end, a
  truncated payload and a snapshot losing token declarations are refused;
  the payload is mapped (not heap-read) and the pending datum-links array
  grows geometrically.
- `dap_ledger_load_end()` is idempotent; removing a transaction that never
  entered the ledger is a no-op; a datum with an unknown ticker is guarded.
- Portability: MinGW/Windows, 32-bit Android and gcc/clang build fixes across
  chain-cell, chain-state, DAG and snapshot paths.

### Tests

- New/extended unit and regression tests: the era decision, replay failure
  classification, CLI backpressure (empty 429 = BUSY), ledger cache resume,
  DAG watermark continuity, stake replay in replay mode, cert-only arbitrage
  CLI, snapshot refusals, deterministic DEX fixtures.

---

*Older entries for the 3.x/5.x line before the 5.7->5.8 split live in the
cellframe-node CHANGELOG.*
