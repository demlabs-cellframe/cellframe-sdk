# cellframe-sdk Changelog

## Shipped with cellframe-node 5.8 — 2026-12-03

Changes in this SDK compared to the 5.7 release. The 5.8 SDKs contain every
fix the 5.7 line received after the split — nothing on the 5.7 side is missing
here.

This is the blockchain core: chains, blocks, the ledger, consensus, the stake
and DEX services. The 5.8 work follows one rule: **a node must reproduce the
history the 5.7 network actually built** — every balance a 5.7 node credited
stays credited, and nothing the network never accepted is invented. On top of
that, restarts stop re-reading the whole chain.

### The ledger matches the live fleet (union ledger)

The 5.7 nodes accepted some transactions during normal operation that a
strict replay of the same chain rejects. Without help, a replayed ledger would
come out with balances below what the recipients actually hold. Three
configuration lists close that gap:

- **`accept_double_spend_list`** — historical double spends the fleet
  processed live. The listed transactions are applied the way the 5.7 ledger
  has them: the recipient is credited, without deducting the spent inputs a
  second time.

- **`replay_retry_list`** — transactions a replay rejected only because their
  parent transaction sat later in the chain file (the file keeps blocks in
  arrival order, not dependency order). After the main replay ends, these are
  applied again in dependency rounds — children after parents — and the
  result is reported per chain.

- **`hard_accept_list`** — transactions the network itself credited even
  though the replay's local rules (input/output sums and the like) rejected
  them.

Additional guarantees:

- A **hard reject list** keeps full force over these three lists: an operator
  policy decision is never overridden by the union lists.
- Every replay rejection is **classified**: either "this ledger lost
  something" (a parent the chain carries was not applied — our problem) or
  "the whole network shares this verdict" (the transaction could never have
  been accepted by anyone). Only the first case pauses snapshot saving;
  the second is reported and does not freeze the node.
- A cascade of rejections under a policy-rejected transaction is classified
  under the policy's verdict, so the report does not blame the replay for
  operator decisions.
- **Replay order merging** (optional): on a from-scratch replay, token and
  emission datums from the zerochain are held back and released at main
  chain's block time, which makes the replay reproducible and lets every
  datum be attributed to a block.

### Restarts restore a state instead of re-reading history

- **Ledger snapshot cache.** A new flat-file cache stores the ledger state —
  the transaction cache with its spent-outputs bookkeeping and every account
  balance — together with the chain position it belongs to. It is written
  periodically and atomically, never goes through GlobalDB, and is mapped
  into memory on load. A full replay can no longer push the node's database
  over its size limit.

- **Service state travels with the snapshot.** Named sections carry the state
  of the other subsystems: consensus parameters, network parameters, stake
  registry and decree-set values, anchor rollbacks, decree approvals, token
  registry, wallet unspent outputs and history, DEX governance, policy,
  poll votes, emission marks. Unknown sections are skipped by size, so a
  newer snapshot still loads on an older node, and every section belongs to
  its network only.

- **A complete snapshot restores a state, not a queue.** When the ledger
  section is complete, the service-side replay of restored transactions
  (polls, votes, events, rewards, notifications) is skipped — the state
  already includes their effects. A section that failed to restore cancels
  the "complete" claim, so a damaged snapshot degrades to a normal replay
  instead of silently losing data.

- **The block index is inside the snapshot.** A start whose separate chain
  index is missing or refused (a fork switch removes it) can rebuild from the
  snapshot itself — no rescan.

### Startups without reading the chain file

- **A persistent chain index** (the "sidecar") records every block: number,
  hash, predecessor, file offset, datum count. Version by version it gained
  absolute file offsets with lazy body reads, the chain's transaction
  counter, and support for chains that are not memory-mapped. The index is
  validated on load: an index that does not cover the ledger anchor, a
  truncated file or a gap is refused with an explanation, and the node falls
  back to a scan.

- **A fast path that skips the scan** restores the block index from the
  sidecar (or from the snapshot) and resumes reading at the chain tail. It
  requires a complete snapshot and an explicit opt-in.

- **Block entries stay thin.** The block cache keeps small entries without
  block bodies; bodies are read from disk only when needed and their
  ownership is tracked per entry.

- **DAG chains get the same treatment**: a persistent event index with the
  same continuity validation, constant-time event numbering, and a no-rescan
  start.

- **A damaged index repairs itself at startup.** The sidecar is validated by
  its own content before the loaders start (header naming this net and cell
  with a sound CRC and a record count the file can hold, real first/last
  records, consecutive block numbers). A file that fails is
  renamed `.quarantined-<ts>` (the three newest are kept for forensics), the
  ledger state still restores from its snapshot, and the scan rebuilds the
  index. A healthy or absent sidecar is never touched: the trigger is the
  file's own validation, not a heuristic. This ends the state where a torn
  index sent every start into a walk that stopped at the damage boundary
  with the chain far below the ledger position.

- **Each network keeps its own block index from the snapshot, and it is ready
  when the chains load.** A node loads the snapshots of all its networks
  before any chain starts. The section carrying the block index was applied
  at load end - after the cell loaders had already asked for it and given up -
  and it lived in one process-global buffer, so the network whose snapshot
  loaded second also replaced the first one's index. The first network then
  restored a state whose block index ended at the other network's height (or
  had none at all), refused it and walked the chain from zero over the
  restored ledger - the "stuck at block 13577 / 2780" state, reproduced on
  every start. The section is now applied while the payload is parsed (the
  early-section facility) and kept per network; a ledger takes only its own.

- **A state is restored only with a block index that reaches its anchor.**
  The no-scan start needs one: the chain-state sidecar, or the block index the
  snapshot carries itself. When neither covers the anchor, the restored
  ledger is walked from zero, rejects the blocks below the anchor and stops
  the chain short of it. Such a snapshot is now refused before its state is
  applied, renamed `.refused-<ts>` together with the unusable sidecar, and the
  scan rebuilds the ledger and the index from the cell in the same start. A
  healthy pair - the sidecar covering the anchor, or a complete snapshot
  index - is never touched.

- **A snapshot is not written when the scan did not reach the restored
  state.** A start whose walk stopped below the snapshot position used to keep
  the aggregate balances (they survive the drop of the phantom items) and save
  them anchored at the low cache tip. That file looks self-consistent by
  height - its transaction section matches the tip - while its balances
  describe a much later chain position; the next start restores it, wedges at
  that tip and rewrites the same file. Snapshot saving is now disabled for
  such a run until the state is re-derived (a clean start or `ledger reload`).

- **A block index section that does not reach the chain tip is not written.**
  The dump skips blocks without a known file position (a live tail that
  arrived without one), so the section could end below the anchor the very
  snapshot records. A partial index cannot restore a start and only suggested
  a usable second source; the snapshot is now written without the section in
  that case, and a start with a damaged sidecar rebuilds by the normal scan.

- **A fork switch truncates the index instead of deleting it.** The records
  at or below the fork point stay; the walk re-appends the main branch above
  it, so the next start still finds a usable index. Previously the whole
  file was removed, and every start on a chain that still carried branch
  atoms had to rescan.

- **The sidecar no longer arms the scan skip when ledger snapshots are on.**
  The snapshot is the only authority for the scan position; a stale sidecar
  armed from its own tip stopped walks short of the chain tip. An index
  refusal always means a full verified walk that rebuilds both the cache
  and the index.

- **The ledger snapshot cache serves every node role.** Masters and roots
  keep the whole chain exactly like full nodes and now write and restore
  the same snapshots (the cache flag used to be wired to the full role
  only, so a master never produced a snapshot and rescanned on every
  start).

- **The DAG event index flushes its header in batches during bulk loads**
  (every 1024 records) instead of on every appended record: the per-record
  header write (two seeks, a stat and two flushes) dominated cell loads. A
  crash inside the batch window leaves a stale header; the restore refuses
  the index and the scan runs.

### Fork compaction

- **`block compact`** schedules an offline cleanup of a chain's cell file: on
  the next start, before the loaders begin, the file is rewritten keeping the
  main branch (found through the block predecessor graph) and every block
  that carries a transaction named in the union lists. The original is kept
  as a backup next to the file, and the node rebuilds its index and ledger
  from the compacted file in the same start.

### Consensus rules switch by decree, not by rebuild

- **Consensus versioning** is the single switch: consensus version `0`/`1`
  (no version decree) keeps the 5.7-compatible acceptance rules, and version
  `2`+ activates the corrected checks at the decree's activation height. Each
  versioned change is declared in the shared rule table `dap_chain_protocol.h`
  with its introduction version and queried by semantic rule name. There is no
  separate legacy-mode config; the switch is one moment for the whole network
  instead of each operator's upgrade date.

- **The decree carries an activation height** (`-activate_in` or
  `-activate_block`). The era decision is one pure function covered by a unit
  test, and it is a one-way door: once the strict era begins, it does not
  roll back. The boundary comes from the decree, never from data inside
  blocks being verified.

- **The consensus state persists.** The version, its boundary, the activation
  height and the full per-version era history are saved as state (not
  re-derived from decree history) and survive restarts from cache; an older
  snapshot without the history falls back to the scalar version/boundary.
  Rule checks are pure per-rule helpers covered by the pre-v2/v2 decision
  matrix unit test, and the integration test drives the real state snapshot
  round-trip.

### RPC answers from a cache

- A **serialized-response cache** covers the heavy queries: block dumps,
  wallet outputs and transaction history, DEX orderbook/price/volume
  queries. Entries are invalidated by chain events and per address, the block
  list seeks by number in constant time, and the cache turns itself off when
  the RPC service is off.

### Chain cache management

- **`chain cache show | verify | save | drop | rebuild`** gives operators
  visibility into the chain index and safe ways to rebuild or drop it. The
  destructive verbs require an explicit management permission.

### State that used to live in the database

- **Shared wallets and the DEX order books / history journal** moved from
  GlobalDB into the chain-state cache: binary key sets instead of formatted
  strings on the hot path, and a DEX journal that survives restarts.

### Changed behaviour

- **Kicked validators can be lifted again.** In the transition mode, peers
  accept the "I am synced" message from a validator whose stake is delegated
  but marked inactive — exactly the rule the 5.7 network used. Its missed-round
  counter can fall again, which is what issues the lift. A routine 10-25
  minute restart no longer costs the full three-day penalty. Inactive keys
  still never take part in block production: the change touches liveness
  bookkeeping only.

- **The reward time-gap cap does not judge history.** Blocks created before
  the cap existed are accepted the way 5.7 accepted them; the cap applies
  from the era that introduced it.

- **The block list reads the 5.7 way for the transition era**
  (`blocklist_zero_era_blocks`): entries without an activation time judge
  history the way the 5.7 fleet read them.

- **Era-dependent rules.** The minimum validator count, the input/output sum
  check and the voting index rule apply from the era that introduced them
  and never retroactively.

- **The database ledger cache steps back.** Its role as the load path's state
  source is taken by the snapshot cache; it remains as a compatibility
  fallback, no longer hangs the loader when a read fails, and survives a full
  disk.

- **The wallet cache works in one pass.** One coalesced bulk pass per network
  load replaces a thread per address (and a stuck "bulk in progress" marker is
  fixed). Addresses restored from the snapshot do not restart the pass, there
  is no warming backlog after a restart, unspent outputs fill from the ledger
  index instead of a full scan, history iteration is safe against cache
  mutation, and wallet outputs revalidate their address cache against the
  wallet file.

- **Network reloads are orderly**: at most one reload per network at a time,
  run on a timer so a command-line answer survives the restart, with
  null-safe anchor checks and decree teardown.

### Fixed

- **Security.** The arbitrage authorization bypass and the unbacked m-token
  mint paths are closed; the certificate-only arbitrage claim path is
  restored; three policy rules are enforced (shared-wallet minimum, order
  creation gate, embedded order signature); the UTXO blocklist gets a
  regression pair and output indices get a bounds test.

- **Consensus message intake.** Block metadata and protocol messages are
  bounds-checked, submitter and replay bypasses are closed, and committee
  signing rights are enforced.

- **Memory safety.** Use-after-free in the reply caches, a double free in the
  ledger cache buffers, an out-of-bounds free in the ledger transaction
  removal routine (a crash inside the allocator), a null dereference in
  `wallet outputs`, missing checks on peer-supplied chain identifiers, and
  missing validation of typed-datum payloads.

- **Deadlocks.** The chain lock is recursion-safe (nested acquisition used to
  wedge the main sync) and a double unlock in the block search path is gone.

- **Ledger integrity.** Transactions restored from a cache that no chain
  contains are dropped when the load ends, and the balance restore is locked
  against concurrent readers.

- **Stake state.** A stake approval is rolled back only if it was applied;
  registry weights are recomputed after a snapshot restore; an empty registry
  arriving with real stake history is refused; the cache lock is released on
  every rejection path; the duplicate guard is skipped during replay.

- **Snapshot validation.** A snapshot whose payload starts past the end of
  the file, whose payload is truncated, or that would lose token
  declarations is refused. The payload is mapped rather than copied, and the
  pending datum list grows geometrically.

- **Repeated cleanup is harmless.** Load finalization is idempotent, and
  removing a transaction that never entered the ledger does nothing.

- **Wallet files** use a salted iterated key derivation (format v3), are
  created owner-only, and reject empty passwords; the salted format loads
  correctly on every platform.

- **Portability**: Windows/MinGW, 32-bit Android and gcc/clang build fixes
  across the chain-state, DAG and snapshot code.

### Tests

New and extended tests pin: the era decision, replay failure classification,
command-line backpressure, ledger cache resume, the DAG event index
continuity, stake replay, the certificate-only arbitrage path, snapshot
refusals, deterministic DEX fixtures, the UTXO blocklist regression pair, and
output-index bounds, plus an executor microbenchmark and a fork-shape guard
for block number search.
