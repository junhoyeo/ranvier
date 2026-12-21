# Persistent local native ledger

This is the storage interface for **one authorized coordinator** on a local
filesystem. Give only that OS identity write access to the database directory
(including SQLite's WAL and shared-memory files). The CLI administers that
same local ledger. Miners and validators do not need the database: independent
execution takes immutable `parent.bcs` and `batch.bcs` bytes. This crate does
not implement network authentication, certification of the upstream state, or
chain finality. It never submits an extrinsic or Move transaction to a network.

**In short.** This guide answers: where does the single local coordinator keep the canonical native state, and what exactly is atomic about a commit? One SQLite database holds the full current state, every accepted signed batch with its outputs, and one head; a batch is executed outside the write transaction and then committed together with the head update, or not at all. An exact retry of an already committed request returns the original receipt. It is a correctness-first local store: it copies the whole state per batch and offers no network authentication, pruning or finality.

*Last verified against commit `63def1e`: the CLI argument order, table names, API names and the ignored test's name and environment variable match [`src/bin/native_ledger.rs`](src/bin/native_ledger.rs), [`src/native_ledger.rs`](src/native_ledger.rs) and [`tests/native_ledger.rs`](tests/native_ledger.rs). Nothing was built or run for this check.*

## Trust and records

Obtain a trusted genesis `(domain, epoch, non-mainnet chain ID, version,
sparse Merkle root)` **independently** from the image being initialized. The
init path computes the root, checks version and VM chain configuration, and
binds this anchor and the compiled `APTOS_PIN` to a fresh SQLite database. It
will not overwrite an initialized ledger. Open checks the anchor and pin.
Restoring the current parent verifies the complete root against the head.
A local fixture anchor describes a simulated genesis, not a chain checkpoint.

- `ledger` is a single row holding the bound anchor, the compiled Aptos pin
  and the current head.
- `state` maps canonical BCS `StateKey` to full BCS `StateValue`, including
  persisted metadata. A native deletion deletes the row. This is a complete
  materialized cold snapshot; the hot cache and historical per-key versions
  are not part of the exposed parent format.
- `windows` archives each ordered signed input, canonical VM outputs, idempotency
  key, batch and output digests, and the parent/result heads. A full input
  and receipt are committed even if the asset operation aborts. A kept abort
  retains the Aptos fee, event, and account sequence effects. Discards have no
  state writes, and `Retry` or epoch transitions fail the entire attempt.
- Each newly committed ordinary native execution also stores an `RVNWIT01`
  capture in the companion witness tables. It contains the exact canonical
  parent, batch and complete VM output vector used by the coordinator; it is
  not a v3 sparse-request witness and cannot select a v3 profile. Consumers
  must bind the stored parent to the trusted receipt head and replay it under
  the pinned ledger domain before using it as execution evidence. Older ledger
  windows without this optional capture remain retriable and report capture
  unavailable.
- The logical batch sequence increases once per accepted **nonempty batch**.
  The local Aptos version increases once per kept transaction, including kept
  aborts; discarded transactions do not advance it. An all-discard window
  therefore advances the logical sequence but not the version or root. The
  head CAS includes the sequence to reject a stale parent even in that case.
  User-transaction execution uses the clock resource in the parent. There is
  no block metadata production, clock advance, or ledger-info attestation here.

`Ledger::snapshot` copies the head and all rows from one read transaction.
A coordinator that also sends the parent to independent roles calls `pinned_snapshot`
once, sends `.bytes()` from that immutable snapshot and passes the same owned
snapshot into `prepare_from_snapshot`. It does not re-read SQLite, decode those
bytes again or rebuild the parent root. The private snapshot carries the
verified anchor, complete head and native state. Ordinary local `prepare` uses
the same path. Execution runs outside the SQLite writer transaction. A sealed
`Prepared` result carries the local changes; a remote receipt cannot be passed
off as a changeset. `commit` takes a short `BEGIN IMMEDIATE` transaction,
rechecks the complete head and idempotency record, and commits writes,
window/receipt/input, and the head update atomically, using WAL + synchronous
FULL. No execution or network request occurs while this writer is held.

An exact retry (`lookup`) requires the original request key, entire expected
head, and identical batch bytes. It returns the stored historical receipt even
when the canonical head has advanced. Changing the key for identical bytes or
reusing a key with different bytes/parent is an error. Keys are local to the
ledger: an authenticated coordinator must bind client identity and domain to
its request key. Never grant clients filesystem or database privileges.

A complete snapshot copy and Merkle-root computation per batch are deliberate
correctness-first limits. This local implementation does not prune history,
provide online epoch changes, authenticate arbitrary replacement database files,
or implement scalable persistent Merkle proofs. Back up SQLite **consistently**
(e.g. SQLite backup API); do not copy the main file alone while writers run.

## Reproduce with real signed payment bytecode

Use Rust 1.97.1 (the CI pin; earlier runs used 1.90.0), Aptos CLI 7.11.1 and the compatible Move package (the
in-repo `move/` directory). The fixtures are generated by these commands, not
committed, and the first build needs network access for the pinned
`aptos-core` git dependencies. `L` below assumes the default `target/`
directory; adjust it if `CARGO_TARGET_DIR` is set. From the repository root:

```sh
aptos move compile --package-dir move --save-metadata
JOB=$(mktemp -d)
F=$JOB/fixture
cargo +1.97.1 run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example vault_smoke -- move/build/Ranvier --export "$F"
cargo +1.97.1 build --locked -p ranvier-node --features aptos-backend --bin ranvier-native-ledger
L=./target/debug/ranvier-native-ledger
DB=$JOB/canonical.sqlite
A=$F/anchor.json
$L init "$DB" "$A" "$F/parent.bcs"
$L submit "$DB" "$A" "$F/genesis-head.json" a "$F/a.bcs" both_comparison 2
$L submit "$DB" "$A" "$F/a-head.json" b "$F/b.bcs" both_comparison 2
$L snapshot "$DB" "$A" "$JOB/after.bcs"
cmp "$F/final.bcs" "$JOB/after.bcs"
# Retry the first request after the head advanced; returns its original receipt.
$L submit "$DB" "$A" "$F/genesis-head.json" a "$F/a.bcs" both_comparison 2
RANVIER_TEST_LEDGER_FIXTURES="$F" cargo +1.97.1 test --locked -p ranvier-node \
  --features aptos-backend --test native_ledger -- --ignored --nocapture
```

Command synopsis, as printed by the binary:

```text
ranvier-native-ledger init DB ANCHOR.json PARENT.bcs
ranvier-native-ledger head DB ANCHOR.json
ranvier-native-ledger snapshot DB ANCHOR.json NEW_PARENT.bcs
ranvier-native-ledger submit DB ANCHOR.json EXPECTED_HEAD.json REQUEST_KEY BATCH.bcs MODE WORKERS
```

`MODE` is `sequential_only`, `parallel_only` or `both_comparison`. `init`
refuses an already initialized database and `snapshot` refuses to overwrite
an existing output file.

The exporter first runs an uninterrupted independent sequential oracle with the
actual published module and signed `agent_pay` scripts. A pays 17 to each
recipient. B uses the next account sequences and fresh payment nonces, pays 17
more to each recipient, and keeps an attempted replay with abort 205. The
explicit integration gate uses real local child processes. It kills a writer
before commit and after commit-before-response, forces a SQLite rollback at the
head update, checks exact retry and conflict handling, prepares two contenders
on one head, and compares every output byte and the final full snapshot to the
oracle. No static genesis image, private key, or synthetic VM output is stored
in the repository. CLI `execution_us` measures native verification+execution;
`commit_us` measures opening the writer through its SQLite commit; `total_us`
also includes disk reads, the snapshot, validation, and materialization.
