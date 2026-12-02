# Durable native payments: serial coordinator and signed services

This benchmark measures the local **durable** path. It is different from `ranvier-node benchmark --backend aptos`, which measures the VM in memory. Here every measured commit writes a SQLite ledger in WAL mode with `synchronous=FULL`. The service path uses four independently keyed OS processes on loopback: submitting client, coordinator, Block-STM miner and sequential validator. No process talks to a chain.

## Results

All entries are medians of six fresh-ledger observations per variant and execution path. Times are milliseconds. The last column divides **32 verified settlements** by the median complete signed client wall time; it is an observed per-batch rate, not sustained capacity.

| Workload | Original HTTP | Pinned-parent HTTP | Overlap HTTP | Serial durable, overlap build | Settlements/s, overlap HTTP |
| --- | ---: | ---: | ---: | ---: | ---: |
| A: 2 payments | 136.40 | 127.50 | 94.00 | 46.49 | — |
| B: 3 transactions¹ | 137.89 | 121.63 | 91.91 | 47.05 | — |
| 32 distinct vaults | 420.71 | 310.89 | 256.23 | 166.25 | 124.9 |
| 32 shared vault | 207.32 | 200.93 | 146.04 | 80.09 | 219.1 |

¹ A has two successful payments. B has two successful payments and one kept Move abort; the abort's native writes and fee/sequence effects must match. No rate is extrapolated from A or B. The two larger profiles each settle all 32 obligations using the same agent, recipient and amount per position. Distinct vaults have separate application custody but may share Aptos framework state. In the shared profile all payments update the same vault custody and receipt counter. Because those two suites ran at different times under different machine load, the absolute pp/s difference between profiles is **not** a measurement of the cost of contention.

In A/B the original coordinator waited for the slower peer, then performed a separate local verification. The pinned-parent version eliminates redundant snapshot reconstruction. Overlap additionally runs local preparation during the peer exchanges. For A these changes moved signed wall time from 136.40 to 127.50 to 94.00 ms; for B from 137.89 to 121.63 to 91.91 ms. The serial path still has lower median latency for every workload. No authentication, output comparison, SQLite durability or CAS check was removed.

### Phase times for the overlap version (ms)

| Workload | Parent load/verify/encode | Miner RTT | Validator RTT | Peer pair wall | Local prepare (VM inside) | FULL commit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A: 2 payments | 5.77 | 77.88 | 65.27 | 78.09 | 30.77 (26.78) | 1.45 |
| B: 3 transactions¹ | 4.90 | 75.82 | 62.43 | 75.97 | 29.28 (25.50) | 1.60 |
| 32 distinct vaults | 18.69 | 157.15 | 108.95 | 159.33 | 157.91 (118.64) | 11.27 |
| 32 shared vault | 7.42 | 112.73 | 87.30 | 112.73 | 46.95 (40.94) | 9.95 |

The independent signed exchanges, not the SQLite commit, dominated A/B. On distinct32, local preparation and the peer pair were nearly equal in duration; serializing them would place both on the critical path. The overlap has a cost: if a peer is unavailable, one bounded local preparation can still run to completion. The coordinator waits for that task before releasing its existing admission slot; it does **not** commit merely because preparation succeeded.

### Data sizes (bytes)

| Workload | Parent BCS | Signed batch BCS | Work body per peer | Native VM output BCS | Persisted receipt BCS |
| --- | ---: | ---: | ---: | ---: | ---: |
| A: 2 payments | 1,218,196 | 1,247 | 1,219,547 | 5,795 | 6,107 |
| B: 3 transactions¹ | 1,218,384 | 1,825 | 1,220,313 | 7,354 | 7,666 |
| 32 distinct vaults | 1,300,369 | 18,811 | 1,319,287 | 92,929 | 93,244 |
| 32 shared vault | 1,300,369 | 18,811 | 1,319,287 | 92,929 | 93,244 |

Restart readiness / historical lookup wall medians: ab: 7.60 / 8.50 ms; distinct: 21.08 / 30.89 ms; shared: 8.65 / 14.53 ms. These are separate operations, not a single timed crash recovery. A/B logs one historical lookup at the original parent after two commits. Every variant also re-exported exactly the expected full state image.

### Provenance and limits

- Apple M1 Max, 10 logical cores, 64 GiB, macOS 26.2 (25C56), local filesystem. Rust 1.90.0. Two miner workers, one serial validator worker, one local preparation worker.
- The `original` release is `fa33bb8` (timers on coordinator `831a6cf`, ledger `9051462`). `pinned` is `8ff9dc2` including #50 `1317e98` and #49 `683540c`; it moves snapshot work off the runtime and reuses the authenticated snapshot for local preparation. `overlap` is `bead3ef` on that same base (identical scheduling change cherry-picked as `16ff65d`). Review-base updates after capture are not additional measured variants. The raw JSON preserves the measured binary hashes.
- Dec. 2, 2026 UTC. Six rounds per suite × three variants × two submission paths = 36 fresh ledgers per suite, 108 across all three. Each suite started after locally checking for active Rust/C/linker/Swift/Solidity compiler processes; it took 82 seconds for shared32 to qualify. The host remained shared: one-minute load averages were 72.62, 66.85 and 84.67 at A/B, distinct32 and shared32 startup. Compilers and other unrelated jobs could start during a suite. Treat these as local measurements, not dedicated-core, sustained-load or network-capacity claims.
- Raw evidence: [A/B](ab.json), [distinct32](distinct.json), [shared32](shared.json). Each file includes fixture and binary hashes, phase observations, restarts, per-role byte counts and checks on durable receipt sizes.

## What the timers mean

- **Serial wall:** a fresh `ranvier-native-ledger submit ... sequential_only 1` process opens a real DB, reads the full trusted snapshot, executes the signed batch with one worker, commits and returns the complete receipt. Timing starts before process creation and ends after collection of output and exit.
- **Service wall:** the same process-wall boundary for a fresh signed HTTP client talking to running role processes. It includes reading config/input, signing, the round trip, reply verification and printing the receipt. Each commit is acknowledged only after coordinator-local execution, matching both independent signed results, and a durable local CAS transaction. Startup of the roles and database initialization are measured separately per fresh ledger. A batch A here is the first request of the process, not a steady-state warmed VM sample.
- **Snapshot:** open a SQLite read transaction at the pinned head, read all rows, decode native keys/values, recompute/check the trusted state commitment and encode the canonical parent. This is a composite load/verify/encode interval, not just disk I/O. RPC body encoding, input decoding at the client, and downstream VM preparation are not part of it.
- **Miner / validator RTT:** each coordinator-observed signed request through complete verified, decoded response, including the remote VM and full snapshot transmission. The two requests overlap. **Peers** measures wall time for the pair; do not add their RTTs. **Prepare** covers independent local transition preparation including **VM** (verification and execution); **commit** covers the whole SQL write-transaction call, including durability and CAS. Commit is not an isolated filesystem flush measurement. In the overlap candidate, local preparation and both RTTs overlap; their durations must not be summed.
- **Restart:** after all role processes exit, the benchmark reopens the same coordinator database without running either worker. It retries the original A (or single `pay`) request and requires the exact prior receipt. For A/B it fetches A after B advanced the head. The final full snapshot is exported through the ledger CLI and compared byte-for-byte with the expected fixture. This is an orderly process restart, not a simulated power failure.

## Reproduce

Use matching release binaries and real vault fixtures. See `crates/ranvier-node/NATIVE_EXECUTION.md`, `NATIVE_LEDGER.md` and `NATIVE_HTTP.md` for the native adapter, trusted anchor, and signed role commands. Use Rust 1.90.0 and the pinned Aptos VM. Reuse the compiled Move package from `c7e2fe2`. The following build settings match the optimized run (no LTO, 16 codegen units, panic unwind):

```sh
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_PANIC=unwind \
  cargo +1.90.0 build --release --locked -p ranvier-node --features aptos-backend \
  --bin ranvier-node --bin ranvier-native-ledger --bin ranvier-native-http
python3 tools/benchmark_native_ledger.py --variant current target/release --fixtures "$AB_FIXTURES" --rounds 6
```

Use a different output directory for each release binary pair. Supply `--variant LABEL BIN_DIR` once per pair to rotate approaches in a single run. The order of variants rotates each round; serial vs. HTTP runs alternate first. Every path and variant starts from a fresh DB and throwaway service keys. `--timings` is an opt-in coordinator diagnostic. If a required peer is unavailable it also reports the completed but discarded local preparation time. Its stderr JSON does not include secrets, transaction bytes, request keys, or timing material in any signed statement or stored receipt.

For the 32-payment fixtures, first produce `parent.bcs`, `distinct.bcs` and `shared.bcs` with `vault_bench_fixture` as described in [the VM benchmark](../aptos-node.md). Using that fixture's independently established anchor (chain 4, version 131, parent `9e71b39914860a21c3c242255628415da0c8228e844525d60b8120fcba1b5bca`), prepare and measure each workload. Choose a new output directory for preparation:

```sh
python3 tools/prepare_matched_ledger_fixture.py --input-dir "$MATCHED32" \
  --node target/release/ranvier-node --ledger target/release/ranvier-native-ledger \
  --chain-id 4 --parent-version 131 \
  --parent-root 9e71b39914860a21c3c242255628415da0c8228e844525d60b8120fcba1b5bca \
  --workload distinct --output "$DISTINCT32"
python3 tools/benchmark_native_ledger.py --variant current target/release --fixtures "$DISTINCT32" --windows pay --rounds 6
```

Repeat with `--workload shared` and a different directory. The preparation tool runs the actual sequential `ranvier-node execute`, requires 32 successes, verifies SHA3 of the returned canonical output bytes, then checks the serial durable ledger against that result before exporting the expected final image. No signed transaction is generated by the reporting tool. The configured anchor must come from a trusted local source; supplied files do not attest their own provenance.

