# Native Aptos payment benchmark

`ranvier-node benchmark --backend aptos` compares sequential Aptos execution with Block-STM on the same signed batch and the same immutable parent. This is a local VM benchmark on synthetic accounts. No RPC server, validator signatures, chain publication or finality is timed.

## Measured run: December 2, 2026

The four-worker Block-STM pass had lower median execution time for distinct vaults but higher median execution time for the shared vault. Both batches executed 32 successful `agent_pay` scripts. The [raw report](aptos-node-m1-max.json) includes every sample, the exact file and output commitments, and the independent replay results.

| Vaults | Sequential VM ms | Block-STM VM ms | Serial / parallel VM time | Payments/VM second (seq / par) | Prepare ms | Fresh serial replay ms (VM / process wall) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| distinct | 35.34 | 30.12 | 1.17× | 906 / 1062 | 5.66 | 38.77 / 56.53 |
| shared | 35.42 | 39.04 | 0.91× | 903 / 820 | 5.56 | 39.27 / 56.89 |

Execution and replay columns report medians. Preparation is one observation. There were two unmeasured warmup pairs and ten measured pairs per workload, plus ten independent serial process replays. The node checked native output equality, and all replays matched both the output commitment and the final state root. Regenerating both signed batches and the full parent in a second process produced byte-identical files.

- **Host:** Apple M1 Max, 10 logical cores, 64 GiB RAM; macOS 26.2 (25C56). The host was shared, not isolated; the one-minute load average was 18.16 just before measurement. These small-batch observations are not a capacity estimate or a general claim about Block-STM.
- **Build:** Node `4cfa917`, Rust 1.90.0, Aptos `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Optimized release, LTO disabled, 16 codegen units, panic unwind. The runner records the binary SHA-256 alongside the fixture hashes.
- **Move:** `c7e2fe2` from [PR #10](https://github.com/junhoyeo/ranvier/pull/10). Compiled `payment_vault.mv` SHA-256 `dd8e61199ffe48328f05bc2be61d57e5bea8acb83fabb29de1c1551e33c98144`; `agent_pay.mv` SHA-256 `2bac49774f9e6dfdfc00aeb84dcd467f11a1445ccc22be78688f9a10b82e2a5f`.

## Workloads

`vault_bench_fixture` publishes the compiled `payment_vault` module on a synthetic Aptos genesis and exports one full state snapshot plus two signed BCS batches. Both batches contain the same number of `agent_pay` payments, all of which must succeed. Payment `i` uses the same agent, recipient, sequence number (0), nonce (0), amount (17) and statement in both. The first batch spends from distinct, separately funded vaults. The second spends from one funded vault using one capability per agent. The fixture generator checks every recipient's resulting balance before writing the inputs.

The shared-vault workload contends on vault custody and the receipt counter. The distinct-vault workload does **not** imply zero VM conflicts: funding and settling AptosCoin payments can also touch common framework keys (see [#26](https://github.com/junhoyeo/ranvier/issues/26)). These workloads describe application-level sharing; they do not count Block-STM retries.

## Timing and correctness

- **Preparation:** The node decodes and binds the snapshot and signed batch, checks the pinned framework context and parent commitment, and creates the thread pool. This is measured once per workload. Fixture generation and input-file reads are outside that interval.
- **Native execution:** One process and pool run all pairs. Sequential uses concurrency 1; parallel uses the requested pool size. Pair order alternates. Warmup pairs do not contribute to the reported samples. The clock covers signature verification and native VM execution with a fresh module cache per block. Copying the prepared transactions, comparing outputs, and computing the report commitment are outside the interval.
- **Equality gate:** The node checks every complete ordered VM output vector against the first vector, including warmups. It materializes the final state root once from that vector. The runner requires all expected payments to succeed and both workloads to name the same parent.
- **Independent replay:** A fresh `ranvier-node execute --backend aptos --mode sequential_only` process recomputes the batch once per measured round. The runner checks its returned output BCS bytes against the SHA3-256 output commitment and compares the parent, signed batch, statuses and final root with the native benchmark. Replay wall time runs from starting the process through collecting stdout and exit, before parsing the JSON. This is independent sequential re-execution, **not** a validator service or hinted replay.
- **Rate:** Payments per VM second = batch size divided by median execution time. The serial/parallel ratio uses medians; a value below 1 means Block-STM was slower. Neither number is end-to-end network throughput. `cli_wall_us` for the benchmark covers the entire measured process including warmups, preparation, output checks, root calculation, and report output; it is not a per-batch time.

## Reproduce

Use the node with the native `aptos-backend` feature, not a default build, and the compiled Move package containing `package-metadata.bcs`, `bytecode_modules/payment_vault.mv`, and `bytecode_scripts/agent_pay.mv`. The required funding ABI is `fund_vault(owner, vault_address, amount)`. From the repository root:

```sh
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_PANIC=unwind \
  cargo +1.90.0 build --locked --release -p ranvier-node --features aptos-backend
# Set PACKAGE to the absolute path to the compiled build/Ranvier directory.
# Set FIXTURES to a new absolute output directory; its parent must exist.
cargo +1.90.0 run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example vault_bench_fixture -- "$PACKAGE" "$FIXTURES" 32
python3 tools/benchmark_aptos_node.py --node target/release/ranvier-node \
  --fixtures "$FIXTURES" --size 32 --workers 4 --warmup 2 --rounds 10 > aptos-benchmark.json
```

To inspect one native run without the reporting tool:

```sh
target/release/ranvier-node benchmark --backend aptos --state "$FIXTURES/parent.bcs" \
  --input "$FIXTURES/shared.bcs" --workers 4 --warmup 2 --rounds 10
```
