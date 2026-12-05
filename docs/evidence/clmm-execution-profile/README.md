# Local CLMM execution profile

This is a single local in-memory Aptos VM run on macOS ARM64, using Aptos CLI 7.11.1, the pinned framework revision `e33e3c1`, the signed test fixture, and sequential execution. It is not a public deployment, a transaction-cost quote, a proof, or a benchmark across machines. Genesis fixture clock starts at one second. Gas price is 100 and maximum gas is 2,000,000 for each signed transaction. The test assets and staging package are local fixtures only.

The instrumented runner emits `METRIC <json>` lines interspersed with PASS messages. `metrics.jsonl` contains only those JSON records, with the prefix removed after successful execution. `record_id` is the one-based, stable execution-order identifier for this exact runner and fixture. All operations in the tables succeeded. Mint/burn/collect are signed router entries. Pool creation and position opening are signed fixture entries. The zero-cross swap is a router entry; one- and two-cross swaps use fixed-argument fixture entries, so their transaction sizes and wrapper costs are not directly interchangeable. The no-cross swap uses 100 X; one-cross uses 4,000 X; two-cross uses 13,000 X. Counts are initialized range boundaries crossed, not individual ticks traversed. The table uses the same-timestamp success cases, so they do not write a new oracle observation; the separately logged advanced-clock two-cross control costs 46 gas units. The crossing fixture has adjacent positions of 1M, 2M, and 3M liquidity. The mint creates 1M liquidity; the burn removes it and collection pays the accrued principal. Forked pre-states isolate scenarios.

| Record | Operation | Gas units | Signed tx BCS bytes | Distinct parent read keys (absent) | Table read keys | Present parent value bytes | Write rows | Write value bytes | Write-set BCS bytes |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 13 | pool create | 2,663 | 218 | 87 (5 absent) | 0 | 204,347 | 9 | 2,375 | 3,319 |
| 14 | position open | 986 | 227 | 79 (2 absent) | 0 | 203,068 | 6 | 1,511 | 2,116 |
| 15 | mint | 1,802 | 369 | 97 (4 absent) | 4 | 210,363 | 13 | 2,811 | 4,015 |
| 16 | swap: 0 initialized boundaries | 33 | 299 | 92 (0 absent) | 2 | 206,319 | 8 | 2,416 | 3,251 |
| 18 | swap: 1 initialized boundary | 40 | 222 | 96 (0 absent) | 3 | 214,899 | 9 | 2,529 | 3,429 |
| 19 | swap: 2 initialized boundaries | 45 | 218 | 97 (0 absent) | 4 | 215,012 | 10 | 2,642 | 3,607 |
| 20 | burn | 20 | 335 | 95 (0 absent) | 6 | 208,971 | 10 | 1,617 | 2,427 |
| 21 | collect | 20 | 307 | 83 (0 absent) | 0 | 196,693 | 8 | 2,191 | 3,029 |

Read counts are distinct external parent-state keys observed by the wrapper during each VM execution, including prologue/epilogue, code and absent-key reads. The wrapper does not claim to expose VM-internal cached or logical reads. Present parent value bytes are the sum of raw stored value lengths for those keys; they exclude keys, absence proofs, Merkle paths, serialization framing and deduplication across transactions. Write counts include transaction bookkeeping, not only application changes; write value bytes omit deleted values and key/framing bytes. Write-set BCS bytes include serialized keys and operations. Each record covers the whole signed transaction, including fixture lookups, transaction bookkeeping, storage charges, and the local gas schedule. Do not infer a fixed per-crossing cost or chain-184 settlement cost from these samples. **None of these columns is a sparse witness size, witness row count, or guest proof cost.**

## Chunked CLMM package publication

The compiled production package contained 20 modules, 33,381 bytecode bytes, and 40,591 package metadata bytes. A separately published staging helper cost 3,013 gas and 5,382 signed-transaction BCS bytes; its cost is excluded from the six CLMM staging/publish transactions below. Asset and test fixture package publication are also excluded. The first transaction stages metadata, four stage four modules each, and the last stages the remaining four and publishes the package.

| Record | Sequence | Operation | Gas units | Signed tx BCS bytes | Read keys | Write rows | Write-set BCS bytes |
|---:|---:|---|---:|---:|---:|---:|---:|
| 3 | 0 | stage_code_chunk | 17,597 | 40,832 | 72 | 6 | 42,303 |
| 4 | 1 | stage_code_chunk | 2,410 | 3,028 | 75 | 9 | 45,362 |
| 5 | 2 | stage_code_chunk | 4,283 | 4,888 | 79 | 12 | 49,668 |
| 6 | 3 | stage_code_chunk | 4,182 | 5,926 | 80 | 12 | 52,128 |
| 7 | 4 | stage_code_chunk | 6,756 | 11,695 | 80 | 12 | 59,155 |
| 8 | 5 | stage_code_chunk_and_publish_to_account | 39,712 | 9,137 | 117 | 44 | 79,271 |

These six transactions totaled 74,940 gas units and 75,506 signed BCS bytes. Their write-set BCS sizes sum to 327,887 bytes; repeated keys across transactions are not deduplicated. This does not establish one-shot publish viability or a production gas limit.

## Artifact identities

The run used the working tree based on `19f5a54`, plus the instrumentation and fixture changes committed with this evidence. The recorded artifacts predate the repository's AGPL license-header and package-metadata update; their hashes identify the historical run, not necessarily the current checkout. SHA-256 of `crates/ranvier-aptos-executor/examples/clmm_rollback.rs`: `27045480c221da335fe4bbaedb829f12873ba7c3cff847c52b66b3dee687749e`. SHA-256 of `move-profiles/clmm-rollback-fixture/sources/fixture.move`: `29993d60bab4c198d69fe2f3c3268d2ee7f308758bd4d88eac97c101f0c6c087`.

For module-bundle digests, sort `.mv` files by filename, and concatenate each entry as a four-byte big-endian UTF-8 filename length, the filename, an eight-byte big-endian content length, and the file bytes. Hash the resulting concatenation with SHA-256. Package metadata digests hash the raw `package-metadata.bcs`.

| Package | Metadata SHA-256 | Framed module-bundle SHA-256 |
|---|---|---|
| CLMM | `56191e18bd97e0238cd3f43965e7ca9b1e672c4e4cac9936f3aeca00d10fb5f0` | `cdbd6cb177e36839bf03d0a6e8c73afe4553892b180cd2022a3fa48ba05d31e8` |
| Assets | `d89c925c4fdd5860b1f6c37cec7fadeedcb6f06171b550525d8b29e514ba11d2` | `509af8588abf9f631bbcb9cfefd21fea0c958fff4c0e65810ce1a9b3232b58a0` |
| Fixture | `a23e8b0e8907c85552966a1b14b3173f9b25a72501dff45876e01082072d4d82` | `fcb6bf103aedf441e8ca998acf5343a8b768a6fe4341402f1ac86c803bacdddd` |
| Staging | `e2aece6b898efecd31cd3fe542524aea4d448a6eac915be1b7e30bff633cc50a` | `63f8df8f125e790cb456aa1f3ce79897d3af78e2249290bbbce1f27516eee76c` |

## Reproduction

Run Move tests before compiling publish metadata, because testing rewrites build output. Generate the local staging fixture from `aptos-experimental/sources/large_packages.move` at the pinned framework revision, compile it plus `move-profiles/defi-local`, `move-packages/ranvier-clmm`, and `move-profiles/clmm-rollback-fixture` with `aptos move compile --save-metadata`, then run:

```sh
set -e
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 cargo run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml --example clmm_rollback -- \
  move-profiles/defi-local/build/RanvierDefiLocal \
  move-packages/ranvier-clmm/build/RanvierCLMM \
  move-profiles/clmm-rollback-fixture/build/CLMMRollbackFixture \
  <staging-build-directory> > clmm-run.log
python3 -c 'from pathlib import Path; p=Path("clmm-run.log"); Path("metrics.jsonl").write_text("".join(line[7:] for line in p.read_text().splitlines(keepends=True) if line.startswith("METRIC ")))' 
```

Run from the repository root; supply an isolated Cargo target if needed. Proof fixed cost, authenticated read witnesses, gas-policy calibration, and multi-transaction batch effects remain unmeasured.
