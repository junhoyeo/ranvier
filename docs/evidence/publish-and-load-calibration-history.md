<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical module-loading and publish-size calibration

This note preserves selected single-host, execute-only diagnostics for #262,
#263, and #268. It does not import the old research overlays or change current
execution. These samples do not qualify a proof, fee, size limit, or upper
bound. No live-chain transaction or proof generation was part of the runs.

## Module loading

The finished runs used detached diagnostic source
`7a86aa2ac4d8350e1e6dc7e11f67cdea95868491` and local overlays, not the exact
#262 PR head `9be483f55506f875d6eec9455323d94c3c20276e`. Native and guest
verifier builds differed. The fixture checks compared full and sparse
execution; each measured guest exited zero and its 1,664 public bytes matched
the profile's recorded expectation byte-for-byte. SP1 reported an insecure
random number generator warning. PGU is estimated normalized proving gas;
`gas_used` is Aptos transaction gas.

| Case | User modules read | `gas_used` | Witness bytes | Guest clocks | Estimated PGU |
| --- | ---: | ---: | ---: | ---: | ---: |
| fanout-1 | 2 | 3 | 123,180 | 28,633,382 | 36,103,892 |
| fanout-100 | 101 | 12 | 241,537 | 48,306,874 | 59,248,978 |
| fanout-200 | 201 | 21 | 369,513 | 68,831,563 | 83,323,583 |
| chain-100 | 101 | 12 | 241,527 | 47,036,961 | 58,230,870 |

The 500- and 767-module single-package setups were discarded with
`EXCEEDED_MAX_TRANSACTION_SIZE`. Staged preparation of the larger case
also stopped: publication 6 returned a kept `EXECUTION_LIMIT_REACHED`
error. None of these larger workloads reached the measured call.

## Publish size

The retained capture manifest identifies source
`29485ce51b340ea2c87cdc5e3001ace1e9962e94` (#263). The table distinguishes
original guest records from later verifier-fix reruns of retained captures.
All selected records exited zero. These are observations for individual
executions, not a matched performance comparison or a maximum. The padded
one-module variant has a compile record, not a guest result. No run is
attributed to the exact #268 generator head
`1c1e7ad0a4ef996f62b3845ca96b2a511963a0d4`.

| Case | Build family | Guest clocks | Wall ms | Public bytes |
| --- | --- | ---: | ---: | ---: |
| baseline | Original | 34,301,408 | 3,617 | 2,538 |
| one-big-match | Original | 45,745,344 | 4,744 | 14,318 |
| fixed-match100 | Verifier-fix rerun | 99,775,932 | 10,579 | 60,392 |
| fixed-match1000 | Verifier-fix rerun | 134,780,241 | 13,985 | 62,759 |
| fixed-near | Verifier-fix rerun | 178,420,364 | 18,262 | 65,655 |

## Isolated tool validation is separate from guest calibration

[#313](https://github.com/junhoyeo/ranvier/pull/313) records a real build and inspection at
[`9d653e6d`](https://github.com/junhoyeo/ranvier/tree/9d653e6db4b2f267355fd3f0f4426b695a73c2f4), the
isolated successor to #268. It used Rust 1.97.1 locked/offline and Aptos CLI
7.11.1. Three generated two-function modules compiled and were inspected:

| Shape | Compiled module bytes | Instructions |
| --- | ---: | ---: |
| Baseline | 147 | 4 |
| 64 padding bytes requested | 223 | 4 |
| Five linear operations requested | 197 | 14 |

Both incompatible option combinations were refused before a package was
created. These are the **recorded #313 results**: not new compiler runs, not
measurements on the exact #268 head, and not fees, verifier limits or RV64
costs. The PR body does not pin the inspector binary, the compiled module
hashes, or the complete table-count output. Relative to #268, #313 added the
two generator rejections and reformatted the inspector.

At [`73177ba0`](https://github.com/junhoyeo/ranvier/tree/73177ba08c0ce1fd6e4d405140aae5a26afa37af), the generator
and inspector still have exactly the #313 Git blobs `79cb3980df1eacbca7a7354b8755a95a0c3fb948`
and `c081349889a5bdcd271986514df74ba39383dd02`, respectively. The standalone executor
manifest and lockfile changed. The 79 package records reachable in those two
lockfiles from the inspector’s direct imports (`anyhow` 1.0.105 and
`move-binary-format` 0.0.3 from Aptos `e33e3c1…`) agree on package identities,
sources/checksums and dependency edges. That is a
lockfile comparison, not evidence of identical enabled features, build flags
or executable bytes.

For an independent check of a **new** inspector run, these committed modules
were disassembled offline with Aptos CLI 7.11.1 (macOS binary SHA-256
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`). Definition counts use the
CLI’s `--disassembler-version v2` output and instruction counts use its `v1`
numbered output; those option names are not bytecode versions. Both modules
are bytecode v8:

| Input | SHA-256 | Bytes | Function definitions | Instructions |
| --- | --- | ---: | ---: | ---: |
| [`refund_slot.mv`](../../fixtures/v3-storage-refund/refund_slot.mv) | `e4a5e1ffd00ecd0284fe234f46831d4bc36ed27751b89b42f023a4761b82bd5b` | 485 | 4 | 56 |
| [`mem.mv`](../../proofs/hash-native-bench/fixtures/mem.mv) | `d7d4b44777eaaadaaf3d653b88117a793abe7feadacaf6c2d19b3c6e353d2246` | 193 | 2 | 5 |

[`check.mv`](../../proofs/move-core-session/fixture/check.mv) is a **script**:
CLI module-mode disassembly refused it; script mode accepted it. The two
module rows above are CLI reference counts only. They do not verify the
Rust inspector's function-handle or signature counts, or qualify the host or
guest execution of a publish transaction. For the next Rust run retain the
inspector binary hash, module hashes and complete stdout. Compare the fields
above and report handle/signature counts separately.

## Retained fingerprints

These SHA-256 values identify local evidence. They do not make the evidence
available or establish the source-to-ELF chain. No raw captures, journals,
proof inputs, or workstation paths are included.

| Artifact | SHA-256 |
| --- | --- |
| fanout-1 guest public bytes | `ec20459fe7954387ea46835caec64c2937a08cfb34f097059db3d61e40aef8ad` |
| fanout-100 guest public bytes | `1460ec6792944bcc8114b43f056012043123f77dba9df0599f9b21f88d3228e1` |
| fanout-200 guest public bytes | `68d0c9fc3bb33ee928ab3feadbe7b7104a8f91ef97d236aaba56d3a111c047f5` |
| chain-100 guest public bytes | `873a91c3353507743767b77d5b69f5574e9f295ab2b0c1ead50263380dc87dd0` |
| Publish-size capture manifest | `18558a10343508bfafdc2ea3d94d01fceaf49389cb5020a5d8a3f4f6a4f0b66b` |
| Verifier-fix rerun instructions | `4b89278fad9211d4ff2feac72d3ed61180e5d4f795017be3a2b40d202d9b8598` |
| Repeated offline comparator receipts | `b864e096f39e033e7fb876f2fcb3e3cf8c78dfbeaa6aa11c4750d36a68e29670` |

## What a new measurement must establish (#306)

The two isolated tools from [#268](https://github.com/junhoyeo/ranvier/pull/268) are on `main`: the [Move source generator](../../tools/generate_publish_calibration.py) and the [module table inspector](../../crates/ranvier-aptos-executor/examples/publish_calibration_tables.rs). The generator emits source, not bytecode. The inspector describes a compiled module; a successful decode does not verify it or predict its cost. The [source-only regression test](../../python/tests/test_publish_calibration_source.py) covers the generator, not the inspector or VM.

Keep the [original five-gate plan at the #263 source revision](https://github.com/junhoyeo/ranvier/blob/29485ce51b340ea2c87cdc5e3001ace1e9962e94/docs/design/PUBLISH-SIZE-CALIBRATION.md#remaining-implementation-and-gates). The summary below is not a substitute for that plan’s input/allocation limits or its full set of independent failure controls. Meet all five gates on the current graph without importing the historical execution overlays:

1. **Pin the inputs.** Retain hashes of the source, compiled modules, package metadata, signed input and parent state. Record the effective gas, verifier and deserializer configuration. Leave an unknown limit unknown.
2. **Verify setup separately.** Check the local setup transaction, resulting parent root/version, publisher identity, sequence, balance and absence of the module. A laboratory balance is not funding authority.
3. **Match native execution.** Using the same input and cold configuration, check the status, created module bytes, full outputs and post-root against authenticated sparse replay. Keep setup outcomes separate from the measured call.
4. **Match guest execution.** Identify the actual RV64 ELF and its source and build inputs separately. Compare its public bytes with the native capture for this exact workload before recording clocks or estimated PGU. Execution does not establish a proof or fee policy.
5. **Check the boundary and failure classes.** Record accepted, pre-execution discard, kept failure and host/guest failure separately. Check mismatched roots/openings and the actual configured size boundary. Do not report a maximum without a verified limit and a successful exact-bound case.

The historical 500/767 setup discards and the staged kept failure above remain setup results. Neither the source test nor a readable table count supplies the missing matched native/RV64 run, source-to-ELF identity, coefficient or upper bound.
