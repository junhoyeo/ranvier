# Offline native delayed-field inventory check

This standalone diagnostic runs the pinned **original Aptos VM and sequential BlockExecutor** with observations inserted at source sites. It admits only the two signed batches below on the committed after-A parent. It does not implement a transaction executor, replace `LatestView`, rerun from an ID seed, or treat recorded traces as authoritative. Neither a trace nor an expected output is a command-line input.

| Fixture | Actual bounded operations | Complete native output | Final native state root |
| --- | --- | ---: | --- |
| `b-alt` (success) | `+17`, `−43400` | 2,898 bytes | `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73` |
| `owner` (kept abort 201) | `−500` (fee only) | 1,583 bytes | `4bd29d3357d4868b178be2b6345dd8f6da2b29fa36df48602286ecdafddb5b04` |

`inputs/after-a.bcs` is the complete offline native parent exported for the [original native runs](../../docs/evidence/native-delayed-field-exchange/README.md). The batches contain the signed `agent_pay.signed.bcs` and `owner.signed.bcs` from `proofs/signed-account-precheck/fixtures`. `reference/` contains the uninstrumented native outputs for comparison only. The runner obtains its output from `wire::execute_native`, not `reference/`.

## Reproduce

Use a clean Aptos git checkout containing commit `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, Python 3.12+, Rust/Cargo 1.90.0, and the native adapter's cached dependencies. Stage **outside any git checkout**, with enough free space for native Rust artifacts. From this directory:

```sh
here=$PWD
stage=$(mktemp -d)/inventory
python3 stage.py /path/to/aptos-core "$stage"
export CARGO_TARGET_DIR=/path/to/warm/native-target
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=2
(cd "$stage" && cargo +1.90.0 test --offline --locked)
python3 qualify.py "$stage"
```

`stage.py` extracts four crates with `git archive` against the immutable pin. It applies the source patches only to the private copies and recreates the workspace-inherited dependencies against that pin. Cargo patches those crates *for transitive consumers as well*. This is not a feature of the shipping node, native adapter or any guest. `qualify.py` runs a fresh process for each fixture and compares every output byte to its independent uninstrumented oracle. It then builds the diagnostic with the `omit-resolve-control` test feature. That build runs the same execution and preserves the real reverse lookup, but deliberately omits its observation at the reverse lookup site. It must reject both runs **without creating an output file or writing stdout**.

## What gets checked

On the two observed runs the complete group member counts were 12 (success) and 9 (kept abort); exactly one member carried a delayed layout in each run. There were 4 and 1 ordinary writes, respectively, and zero ordinary delayed-layout materializations. All 3 success events and the single kept-abort event had no layout. These counts are checked against the actual final writes/events, not used to truncate the output.

The process-local capture starts immediately before native execution. There is no seed parameter, trace reader or inventory setter. The original allocator chooses its own prefix. Hooks observe issue, lift, actual ID validation, bounded changes and resolution. They enumerate ordinary writes (including no-layout writes), V1 writes, groups and all their members, layout-bearing materializations and events. Counts include empty sets. Group serialization and metadata are checked against the full authenticated parent and complete final writes. The original VM hooks include executed bytecode PCs, branches, V2 native entry/results and typed delayed-field operations. A final record binds the complete unfiltered output and post-root. Only after the checker accepts does the runner create the output file. Changing the native build or local process is **not** part of this trust model; a caller cannot submit a replacement inventory to this executable.

These fixed-fixture checks detect omissions and unexpected observations relative to the instrumented sites, pinned source and reviewed policies. They are not a universal noninterference theorem, evidence about paths that never executed, a general proof of observer completeness, an SP1 proof, or a production transaction transition. The run requires no wallet, live chain, RPC, or paid prover.
