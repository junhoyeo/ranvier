<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AMM lab fixture tools

Reproduction tools for two local, chain-4 AMM lab exports from the retired lab
path. They compile Move sources with a pinned compiler, run the signed
transactions on the native VM of `crates/ranvier-aptos-executor`, and write
full-state oracle files: a parent snapshot, the signed transactions, the
complete VM outputs, the state root after each transaction and the final
snapshot.

| Fixture | Exporter | Corpus |
| --- | --- | --- |
| `amm24` | `amm_guest_fixture` | 24 signed transactions: dependency publication, staged CLMM upload, swap, compatible upgrade, swap. A separate window holds one rejected incompatible upgrade. |
| `minimal` | `minimal_amm_fixture` | 7 prerequisite transactions up to the staged CLMM upload, then 2 signed transactions: the final staged CLMM publication and a caller entry that writes one resource. |

The tools are isolated. They change no VM, executor library, Move package or
guest, and they import no proof supervisor, warm-publication path, sparse
witness capture or private frame. They do not activate the historical RV64
guest. They submit nothing to a chain, open no wallet and produce no proof.

The accounts come from the public test seed `[71; 32]`. The keys hold no value
and must never be reused. The VM runs a lab genesis, not an accepted parent:
the upstream test genesis with `AGGREGATOR_V2_DELAYED_FIELDS` (feature 36) off,
feature 41 on, the clock at 1,000,000 microseconds and a funded test faucet.
The 100,000,000 block gas cap and the 2,000,000 per-transaction gas limit are
diagnostic constants, not production limits.

## Provenance

Ported from closed PRs whose heads stay reachable as `refs/pull/<N>/head`:

- #235 `bc3f709f`: the 24-transaction exporter, source generator, compile
  wrapper and runbook.
- #252 `4c84a7a8`: the minimal exporter and its source generator.

Changes against those files:

- One generator (`generate_sources.py`, profiles `amm24` and `minimal`) and one
  compile wrapper replace three scripts. #252's generator only called #235's
  and patched one file.
- The two exporters share `crates/ranvier-aptos-executor/examples/support/amm_fixture.rs`:
  provenance check, lab genesis, funding, serial execution with read capture,
  parent and configuration files. The scenarios and the output files are
  unchanged.
- They run on the current executor crate. #235's `.chain184-guest/aptos-vm`
  overlay, vendored `aptos-vm-types-guest` and publish-candidate patches are not
  needed and not imported.
- `compiler.json` no longer records the compiler path, and the exporter no
  longer reads the compiler binary. The record keeps the compiler version, its
  SHA-256 and the SHA-256 of every compiled artifact. No consumer on main pins
  this file; `tools/witness-calibration/check_pair.py` reads only the version,
  compiler hash and artifact map. Its digest differs from the archived one.
- The generator rejects publishers `0x0..0xf` and `0xa11ce`, like
  `tools/generate_witness_size_sources.py`.
- The compile wrapper refuses to run unless the pinned framework checkout is in
  the Move cache, so compilation needs no network.

The independent 24-transaction observation tool from #248 is a separate
consumer of the `amm24` export:
[`../amm-independent-observation/README.md`](../amm-independent-observation/README.md).

## Pins

| Input | Pin |
| --- | --- |
| Aptos CLI | `7.11.1`. The macOS arm64 executable has SHA-256 `d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`. It is checked before the first package and after each one. |
| Aptos framework | Commit `e33e3c1b9e8c4780b488df66fed58ee990de8b16` in the Move cache (`$MOVE_HOME`, default `~/.move`), directory `https___github_com_aptos-labs_aptos-core_git_e33e3c1b9e8c4780b488df66fed58ee990de8b16`. The first online `aptos move compile` of a package that depends on this commit creates it. |
| Staging source | `aptos-move/framework/aptos-experimental/sources/large_packages.move` of that checkout, SHA-256 `442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae`. |
| Rust | `+1.97.1` (crate minimum `1.90`), `--locked --offline`. |

The Move sources come from `move-profiles/defi-local`,
`move-packages/ranvier-clmm` and `move-profiles/clmm-rollback-fixture`. The
generator copies them and changes only addresses, the two diagnostic functions
and the upgrade controls. The exporters take every compiled byte from the
generated source root and require it to match `compiler.json`.

Direct dependencies of the three Rust files, all already declared by
`crates/ranvier-aptos-executor/Cargo.toml`, so neither `Cargo.toml` nor
`Cargo.lock` changes: `anyhow`, `aptos-crypto`, `aptos-keygen`*,
`aptos-transaction-simulation`*, `aptos-types`, `aptos-vm`,
`aptos-vm-environment`, `bcs`, `move-binary-format`* (minimal only),
`move-core-types`, `ranvier-aptos-executor`, `ranvier-core`, `serde`,
`serde_json`. Starred crates are dev-dependencies.

## Runbook

Run from the repository root. Use absolute paths. `WORK` must not exist.

```sh
APTOS_CLI=/path/to/aptos-7.11.1/aptos
APTOS_CORE="$HOME/.move/https___github_com_aptos-labs_aptos-core_git_e33e3c1b9e8c4780b488df66fed58ee990de8b16"
WORK=/path/to/new-work-dir
PROFILE=amm24;   EXAMPLE=amm_guest_fixture      # or:
# PROFILE=minimal; EXAMPLE=minimal_amm_fixture
mkdir -p "$WORK"

# 1. The deterministic addresses. Both exporters print the same two:
#    publisher=0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042
#    caller=0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718
(cd crates/ranvier-aptos-executor &&
  cargo +1.97.1 run --locked --offline --example "$EXAMPLE" -- addresses)
PUBLISHER=0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042   # must equal the value printed above

# 2. Generate the sources. Nothing is compiled or overwritten.
python3 tools/amm-fixtures/generate_sources.py "$PROFILE" "$WORK/sources" "$PUBLISHER" \
  --staging-source "$APTOS_CORE/aptos-move/framework/aptos-experimental/sources/large_packages.move"

# 3. Compile the six packages offline with the pinned CLI.
python3 tools/amm-fixtures/compile_sources.py "$WORK/sources" "$APTOS_CLI"

# 4. Export. The exporter creates the export directory; it must not exist.
(cd crates/ranvier-aptos-executor &&
  cargo +1.97.1 run --locked --offline --example "$EXAMPLE" -- "$WORK/sources" "$WORK/export")
```

To show that step 3 needs no network, run it under a sandbox that denies it. On
macOS: `sandbox-exec -p '(version 1) (allow default) (deny network*)' python3 tools/amm-fixtures/compile_sources.py ...`.

Every step refuses to reuse an existing output. After a failed run, keep the
partial directory as evidence and use a new `WORK`.

## Export files

| File | Content | Fixture |
| --- | --- | --- |
| `source-info.json`, `compiler.json` | Generator record (publisher, asset seed, staging pin) and compiler record (version, compiler SHA-256, SHA-256 of every artifact). Local provenance, not proof of compilation. | both |
| `original-features.bcs` | Features of the upstream test genesis, before feature 36 is cleared. | both |
| `setup-parent.bcs`, `setup-transactions.bcs`, `setup-outputs.bcs`, `setup-reads.bcs` | The version-0 lab genesis and the two signed faucet transfers that fund the publisher and the caller. | both |
| `parent.bcs` | `amm24`: the funded state (version 2). `minimal`: the state after the prerequisite window (version 9), cut before the first CLMM publication. | both |
| `funded-parent.bcs`, `prerequisite-{transactions,outputs,reads}.bcs`, `prerequisite-roots.json` | The funded state (version 2) and the 7 transactions from it to `parent.bcs`. | `minimal` |
| `transactions.bcs`, `outputs.bcs`, `reads.bcs` | BCS `Vec<SignedTransaction>`, `Vec<TransactionOutput>` and `Vec<Vec<StateKey>>` of the batch that starts at `parent.bcs`. `reads.bcs` holds recorded state-key reads as hints, not openings. | both |
| `final-parent.bcs` | The full state after the batch. | both |
| `incompatible-{parent,transactions,outputs,reads,roots,final-parent}.*` | A separate window from the final state: a staged incompatible CLMM revision that the VM keeps as `BACKWARD_INCOMPATIBLE_MODULE_UPDATE`, with all module bytes unchanged. | `amm24` |
| `features.bcs`, `gas-v2.bcs` | Configuration rows of the parent. No gas V1 row exists. | both |
| `manifest.json` | Profile label, Aptos pin, addresses, versions, roots, counts and configuration hashes. | both |

A consumer must pin the roots and the file digests itself. The manifest does not
authenticate its own parent.

## Consumers

The consumers pin SHA3-256 digests of these files. The pins come from the
archived lab runs. They are integrity locks that tie a regenerated export to
those runs, not authenticated chain commitments.

```sh
cd crates/ranvier-aptos-executor
# minimal: the inventory reads the generated source root; the independent
# reconstruction reads the export. Both refuse an existing output file.
cargo +1.97.1 run --locked --offline --example minimal_amm_inventory -- "$WORK/sources" "$WORK/inventory.bcs"
cargo +1.97.1 run --locked --offline --example minimal_amm_independent -- "$WORK/export" "$WORK/observation.bcs"
```

## Reproduction check

At the time of the port (main `ad4ddbdd`), a regeneration with these tools
matched the two 2026-12-06 lab exports: `evidence-amm-bc3f709-20261206b` (#235
`bc3f709f`) and `evidence-minimal-amm-4c84a7a-20261206a` (#252 `4c84a7a8`).
Those archives are private local directories. They are not in the repository,
so the file-by-file comparison can be repeated only on the machine that holds
them. Anyone can repeat the parts that rest on the consumers' pins
(`minimal_amm_independent.rs`, `minimal_amm_inventory.rs` and the
24-transaction observation tool) and on the file list in "Export files".

The comparison used exporters built by Cargo (`cargo build --locked --offline`,
Rust 1.97.1) and ran step 3 under a network-denying sandbox:

- Both generated source trees were byte-identical to the archived trees, and
  all 73 compiled artifacts of each fixture had the archived SHA-256.
- Every file of both exports had the archived size and SHA3-256, except
  `compiler.json`, which lacks the removed path field. The files pinned by the
  24-transaction observation tool and by `minimal_amm_independent` are among
  them.
- Repeated runs of each exporter wrote byte-identical files.
- `minimal_amm_inventory` and `minimal_amm_independent` passed. Their output
  files were byte-identical to the archived ones (inventory 1,477 bytes;
  observation 77 bytes, SHA3-256 `42abafc3...0389`). Altered inputs made both
  fail.

This is local native-VM evidence. It shows that the tools rebuild the archived
bytes.

## Limits

- No RV64 guest, SP1 proof, accepted parent or authenticated finality is
  involved, and none is claimed.
- Reproduction is not independence. The archived runs and a regeneration execute
  the same pinned Aptos VM source (`e33e3c1b`) and share its sparse Merkle code.
  A match is not a second implementation, and it does not authenticate the lab
  parent. `minimal_amm_independent` re-applies the frozen outputs; it does not
  execute the transactions again.
- The exporters check that each transaction succeeds, that the serial run equals
  one ordered batch, and the scenario facts: swap balances and price, module
  bytes before and after the upgrade, the exact `TickDiagnostic` resource. They
  do not show that a guest holds every read it needs.
- The corpora are not a production genesis, a storage or fee profile, or a
  measurement of proving cost.
