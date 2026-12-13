<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Independent 24-transaction AMM observation

Local, offline checks of an exported chain-4 AMM lab corpus: the 24-transaction export of
[`tools/amm-fixtures`](../amm-fixtures/README.md) (the #235 format). They port the tool from #248
and extend it. They are the 24-transaction counterpart of `minimal_amm_independent` (#321).

**Scope.** They are not a proof, a guest run, chain admission, finality, custody or a production
check. They re-execute no transaction. They do not show that any guest or proof agrees with the
bytes they read. File pins are integrity locks, not chain commitments.

| File | Role |
| --- | --- |
| [`crates/ranvier-aptos-executor/examples/amm_independent_observation.rs`](../../crates/ranvier-aptos-executor/examples/amm_independent_observation.rs) | The audit. It reads the exported state, outputs and signed transactions with the pinned Aptos types, rebuilds the 445-byte observation and writes it. Its `controls` subcommand runs negative controls. |
| `check_observation.py` | A second implementation without Aptos code. It replays the scenario with the independent CLMM oracle in `tools/clmm-reference` and matches the module hashes of the observation to the modules the signed transactions carry. |
| `test_check_observation.py` | Controls of `check_observation.py` on synthetic transactions. They use no fixture bytes, so they test the checker's logic, not agreement with a real export. |

No fixture bytes are committed. The export directory is a runtime input.

## Run

Run from the repository root. Set `EXPORT` to a prepared `amm24` export and
`OBSERVATION` to a new output file.

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo +1.97.1 build --locked --offline --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example amm_independent_observation
BIN="$CARGO_TARGET_DIR/debug/examples/amm_independent_observation"

# Optionally append --candidate FILE for an exact comparison.
"$BIN" "$EXPORT" "$OBSERVATION"
"$BIN" controls "$EXPORT"
python3 tools/amm-independent-observation/check_observation.py "$EXPORT" "$OBSERVATION"
(cd tools/amm-independent-observation && python3 -m unittest -v)
```

The full `controls` run needs an export and is not a Cargo test. CI compiles
the examples and runs the Python unit tests, not the archived-fixture checks.

An audit takes about five seconds in the dev profile. `controls` runs about fifty audits and takes
about a minute and a half on an idle machine.

An export directory is the output of the exporter in `tools/amm-fixtures`. The audit reads 11 of its
files: `setup-parent.bcs`, `setup-transactions.bcs`, `setup-outputs.bcs`, `parent.bcs`,
`transactions.bcs`, `outputs.bcs`, `final-parent.bcs`, `manifest.json`, `features.bcs`,
`original-features.bcs` and `gas-v2.bcs`. It does not read `reads.bcs`, `setup-reads.bcs`, the
`incompatible-*` window, `source-info.json` or `compiler.json`. The incompatible-upgrade window is
not audited.

## Pins, supplied digests and candidates

- **Inputs.** The size and SHA3-256 of the 11 files are constants in the source (`RETAINED`). They
  come from the archived export of #235 `bc3f709f`, never from the directory being checked.
- **`--unpinned`** skips the input pins and the observation pin, prints the size and digest of
  every file it read, and labels the run `UNPINNED`. The result is then self-consistency only.
- **Observation pin.** The reconstruction must have 445 bytes and SHA3-256
  `7cc313581ade87360755dfd37eab6bc5079cc1eed23409632c81d0546d630389`, the values recorded in
  [`docs/evidence/amm-execute-only-host-history.md`](../../docs/evidence/amm-execute-only-host-history.md).
  This is a supplied digest. It is compared after the reconstruction is complete and is not proof.
- **`--candidate`** names an observation produced elsewhere (for example by a guest or a native
  observer). The file is read only after the reconstruction is complete, so the audit never sees it.
  The two must have the same length and equal bytes.
- **Output file.** It is written only after every check and the candidate comparison pass. A
  failing run writes nothing, and an existing path is refused before any work. A rejected candidate
  exits non-zero with `no output file was written` and the first differing byte; the reconstruction
  is not left next to a mismatch. Run again without `--candidate` to obtain it.

## What the audit checks

Every rejection is typed. A control names the check that must fire.

| Rejection | Check |
| --- | --- |
| `Input` | Each of the 11 files has its pinned size and SHA3-256. |
| `Decode` | BCS and JSON decode, every list re-encodes to the same bytes, snapshots decode to canonical rows. |
| `Count` | 2 setup and 24 window transactions and outputs. |
| `Script` | Sender, per-sender sequence, module, function, argument count, the mint and version arguments and the gas settings of all 26 transactions follow the exporter's scenario. |
| `Signature` | Valid Ed25519 signature, chain 4, one signer. |
| `Admission` | Before each output, the sender account holds the sequence and key the transaction signs (or is a default account at sequence 0). After the window the sequences equal the number of transactions sent. |
| `Status` | Every output is a kept success. |
| `Root` | The state root after every output equals the manifest's root. |
| `Snapshot` | `parent.bcs` is the setup parent plus the two funding outputs and `final-parent.bcs` is the state after the 24 outputs, both byte for byte. The publisher holds no module before the window. |
| `Manifest` | Each of the 22 fields of `manifest.json` is recomputed from the other files. |
| `Profile` | `features.bcs` and `gas-v2.bcs` are the rows of the setup parent. Only feature 36 differs from `original-features.bcs`, feature 41 is on, and the VM environment built from the state has delayed-field optimization off. |
| `Binding` | The modules stored at the publisher equal the bytes the signed transactions carry, matched by the module id inside the bytecode, before each version assertion and at the end. The pool module changes across the upgrade. The pool's X asset is the asset the publisher minted. |
| `Swap` | The exporter's own swap assertions hold. The caller and pool balances before the first swap add up to the minted amount. Nothing changes between the swaps. |
| `Event` | The fungible-asset `Withdraw` and `Deposit` events of the pool setup and of both swaps equal the moves implied by the state. The primary-store addresses are derived from owner and asset. |
| `Model` | Each swap, recomputed from the pool's liquidity, fee rate and price with the concentrated-liquidity formulas (Q64.64), equals the state after it: price, input, fee, output and fee growth. |
| `Observation` | The observation equals the supplied pin and, with `--candidate`, the candidate. |

The audit applies the exported write sets with `ranvier_aptos_executor::apply_outputs` and recomputes
roots with `state_commitment`. It runs `fixture::snapshot` as a view function on a store built from the
rebuilt rows. The Aptos types, the state commitment, the VM and the BCS code are shared with the
exporter. A defect in them would pass, because no transaction is executed a second time.

The `Model` check covers one exact-input X-for-Y swap that stays inside one liquidity range. It does
not recompute the tick or any tick crossing.

## Negative controls

`controls` runs 53 controls that must be rejected, and checks that the unmodified export and an
unpinned audit are accepted. The `Input` controls keep the pins of the unmodified export. Every other
control that mutates a file re-pins the mutated bytes with their own digests, so only the
reconstruction can reject it. The event, model, swap, admission, binding and candidate controls run the
checks on values taken from the export and on files in a temporary directory.

| Check | Controls |
| --- | --- |
| `Input` (4) | a byte flipped, removed or appended; a file missing |
| `Decode` (5) | outputs truncated or with a trailing byte; transactions truncated; manifest truncated; setup parent truncated |
| `Count` (3) | an output, a transaction or a setup transfer dropped |
| `Script` (2), `Signature` (2), `Status` (1) | the two swaps or the two version assertions exchanged; a sequence byte or a setup signature byte flipped; an output out of gas |
| `Root` (4) | two outputs exchanged; a module byte flipped in an output; a manifest root altered |
| `Snapshot` (3) | `parent.bcs` or `final-parent.bcs` replaced; a byte flipped in `final-parent.bcs` |
| `Manifest` (6), `Profile` (3) | final version, scope, publisher, parent root, delayed-field claim and root list altered; features, original features and gas altered |
| `Observation` (5) | wrong supplied digest or length; a candidate truncated, extended or with one byte flipped (each must also write no file) |
| `Event` (2) | the input amount of the first swap altered; an output move removed. Events are not part of the state roots, so only this check can reject them. |
| `Swap` (3), `Model` (3) | price does not fall; caller pays 99; pool address changes; price, fee growth or output one unit off while the exporter's own assertions still pass |
| `Admission` (2), `Binding` (3) | a sequence ahead of the account; no default accounts; the carried pool differs from the stored one, another carried module in its place, a stored module never carried |
| stale profile (2) | with a second directory holding the older feature-36-on export (#235 `b6cbed60`; its `original-features.bcs` is taken from the checked export because it has none): its state files, features and manifest are rejected as a profile; only its `final-parent.bcs` is rejected as a snapshot |

`check_observation.py` has its own controls in `test_check_observation.py`: another number, a hash of
another module carried in the same window, a pool of the other window, a module of another publisher,
malformed bytes, a wrong scenario and non-consecutive sequences.

## Second implementation

`check_observation.py` uses no Aptos code. It reads `transactions.bcs` and an observation. It replays
the pool with `tools/clmm-reference/model.py`, an integer oracle that its README says was written
without reading the Move swap code: a pool at price 1 with fee tier 3000, liquidity 1,000,000 over ticks -60 to 60, minted
amounts from the signed transactions, and two swaps of 100 X with the limit at tick -59. Both
snapshots of both swaps must equal the observation. For each module digest it checks
that a carried blob in the expected upload has that digest and the expected self-ID:
`pool` before and after the upgrade, and `upgrade_probe` in the upgrade, at the
first sender's address. This does not prove that the blob was published or installed;
the Rust reader separately checks the stored modules.

It derives the pool address from the transaction publisher, the named fixture assets,
fee tier 3000, and the CLMM registry resource account. Each canonical snapshot must
identify that pool; a constant but unrelated address is rejected.
This derivation assumes the retained fixture sources, including their deterministic
asset-seed selection. `--unpinned` is a diagnostic comparison under the same
assumptions, not a general validator for different AMM bytecode.
It pins `transactions.bcs` (171,820 bytes, SHA3-256
`e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997`) unless `--unpinned` is given.
It verifies no signature, checks only that sequence numbers are consecutive, executes nothing and
does not read the state. Its last line says so.

## Requirements of #320

| Requirement | Here |
| --- | --- |
| Exact sizes | The 11 inputs are pinned by length and digest. The observation is pinned at 445 bytes. A candidate must have the same length. |
| Full byte equality | `parent.bcs` and `final-parent.bcs` are rebuilt and compared byte for byte. Lists re-encode to the same bytes. A candidate is compared byte for byte. |
| Independently pinned digest | The digests are constants taken from the archived run and the evidence record. They are not read from the export or the candidate. |
| `COMPLETE` alone is not evidence | No completion marker is read or written. The output file appears only after all checks pass. |
| Host supervision | Not provided: no time bound, process-tree or descendant control. The #249 and #259 wrappers are not imported. Run the tool under a qualified supervisor if one is needed. |
| A distinct, independently reconstructed observation check | The audit rebuilds the observation from state, outputs and transactions. `check_observation.py` rebuilds its numbers and module bindings with another implementation. |

## Changes from #248

- It reads the setup window and rebuilds `parent.bcs`. #248 started from the pinned parent.
- It checks the scenario, the signatures, the chain id, the sequences, the keys and the gas of all
  26 transactions. #248 checked the status of each output and found the swaps by function name.
- It pins 11 inputs by size and digest. #248 pinned 6 by digest. It recomputes every field of the
  manifest and the lab profile instead of trusting the pinned manifest.
- New checks: module binding, fungible-asset events, the recomputed swap, the account sequences.
- It runs on the current executor crate with `--locked --offline`. #248 needed the `.chain184-guest`
  overlay and the vendored publish-candidate patches.
- The output file is written after the checks. The observation format and the printed
  `swap_indices` and `observation_bytes` lines are unchanged.

## Recorded runs

Source `amm_independent_observation.rs` has SHA-256
`c3aa38611cdfeb47db3fa95f165d8c0f296a128d6266bc077c6051b019f0334c`
(1,906 lines). The binary was built with
`cargo build --locked --offline --example amm_independent_observation` (rustc 1.97.1,
`CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0`): `Finished dev profile [unoptimized] target(s)
in 1m 52s`, with no warning from the example. The example binary has SHA-256
`71ccc83b2f70921d70ac9b834c757da62dbd2a47f6ab9ba17f381f71bc36838d`.

| Run | Result |
| --- | --- |
| Retained export: a read-only copy of the archived `evidence-amm-bc3f709-20261206b/export` (21 files, copy compared with the original by SHA3-256). Pinned audit. | Exit 0. All 11 pins match. Parent root `19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9` (version 2), final root `7270f288c042461231af7401e25df315d0168d1273ce2f60e6c8e6da6c7ea5a3` (version 26), 26 modules bound to the transactions. Both swaps match the formulas and the events: input 99 + fee 1, output 98, prices `18444918026824895952` and `18443092341425949279`. Observation: 445 bytes, SHA3-256 `7cc313581ade87360755dfd37eab6bc5079cc1eed23409632c81d0546d630389`. |
| Fresh export of the #329 exporter port (`amm24/run-01/export-direct-rustc`, 21 files). Pinned audit. | Same output lines and same observation bytes. 20 of its 21 files are byte-identical to the retained export. Only `compiler.json`, which the audit does not read, differs: it has no compiler path. |
| `--unpinned` on both exports | Exit 0. Same observation. The size and SHA3-256 of the 11 files are printed. |
| `--candidate` with six archived observation files on the retained export, and two of them on the fresh export: the native candidate and the bundle observation of the #237 lab observer at `de84184`, the same two of #238 at `7faca1d`, and the outputs of the #248 tool at `99ef0e9` and `8aa9840` | Each file has 445 bytes and is equal. The output file is written. |
| `--candidate` with one byte flipped (byte 200) | Exit 1: `candidate of 445 bytes differs from the reconstruction of 445 bytes (SHA3-256 7cc31358...) at byte 200; no output file was written`. No report lines and no output file. |
| `controls <retained> <feature-36-on export>` | 53 controls rejected by the expected check, 0 not. Exit 0. |
| `controls <fresh> <feature-36-on export>` | 53 rejected, 0 not. Exit 0. 84 s on an idle machine. |
| `check_observation.py` on both exports with the observation written by the audit, and on the retained export with the archived #238 candidate | Exit 0. `transactions.bcs` pinned. |
| `check_observation.py --unpinned` on the fresh export | Exit 0, labelled `UNPINNED`. |
| Five mutated observations checked against the retained export: the `pool` hash replaced by the carried `swap_math`, the probe hash replaced by the carried `tick`, the upgraded pool in the first slot, a price one unit off, a truncated file | All rejected. |
| `python3 -m unittest -v` in this directory | 6 tests ok. They use synthetic transactions. |

The retained export is a private local archive, as in the exporter README. Anyone with a regenerated
export can repeat every run in the table except the comparison with the archive.

## Limits

- The checks recompute what the export contains. They do not authenticate the lab parent or the
  genesis, and the archived and regenerated runs execute the same Aptos VM source.
- Outputs are tied to the transactions only through sequence numbers, signing keys and module
  bytes. A different output list that fits those and the manifest would pass.
- Events other than fungible-asset moves, gas amounts and the `reads.bcs` hints are not interpreted.
- The scenario, the pool parameters and the swap amount are fixed to this fixture.
- Matching the observation digest of the historical guest and native runs shows equal bytes. It says
  nothing about those runs' proofs.
