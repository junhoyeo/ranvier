<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# User-publish size calibration: source-only preparation

This is an incomplete, unbuilt local research fixture. It does not establish a maximum valid module size, execute a verifier, authenticate an accepted chain head, or produce a proof. No signed transaction or measurement is checked in by this change. Never use its public test signer outside an isolated local simulation or send its transactions to a network.

The branch starts from `08a6680`, the #257 witness capture containing the #252 minimal fixture. The separate #255 guest at `9b5f010` is a sibling, not an ancestor. Required guest overlays are not present by default; review and prepare their exact pinned sources before a later build. Its original ELF and guest pin a different fixed transaction corpus and cannot run these new inputs unchanged. Reusing its shared lab seam requires a separate diagnostic guest and independently pinned context; do not modify its observations or claim its previous parity for this fixture. The proposed guest/native full/sparse drivers and independent comparison are not yet implemented here.

## Generate source and signed input

`tools/generate_publish_calibration.py NEW_DIR --address 0x... --functions N` generates a one-module package with a caller-selected number of distinct functions. This is a size-shaping parameter, **not** a byte-size target or an established verifier maximum. Start with a small baseline and later choose near-limit candidates only after decoding the actual pinned profile. Compilation can fail or produce a nonlinear byte size; retain the compiler/toolchain identity, source and exact `fixture.mv` and `package-metadata.bcs` for every candidate. Different function counts and compiled bytes must be reported independently. Use fresh directories; no existing files are replaced.

`crates/ranvier-aptos-executor/examples/publish_calibration_sign.rs` uses a deliberately public fixed test seed `[72; 32]`, distinct from the minimal fixture's `[71; 32]`; first invoke it with `address`, then generate and compile for that address. This key is not funded in the existing parent by assumption: construct and authenticate a separate local funding/setup parent and verify its account and sequence before signing. With the pinned native project environment, its other mode takes:

```text
publish_calibration_sign MODULE.mv METADATA.bcs CHAIN_U8 SEQUENCE MAX_GAS GAS_PRICE EXPIRY_SECS NEW_SIGNED.bcs NEW_VECTOR.bcs
```

Supply chain, sequence, gas and expiration from the independently selected local parent and test plan; the tool does not authenticate balances, account sequence, or admissibility. `EXPIRY_SECS` is the transaction expiration field, not elapsed duration. It creates new single-transaction and `Vec<SignedTransaction>` BCS files and prints raw and signed lengths. If the second output cannot be created, the first can remain; inspect and retain that partial artifact. Never reuse this public key for real funds.

## Inspect the selected root and shape

The unbuilt `publish_calibration_profile` example takes:

```text
publish_calibration_profile PARENT.bcs ROOT VERSION EXPECTED_PUBLISHER MODULE.mv METADATA.bcs SIGNED_TX.bcs
```

It reconstructs the supplied complete snapshot, compares its state root and version against independently supplied values, authenticates `Features` and `GasScheduleV2` relative to that root using the existing inclusion exporter, derives the upstream verifier and deserializer config from those values, and prints config, schedule entries, artifact identities, transaction sizes and gas parameters. The state root does not authenticate the supplied version; it needs an independent pin. The debug-printed configs are not a canonical configuration identity. It decodes the module under the derived deserializer, requires the independently supplied publisher and matching parent chain ID, restricts the authenticator to legacy Ed25519, and checks preliminary cryptographic signature and exact direct `0x1::code::publish_package_txn` metadata/module arguments. This is shape inspection only. It does not establish `GasSchedule` V1 absence, every effective runtime setting or override, package metadata validity, verifier success, sender account authorization, sequence, balance, expiry, transaction admission or actual gas consumption. The preliminary signature check is not a full VM check. Authenticate and compare all other lab profile inputs and effective runtime config before executing; the root does not establish parent module verification history.

The pinned source's ordinary and governance default transaction size parameters are not automatically the selected parent's values. `TransactionMetadata` uses the raw transaction byte length for the relevant check; the signed envelope has a separate length. The test-only verifier helper's size constant is not a production cap. Staged publication may load bytes from state rather than the current transaction. Decode the actual configuration and exercise real admission before describing any candidate as near a bound. A cap on transaction bytes alone is not a cap on a staged module's total bytes or verification work. Before searching, define the objective separately: serialized module bytes, function count, aggregate package bytes, or raw transaction bytes. These are different limits; the largest observed success in a sampled function family is not necessarily a global maximum. For a new-publication case, independently confirm publisher account funding and module absence in the selected parent; distinguish an upgrade, and verify the actual outcome in full VM execution.

## Remaining implementation and gates

1. Construct independently pinned full parents and candidate signed vectors, with baseline and bounded larger module sources. Recompute and retain actual source, bytecode, metadata, signed transaction and parent hashes. Establish the effective chain/config and verifier/deserializer identity, module size and relevant staging bounds from the selected profile; leave any unavailable limit explicitly unknown.
2. Adapt the #257 full-state recording and sparse capture flow without changing the shared lab gate: compare complete native transaction output and every intermediate root, export actual read/write openings, replay from a fresh sparse witness, and enforce closure after every postcheck. Keep parent, outputs, witness, signed vector and independent expected receipts. A local root is not chain finality.
3. Implement a separate lab diagnostic guest using the #255 shared publish seam, with independently verified input/profile pins. Require normal full publication verification and the existing output-bijection gate; no fake native, unverifiable warm-cache assumption, or bypass is permitted. Compare all guest output bytes, gas fields and roots with independent full and sparse receipts. Current source does not implement this step.
4. Test exact accepted boundaries and independent negatives: over-limit raw transaction, malformed/truncated module, verifier failure, wrong root, missing/extra witness and insufficient gas. Distinguish pre-admission discard from kept failure and guest/host failure. Only call a size maximal if the real bound and a successful exact-bound case are independently established.

Use separate execute-only hosts for global clocks and normalized PGU, recording stderr, feature/gas/verifier pins, module/metadata/transaction sizes, actual fees and receipt semantics. No build or execution was performed for these new tools; there are no results, proving-time estimates or fee-coverage claims.
