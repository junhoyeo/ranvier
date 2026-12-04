# Sparse chain-83 system-deposit RV64 diagnostic

This is a separate, local interpreter experiment built on the same native sparse executor as #167. It does not replace the full-snapshot guest, establish an accepted deposit prefix, verify L1 finality, generate a proof, or authorize payout. No funded verification key is supplied. The caller must eventually authenticate eligible historical deposit records and the guest identity independently. The VM state-view limitations and typed sibling proof requirements are documented in [chain83-sparse-deposit.md](../../docs/evidence/chain83-sparse-deposit.md).

The guest reads two separately framed records: a BCS vector of per-step sparse openings and the canonical deposit witness. It executes the fixed private MoveVM session and commits exactly the existing **328-byte diagnostic public-values format**, not the #123 settlement statement, only after all records, openings, readbacks, outputs and chained roots pass. It shares the #166 graph and zkVM timer partition, without changing that full-snapshot program.

## Measured local interpreter run

On the retained strict-zero genesis and the two private #133 deposits, the native host exporter produced **257,307 bytes** of sparse openings, compared with **580,884 bytes** for the full parent snapshot. The separate sparse guest's **328 public bytes matched the #166 full-snapshot result and independent fixture byte-for-byte** (SHA-256 `47ea9243f523171012e1cb0c767d7f0a3a0a8a6d6e43f5c6e0b17567758cf954`). It reported **196,357,254 interpreter clocks**, versus **247,779,670** for the recorded #166 full-snapshot guest: 51,422,416 fewer, about 20.75% in these runs. These are interpreter clocks, not proof time, proof cycles, memory bounds, or costs. The 329-byte deposit witness is additional to either state input.

The guest rejected a missing state row, a first-root proof reused only for the second step, a `Leaf` sibling relabeled as `Other` while preserving its hash, and an altered value. Each exited with zero public bytes and no public-output file. See [observations.json](observations.json). The SP1 interpreter printed `WARNING: Using insecure random number generator.` No RNG substitution was introduced here; this warning remains an unresolved qualification boundary, and these results do not authorize a verification key.

Measured sparse ELF: 14,380,136 bytes, SHA-256 `4b06b3c911f009b02917cd161b14a9e97165bb82bf9b29b3fbd094146c50a76f`; measured full reference ELF SHA-256 `35066c5fd101743fa60e0feb0433b2421e3deaf293bb9f8b3ccd2598f637240b`. These are observed artifacts, not reproducible-build or program-identity guarantees.

## Reproduce

Use the pinned offline graph, compiler and flags described in [#166's full guest](../system-deposit/README.md), a separately retained genuine strict-genesis parent, and a new output path. The preparation script creates a separate guest package and does not modify the full-snapshot program:

```sh
python3 prepare.py "$APTOS_CHECKOUT" "$PREPARED_GRAPH_CARGO_TOML" "$NEW_STAGE"
cargo +1.97.1 tree --offline --target riscv64im-succinct-zkvm-elf --depth 0 --manifest-path "$NEW_STAGE/guest/Cargo.toml"
cargo +1.97.1 build --locked --release --offline --target riscv64im-succinct-zkvm-elf --manifest-path "$NEW_STAGE/guest/Cargo.toml"
cd ../../crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --offline --example chain83_deposit_state_witness -- "$PARENT" ../../fixtures/chain83-deposit-witness/witness-v1.bcs "$OPENINGS"
cargo +1.90.0 run --locked --offline --example sparse_witness_controls -- "$OPENINGS" "$NEW_CONTROL_DIR"
```

Run the offline SP1 interpreter with network denied and inputs ordered `ELF NEW_PUBLIC_FILE OPENINGS DEPOSIT_WITNESS`. Compare its positive output with `fixtures/chain83-deposit-witness/expected-public-v1.bin`. For `missing.bcs`, `stale.bcs`, `relabeled.bcs`, and `altered.bcs` use separate, nonexistent output paths and require exit 1, `public_bytes=0` and no output file. `stale.bcs` retains a valid first opening and reuses it for the second parent. Bound each run with a timeout and retain logs. No full proof is required or performed.
