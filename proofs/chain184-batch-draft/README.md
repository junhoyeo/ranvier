<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Chain-184 batched settlement draft guest — source only

Unbuilt and untested; **not proof eligible**. Cycle-measurement guest for the
batched settlement design (`docs/design/BATCHED-SETTLEMENT.md`): it reads one
sparse witness, one canonical N-transaction signed vector and one BCS pins
input, derives the effective verifier identity from authenticated config rows,
and executes via `chain184_batch::execute_batch_assuming_verified_parent`
(one VM/module cache for the whole range). This is an explicit measurement
assumption: the caller-supplied root does not prove previous verification.
The ordinary `execute_batch` entrypoint is cold by default. The draft guest
checks witness closure and commits batch public
values (domain, parent root, post root, final version, count, kept count, fee
totals, outputs SHA3). A failing transaction is recorded with its fee; the
batch never aborts on a kept abort.

The pins input is a **local-only measurement convenience**: a qualified batch
guest takes lineage pins from contract-checked context, never from a caller.
Do not treat any run of this guest as a statement, an accepted head or
authorization.

## Build and profile (local only)

First prepare the generated `.chain184-guest` overlays from the pinned Aptos
checkout and registry archives using
`proofs/chain184-settlement-draft/prepare_overlays.py`. The preparer verifies
its inputs and output tree digests and refuses to overwrite an existing stage.
The batch root pairs those generated VM and block-executor overlays with the
tracked `patches/aptos-vm-types-guest` overlay. Use the RV64 toolchain and build
settings from the guarded settlement recipe; the command below is schematic.

```sh
cd proofs/chain184-batch-draft
cargo +1.97.1 build --release --offline --locked --target riscv64im-succinct-zkvm-elf

# Profile one batch (witness, signed vector, pins as consecutive stdin inputs):
/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/cycle-profile-ci8i1r27/target/release/ranvier-cycle-profile \
  target-path/ranvier-chain184-batch-draft WITNESS.bcs TRANSACTIONS.bcs PINS.bcs
```

Inputs come from the host-side prototype:
`crates/ranvier-aptos-executor/examples/chain184_batch_fixture.rs` (generator)
and `chain184_batch_replay.rs` (sparse witness capture). No prover, key or
network is involved in either step.
