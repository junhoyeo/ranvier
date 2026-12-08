# Matched scoped verify-once CLMM diagnostic — source only

Two sibling guests differ only at the `AptosExecutor` call: cold uses `execute`;
scoped uses `execute_assuming_verified_parent` with identity from
`WitnessState::diagnostic_verifier_identity()`. Both parse the same root,
transaction vector and witness, derive identity, reject output module/Features/
GasSchedule/GasScheduleV2 writes, require no missing/unused rows, and commit the
complete BCS output vector. Scoped executor also checks those writes internally.
The extra scoped executor enforcement is part of measured overhead. Compare
cold and scoped outputs byte-for-byte to independent native output, including all
writes/events/status/gas, and require successful guest exit.

Inputs at `scratch-artifacts/verify-once-matched/` are the retained original
zero/two tick single-swap transactions and outputs wrapped in canonical
one-element BCS vectors (`01` prefix), with their original roots and witnesses.
They have not been run with these variants. Also possible: existing 1/10/100
batch vectors under `scratch-artifacts/batch/`; no processing claim yet.

Both Cargo.toml files refer to the `verify-once-general` worktree for executor,
ranvier-core, and patched move-vm-runtime / aptos-block-executor. The other
source was uncommitted when this variant was prepared: wait for an exact commit,
check those paths and a clean/reviewed source identity before building, and
record all version and ELF hashes. Do not edit that worktree. Guest Cargo.lock
is copied from the prior experiment and may require legitimate resolution when
rebasing to the committed dependency graph; it has NOT been validated here.

**Assumption only.** The parent root is caller-supplied. Config identity is
derived from authenticated rows but is not proof that parent modules were
verified under that configuration, nor of accepted genesis or proven publish
history. The safe production induction and publish policy are not established.
The scoped API rejects observed module/config writes; this does not itself prove
an attempted or intra-range publish was verified. No production guest, proof,
performance result, or correctness claim follows from these source files.
