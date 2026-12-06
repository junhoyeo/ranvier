<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Minimal AMM local Groth16 host (preparation only)

Refs #225 and #255. Adapted from `proofs/unified-groth16-local` at `b275c72`,
not its binary, ELF, vkey, three-record inputs, or artifacts. This diagnostic
host targets the #255 two-record lab guest: raw witness then signed fixture.
It is not an accepted chain or production claim.

The guest vkey was independently derived offline from the frozen #255 ELF at
`9b5f010` (ELF SHA-256
`faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837`).
The local derivation receipt is
`/Users/junhoyeo/ranvier-worktrees/minimal-vkey-evidence-9b5f010/result.json`.
The exact comparator public bytes and inputs must be independently reviewed.
The host checks SHA-256 of the bytes it actually reads, input sizes, and the
pinned guest vkey. Witness limit is 8 MiB, signed length is 9359, expected
public length is 88230. Proof mode is `.groth16().run()`, followed by exact
public byte comparison, native verification and rejection of modified public
bytes and proof bytes. Results are created exclusively with owner-only mode.

## Before any proof

This is unqualified source; do not build or run a proof until source review and
explicit coordination and authorization. Pre-stage the SP1 6.10 Groth16
circuits at `~/.sp1/circuits/groth16/v6.1.0`, including `.complete`. The
supervisor checks a separately reviewed circuit manifest before launching;
`groth16_vk.bin` must hash to the SDK embedded verifier key SHA-256
`4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696`.
The circuit and proving-key self-hashes are baseline identifiers, not
independently authenticated provenance. The SDK reopens the shared cache after
preflight, so the operator must ensure no concurrent mutation; hashing it once
does not freeze it. Verify the pinned on-chain adapted
verifier constants link separately. No successful local or on-chain proof is
claimed here. Network is denied; missing artifacts cannot download at runtime.

The private reviewed JSON config has `memory_limit` 53687091200; `pins` is a
map of `binary`, `elf`, `expected`, `witness`, `signed`, each with absolute
`path`, exact `size`, and `sha256`. `circuits` is a map containing `.complete`,
`groth16_vk.bin`, `groth16_circuit.bin`, and `groth16_pk.bin`, each with exact
`size` and `sha256`. Do not commit that private config or proof inputs, output,
logs, or receipt: they may contain sensitive data. Invoke the supervisor only
with a reviewed config and a new absolute attempt directory under an existing
owner-only parent. It creates private snapshots, temporary directory, and output
files without overwriting. Other processes running under the same account can
still mutate these files; isolation from concurrent same-user processes is an
operator requirement, not guaranteed by file permissions or hashes alone.

At authorized proof start, launch the supervisor in a persistent shell, not a
normal short-lived shell. It runs `caffeinate -i` and a network-denying macOS
sandbox, disables Go module network access, and samples descendants and session
members' total RSS and physical footprint every 0.5 seconds. It kills the
observed set and process group immediately above 50 GiB or on monitor failure.
This is not a kernel limit: memory can overshoot between samples, and a process
that reparents and leaves the session between samples may evade observation.
If the supervisor dies, inspect and stop any remaining workload before a fresh
attempt. There is no independent guardian.
Core, splice, prepare-reduce, recursion executor/prover, setup, deferred, and
gas executor worker counts and per-worker buffers are one. The global memory
buffer is two as approved because upstream notes one may block. Rayon, Tokio,
and Go use four threads, matching the earlier host. Proof-tree arities are not
changed. No disk thresholds or alerts are configured.
