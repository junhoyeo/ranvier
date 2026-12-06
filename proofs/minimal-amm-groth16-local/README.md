<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Minimal AMM local Groth16 host (preparation only)

Refs #225 and #255. Source adapted from `proofs/unified-groth16-local` at
`b275c72`, not its binary, ELF, vkey, three-record inputs, or artifacts. This
host targets the #255 two-record lab guest: raw witness then signed fixture.
It is diagnostic, not an accepted chain or production claim.

The pinned vkey was independently derived offline from the frozen #255 ELF
at commit `9b5f010` (ELF SHA-256
`faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837`).
The local derivation receipt is
`/Users/junhoyeo/ranvier-worktrees/minimal-vkey-evidence-9b5f010/result.json`;
its result still requires source review. `--derive-vkey ELF` performs setup
only; it does not generate a proof. The comparator's exact ELF,
expected public bytes, witness and signed input must be independently checked
and copied to a private, immutable attempt directory before use. Input lengths
are checked before spooling; witness maximum follows #255, and the signed and
public byte lengths are 9359 and 88230. Hashes and exact lengths of all five
files (binary, ELF, expected, witness, signed) must be recorded in a separately
reviewed private JSON config. Every pin has `path` (absolute), `size`, and
`sha256`. Config also has `output` (absolute, new private path) and
`memory_limit` (53687091200). Run supervisor only after source review, approved
build and explicit proof authorization. Use a fresh private directory for the
config, outputs and supervisor logs. Never publish the config, inputs, logs,
or proof artifacts: they may contain sensitive data. No existing artifact may
be overwritten. Protection against input modification during a run depends on
that private immutable directory; hash checks alone do not enforce immutability.

The supervisor starts `caffeinate -i` and a network-denying macOS sandbox,
disables Go module network access, and samples process-tree RSS and physical
footprint every 0.5 seconds, killing its process group on a sample above 50 GiB
or monitor failure. This sampled cap is not a hard kernel memory limit and can
overshoot between samples. Worker and buffer settings are inherited from the
cited host; no disk thresholds or alerts are configured. A successful proof
requires exact public bytes, native SDK verification and rejection of modified
public bytes and proof bytes. No proof has been run by this preparation.
