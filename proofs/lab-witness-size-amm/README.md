<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Witness-size AMM research fixture

**Unbuilt and unqualified.** This source is a separate calibration fixture,
not production admission, an accepted chain head, a prover benchmark, or a
proof. No measurement or native/RV64 parity is claimed. The existing minimal
AMM fixture remains available without a blob-size argument.

The source generator creates a new output tree and never rewrites an output
file. It composes the minimal CLMM package plus a `read_probe` module in the
prerequisite assets package. The generator does not compile anything. A signed
`read_probe::seed` setup transaction creates `Blob` at the publisher's fixed
resource key, filling it with byte `7`. The measured caller actually reads
that resource before the original tick-math operation. The size is an explicit
fixture input, not a production cap. Two cells must use the same compiled
modules, measured transaction bytes and Blob key; setup signed bytes, setup gas,
publisher balance, parent roots, proofs and measured gas may differ. The guest
also performs a whole-case postcheck lookup of the Blob after execution; its
value handling and possible copying are included in whole-guest cost. The same
signed target transactions therefore do not by themselves isolate a pure
witness-byte slope. Record these confounders. No unused rows may be added to
the witness.

`minimal_amm_fixture <source-root> <new-export-dir> <blob-bytes>` selects this
separate corpus. Omitting the size retains the original fixture. The extra
signed seed is prerequisite index 1 and shifts the later sequence and version
by one. The full oracle checks Blob contents and that the second measured
transaction actually read its key. `minimal_amm_capture` has separate ignored
`witness_size_observation_candidate` and `witness_size_pinned_capture` tests.
They retain the existing independent root, signed-input, module-inventory,
package, output and observation pins, and additionally require explicit
`RANVIER_MIN_BLOB_BYTES` and `RANVIER_MIN_BLOB_MODULE_SHA3` input data. They
replay the complete prerequisite prefix, validate the actual Blob and its full
and sparse aggregate read, and close the fresh witness after the observation.
The native fixture separately checks the second transaction's read set and
all seeded bytes. The guest checks the aggregate pre-observation read set,
Blob length prefix and first byte; it does not independently attribute the
read to transaction 1 or compare every Blob byte. These are fixture data, not
environment-variable product flags.

The ignored `witness_size_replay_only_capture` test uses the local fixture
and Blob size from `RANVIER_MIN_FIXTURE` and `RANVIER_MIN_BLOB_BYTES`. It
replays the exact signed batch on full and sparse state, compares complete
outputs and every post-root, checks the Blob bytes and reads, and closes the
execution-only witness. `RANVIER_MIN_BUNDLE_OUT` must name a new directory.
The fixture generator also checks that the second measured transaction read
the Blob. This local parity check is not an independently authenticated
chain state. The bundle uses `ranvier/amm-replay-only-bundle/v1` and its empty
`observations.bcs` is a receipt sidecar, not a guest public value. The generic
guest's public bytes must separately match the native replay. No independent
inventory or observation pin is required for this replay-only path.

The new guest uses the same shared lab execution, tick observer and closure as
`lab-minimal-amm`. It reads three raw records: fixed-size BCS `Case`, witness,
and signed transactions. The operator must independently authenticate the
case bytes and compare the **entire** guest public value to independently
pinned outputs and observations. A guest-selected or self-exported root is not
an accepted-chain trust anchor. `tools/witness-calibration/make_case.py`
requires independent pins and explicit byte caps; `check_pair.py` checks local
pair metadata, not VM or proof correctness. `preflight.py` checks independent
pins, the exact independently pinned witness length and hash, and the capture
receipt, then writes bounded copies to a new private current-user directory;
it does not launch SP1. Same-user processes and stable
path ancestors remain inside the trust boundary. `compare_public.py` compares
a completed execution's public bytes with independent pins, not a proof.

The host must cap every input before launching SP1: `read_vec` allocates before
guest length checks. The guest retains the existing witness-byte cap, but that
alone is not a complete allocation, proof-shape, transaction, VM gas, output,
or postcheck bound. The source generator, build, capture, guest execution and
comparator have not been run for these cases. Existing #255 evidence, its ELF,
and active runs must not be overwritten or repurposed.
