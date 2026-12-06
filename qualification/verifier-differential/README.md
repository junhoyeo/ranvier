<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Verifier differential qualification (WIP)

This invokes the pinned full upstream `verify_module_with_config`, not a reduced
checker. `verify` takes one or more explicit module bytes and prints JSONL,
including SHA-256, config and full accessible VM error data. `mutate` writes an
untouched original and every candidate mutant in a new directory. Its manifest
records each attempt, expected and actual status, operation and byte hash. It
fails after writing the manifest if any candidate panics. Required mutation
classes are enforced across the corpus, not for each seed. Nonmatching
candidates are not evidence that the intended verifier pass was reached. An
empty or incomplete mutation set is not coverage. Duplicate-acquires is rejected in an
earlier verifier pass, not the acquires pass. Some missing cases arise from
calls but the generator does not label them; inspect the instructions to prove
transitive coverage. Preserve the whole directory and record tool binary hash.

Build two binaries from an identical pinned harness source and separately
locked dependency graphs. One must use the upstream Git source at
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. For the other, configure Cargo's
patch for `https://github.com/aptos-labs/aptos-core` to the patched
`move-bytecode-verifier` crate. Audit `cargo tree`/metadata and archive both
locks and source hashes: a successful build alone does not prove selection.
Use Rust 1.90.0 and isolated targets. Never overlay the shared cargo checkout.
Capture build commands, Rust/Cargo versions, full commit IDs, and SHA-256 of
both executables, upstream/overlay source, source fixtures, and compiler. Do
not run heavy build or verification until scheduled.

First create and independently review an immutable inventory JSON with `mode`
set to `diagnostic` or `qualification`, `profiles` mapping names to `{"config_debug": "..."}`, and `cases` entries
with `path`, `sha256`, `tags`, and `expected` mapping every profile to an
object with `outcome` and (for errors) `major_name`. Qualification cases also
require `evidence` with `path`, `sha256` and a nonempty `source_reference`. See REQUIRED in compare.py
for qualification's required tags (including invalid-acquires, malformed-index,
duplicate-handle, mixed-native, generic/transitive/multiple-fault and positive
controls). Freeze each original and mutant with source, byte hashes, operation,
expected rejection stage and instruction-level evidence. These seeds have not
yet been generated or frozen. Tags are declarations, not independent proof: audit each
bytecode instruction and source to substantiate its classification and retain
that evidence. For each build run `python3 run.py INVENTORY OUTPUT_DIR --binary
BIN --lock LOCK --harness-source ARCHIVE --verifier-source ARCHIVE
--build-evidence ARCHIVE --non-verifier-lock GRAPH`. The build evidence archive
must include compilation commands, compiler identity, Cargo metadata/tree,
features and source-to-binary audit evidence. GRAPH is an independently
reviewed canonical dependency and feature graph excluding only the intended
verifier source change; both runs must use identical bytes. The comparator
checks file identities, not the truth of those documents. It records
separate process commands, exits, output hashes, input inventory and artifact
hashes. Compare via `python3 compare.py INVENTORY BASELINE/receipt.json
PATCHED/receipt.json`. The comparator requires every case for every profile,
matching configured status and distinct builds/results, and rejects invariant
failures. Results alone do not prove that the audited sources produced the
binary; retain build logs, Cargo metadata/tree and compilation attestations. All deserialization errors, verification
errors, and panics are distinct. Upstream converts caught verifier or decoder
panics into invariant errors; these fail comparison rather than being treated
as ordinary invalid modules.

Required corpus: matched 100/500/1000 and near 2350 function fixtures, real AMM
and CLMM packages, their framework bytecode and named mutants. Freeze raw .mv
bytes with source, build/compiler identity, manifest and hash; check actual
counts and provenance, not names. Source paths and generation notes:
`~/ranvier-worktrees/evidence-publish-cal-29485ce/manifest.json` and
`~/ranvier-worktrees/clmm-math-port/move-packages/ranvier-clmm/build/RanvierCLMM/bytecode_modules`.
Real AMM byte extraction/provenance remains to be established.

The production verifier and deserializer configs are not established here;
default/unbounded are diagnostic only. Unbounded disables verifier metering;
it does not disable every limit. Diagnostic mode accepts only explicitly
declared default/unbounded profiles and its report says diagnostic only. The
qualification mode requires a production profile, but the driver does not
implement one yet. Add it only after deriving and
pinning actual production verifier AND deserializer configuration; until then
this qualification deliberately cannot pass. Standalone module verification does not
cover package dependency/link verification or production publication. Snapshot
and replay those separately with actual production config and signed inputs.
The upstream verifier suite should be run in clean upstream snapshots using
`cargo +1.90.0 test --locked -p move-bytecode-verifier`, once pristine and once
with the exact changes copied into the verifier crate itself. Workspace path
dependencies cannot be redirected reliably by a Git-source Cargo patch.
The local mutant generator and harness have not yet been built or executed.

## Generic seed inspection

Use the Aptos CLI built from the pinned `e33e3c1` source to compile a copy of
`fixtures/generic` in a new directory (the command writes `build/`):

```sh
aptos move compile --package-dir /path/to/generic --skip-fetch-latest-git-deps
cargo run --locked --bin seed-inspect -- \
  /path/to/generic/build/VerifierGenericSeed/bytecode_modules/verifier_seed.mv \
  /path/to/new-output-directory
```

Run the Cargo command from this directory. The output directory must not
already exist. The tool reports generic calls and writes the original and two
mutants; inspect the output and verifier statuses independently. Record CLI and
binary hashes and compiler source provenance with any evidence.
