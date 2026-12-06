<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Reserved publisher diagnostic (work in progress)

This is a test-only diagnostic, not a production genesis, authority proof, or
settlement proof. It is separate from synthetic precommit fault injection.

The existing Ranvier local-test genesis creates `0xa11ce` with a public test
key and gives the test sponsor a test TAO allocation. The diagnostic uses
signed transactions, with delayed fields disabled before the genesis root. It
must not modify production genesis or silently change the framework. Raw VM
execution can emit a reserved module write. It does not apply the #236 guard,
and therefore cannot establish that the guard rejects that output. An upstream
rejection before the guard does not test the guard either.

The source-only generator creates the checked-in fixture with no declared Move
dependencies in a **new** package directory. It reports actual module write keys
separately from submitted module IDs. At frozen tip `f006daa`, two local runs with the public test key both returned
`Keep(Success)` and wrote `0xa11ce::reserved_probe`. Their seven exported BCS
files matched byte-for-byte. This shows the actual publish passed the upstream
VM; it is not a guarded rejection or proof. The subsequent source adds root,
status and output-key assertions for those observations, but has not yet been
built or run.

## Planned local run, after build coordination

Use an isolated copy of the individually verified files listed by the pinned
`source-sha3.json`, plus the exact pinned bundle. Do not copy unlisted build
outputs or other source files. Recheck SHA3-256 against
`move-profiles/taocoin-local-test/checksums.json` immediately before the run:
`ranvier-test.mrb` must be
`5331b058260b0abe589e5a88b6c1085cc71096ebf0788161e0240bd65c40139c`.
See `reserved-profile-source-verification.json` for the read-only source
inventory. The two fresh package and output directories must not exist.

From `crates/ranvier-aptos-executor`, with `SCRATCH` naming that isolated
copy and `TARGET` the coordinated Cargo target directory:

```sh
cargo run --locked --offline --target-dir "$TARGET" --example reserved_profile_diagnostic -- "$SCRATCH/ranvier-test.mrb" "$SCRATCH/package-a" "$SCRATCH/result-a"
cargo run --locked --offline --target-dir "$TARGET" --example reserved_profile_diagnostic -- "$SCRATCH/ranvier-test.mrb" "$SCRATCH/package-b" "$SCRATCH/result-b"
```

These commands are a plan, not evidence of execution. Compare the two runs,
then pin their actual genesis and funded-parent roots, configuration, signed
bytes, output status and actual write keys. Gated native/sparse and guest
integration remains separate and is required before claiming rejection.

## Reserved gate error follow-up

For this laboratory diagnostic, distinguish the reserved destination rejection
using the typed VM status and its current gate message. The VM status alone is
shared by other invariant failures. A production design needs a separate
Ranvier-level typed rejection reason, such as `ReservedAddressWrite`, alongside
the VM status. That is follow-up work, not a property of this diagnostic.
