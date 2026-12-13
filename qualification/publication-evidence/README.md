<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Committed publication evidence (isolated diagnostic, #310)

This experiment checks whether the bytes verified during a signed Move module
publication are the bytes committed by **that attempt** and visible to the
following call. It operates on local test state only. Its transcript is not a
v3 settlement statement. No production executor or verifier reads it.

## What is trusted

- The diagnostic is built from a reviewed local Git revision, the Aptos source
  pinned by the v3 recipe, and the existing locked host/guest dependency graphs.
  `prepare.py` applies the instrumentation only in a new detached clone. It
  checks the unmodified implementation inventories against the profile, then
  checks the instrumented VM inventory against `diagnostic-vm.sha3`. The
  verifier, deserializer and native implementation inventories must not change.
  The transcript repeats that diagnostic source pin. The stage inventory and
  hashes of the binaries that actually ran connect it to the run; the field
  alone is not a build attestation.
- The verifier configuration and the `Features` used to derive the expected
  deserializer configuration come from the **embedded** v3 profile. The actual
  staging environment must match both configurations. Built-in substitutions
  are not eligible. Neither the configuration nor a list of previously
  verified modules can be supplied in the transaction input.
- `fixture-pin.bcs` is the independent fixture anchor: BCS `(root: [u8;32],
  version: u64)` after setup. The replay recomputes the root of the entire
  supplied snapshot. This version uses a full snapshot, not an unanchored
  table of module proofs. It makes no claim about a public-chain parent.

The development signer is created by a successful setup transaction *before*
the measured failed initializer. This matters on the v3 profile: abort-hook
account creation is deliberately unsupported. In this fixture the six
measured attempts start at parent version **3**, root
`8103005ea05e841c455dee8195e4ce3d6f11598da06a9c2d8d87998ee3471613`.

## When a record exists

1. A fresh diagnostic VM handles one signature-checked transaction. While its
   publish request is in scope, the VM observes the submitted bytes and the
   actual verifier/deserializer of the successful staging storage. Staging is
   **not** commit: a failed initializer or epilogue cannot produce a grant.
2. Only a successful kept publication can yield a record. Its staged modules
   and the VM's module writes must correspond one for one. The runner checks
   the *materialized* output, including ordinary resource writes, against the
   original user-output guard. It compares exact IDs and bytes and checks that
   creation or modification agrees with the prestate. Module deletion is not
   supported. A kept abort can commit legitimate fee/sequence changes but
   grants no authority. Any validation failure stops the diagnostic.
3. The transcript binds the signed transaction, materialized output, pre/post
   roots and versions and observed module changes. A read-only comparison may
   use a grant from the immediately preceding commit on the matching state and
   under the same configuration. The grant contains only evidenced modules,
   is not deserializable, and cannot authorize a new module write. The VM must
   report an actual scoped hit for the requested module and reproduce the
   **complete** cold output. The comparison output is never applied. Attempts
   outside the grant run normally with no scoped hit. The fixture has two
   successive calls after an upgrade: only the first may use its grant.

## Reproduce locally

Use Rust `1.97.1`, the pinned Aptos checkout, the prepared Cargo registry
archives, and a new output directory outside a Git checkout. Build a fresh
candidate `parent.bcs` as described in the [generic guest README](../../proofs/general-move-v3/README.md).
Use a **clean** checkout of the revision being checked for the reference; its
v3 overlays must already be prepared. All transactions use public deterministic
test keys. Nothing in this procedure needs a node, transaction broadcast or
prover.

```sh
set -eu
q=qualification/publication-evidence
mkdir "$RUN_DIR"  # new directory
cargo +1.97.1 run --locked --offline --manifest-path tools/v3-integration-native/Cargo.toml \
  --example publication_evidence_fixture -- "$GENESIS_PARENT" \
  proofs/general-move-v3/profile/profile.bcs "$RUN_DIR/fixture"
cmp "$q/fixture-pin.bcs" "$RUN_DIR/fixture/pin.bcs"
python3 "$q/prepare.py" --upstream "$APTOS_SOURCE" --registry-cache "$REGISTRY_CACHE" \
  --out "$RUN_DIR/stage"
stage="$RUN_DIR/stage"
cargo +1.97.1 run --locked --offline --manifest-path "$stage/tools/v3-integration-native/Cargo.toml" \
  --bin publication-replay -- "$RUN_DIR/fixture/input.bcs" "$RUN_DIR/native.bcs"
python3 "$q/compare.py" "$RUN_DIR/fixture" "$CARGO_TARGET_DIR/debug/publication-replay" "$RUN_DIR/native.bcs"
```

The reference uses the **uninstrumented** generic executor, including its
full-state and sparse-replay checks. It asserts a failed initializer and
same-ID recovery, a successful publish and call, and a compatible upgrade
whose changed behavior is observed by the next call. `compare.py` checks
these steps, their output hashes and module changes, not just that the
reference and diagnostic reached the same final state.

For exact RV64 execution, set `RV64_RUSTC` to the compiler described in the
generic guest README and `RV64_TARGET` to a dedicated target directory. Use
`proofs/execute-host` from the same revision (SP1 6.10.0).

```sh
(cd "$stage" && python3 tools/build_sp1_guest.py proofs/publication-evidence-diagnostic/Cargo.toml \
  --rustc "$RV64_RUSTC" --target-dir "$RV64_TARGET" --receipt "$RUN_DIR/guest-build.json")
cargo +1.97.1 build --release --locked --offline --manifest-path proofs/execute-host/Cargo.toml
"$CARGO_TARGET_DIR/release/ranvier-guest-execute" \
  "$RV64_TARGET/riscv64im-succinct-zkvm-elf/release/ranvier-publication-evidence-diagnostic" \
  "$RUN_DIR/rv64.bcs" "$RUN_DIR/fixture/input.bcs"
python3 "$q/compare.py" "$RUN_DIR/fixture" "$CARGO_TARGET_DIR/debug/publication-replay" "$RUN_DIR/native.bcs" --guest-public "$RUN_DIR/rv64.bcs"
```

After the replay(s), run the negative controls. This exercises the exact recorder source from the native replay binary’s tests. It resolves a separate, offline **test-only**
executor lock in the disposable checkout, then runs the validator tests and
the real-fixture scoped-call checks with `--locked`, including the normally
ignored fixture test. It does not change the native or RV64 replay lock.

```sh
python3 "$q/test_controls.py" "$stage" "$RUN_DIR/fixture"
(cd "$stage" && python3 tools/recursive-integration/implementation_pins.py "$RUN_DIR/after-pins.json")
cmp "$stage/build/publication-evidence/diagnostic.json" "$RUN_DIR/after-pins.json"
```

## Scope limits

This is a serial, fixture-anchored, cold commit path and a scoped comparison of
the next call. It does not support parallel incarnations, speculative retries,
cross-block or persistent receipt caches, verifier migrations or arbitrary
genesis trust. Ordinary dependencies outside the single-call comparison are
verified normally; this is not activation of the [strict v1 design](../../docs/design/VERIFY-ONCE.md).
The diagnostic ELF, source pins and public bytes must **not** replace the
qualified child ELF, key, aggregate proof or the 906-byte v3 transition.

See the [recorded native/RV64 run](../../docs/evidence/publication-evidence-310.md) for the fixture outcomes, checks and artifact hashes.
