# Generic serial Move guest

The #283–#296 integration found that the retained #326 genesis package metadata
used compatibility policy 1 for exit-recipient despite its documentation. The
source recipe now explicitly uses immutable policy 2 and rejects a mutable
package. The embedded candidate profile now has genesis root `cbc24b90…` and
profile SHA3 `d924ba56…`; bind and two mixed application chunks reproduce exact
native/RV64 public values. On a fresh private chain this candidate completed
real compressed child proofs, a bind and a two-child Groth16 aggregate, vault
settlement, a 40,000-rao native claim and offline stored-GRANDPA verification
(see the [integration ledger](../../docs/evidence/issues-283-296-integration.md#immutable-candidate-qualification)).
Retained #326 proofs describe the historical `e8dfb710…` root and must not be
reused for the immutable candidate.

This program proves a v3 state transition for arbitrary signed Move entry
functions. Applications are transaction input and state: publishing, calling,
payments, refunds and nested withdrawals use the same program. Its 906-byte
output is consumed by the recursive settlement aggregator.

The input is one raw BCS `Request` frame containing context, authenticated JMT
witness bytes and an exact BCS envelope. `Bind` is the instance-only first
transition. `Execute` contains the forced prefix, deposit records and signed
user transactions. The embedded profile pins framework modules, VM/configuration
identity, gas/cost policy, reserved addresses and exit layout. It cannot be
replaced by a host input.

Execution is serial with cold bytecode verification. It authenticates TAO supply,
deposit cursor, holder/escrow accounting and storage principal; the final root
comes from actual VM writes. Kept abort/out-of-gas epilogues, typed failed-deposit
refunds, and withdrawal events enter the same accounting path.

## Rebuild prerequisites

Run from the repository root. The local qualification uses Rust `1.97.1`,
SP1 SDK/zkVM `6.10.0`, and the Succinct RV64 compiler described in
[SP1 compiler provenance](../../docs/evidence/sp1-guest-dependency.md).
The measured macOS `rustc` executable SHA-256 is
`5e5a4a4007baba753d22592a48271074f51a486c93f28a25eddbf794ed64880e`.
Aptos CLI is `7.11.1`; the measured macOS executable SHA-256 is
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`.
Other platforms require their corresponding compiler provenance, not those
macOS binary checksums.

Set these paths to existing local installations and a **new** evidence directory:

```sh
APTOS_SOURCE=/path/to/aptos-core
APTOS_CLI=/path/to/aptos-7.11.1
SP1_RUSTC=/path/to/succinct-rv64/bin/rustc
REGISTRY_CACHE=/path/to/cargo/registry/cache/index.crates.io-1949cf8c6b5b557f
RUN_DIR=/path/to/new-evidence
NATIVE_TARGET=/path/to/native-target
RV64_TARGET=/path/to/rv64-target
mkdir -p "$RUN_DIR"
```

The source recipe reads immutable Aptos commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Locked offline builds require the
Cargo registry archives and Git checkouts named by the manifests to already
exist. The Rust compiler, RV64 C toolchain, and SP1 native Gnark prerequisites
must be installed; these commands do not fetch them.

Prepare the checked overlays and generated genesis host before compiling Rust:

```sh
python3 proofs/general-move-v3/prepare_overlays.py "$APTOS_SOURCE" "$REGISTRY_CACHE"
python3 tools/materialize_v3_integration.py --upstream "$APTOS_SOURCE" \
  --out "$RUN_DIR/sources" --prepare-host
export CARGO_TARGET_DIR="$NATIVE_TARGET"
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo +1.97.1 build --offline --locked \
  --manifest-path tools/v3-integration-native/Cargo.toml --bins
```

The generated host lives at
`crates/ranvier-aptos-executor/build/v3-integration-vm-genesis`. The materializer
refuses to overwrite it. On a repeat run, verify that existing generated tree
against a fresh `--host-out` directory instead of replacing it silently.

Compile the six framework packages and exit recipient, then build zero genesis:

```sh
for package in move-stdlib aptos-stdlib aptos-framework aptos-token aptos-token-objects aptos-experimental; do
  "$APTOS_CLI" move compile --skip-fetch-latest-git-deps --save-metadata \
    --package-dir "$RUN_DIR/sources/aptos-move/framework/$package" || exit 1
done
"$APTOS_CLI" move compile --skip-fetch-latest-git-deps --save-metadata \
  --package-dir "$RUN_DIR/sources/exit-recipient"
"$NATIVE_TARGET/debug/genesis" "$RUN_DIR/sources" "$RUN_DIR/genesis"
python3 tools/recursive-integration/implementation_pins.py "$RUN_DIR/implementation-pins.json"
"$NATIVE_TARGET/debug/ranvier-v3-integration-native" profile \
  "$RUN_DIR/genesis/parent.bcs" "$RUN_DIR/implementation-pins.json" "$RUN_DIR/profile"
```

Compare the regenerated profile bytes with `profile/profile.bcs` and all three
sidecars before building. A mismatch requires explaining the source/configuration
change and deriving a new child identity. Do not overwrite the checked-in profile
just to make a stale artifact pass.

```sh
cmp "$RUN_DIR/profile/profile.bcs" proofs/general-move-v3/profile/profile.bcs
cmp "$RUN_DIR/profile/profile-sha3.bin" proofs/general-move-v3/profile/profile-sha3.bin
cmp "$RUN_DIR/profile/exit-policy.bcs" proofs/general-move-v3/profile/exit-policy.bcs
cmp "$RUN_DIR/profile/manifest.json" proofs/general-move-v3/profile/manifest.json
python3 tools/build_sp1_guest.py proofs/general-move-v3/Cargo.toml \
  --rustc "$SP1_RUSTC" --target-dir "$RV64_TARGET" \
  --receipt "$RUN_DIR/guest-build.json"
```

The build helper recompiles the guest package while retaining dependencies, so
copied profile timestamps cannot silently retain old embedded bytes. It records
source hashes and rejects changes during the build. The resulting ELF is
`$RV64_TARGET/riscv64im-succinct-zkvm-elf/release/ranvier-general-move-v3`.
Its SHA-256 and freshly derived machine key must match
[`../settlement-aggregator/child_identity.rs`](../settlement-aggregator/child_identity.rs).

That pin identifies the *retained* proof input. On the same macOS host with
the compiler digest above, a clean build from `1fe2b523` produced ELF SHA-256
`af5d82f890873fd3fba0adc66e208d07565fa287f887dcf165fc8f5d05f1c4c5`.
The #329 port at `0fb7ba0e` produced
`a58934ef61331e6b06c712b6c5b3bc817a2bb4ad0dc8c36d2c87472d2b82b761`.
Their `.text` and `.rodata` contents match, but the ELF symbol tables and
section-header offsets differ. Neither file matches the `4664d52f…` pin.
Do not use either rebuild with the historical proof claim. Recover the
byte-identical qualified ELF or separately qualify a new child and aggregator
before deployment. Native tests are not a substitute for that check.

Run independent native captures and `--execute-only` comparisons before actual
proving. The [recursive integration procedure](../../tools/recursive-integration/README.md)
continues through compressed children, aggregate Groth16 and local L1 settlement.
The execution policy is provisional; local qualification is not an external audit.
