# Chain 184 v3 exit-recipient measurement (unfinished)

This is a local experimental recipe, **not a qualified genesis or admission
profile**. There are no accepted v3 bundle, parent, or state-root pins yet. Do
not use its output for deployment, proof acceptance, or backed funds. The old
chain-184 profile and its historical authority remain unchanged.

The materializer applies the combined experiment, removes the upstream `0x7`
test authenticator module, then creates a separate publisher account at `0xa11ce`
with a zero authentication key. The v3-only genesis host is generated from
SHA-256-checked Aptos source at `e33e3c1`, with the checked patch removing all
four default derivable-authenticator registrations. Its separate package
preserves the existing chain-184 genesis host. The target registry is empty;
the actual state still requires an independent complete-set check. A separate
package contains `0xa11ce::exit_recipient`, with immutable package metadata.
The genesis host stages and verifies ordered packages; the measurement checks
its expected module, zero supply, selected existing authority resources,
features and gas, plus the publisher account fields. It does **not** prove
that zero authentication is unsignable for every enabled authenticator, that
no nested signer capability exists anywhere in state, or that every native,
signer, object, publication and upgrade path is unreachable. An independent
source and bytecode audit with negative controls is required. Package
immutability alone does not make its framework dependencies immutable.

The measurement example is not an authority audit or admission gate. The
previous measurements were superseded by the v2 withdrawal source change; a
new bundle and root must be rebuilt, reproduced, and checked. Build and run
only from a pushed, frozen source snapshot, with Rust 1.90.0 and the lockfile:

```sh
python3 tools/materialize_chain184_v3.py --upstream /path/to/pinned-aptos-core --out /path/to/new-source
python3 tools/prepare_chain184_v3_host.py --upstream /path/to/pinned-aptos-core
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --offline --example chain184_v3_framework_build -- /path/to/new-source
cargo +1.90.0 run --locked --offline --features v3-genesis --example chain184_v3_genesis_candidate -- /path/to/new-source/ranvier-chain184-v3.mrb /path/to/new-genesis
```

The v2 withdrawal source changes the bundle and root. No new measurements are
claimed until the rebuilt artifacts are independently reproduced. The release
artifact and authority audit must bind the exact bytecode, metadata, source,
full state, native implementation and verifier configuration.
