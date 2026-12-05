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

The measurement example checks locally reproduced bundle, parent, root,
framework, feature and gas digests. These checks are not an authority audit or
an admission gate. Build and run only from a pushed, frozen source snapshot,
with Rust 1.90.0 and the lockfile:

```sh
python3 tools/materialize_chain184_v3.py --upstream /path/to/pinned-aptos-core --out /path/to/new-source
python3 tools/prepare_chain184_v3_host.py --upstream /path/to/pinned-aptos-core
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --offline --example chain184_v3_framework_build -- /path/to/new-source
cargo +1.90.0 run --locked --offline --features v3-genesis --example chain184_v3_genesis_candidate -- /path/to/new-source/ranvier-chain184-v3.mrb /path/to/new-genesis
```

Two builds from independently materialized source at commit `f2c30c9`
produced byte-identical bundles and genesis parents in the same local build
environment. These are **unqualified local measurements**, not approval:

- Bundle SHA3-256: `4af438d3aeb4ac41ae1fb1b3ee25f772c809f1196740a1ea451f646a912556fc`
- Parent SHA3-256: `9f53737d1d81dd7171800effa9f117a1f3ccd6f9ff7efb1b1e47cca2cf2706e9`
- State root: `ab0969eaf6979a9ae1137c08a047dbb2bce35bb52875c31699660971b0f441f3`
- Framework digest: `f22a94b43eb105c711abf02026215b883c7ebad63ce44c7736736ea8cfe9000a`
- Feature state SHA3-256: `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316`
- Gas state SHA3-256: `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc`

The pinned-check builder must itself be rebuilt and run. The release artifact
and authority audit must bind the exact bytecode, metadata, source, full state,
native implementation and verifier configuration.
