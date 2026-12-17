# Independent SP1 Groth16 verifier: #205 A adaptation

This is a narrow parameterization of `f9e18d1`'s SP1 6.10 independent
`Groth16Verifier`, not a new cryptographic implementation. The `amm` mode
retains the original #261 AMM key, exact public/proof SHA-256 pins, lengths,
and modified-public/proof rejection checks. `a` mode fixes the bb93 guest
vkey, requires a 356-byte Solidity proof and 873-byte public values, and takes
reviewed SHA-256 pins for both exact files. It verifies the two mutations.
Caller-provided hashes are not evidence that the public bytes or proof belong
to the actual A publication; those must be independently authenticated and
pinned. This tool only verifies Solidity proof bytes against public bytes and
vkey. It does **not** load the serialized SP1 proof, prove that its extracted
bytes match the Solidity file, authenticate a publication, or access a node.
That separate SDK verification and extraction-equality gate remains required.

```text
ranvier-sp1-groth16-independent amm <proof.solidity> <amm-public>
ranvier-sp1-groth16-independent a <vkey> <proof.solidity> <public-873> <proof-sha256> <public-sha256>
```

For A the vkey must exactly be
`0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17`;
SHA-256 parameters must be 64 lowercase hex characters. Files are opened
without following a final symlink, checked regular and exact-length, then read
bounded once. The verifier uses the SDK's embedded Groth16 verifier key pinned
to `4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696`.
Source, build output, snapshots, and the actual A pins need independent review
before use. Same-user writers can still mutate inputs; use independently
reviewed private snapshots and exclude other writers. Output contains hashes,
not public/proof bytes; keep all artifacts private.

The retained AMM regression was run offline with no sandbox writes against
the originally pinned AMM fixtures. No #205 proof was read or verified during
preparation. Obtain explicit approval before using this tool with real A data;
no result here is a settlement or finality claim.

## Autopilot browser verifier

The `autopilot` cdylib example uses this package's locked SP1 verifier for the
two Autopilot programs. It is independent of the CLI's AMM and A modes.
No imports, wallet, prover or network calls are needed. Each Web Worker
creates an instance, copies a 356-byte proof followed by a 152-byte policy
or 282-byte execution statement to `input()` and calls `verify(statement_len)`.
Other lengths return false. The caller must independently match receipt
fields to the public statement and treat any WebAssembly trap as a failure.
Successful verification alone does not establish chain inclusion or settlement.

Rebuild from the repository root (rustc 1.98.0, target `wasm32-unknown-unknown`):

```sh
env RUSTFLAGS="--remap-path-prefix=$HOME=/build" CARGO_PROFILE_RELEASE_OPT_LEVEL=s CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_PANIC=abort cargo +stable build --manifest-path proofs/sp1-groth16-independent-a/Cargo.toml --release --locked --offline --example autopilot --target wasm32-unknown-unknown --target-dir target/autopilot-browser -j 2
shasum -a 256 target/autopilot-browser/wasm32-unknown-unknown/release/examples/autopilot.wasm
```

The resulting [website module](https://github.com/junhoyeo/ranvier-website/tree/feat/ranvier-autopilot/site/app)
has SHA-256 `2a93518cea2a63a83dca89811de469311df0cea1efac0c0f59ac1e6cafc3b181`.
The worker checks this digest before instantiation. The reviewed source and
program keys are the trust anchors; a page cannot authenticate its own publisher.

## Native Market browser verifier

The separate `native-market` example pins the RVNM key
`0x00851406273fdc93ca000efec792d59fbc20cd1c6dadde825dfed0df00004b5b`.
Use the recipe above with `--example native-market`. The output is
`native_market.wasm` (website: `verify-native.wasm`), SHA-256
`394e4a7cade1ef9ac64c95d983dbdf6c905eed9a5d2734e5271157c9c53dc18d`.
The input is a 356-byte seal followed by exactly 112 + 117 × count public bytes.
Only RVNM v1, Move chain 4 and 1–16 records are admitted. The website separately
checks the selected transaction, market, owner, time and settlement delta.
It does not infer L1 acceptance from a valid proof.
