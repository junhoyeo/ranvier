# Local Aave supply measurement: handoff

Scratch research fixture for draft PR #208. **Not production code, proof of
settlement, or a release qualification.** Do not publish the private fixture
key or signed transactions. The delivery contains source only; it excludes
Aave vendored source, compiled bytecode, private keys, fixtures, guest ELF,
input/output logs, witnesses and proofs.

## Additional action coverage

This handoff also contains `aave_action_capture.rs` and `aave_lending_setup.rs` for signed borrow, repay, withdraw and liquidation; `proofs/aave-action-warm-diagnostic` is the legacy assumption-only warm guest. Small plaintext logs and a SHA-256 manifest are under `evidence/`. `proofs/aave-scoped-verify-once-diagnostic` is a separate source-only scoped diagnostic; it depends on the committed verify-once worktree and must not be conflated with the legacy warm results. See `evidence/README.md` for scope and the separate liquidation-event audit.

## Files and integration dependencies

- `crates/ranvier-aptos-executor/examples/aave_setup_fixture.rs`: creates a
  local simulated genesis, disables Aptos feature 36 in that simulated genesis,
  gives local package publishers the caller's disposable Ed25519 key, and
  signs staging/publish, pool-admin, mock-token, reserve-init and mint calls.
- `crates/ranvier-aptos-executor/examples/aave_supply_capture.rs`: executes
  the signed setup, signs a supplier's Aave supply, compares sparse witness
  execution against full native output and root, runs witness-negative
  controls, and exports a measurement context and expected public bytes.
- `crates/ranvier-aptos-executor/examples/support/sparse_openings.rs`: copied
  from #188, originally adapted from #174 `be869a0`. If already present at
  the target base, verify its contents rather than overwriting it.
- `proofs/aave-supply-measurement/src/main.rs`: separate SP1 guest verifies
  signed transaction, authenticated witness, successful execution and root.
  It commits its measurement domain, host-supplied parent root/version,
  transaction/output hashes and post root. It does not enforce an Aave-only
  payload; decode and pin the exact transaction and code profile separately.
- Guest `Cargo.toml`, `Cargo.lock`, and `src/memcmp.s` are copied from #188
  `415eabab7a7edc69e39b52742a2f383ecc17683f`. The manifest references absolute
  paths in the original research environment. Replace these with explicit,
  reviewed inputs appropriate to the integration environment; do not assume
  the handoff is portable or that local third-party overlays are durable.

This source expects #188's executor, sparse authenticated-state APIs,
no-prefetch VM, patched guest dependencies, `ranvier-core`, Aptos pinned
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`, and SP1 6.10.0. It is **not** a
standalone Cargo package. It uses #195's local Aave port at
`9e5348bdee0f00caba936ec436724f404e1f05bc`: six Aave/feed packages plus
`aave-mock-underlyings`, and pinned Aptos `large_packages` compiled separately
at `0xcafe`. The Aave upstream license ambiguity is noted in #195 and needs
review before redistribution or production use. Existing `support` files,
production code and third-party sources must not be overwritten blindly.

## Measured result and limits

On the scratch host, Aptos CLI 7.11.1 compiled packages with local named
addresses. The corrected local genesis disabled `AGGREGATOR_V2_DELAYED_FIELDS`
(36) because the guest block executor rejects the optimized delayed-field
path. This is a local chain-profile decision, not a product environment flag.
All 26 setup transactions and one supply transaction returned `Keep(Success)`.
Native sparse and full-snapshot output/root matched; missing, extra, altered
and wrong-root witness controls rejected. The guest succeeded and all 171
public bytes matched native expected bytes. The host reported:

- 151,680,332 guest cycles;
- 152,243,978 `report.gas` (PGU);
- 1,137 native Aptos gas units;
- 75 witness rows, 250,875 encoded bytes.

These quantities are distinct. The PGU and cycles are whole guest execution,
including witness verification, signature, VM execution and root derivation;
not Aave Move execution in isolation and not proof-generation cost. Native
setup starts from simulated genesis, a fabricated fixed-address publisher
configuration, a mock fungible asset, one locally initialized zero-collateral
reserve and a local supplier. Effects/balance invariants have not been
independently audited. `gas=1137` is a fixture result, not a mainnet quote.
No proof, funds, live network, mainnet deployment, or settlement validation is
implied.

Observed guest ELF SHA-256:
`33f18fdafea4a555cefe31506da4de6d0c25a4dc7fe7d2624795c3145171a914`.
Observed witness SHA-256:
`fa66b5c6a69cae2bd84c3b9a1006c3e45421d0b78925d07da055d1dcf9f319ce`.
Source-only handoff deliberately does not contain those artifacts.

## Reproduction outline

Obtain resource approval and use an isolated checkout. Compile the #195 local
packages with Aptos CLI 7.11.1, `--save-metadata`, and pinned framework. The
required output paths and addresses are `aave-config/build/AaveConfig` (0x42),
`aave-math/build/AaveMath` (0x43), `aave-acl/build/AaveAcl` (0x44),
`local-feeds/build/LocalFeeds` (0x46; platform 0x47),
`aave-oracle/build/AaveOracle` (0x45), `aave-pool/build/AavePool` (0x48),
`aave-mock-underlyings/build/AaveMockUnderlyings` (0x49), and
`Staging/build/Staging` for pinned Aptos `large_packages` at 0xcafe. Every
package needs `package-metadata.bcs` and `bytecode_modules/*.mv`. Refer to
#195's `move-vendor/aave/README.md` for named-address compile lists. Compile
mock-underlyings separately with `aave_config=0x42,aave_mock_underlyings=0x49`.

Build the two examples from `crates/ranvier-aptos-executor` using that crate's
own Cargo configuration:

```text
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 cargo build --locked --offline --example aave_setup_fixture --example aave_supply_capture
aave_setup_fixture AAVE_DIR STAGING_BUILD_DIR DISPOSABLE_RAW_ED25519_KEY NEW_SETUP_DIR
aave_supply_capture NEW_SETUP_DIR/base-parent.bcs NEW_SETUP_DIR/setup-signed.bcs DISPOSABLE_RAW_ED25519_KEY PRINTED_ASSET 100000000 NEW_CAPTURE_DIR
```

Each output directory must not already exist. Mint is 1,000,000,000 raw units;
supply is 100,000,000 raw units. Setup and capture deliberately abort on any
failed status or witness control. A dedicated raw 32-byte key is required;
never broadcast these local transactions or use this key anywhere else.

Build the guest using the pinned SP1 6.10 RV64 toolchain and reviewed staged
#188 guest graph, as described in `proofs/chain184-sparse-qualification/README.md`;
resolve the absolute patch paths first. Feed raw `witness.bcs`,
`supply-signed.bcs`, and `context.bin` in that order to the SP1 host. Compare
guest public bytes to `expected-public.bin` and obtain instruction count and
PGU independently with the reviewed `batch-gas-study` host. No single
measurement substitutes for independent state/effects verification. The #188
old payment capture root/version pins do not apply; this code uses its actual
post-setup parent root and version.
