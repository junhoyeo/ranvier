# Legacy Ed25519 precheck: executed, not a validated transaction

This small SP1 guest checks a signature over **opaque bytes** in the legacy Aptos `RawTransaction` signing domain. It does not decode the transaction. Given a public key `K`, signature `sig` and byte string `raw`, it checks canonical `S < L` and runs `ed25519-dalek` 1.0.1 `PublicKey::verify_strict` on `SHA3-256("APTOS::RawTransaction") || raw`. The strict routine checks the public key and signature point for small order and checks the signature equation. The Dalek versions and `u64_backend` are from the locked Aptos graph; key-generation features are not needed. This standalone graph does **not** use the diagnostic Rand patch or a random provider for verification.

The comparison uses the [actual Aptos types natively](../../crates/ranvier-aptos-executor/examples/ed25519_projection.rs). The exporter decodes the pinned `SignedTransaction`, checks its canonical BCS round-trip, requires `TransactionAuthenticator::Ed25519`, calls `verify_signature`, and exports the raw BCS, public key, signature and Aptos `signing_message`. The test compares those signing bytes with the guest's domain. References at the pinned Aptos revision: [signing message](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/crates/aptos-crypto/src/traits/mod.rs), [Ed25519 checks](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/crates/aptos-crypto/src/ed25519/ed25519_sigs.rs).

On success the RV64 guest emits `SHA3-256("ranvier/ed25519-precheck/v1" || K[32] || sig[64] || raw)`. This binds the three inputs, **not** a ledger result, Aptos transaction ID or authorization to execute. An arbitrary key holder could sign arbitrary bytes in this domain. The guest does not bind a key to an account (including after key rotation), authenticate the caller-supplied sender, support multi-agent/other authenticators, check sequence number, chain ID, expiration, gas, prologue, or parent state, or execute Move. Do not construct a signer or register this program for settlement.

## Executed fixture

The [576-byte public signed fixture](fixtures/agent_pay.signed.bcs) is the only `SignedTransaction` in the synthetic [`vault_smoke` after-A `b-alt.bcs`](../../docs/evidence/sp1-guest-dependency.md). Fixture SHA3-256 is `8d89dac6d754a6d2b831f16203dca1a729ecfdf746bddcbab27c308535de9151`; raw BCS is 477 bytes and native signing message is 509 bytes. No private keys, account access or public-chain writes are needed. Tests use the exact signature, not a fresh signing key.

| Input | Pinned native typed signature check | RV64 emulator | Public bytes |
| --- | --- | --- | ---: |
| Original | accepted | exit 0, `global_clk=811080` | 32 |
| One bit changed in signature | rejected | exit 1 | 0 |
| One bit changed in raw chain-ID byte | rejected | exit 1 | 0 |
| Signature scalar set to group order | rejected at canonical decoding | exit 1 | 0 |

The original output is `affb0bc86d53f35707658c3fd174ae7633b801b234e0deb04b2fad12d1523ac4`. In a separate offline native VM run, the original batch succeeded; the signature-bit change on the same parent returned `discard:INVALID_SIGNATURE` and left the parent root unchanged. The guest cannot report either VM status. No proof or key was generated.

## Reproduce

Build the native example from `crates/ranvier-aptos-executor`: `cargo +1.90.0 build --locked --example ed25519_projection`. This links the native Aptos dependencies and may be large. The measured exporter was linked with Rust 1.90.0 to existing pinned `aptos_types`, `aptos_crypto`, and `bcs` build artifacts instead of recompiling the framework.

With the [SP1 6.10.0 guest compiler and flags](../../docs/evidence/sp1-guest-dependency.md), from the repository root:

```sh
cargo +1.97.1 build --release --offline --locked --target riscv64im-succinct-zkvm-elf \
  --manifest-path proofs/ed25519-precheck/Cargo.toml
python3 proofs/ed25519-precheck/check.py "$PROJECTION" "$EXECUTE_HOST" \
  "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-ed25519-precheck" "$NEW_DIRECTORY"
```

`PROJECTION` is the native example binary. `EXECUTE_HOST` is the SP1 6.10.0 execution-only host from [PR #65](https://github.com/junhoyeo/ranvier/pull/65) (CLI: `ELF NEW_OUTPUT INPUT...`); the harness neither proves nor treats a failed guest run as an attestation. `NEW_DIRECTORY` must not already exist. The test saves the native-projected inputs, each mutated case and the successful guest output there.
