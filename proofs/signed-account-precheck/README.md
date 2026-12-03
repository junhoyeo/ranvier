# Precheck a signed legacy script against its sender account

For the separate guest that additionally authenticates the signed chain ID and expiration against the same parent, see [signed transaction context](CONTEXT.md).

`precheck_signed_script(root, signed_bcs, account_witness_bcs)` verifies that the **current authentication key** stored in `0x1::account::Account` under the signed sender address matches `SHA3-256(public_key || 0x00)`, and that the stored sequence equals the signed sequence. It verifies the legacy Ed25519 signature first. It never compares the key hash to the sender address: a rotated account keeps its address. It returns the signed script, arguments, sender and context fields, **not a signer**.

The guest decodes the canonical full signed bytes: only payload variant 0 (`Script`) and authenticator variant 0 (single-sender `Ed25519`) at Aptos `e33e3c1` are implemented. It rejects all other variants and noncanonical encodings. The restricted layout uses pinned Move `AccountAddress`, `TypeTag` and `TransactionArgument` and pinned BCS. Verification signs the typed raw transaction body with the `APTOS::RawTransaction` seed, rejects a noncanonical scalar, then calls pinned Dalek `verify_strict`. [The account reader](../authenticated-module-read/ACCOUNT.md) verifies the full persisted value against the supplied root before interpreting the authentication key and sequence. The witness never selects which account is read.

This is conditional on an **independently trusted parent root**. The root is public output, not an assertion that a particular chain finalized it. SP1 inputs in order are `root[32]`, full signed transaction BCS, and BCS `(Vec<u8> persisted_state_value, Vec<[u8;32]> top_down_siblings)`. On acceptance the public bytes are exactly `root || SHA3-256(signed_bcs)`. This is not the Aptos transaction hash or a post-state root. It does not check the chain-ID or expiration fields against state, features, transaction size or gas schedule, payer balance, or other prologue rules. It does not update the sequence, meter fees, create a Move signer, execute a script or produce a proof. Do not register it as a settlement verifier. No account-abstraction, keyless, multi-agent, sponsored, orderless or missing-account fallback is provided.

For the separate signed APT fee-coverage check and its narrower supported state, see [APT fee balance](APT_FEE.md).

## Differential on the synthetic after-A native state

Root: `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. The signed `agent_pay` bytes and native typed projection are documented in [PR #69](https://github.com/junhoyeo/ranvier/pull/69). Aptos's native witness exporter validated both account witnesses. The native [fixture generator](../../crates/ranvier-aptos-executor/examples/signed_account_controls.rs) signs its two controls only with Aptos's public simulation genesis key. No wallet access is involved.

| Signed input and account witness | RV64 precheck | Separate native observation |
| --- | --- | --- |
| Original agent payment, after-A agent account | accepted; `global_clk=1086379`, 64 public bytes | native signed batch executes successfully |
| Explicit genesis-test owner `0xa11ce`, sequence 4, after-A owner account | accepted; `global_clk=1088485`, 64 public bytes | native signed batch **kept Move abort 201**; a passed precheck is not payment success |
| Valid simulation-key signature for agent address, after-A agent account | rejected: stored key mismatch | typed signature valid; native VM `discard:INVALID_AUTH_KEY` |
| Original, before-A agent account and its actual before-A root | rejected: stored sequence mismatch | native before-A account has sequence 0, signed sequence is 1 |
| Original, after-A owner account proof | rejected: state inclusion root mismatch | owner and agent are different account keys |
| Original, one changed signature bit | rejected: invalid signature | native VM `discard:INVALID_SIGNATURE` |

The owner has stored authentication key `1304972f9242cbc3528a1e286323471ab891baa37e0053b85651693a79854a00`, **not** `0xa11ce`. This exercises the independent key/address relationship using real state; it does not claim a historical on-chain rotation occurred. The original public bytes are the after-A root followed by `8d89dac6d754a6d2b831f16203dca1a729ecfdf746bddcbab27c308535de9151`. Rejections exit nonzero with no public output.

## Repeat

Use the [pinned SP1 compiler and flags](../../docs/evidence/sp1-guest-dependency.md) and the local execution-only host from [PR #65](https://github.com/junhoyeo/ranvier/pull/65). From this directory:

```sh
cargo +1.97.1 test --offline --locked --lib  # use the native Rust compiler for this command
# Set the isolated guest RUSTC, CARGO_TARGET_DIR and RUSTFLAGS before the next command.
cargo +1.97.1 build --release --offline --locked --target riscv64im-succinct-zkvm-elf
elf="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/check-signed-account"
work=$(mktemp -d)
printf %s cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a | xxd -r -p > "$work/root"
"$EXECUTE_HOST" "$elf" "$work/agent.public" "$work/root" fixtures/agent_pay.signed.bcs ../authenticated-module-read/fixture/account-read.bcs
"$EXECUTE_HOST" "$elf" "$work/owner.public" "$work/root" fixtures/owner.signed.bcs fixtures/owner.witness.bcs
# Expected nonzero exits:
"$EXECUTE_HOST" "$elf" "$work/wrong-key.public" "$work/root" fixtures/wrong-key.signed.bcs ../authenticated-module-read/fixture/account-read.bcs
"$EXECUTE_HOST" "$elf" "$work/stale-parent.public" fixtures/before-a.root fixtures/agent_pay.signed.bcs fixtures/before-a.witness.bcs
```

To regenerate control transactions, run `cargo +1.90.0 run --offline --locked --example signed_account_controls -- "$NEW_DIRECTORY"` from the standalone native adapter. Generate witnesses using `account_read_witness` from the [before-A or after-A native parent](../../docs/evidence/sp1-guest-dependency.md). The two native VM observations for the generated controls used the native node with the original one-transaction Ranvier batch header, replacing only its same-length signed transaction, on the same after-A parent.
