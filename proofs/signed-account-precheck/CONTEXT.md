# Signed chain, clock and sequence precheck (no fee or execution claim)

`precheck_script_context(root, signed, account, chain, clock)` calls the [signed-account precheck](README.md) and authenticates two additional framework resources **under the same caller-selected root**. It opens `0x1::chain_id::ChainId` and `0x1::timestamp::CurrentTimeMicroseconds` at address `0x1`. The host cannot choose which key is interpreted as the ID or clock. A missing value, malformed BCS, a proof for a different key or root, or an omitted proof is a rejection. The returned script and contextual fields come from the signed transaction, not separate host arguments.

The conditions are the two assertions in pinned [`transaction_validation::prologue_common`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-framework/sources/transaction_validation.move#L138-L142): `timestamp_microseconds / 1_000_000 < expiration_timestamp_secs` and `stored_chain_id == signed_chain_id`. [Move `now_seconds`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-framework/sources/timestamp.move#L67-L69) rounds down; equality is expired. The account precheck also enforces the [regular-transaction sequence bound](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-framework/sources/transaction_validation.move#L228-L240) `signed_sequence < 2^63`, in addition to matching the authenticated account sequence.

The `check-script-context` guest reads five vectors in API order. The account witness uses the existing inclusion format; each config witness is a [tagged StateReadWitness](../authenticated-module-read/STATE_READS.md). On success it emits `root || SHA3-256(signed_bcs)` (64 bytes). These public bytes identify the same inputs as the account-only guest. **Which checks ran depends on the executable**; identical bytes from the old program do not attest the new checks. No key, proof, finality, fee/custody check, signer value or Move result is produced. The guest does not reproduce the VM's validation order or discard-code mapping.

## Real after-A state and controls

The selected native parent is version 9, root `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. Native Aptos decoded the two committed config values as **chain ID 4 and timestamp 0 microseconds** (synthetic genesis time, not the machine clock). Native `state_read_witness` regenerated both witness files byte-for-byte. Both had nine siblings. The original `agent_pay` expiration is 4,000,000 seconds.

| Input | SP1 RV64 | Native observation |
| --- | --- | --- |
| Original signed agent | accepted, `global_clk=1517324`, 64 public bytes | success |
| Explicit-address owner, valid context | accepted, `global_clk=1519430`, 64 public bytes | **kept Move abort 201** on execution |
| Valid owner signature, expiration 0 | rejected, no output | VM `discard:TRANSACTION_EXPIRED` |
| Valid owner signature, chain ID 5 | rejected, no output | Ranvier adapter rejects `transaction 0: chain id mismatch` **before VM** |
| Valid owner signature, sequence `2^63` | rejected, no output | VM `discard:SEQUENCE_NUMBER_TOO_BIG` |
| Two framework witnesses swapped | rejected, no output | proofs select different authenticated keys |

The owner-signed controls use only the public Aptos simulation test key from the original `vault_smoke` setup. No real wallet or network action is involved. The two native config inclusion proofs, not typed host values, go to the guest. The strict second-boundary test additionally checks `999999`, `1000000` and `1000001` microseconds against expiration `1`.

## Reproduce

Use the [SP1 6.10.0 compiler and flags](../../docs/evidence/sp1-guest-dependency.md). From this directory run `cargo +1.97.1 test --locked --offline --lib` with the native compiler. Then build `--release --locked --offline --target riscv64im-succinct-zkvm-elf --bin check-script-context` with guest `RUSTC`.

```sh
work=$(mktemp -d)
printf %s cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a | xxd -r -p > "$work/root"
elf="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/check-script-context"
"$EXECUTE_HOST" "$elf" "$work/valid.public" "$work/root" fixtures/agent_pay.signed.bcs ../authenticated-module-read/fixture/account-read.bcs fixtures/chain.witness.bcs fixtures/clock.witness.bcs
# Expected failure, no public output:
"$EXECUTE_HOST" "$elf" "$work/expired.public" "$work/root" fixtures/expired.signed.bcs fixtures/owner.witness.bcs fixtures/chain.witness.bcs fixtures/clock.witness.bcs
```

`EXECUTE_HOST` is the pinned execution-only CLI from [PR #65](https://github.com/junhoyeo/ranvier/pull/65). To regenerate the config witnesses, run the native adapter `state_read_witness PARENT ROOT_HEX resource 0x1 TAG NEW_OUTPUT` with `TAG` set to each of the two full types above. The native `signed_account_controls` example regenerates the signed negatives. See [the native fixture evidence](../../docs/evidence/sp1-guest-dependency.md) for the parent and the replay setup.
