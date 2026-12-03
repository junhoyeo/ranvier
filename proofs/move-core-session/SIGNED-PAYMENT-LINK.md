# Signed payment script loading on SP1

`signed-payment-link` has four raw inputs: the selected 32-byte parent root, legacy signed transaction BCS, a sender account witness, and a bundle of direct module witnesses. There is **no separate script, sender, or payment argument input**. A consumer must independently select the root and signed transaction; the guest does not prove consensus or freshness.

1. The [typed precheck](../signed-account-precheck/src/lib.rs) decodes canonical BCS, verifies the Ed25519 signature, authenticates the sender's account under the root, and checks the stored authentication key and sequence number. It returns the signed script and fields, not a Move signer.
2. Before assigning payment argument names, the guest compares the script bytes with the committed [agent_pay.mv](fixture/payment-loader/agent_pay.mv) (SHA3-256 `cd4ac1bd979ede129ae4b8576a41174b4ebaf253b80182aa822b5c93d2eff685`). It requires no type arguments and exactly the six signed arguments of [agent_pay](../../move/scripts/agent_pay.move): `address, u64, u64, address, u64, vector<u8>`. The `&signer` parameter in the bytecode is not one of those arguments.
3. The [shared loader path](src/authenticated_link.rs) takes direct dependency IDs from the signed bytecode and authenticates their persisted values at **the same root**. It calls the pinned core loader using only that catalog. The guest commits once, only after a `Linked` result.

## Public record and measured result

The BCS record, in order, contains:

- `RVMSPL01` (8 bytes), parent root (32 bytes), SHA3-256 of the complete signed transaction BCS (32 bytes; **not** the Aptos transaction hash).
- Signed sender (address), sequence number, maximum gas, gas unit price, expiration timestamp in seconds (each `u64`), chain ID (`u8`). These are signed inputs, not fee calculations or prologue checks.
- Vault owner (address), capability ID (`u64`), nonce (`u64`), recipient (address), amount (`u64`), statement digest (`vector<u8>`). These are payment **arguments**, not an accepted payment or a verified statement.
- The nested [`RVMLNK01` loader report](MODULE-LINK.md), including catalog and script hashes, direct dependencies and loaded parameter count.

The version-9 fixture root was `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. The signed BCS hash was `8d89dac6d754a6d2b831f16203dca1a729ecfdf746bddcbab27c308535de9151`. It yielded vault owner `0xa11ce`, capability ID 1, nonce 1, amount 17, and statement bytes `2a`. The core loader linked seven parameters, including `&signer`, against `0x1::aptos_coin` and `0xa11ce::payment_vault`.

| SP1 6.10.0 execute input | Guest exit | `global_clk` | Public bytes |
| --- | ---: | ---: | ---: |
| Signed fixture and matching witnesses | 0 | 13459831 | 394 |
| Same root, owner's account witness instead of sender's | 1 | 1038824 | 0 |
| Same root, module witnesses swapped | 1 | 1606446 | 0 |
| Amount changed from 17 to 16 without changing the signature | 1 | 817544 | 0 |

The positive public bytes matched the native diagnostic byte-for-byte (SHA-256 `ad7a50bac63424029547f0174d3135978820f3604424759d12ac1f3fa68f5173`). The host wrote no public file on any negative. The two witness controls failed state inclusion; the amount control failed signature verification. SP1 issued its standard insecure-RNG warning on the successful run. No application entropy was supplied.

## Reproduce with public fixtures

From `proofs/move-core-session`, use fresh output paths. `$HOST` is the [SP1 6.10.0 execute host](https://github.com/junhoyeo/ranvier/tree/8d56523/proofs/execute-host). `$ELF` is the guest built with the [pinned compiler and flags](README.md#reproduce).

```sh
cargo +1.97.1 test --locked
cargo +1.97.1 build --release --locked --target riscv64im-succinct-zkvm-elf --bin signed-payment-link
D=$(mktemp -d)
F=fixture/payment-loader
A=../authenticated-module-read/fixture
S=../signed-account-precheck/fixtures
ROOT=$F/parent-root.bin
SIGNED=$S/agent_pay.signed.bcs
ACCOUNT=$A/account-read.bcs
(printf '\002'; cat "$F/aptos-coin-read.bcs" "$A/payment-vault-read.bcs") > "$D/modules"
cargo +1.97.1 run --locked --bin signed-payment-link -- "$ROOT" "$SIGNED" "$ACCOUNT" "$D/modules" "$D/native"
"$HOST" "$ELF" "$D/guest" "$ROOT" "$SIGNED" "$ACCOUNT" "$D/modules"
cmp "$D/guest" "$D/native"

(printf '\002'; cat "$A/payment-vault-read.bcs" "$F/aptos-coin-read.bcs") > "$D/swapped"
# Byte 441 is the low byte of the signed fixture's u64 amount, not the signature.
python3 -c 'import sys; from pathlib import Path; b=bytearray(Path(sys.argv[1]).read_bytes()); assert b[441]==17; b[441]=16; Path(sys.argv[2]).write_bytes(b)' "$SIGNED" "$D/changed"
# Expect each command below to return nonzero and to leave the new output path absent.
"$HOST" "$ELF" "$D/bad-account" "$ROOT" "$SIGNED" "$S/owner.witness.bcs" "$D/modules"
"$HOST" "$ELF" "$D/bad-module" "$ROOT" "$SIGNED" "$ACCOUNT" "$D/swapped"
"$HOST" "$ELF" "$D/bad-amount" "$ROOT" "$D/changed" "$ACCOUNT" "$D/modules"
```

This is a loader diagnostic, not an Aptos transaction executor. It does not run the prologue, create a VM signer, check expiration or policy, execute a native or Move payment body, authenticate later resource or table reads, deduct fees, or produce a state change. No proof or settlement key was generated.
