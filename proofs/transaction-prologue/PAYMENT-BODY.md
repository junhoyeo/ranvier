# Run the signed payment body after the real prologue

`payment-body` first runs the [pinned Aptos prologue](README.md). It receives **no independently supplied signer, script, gas price, amount or nonce**. Only if the prologue returns normally with empty effects does it reuse that transaction's serialized sender for the payload. It flushes the resource/group caches for the user session but retains the module store and traversal context, as in the pinned gas-version-43 path. This diagnostic runs the actual Move interpreter; it does not run the Aptos epilogue or produce a ledger update or proof.

The [production gas meter port](../legacy-production-meter/README.md) starts at the applicable AA cap (60 external units for this fixture), not the signed maximum. Following successful validation, the caller injects the remaining signed budget and charges intrinsic gas on the 477-byte raw transaction. The original lazy loader and [payment entry argument checks](src/payment_entry.rs) use this meter, not the prologue's system meter. The original table natives receive the actual transaction `SessionId` hash derived from the signed input. Every ordinary, grouped or table lookup must authenticate the requested value or absence at the same root. A missing native or witness fails closed with no body record. The fresh-meter port does **not** implement post-execution storage fees or full transaction output conversion.

## Owner control: real policy abort

The separately signed owner transaction passes its own account, gas and prologue checks, then calls the actual `payment_vault::execute_payment`. The vault's capability table has **no row for the owner**: the native Aptos witness proves an empty subtree at depth 9. The real Move bytecode aborts with code **201** in `0xa11ce::payment_vault`. The canonical native transaction also reports `Keep(MoveAbort ... 201 ...)`. Both the native build and SP1 execution of the **body diagnostic** returned the same 215 BCS bytes, SHA-256 `a359475e45e3a209aa0b6a703b91468e1095f80cefda10b20b8fc5a3d6388528`. At the abort the meter recorded 3,711,230 internal execution units and 920,881 internal I/O units, with 499,995,367,889 internal units remaining. These are observations **before fee settlement**; this guest does not emit the kept-abort write set, fee event, or post-root.

The public BCS record is `(domain = b"RVMBOD01", parent_root, signed_transaction_sha3, sender, user_session_hash, BodyOutcome, remaining_internal, execution_internal, io_internal)`. A reported `MoveAbort { id, code }` is a Move user-body outcome, **not** a kept/discard transaction status. The `Returned` variant records resource/table effect counts only. Neither is a canonical Aptos `TransactionOutput`. A missing native, unqualified layout, omitted proof, malformed input or non-abort VM error produces no report. No partial writes are published on an abort.

## Funded agent: a different path

`b-alt` passes the prologue, executes the vault and capability checks, and reaches `coin::deposit` at `payment_vault::execute_payment` offset 118. With only the vault and capability/nonce openings the resolver refuses a missing coin-conversion map. With the real `0x1::coin::CoinConversionMap`, the original `0x1::type_info::type_of` native, and its authenticated APT type-info table opening, the code returns the paired object address and enters the coin supply path. The [V1 native](V1-PAYMENT.md) now executes and produces the original bounded delta. The funded body still fails closed at the first unqualified V2 delayed layout; there is no completed payment. The source map's table handle is `0x19e024f0a7ab09c9de6c524bec711ea46431b068d7fa6f119affb617d2406029`; the proven APT row opens the address `0xa`. No type reflection result, supply, balance, delayed-field ID, or entropy was injected.

## Reproduce

Use the parent and `MODULES` file in [the prologue reproducer](README.md#reproduce). From this directory, with an empty `$D` and a checkout containing the pinned Aptos revision:

```sh
python3 prepare.py "$APTOS_CORE"
python3 pack_fixture.py --owner "$MODULES" "$D/owner.bcs"
python3 pack_fixture.py "$MODULES" "$D/agent.bcs"
ROOT=../move-core-session/fixture/payment-loader/parent-root.bin
READS=../move-core-session/fixture/payment-loader/after-a-state-reads.bcs
printf '%064x' 0xa11ce | xxd -r -p > "$D/owner.key"
cargo +1.97.1 run --locked --example extend_witnesses -- "$READS" table 0x39add3bb743072eee23411cff97684260c32e51aa45b400020a7393ef0bbc92e "$D/owner.key" fixture/owner-capability-absent.bcs "$D/owner-reads.bcs"
: > "$D/no-v1-witness.bcs"  # no V1 read occurs on the owner abort
cargo +1.97.1 run --locked --bin payment-body -- "$ROOT" "$D/owner.bcs" "$D/owner-reads.bcs" "$D/no-v1-witness.bcs" "$D/native-owner.bcs"
```

For the agent's missing-native control, add the conversion map to `$READS` with `extend_witnesses ... resource 0x1 0x1::coin::CoinConversionMap fixture/coin-conversion-map.bcs ...` and add the table opening to that new file with `table <map handle above> fixture/aptos-coin-type-info-key.bcs fixture/aptos-coin-metadata-row.bcs ...`. These are native Aptos openings at version 9, not trusted rows. `extend_witnesses` is an input packer, not a verifier. The runtime derives the lookup key from actual Move state and instructions.

Build with [the pinned SP1 compiler and flags](../move-core-session/README.md#reproduce) and run the execution-only host:

```sh
cargo +1.97.1 build --release --locked --bin payment-body --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/payment-body"
"$HOST" "$ELF" "$D/guest-owner.bcs" "$ROOT" "$D/owner.bcs" "$D/owner-reads.bcs" "$D/no-v1-witness.bcs"
cmp "$D/native-owner.bcs" "$D/guest-owner.bcs"
```

Missing owner lookup coverage must not be interpreted as the policy abort. Without the owner absence proof the guest fails the storage read and writes no file. The host's insecure-RNG warning is from the pinned SP1 implementation; the application never requests randomness or accepts an entropy override.

The [abort cleanup diagnostics](ABORT-CLEANUP.md) compare the production meter at abort with the canonical native fee event and execute the system epilogue up to its first unsupported delayed-field read.
