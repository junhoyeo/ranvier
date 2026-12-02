# Execute the pinned Aptos transaction prologue on SP1 RV64

This diagnostic runs the actual `0x1::transaction_validation::unified_prologue_v2` Move bytecode for the existing-account, regular-sequence, single-payer Ed25519 fixture. A successful report means **the system prologue returned**, not that `agent_pay` ran or that a fee was charged. The program commits nothing if any required witness, gas check, native or Move call fails. It never exposes a signer, executes the payment payload, runs an epilogue or computes a new ledger root. No proof or program key was generated.

## Authority and execution

1. At the supplied parent root, verify the canonical signed transaction, account authentication key/sequence, chain ID and expiry. Accept only the exact pinned `agent_pay` script and its six signed transaction arguments. Neither the sender nor an amount can be supplied separately. Check script approval membership, raw-transaction size, max gas, intrinsic minimum and gas price. For the supported FA branch, check the signed maximum fee against the proved sender primary APT store; other fee paths fail closed.
2. Authenticate gas schedule, features, chain, last reconfiguration, and signer module, and open the module witnesses. Use the pinned `aptos_prod_vm_config`/type builder with actual features and gas version, including delayed-field optimization when enabled in the native block environment. `prepare.py` extracts the unmodified VM-config functions and the original permissioned signer and `AsMoveValue` code. The unused node `RandomnessConfig` state-fetch helper is not part of this source partition. Only the real signer, permissioned-signer and object natives needed for this prologue are registered. An unregistered native does not return a substitute value.
3. Only the private system call receives `MoveValue::Signer(tx.sender)` serialized as in Aptos `validate_signed_transaction` for the checked legacy, non-abstract sender. The secondary signer vectors are empty, the replay protector is the signed sequence variant and `is_simulation` is false. The proven features must select precisely the v2, non-fee-payer method. The call uses the pinned loader/interpreter and `UnmeteredGasMeter`, as does upstream **for this system prologue only**. It checks the signed key and sequence again inside real Move code. Reads go through the authenticated resource resolver, including `ObjectGroup` member selection from verified metadata and correct first/repeated access sizes. The returned values, mutable outputs and core Move resource change set must be empty.

The next phase needs the actual Aptos payload gas meter, budget injection after validation, intrinsic charging, and a user session with the correct native extensions. The witness and prologue report cannot substitute for those. In particular, the 50,000,000-octa maximum fee is a coverage check, not the amount charged. SP1 printed its standard insecure-RNG warning; nothing supplies entropy to the Move application.

## Reproduce

Build the [native module witness exporter](../authenticated-module-catalog/README.md) and write the version-9 after-A module openings to `modules.bcs`. The measured file contains 161 proofs, 583,101 bytes (SHA-256 `3c688b1a08e837f2474c248d13358f3c77afe36645b0b8a153409491f4545f0b`). `pack_fixture.py` adds the public signed `b-alt` fixture and exact proof inputs from the repository; it does not export or use any signing key. From this directory, supply a checkout containing the pinned Aptos commit:

```sh
D=$(mktemp -d)
python3 prepare.py "$APTOS_CORE"
python3 pack_fixture.py /path/to/modules.bcs "$D/input.bcs"
ROOT=../move-core-session/fixture/payment-loader/parent-root.bin
cargo +1.97.1 run --locked -- "$ROOT" "$D/input.bcs" "$D/native.bcs"
```

Use [the pinned SP1 compiler/flags](../move-core-session/README.md#reproduce) and execution host from #65:

```sh
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-signed-transaction-prologue"
"$HOST" "$ELF" "$D/guest.bcs" "$ROOT" "$D/input.bcs"
cmp "$D/guest.bcs" "$D/native.bcs"
```

The two raw inputs are the independently selected 32-byte root and BCS of eight byte vectors (signed transaction, account witness, chain witness, timestamp witness, factory witness tuple, approved-execution-hashes witness, primary-store group witness, module witnesses). The output is BCS of `RVPRLG01`, parent root, signed-transaction SHA3, sender address, then eight `u64` fields: sequence, raw transaction size, gas feature version, max gas units, gas price, preliminary minimum gas units, maximum fee, proved APT balance. Consumers must independently know the intended root and signed transaction; the guest does not authenticate finality.

## Observations at the after-A root

| Signed input | SP1 result | `global_clk` | Public bytes | Maximum fee / proven balance (octas) |
| --- | --- | ---: | ---: | --- |
| `b-alt` agent, sequence 1 | Prologue returned | 273294257 | 168 | 50,000,000 / 999,956,600 |
| Separate owner transaction, sequence 4 | Prologue returned | 273249746 | 168 | 50,000,000 / 999,382,800 |

The two reports matched the native build byte for byte (SHA-256 `9a4631c41ec1da598aa62650b520d9262fb8a66093e332ef7fc9cd1096cf9ffb` and `25aa67a1aae513e6b10bcf8c62b43a3e76f488700d72bb96a22db146b344ecb6`). Both use gas schedule version 43, raw size 477 bytes, max 500,000 units, price 100 octas/unit, and a 3-unit intrinsic minimum. Flipping a signature bit, substituting the owner's store witness for the agent's, omitting `transaction_validation` from the catalog, or using the valid high-fee owner transaction all fail the guest before public output. The owner is authorized for its *own* transaction's prologue; this does not authorize the later payment against the vault.

The [independent native reference](../../crates/ranvier-aptos-executor/examples/native_prologue.rs) used the **full pinned Aptos VM** to validate `b-alt`, then executed the same prologue in a full Aptos session over the authenticated snapshot and called `SessionExt::finish`. It returned zero values/mutable outputs, resource writes, aggregator writes/deltas, delayed changes and events. This is a prologue-only comparison. No normalized write sets, simulated final output, or signed-payload gas result are involved.

The separate [payment-body diagnostic](PAYMENT-BODY.md) runs genuine metered user bytecode only after this prologue. It is not an epilogue or transaction output.

The separate [payload-entry validation library](PAYLOAD-ENTRY.md) checks the signed script arguments after a successful prologue. It does not execute the payment.
