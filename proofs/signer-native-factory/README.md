# Resolve the original Aptos signer native on SP1

This program authenticates five state values against one supplied root, creates the pinned `SafeNativeBuilder`, registers the real `0x1::signer::borrow_address` Rust callback, and resolves it from the verified Move module using `LoadedFunction::get_native()`. It does **not** invoke the callback or create a `signer`. Registration needs no transaction or authority; using it on behalf of an account does. Do not use the report as evidence of authorization, a payment, or a proof.

| Required read at `0x1` | Used for |
| --- | --- |
| `gas_schedule::GasScheduleV2` | Real feature version and full native/misc gas parameters |
| `features::Features` | Pinned runtime feature bitmap |
| `chain_id::ChainId` | Named-chain timed feature decisions |
| `reconfiguration::Configuration` | Last reconfiguration timestamp for `TimedFeaturesBuilder`, **not** a block/expiry clock |
| `signer` module | Bytecode declaring the native to be resolved |

The caller must check the root in the public record against its own expected parent root. Each inclusion binds the exact key and persisted `StateValue` metadata. The guest never accepts a cost, raw native function, signer, address override or clock from the host. It supplies no timed-feature override. The code loader uses core VM test settings for function resolution only, not the Aptos production gas meter or prologue. Only the signer native family is registered.

## Pinned source boundary

The complete `aptos-types` crate brings DKG runtimes and OpenAPI servers into the original native interface's dependency graph and does not build for this target. [`prepare.py`](prepare.py) reads Git objects at `e33e3c1b9e8c4780b488df66fed58ee990de8b16` and fails rather than overwrite a changed extracted file:

* Every source file in `aptos-move/aptos-native-interface/src` and the stdlib's `natives/signer.rs` are unchanged. The same `with_incremental_gas_charging(false, ...)` scope wraps `make_all` as in the pinned stdlib factory.
* `port/native-config` contains the pinned `ChainId`, `Features`, `FeatureFlag`, `TimedFeatures` and `TimedFeaturesBuilder`. Only the host on-chain-registry trait import/impl, test genesis change-set helper and its imports are excluded from the `Features` file. No flag, flag evaluation, chain decision, time calculation, signing code or native implementation is replaced. This is a small configuration package, **not** the full `aptos-types` crate. The native fixture exporter uses full, unmodified Aptos packages as its reference.
* Gas parameters come from the [same pinned production sources](../authenticated-signer-gas/README.md). Under the [core guest's telemetry-only override](../move-core-session/README.md), no host clocks are read by Move's metrics.

## Reproduce

From this directory, use a checkout containing the pinned Aptos commit:

```sh
python3 prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked
```

From `crates/ranvier-aptos-executor`, regenerate the inputs with native Aptos BCS parsing and native inclusion verification against the known [version-9 parent after A](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only):

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example signer_gas_witness -- "$D/after-a.bcs" "$ROOT" "$D/new-gas.bcs" "$D/new-factory-inputs.bcs"
```

From `proofs/signer-native-factory`, run native and guest, using the [SP1 6.10.0 host and compiler flags](../move-core-session/AUTHENTICATED-LINK.md#reproduce-the-measured-fixture). Output files must not already exist:

```sh
R=../move-core-session/fixture/payment-loader/parent-root.bin
cargo +1.97.1 run --locked -- "$R" "$D/new-factory-inputs.bcs" "$D/native-factory.bcs"
cargo +1.97.1 build --release --locked --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-signer-native-factory"
"$HOST" "$ELF" "$D/guest-factory.bcs" "$R" "$D/new-factory-inputs.bcs"
cmp "$D/guest-factory.bcs" "$D/native-factory.bcs"
```

The 25,089-byte input is a BCS tuple of five witness byte vectors in the table order. The output is BCS `(b"RVSNAT01", root, ModuleId, function_name, gas_feature_version, base_internal_gas)`. The successful fixture record is 110 bytes, SHA-256 `19c29f44ab142fdce337c8075a23699e2465a6c1b8f3569576ae10c0e34f71a1`, identical on native and SP1. Both identify `0x1::signer::borrow_address`, gas feature **43**, and **735 internal units**, not a charged fee. SP1 reported `global_clk=5823656` and its standard insecure-RNG warning. This witness does not request secret entropy.

A wrong parent root, swapping the chain and feature witnesses, or substituting the valid `aptos_coin` module witness for `signer` each exited 1 with no public bytes. There is no state mutation, signer reference, native return value, transaction output parity or proof. A later invocation must consume a signer authorized by the actual transaction path and use the real gas meter; a bare address or independent signature check is not such a reference.
