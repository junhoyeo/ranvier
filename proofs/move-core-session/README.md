# Core Move session on SP1 RV64

This standalone qualification guest executes the [embedded script](fixture/sources/check.move), not Ranvier's payment script. The script takes one `u64`, returns normally for 7 and executes `abort 42` otherwise. It imports no modules and needs no signer, resources or native functions. The guest receives the argument as one raw eight-byte little-endian input record; a script error panics the guest. It does not commit public values. **Do not use this guest or its key for settlement.**

The pinned Move loader deserializes and verifies the script. `MoveVM::execute_loaded_function` interprets it with a transaction data cache on empty in-memory storage, and the guest checks the resulting change set. The instruction meter is `move-vm-test-utils::GasStatus` with its upstream `INITIAL_COST_SCHEDULE` and a fixture budget of 1,000 units. This tests **core instruction metering only**. It does not compute Aptos transaction gas, fees or an authenticated state transition. Running `agent_pay.mv` requires the actual Aptos prologue, signed transaction, framework state, gas schedule and native functions. None are implemented or replaced here.

## Reproduce

From this directory, confirm the 131-byte fixture can be rebuilt using the release CLI for the pinned Aptos revision:

```sh
aptos --version  # 7.11.1
aptos move compile-script --package-dir fixture --skip-fetch-latest-git-deps --output-file /tmp/check-rebuilt.mv
cmp fixture/check.mv /tmp/check-rebuilt.mv
cargo +1.97.1 test --locked --lib
```

The script hash printed by the compiler (SHA3-256) is `0eea10d7db42069658432689de396351e00b6ba738dfe55bd4265675d26bea88`. The native tests exercise success, `ABORTED` with sub-status 42, and `OUT_OF_GAS` at zero budget.

Use the [pinned SP1 compiler, `RUSTFLAGS`, and RV64 target](../../docs/evidence/sp1-guest-dependency.md#real-sp1-entrypoint-static-verifier-links-full-transition-does-not) for the guest:

```sh
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf
```

## Measured execution

The unmodified metrics dependency links on RV64, but the first real run panicked at `std::time` (unsupported on this target). This workspace patches **only** `move-vm-metrics`: native builds retain the pinned upstream [`src/lib.rs`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/third_party/move/move-vm/metrics/src/lib.rs) as `move-vm-metrics/src/host.rs`. Guest timing and cache-size observations are discarded. There is no fake clock; transaction time, fees and native functions are not touched.

On SP1 6.10.0's `MinimalExecutorRunner`, the 5,005,384-byte ELF (`sha256:000af3312084e8e5f31212c5e33107c71abb00f3dbd03db899f93b10049903d7`) gave the following results. The hash identifies the observed build, not a reproducible-build guarantee.

| Raw input record (hex) | Guest result | `global_clk` | Public bytes |
| --- | --- | ---: | ---: |
| `0700000000000000` | exit 0 | 230560 | 0 |
| `0800000000000000` | `VMError { major_status: ABORTED, sub_status: Some(42) }` at script offset 6; exit 1 | 246812 | 0 |

SP1 printed its standard insecure-RNG warning on both inputs. No custom entropy provider was installed. This fixture has no Move operations that request randomness, authentication or secrets; these results do not qualify entropy for other programs. No proof or program key was generated.

The separate [`module-link` diagnostic](MODULE-LINK.md) loads the actual payment script against module bytes exported from the native fixture. It does not execute a payment.

[`authenticated-link`](AUTHENTICATED-LINK.md) binds those direct module reads to a selected Aptos parent root. It still does not execute the script.

[`signed-payment-link`](SIGNED-PAYMENT-LINK.md) uses only the script and arguments inside a signed legacy transaction. It authenticates the sender account and both direct module reads at one root, then resolves three typed storage reads using the signed fields and actual verified table handles. It does not authorize, execute, or settle a payment.
