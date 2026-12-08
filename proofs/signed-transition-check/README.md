# Why the pinned signed guest still does not build

This compile-only SP1 guest calls `ranvier_aptos_executor::wire::execute_serial_fixture_payment` on parent-state and signed-batch bytes. Its experimental admission accepts only the unbacked chain-79 fixture profile, exact recorded fixture module hashes, `0xa11ce::fixture_alpha::pay`, and Ed25519 sender/fee-payer authenticators without secondary signers. It then calls the unchanged upstream signature verification and VM; admission itself is not signature verification. It is not a general Aptos guest or a funded-chain policy. The native unrestricted executor remains unchanged.

It has **no public output**. Do not register a key for it. No transaction ran on RV64 in these checks; no program key, guest output comparison or proof was produced. Before authorization, bind its actual scope and parent root into an independently verified statement and qualify the full guest. In particular, admission does not establish that transitive VM and Move paths cannot use keyless cryptography: the pinned `AptosVM::new` reads and converts the on-chain keyless Groth16 verification key for every VM initialization, before inspecting transaction authenticators. The direct `validate_authenticators` call is conditional on a nonempty keyless authenticator list; framework natives and other transitive dependencies have not been exhaustively qualified.

## Result

The following earlier checks used the timed `wire::execute` entrypoint. On `riscv64im-succinct-zkvm-elf` with `sp1-zkvm = 6.10.0` and Aptos `e33e3c1b9e8c4780b488df66fed58ee990de8b16`:

| Check | Result |
| --- | --- |
| Unchanged guest lockfile | `getrandom` 0.1.16 rejects `target_os="zkvm"`. SP1's support for 0.2 does not cover 0.1. |
| Scratch partition of `rand` 0.7.3 and `rand_core` 0.5.1 | Both type-check; `cargo tree` shows no normal target edge to `getrandom` 0.1.16. The lockfile still includes it for other targets. |
| Patched graph, check `-p ed25519-dalek@1.0.1` | Exit 0. This checks the library only, not an Aptos signature or transaction. |
| Patched graph, check full guest | Exit 101 in `mio` 1.2.5 at `src/io_source.rs:14`: `crate::sys::IoSourceState` does not exist. TCP and poll selector implementations are missing too. |

The patch excludes the **OS entropy APIs themselves** from the guest, not just the dependency. Any caller of `thread_rng`, `OsRng`, `random` or `from_entropy` must fail to compile on that target. No dummy backend, fixed seed, success return or supplied bytes replace OS randomness. Explicitly seeded RNG operations remain unchanged. This is a diagnostic, **not** a usable runtime patch.

## What depends on the OS

The unmodified feature tree has two edges into `getrandom` 0.1.16:

- `aptos-block-executor` and `aptos-crypto` request `rand` 0.7.3 with defaults. `rand/std` enables `rand/getrandom`. `ed25519-dalek/std` also enables `rand/std`.
- `curve25519-dalek` 3.2.0 with `std` (requested directly by `aptos-crypto` defaults and through the Ed25519 and X25519 dependencies) enables `rand_core/std`. That enables both the old `getrandom` dependency and `getrandom/std` independently of `rand`.

Dropping key generation alone cannot solve this. In the [pinned sequential executor](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/block-executor/src/executor.rs#L2184-L2205), every nonempty block calls `gen_id_start_value(true)`. [That function](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/block-executor/src/executor_utilities.rs#L180-L189) samples a prefix for temporary delayed-field IDs. Upstream varies the prefix to help detect IDs that were not exchanged before commit. By contrast, `AptosSimulationVM::patch_randomness_seed` is simulation-specific, and `AuthenticationKey::random` is documented as a testing helper despite being compiled in. Do not replace the delayed-field prefix with a constant or a private witness.

The next compile failure is not cryptographic. One normal path is `ranvier-aptos-executor → aptos-storage-interface → aptos-secure-net → aptos-protos → tonic → hyper-timeout → hyper-util → tokio → mio`. The resolved Mio features include `net`, `os-ext` and `os-poll`. `aptos-logger` and other crates also request Tokio features; cutting only this one path is not enough.

**Crypto-only check.** Selecting just `-p aptos-crypto` in the patched graph avoids the Mio failure but does not build a verification-only library. With Apple system `cc`, `clear_on_drop` 0.2.5 cannot compile `hide.c` for RISC-V. With installed `riscv64-unknown-elf-gcc` 15.1.0 and `-march=rv64im -mabi=lp64`, the next failure was `atty` 0.2.14 `src/lib.rs:98`: no `is` implementation for this target. One concrete split to test is the pinned `aptos-crypto/src/constant_time` **statistical benchmark module** and its `dudect-bencher` dependency; these are not the constant-time arithmetic or signature checks themselves. Isolating these benchmarks would not by itself remove the full adapter's other host dependencies.

**Host-only partition result.** The [host-partition overlay](host-partition/README.md) implements that split (plus the Noise transport and the crate's sole OS-entropy convenience function, and a stacked transport partition that removes every upstream tokio edge from the guest graph) as target-only partitions with pinned inputs: `cargo check --release --locked --offline --target riscv64im-succinct-zkvm-elf -p aptos-crypto` now exits 0 with the pinned SP1 compiler, and `cargo tree --target riscv64im-succinct-zkvm-elf -e normal -i tokio` resolves nothing. The full guest's remaining measured blockers are `ring` 0.16.20 (see [ring-rv64](ring-rv64/README.md)) and `atty` via `aptos-framework` → `aptos-sdk-builder` (see [dkg-partition](dkg-partition/README.md)), not the socket stack.

**Implementation path:** Keep `SignedTransaction` validation and `SignatureVerifiedTransaction::from` (used in the [adapter](../../crates/ranvier-aptos-executor/src/vm.rs)) on the guest side. Preserve Aptos's signing message construction, canonical-signature checks and strict verification for Ed25519; a bare Dalek call is not an authenticator. Separate the in-memory state-view traits needed by execution from networking, database clients, simulation and logging transports at their owning Aptos crates. For sequential delayed fields, retain exchange and collision checks: demonstrate output independence from the temporary ID namespace, and qualify any proposed allocator against native writes, events, fees, abort and discard results before adopting it. The unmodified allocator still calls an API removed by the diagnostic patch; resolving `mio` does not make that patch a runtime solution.

## Reproduce offline

Use the [pinned compiler and guest flags](../../docs/evidence/sp1-guest-dependency.md) and host Cargo 1.97.1. Set `RUSTC` to the extracted `succinct-1.96.0-64bit-v3/bin/rustc`, and use an existing `CARGO_TARGET_DIR` with room for guest checks. The recorded checks used the historical lockfile now retained at `diagnostic/Cargo.lock` (SHA-256 `8de5c12c9feeafde9033eff7d94a4e8ce5f2d73d1720e3d11afa132257ddaa8d`). The current top-level lockfile selects newer local overlays and is not the recorded graph. The diagnostic preparer uses the retained historical manifest and lockfile. The commands below describe the historical checks: run them from the historical adapter checkout used for those checks, not from the current checkout. Current source and dependency overlays have not been requalified against those results. From that checkout's repository root:

```sh
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable'
target=riscv64im-succinct-zkvm-elf
probe=proofs/signed-transition-check
cargo +1.97.1 tree --manifest-path "$probe/Cargo.toml" --locked --offline --target "$target" -e normal,features -i getrandom@0.1.16
cargo +1.97.1 check --manifest-path "$probe/Cargo.toml" --release --locked --offline --target "$target" # expected failure
```

Set `archives` to the directory containing the locked `rand-0.7.3.crate` and `rand_core-0.5.1.crate` archives, for example `"${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"`. The following **only** patches copies in a new directory. The preparer checks both archives' SHA-256 values before extraction. The two patched packages retain their upstream [MIT license](diagnostic/LICENSE-MIT-rand) (also available upstream under Apache-2.0).

```sh
scratch=$(mktemp -d)
"$probe/diagnostic/prepare.sh" "$archives" "$scratch/graph"
cd "$scratch/graph/proofs/signed-transition-check"
# Once only, resolve the two local paths in the copied lockfile. No version updates.
cargo +1.97.1 tree --offline --target "$target" -e normal -i getrandom@0.1.16
cargo +1.97.1 tree --locked --offline --target "$target" -e normal,features -i mio@1.2.5
cargo +1.97.1 check --release --locked --offline --target "$target" -p ed25519-dalek@1.0.1
cargo +1.97.1 check --release --locked --offline --target "$target" # expected failure
# Optional crypto-only diagnostic with the installed RV64IM cross-compiler:
CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc \
CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64' \
  cargo +1.97.1 check --release --locked --offline --target "$target" -p aptos-crypto
```
