# Target-only partition of aptos-crypto host-only dependencies

This directory holds a **target-only dependency partition** for the real
signed-payment SP1 guest: a scratch overlay that removes aptos-crypto's
host-only subsystems from the `riscv64im-succinct-zkvm-elf` guest target
while leaving every other target — including the pinned native adapter
build — byte-identical to upstream. It is a compile partition only: no
guest was run, no program key was registered, and no proof was produced.

It shares the entropy diagnostic in `../diagnostic/` (rand 0.7.3 /
rand_core 0.5.1 target-gated off the guest) and the same pinned compiler,
flags, and warm target directory. Nothing here patches the Cargo cache or
the native adapter; the pinned Aptos / MoveVM sources are never edited in
place — the overlay copies one crate into a throwaway directory.

## What was split and why

The host-only surface of `aptos-crypto` is excluded from the guest target
via `cfg(not(target_os = "zkvm"))` gates:

| Split | Upstream module | Removed dependency chain | Why it is host-only |
| --- | --- | --- | --- |
| Statistical constant-time benchmark | `src/constant_time` (`blstrs_scalar_mul`, `zkcrypto_scalar_mul`) | `dudect-bencher` 0.6.0 → `clap` 2.34 → `atty` 0.2.14, `ctrlc` 3.x | Dudect is a benchmark harness ("statistical tests to check some of our code is constant-time"). No signature, hash, or consensus path calls it. |
| Noise session-encryption transport | `src/noise` | `ring` 0.16.20 | The only `ring` consumer in aptos-crypto. `ring` 0.16.20's build script has no support for the zkvm target arch (`ASM_TARGETS` lookup panics, `build.rs:358`). The module is network transport encryption for direct-send/telemetry. |
| OS-entropy convenience hash | `HashValue::random()` in `src/hash.rs` | (no dependency; the consumer of the gated `rand::rngs::OsRng`) | The crate's sole non-test OS-entropy consumer. On the guest target the function does not exist — any guest caller fails to compile (fail-closed, no constant RNG). Seeded construction via `random_with_rng` is unchanged. All other entropy uses in the crate are already `#[cfg(test)]`. |

Evidence that none of it is reachable from the guest execution path:

- `grep` over the whole pinned aptos-core checkout: `aptos_crypto::noise`
  / `NoiseConfig` is referenced only by `aptos-telemetry` and
  `aptos-telemetry-service` (host-only network services; neither is in the
  guest graph — `cargo tree -i` on the probe resolves nothing for them).
  `constant_time` is referenced only inside `aptos-crypto` itself
  (module, unit test, two examples).
- None of the guest-graph crates (`aptos-vm`, `aptos-block-executor`,
  `aptos-types`, `aptos-storage-interface`, `aptos-scratchpad`,
  `move-vm-runtime`, `aptos-framework`, `aptos-move-stdlib`) contain any
  reference to `noise` or `constant_time`.
- The aptos-crypto forward dependency closure on the guest target
  (`cargo tree -p aptos-crypto -e normal --target riscv64im-succinct-zkvm-elf`)
  contains zero occurrences of `dudect-bencher`, `clap` 2, `atty`,
  `ctrlc`, `criterion`, or `ring` after the split (477 packages).

Native and all non-zkvm targets keep every module, function, and
dependency unchanged: the gates are `not(target_os = "zkvm")`, the patch
touches no other line, and the `--target all` graph still resolves
`dudect-bencher`/`ring` from the overlay crate. Aptos cryptographic and
consensus semantics (signing, verification, hashing, state commitments)
are untouched: the source changes are three module/function gates, two
test-module gates, and the Cargo target table.

## Measured results (pinned compiler, warm target directory)

Environment: `RUSTC` = SP1 `succinct-1.96.0-64bit-v3` `rustc`
(archive SHA-256 `a8e9e9695af87d8d1277e7febb8ca238004d634ff489158b32fe04e71fea63b3`),
host Cargo 1.97.1 driver, guest target `riscv64im-succinct-zkvm-elf`, the
pinned SP1 guest `RUSTFLAGS` (lower-atomic, image base, panic=abort,
`getrandom_backend="custom"`, misched args, `tokio_unstable`),
`CARGO_TARGET_DIR` = the warm `alpha-qualification-5ze850zl/guest/rv64/target`
(2.4 GiB, reused; no new caches), and the installed
`riscv64-unknown-elf-gcc` 15.1.0 (`-march=rv64im -mabi=lp64`) for the
crate's C dependencies. Disk stayed above 10 GiB free throughout.

| Check | Result |
| --- | --- |
| Full guest, rand diagnostic only | Exit 101 at `socket2` 0.6.5 (`Socket2 doesn't support the compile target`); `mio` 1.2.5 fails identically when selected (`io_source.rs:14`, `crate::sys::IoSourceState` missing) — both from tokio `full`'s socket stack, the documented next full-guest blocker after getrandom. Log: `evidence-fullguest-socket2.log`. |
| `-p aptos-crypto`, rand diagnostic only (before) | Exit 101 at `atty` 0.2.14 `src/lib.rs:98` (no `is` implementation for this target) via `dudect-bencher` → `clap` 2.34. 94 packages checked first; `blst`, `libsecp256k1`, `clear_on_drop`, `merlin`, `curve25519-dalek` all compiled. Log: `evidence-crypto-before-atty.log`. |
| `-p aptos-crypto`, + benchmark split (dudect) | Exit 101 advanced past atty/clap to `ring` 0.16.20's build script: panic at `build.rs:358` (`ASM_TARGETS` lookup — no zkvm target-arch support). |
| `-p aptos-crypto`, + noise transport split (ring) | Exit 101 advanced to `aptos-crypto/src/hash.rs:108`: `rand::rngs::OsRng` import — the shared rand diagnostic deliberately excludes OS-entropy APIs on this target. |
| `-p aptos-crypto`, + OS-entropy convenience gate | **Exit 0.** `Checking aptos-crypto v0.0.3 (…/graph2/aptos-crypto)` then `Finished \`release\` profile [optimized] target(s) in 5.40s`. The real pinned cryptographic crate (Ed25519/BLS/secp256k1/hashing/merlin, C code included) type-checks for the SP1 guest target with the actual guest compiler and flags. Log: `evidence-crypto-after-exit0.log`. |
| Full guest, with this partition applied | Still exit 101, now at `mio` 1.2.5 (`io_source.rs:14` `crate::sys::IoSourceState` unresolved, 47 errors) — the exact documented next blocker; in other queue orders `socket2` 0.6.5 fails first with the same class of error (`Socket2 doesn't support the compile target`). Expected and honest: the partition removes only aptos-crypto's blockers. The remaining full-guest blockers are the tokio `full` socket stack (`socket2`/`mio`) pulled by the Aptos workspace's `tokio = { features = ["full"] }` through `aptos-logger`, `aptos-runtimes`, `aptos-vm`, `aptos-vm-logging`, `aptos-storage-interface`, `aptos-secure-net`, `aptos-types` (`poem-openapi`), and the adapter's own direct tokio dependency (owned by payment-guest, out of scope here), plus `ring` 0.17 via `rustls`/`tonic` and `ring` 0.16 via `jsonwebtoken` on other paths. Logs: `evidence-fullguest-overlay-mio.log`, `evidence-fullguest-socket2.log`. |

The full signed guest still does not build: after the crypto partition the
remaining full-guest blockers are the tokio `full` socket stack
(`socket2`/`mio`) pulled by the Aptos workspace's `tokio = { features =
["full"] }` through `aptos-logger`, `aptos-runtimes`, `aptos-vm`,
`aptos-vm-logging`, `aptos-storage-interface`, `aptos-secure-net`,
`aptos-types` (`poem-openapi`), and the adapter's own direct tokio
dependency (owned by payment-guest, out of scope here), plus `ring` 0.17
via `rustls`/`tonic` and `ring` 0.16 via `jsonwebtoken` on other paths.
This partition does not claim otherwise: it removes the aptos-crypto
blockers only.

## Patch inputs and exact pins

- `aptos-crypto-zkvm-host-only-split.patch` — the complete semantic diff
  against the pinned upstream crate (three files: `Cargo.toml`,
  `src/lib.rs`, `src/unit_tests/mod.rs`). Applied to a copy; the Cargo
  cache and the git checkout are never modified.
- `resolve-workspace-inheritance.py` — mechanical transform that replaces
  every `workspace = true` key in the copied crate with the concrete spec
  from the pinned checkout's `[workspace.package]`/`[workspace.dependencies]`
  (intra-repo path deps become git pins at the same revision). It never
  changes versions or features. It drops `dev-dependencies` and the
  `[[bench]]` sections: they are host-only test tooling (criterion,
  trybuild, reqwest, renamed `ark-*` 0.4 dev-crates), not part of the
  guest-target check, and several are absent from the offline registry
  cache. The pinned upstream graph remains the reference for native dev
  builds.
- `prepare.sh` — builds the throwaway overlay graph: verifies the
  checkout revision, applies the shared rand diagnostic, copies and
  patches aptos-crypto, resolves workspace inheritance, and wires the
  probe manifest with `[patch."https://github.com/aptos-labs/aptos-core"]`.
- `LICENSE-APACHE-2.0-aptos-crypto` — the upstream license covering the
  patched crate (Apache-2.0, Aptos Foundation / Meta Platforms).

Pins: aptos-core git rev `e33e3c1b9e8c4780b488df66fed58ee990de8b16`,
crate `aptos-crypto` 0.0.3, excluded guest-target deps `dudect-bencher`
0.6.0 (MIT OR Apache-2.0) and `ring` 0.16.20, sp1-zkvm 6.10.0, guest
lockfile SHA-256 `8de5c12c9feeafde9033eff7d94a4e8ce5f2d73d1720e3d11afa132257ddaa8d`.
Pristine-file SHA-256 (before the patch):

```
9aa53ebc17939694fa850f6fd9f3a2430b6dcc57aab91546fcd47c39ae323d5f  aptos-crypto/Cargo.toml
27656ec41930a6ce924528f6c5c2d8f32884bc93457c8bd9faa102a12105920b  aptos-crypto/src/lib.rs
b386a8fa880b214cc2d36d5be69607bed831d263d788ec104db2145c6d72a216  aptos-crypto/src/hash.rs
e98613e0de9cc46b84e8ee72272512323aa2f78ae9324b2844a04dfd2c6501d9  aptos-crypto/src/unit_tests/mod.rs
```

The overlay copy in the scratch directory differs from the pinned checkout
in exactly these four files; the three `.rs` diffs are precisely the cfg
gates above (re-verify with `diff -ru "$checkout/crates/aptos-crypto"
"$scratch/graph/aptos-crypto" -x Cargo.toml`), and the `Cargo.toml` diff is
only the patch's target table plus the resolver's mechanical
`workspace = true` expansion.

No vendored repository is committed: only the patch, the resolver, the
preparer, and the license live in this directory; the patched copy exists
only inside a throwaway scratch directory.

## Reproduce offline

From the repository root, with the pinned compiler, warm target
directory, and host Cargo 1.97.1 (see `../../docs/evidence/sp1-guest-dependency.md`
for the toolchain pins):

```sh
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTC=/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/toolchain/bin/rustc
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable'
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc
export CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-ar
target=riscv64im-succinct-zkvm-elf
probe=proofs/signed-transition-check
archives="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"

scratch=$(mktemp -d)
"$probe/host-partition/prepare.sh" "$archives" "$scratch/graph"
cd "$scratch/graph/proofs/signed-transition-check"
# Once only, resolve the three local overlay paths in the copied lockfile:
cargo +1.97.1 tree --offline --target "$target" -e normal -i dudect-bencher
# Verification: the real crypto crate passes for the guest target.
cargo +1.97.1 check --release --locked --offline --target "$target" -p aptos-crypto
```

The preparer refuses to run against an aptos-core checkout at any other
revision. The `--cfg getrandom_backend="custom"` flag is SP1's supported
guest configuration for getrandom 0.2 (see the sp1-zkvm entrypoint); it
does not feed a constant RNG into anything — the sequential executor's
random delayed-field ID namespace remains unsolved and is not addressed
by this partition.
