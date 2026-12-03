# Target-only partitions of pinned Aptos HOST dependencies for the SP1 guest

This directory holds **target-only dependency partitions** for the real
signed-payment SP1 guest: a scratch overlay that removes host-only
subsystems from the `riscv64im-succinct-zkvm-elf` guest target while
leaving every other target — including the pinned native adapter build —
byte-identical to upstream. It is a compile partition only: no guest was
run, no program key was registered, and no proof was produced.

Two patches are applied by one preparer:

- `aptos-crypto-zkvm-host-only-split.patch` — aptos-crypto's benchmark,
  Noise transport, and sole OS-entropy convenience function (first
  partition; `-p aptos-crypto` passes the guest check),
- `aptos-transport-zkvm-split.patch` — the tokio `full` socket stack
  (`mio`/`socket2`) removed from the full guest graph by cutting every
  upstream tokio edge (stacked partition).

It shares the entropy diagnostic in `../diagnostic/` (rand 0.7.3 /
rand_core 0.5.1 target-gated off the guest) and the same pinned compiler,
flags, and warm target directory. Nothing here patches the Cargo cache or
the native adapter; the pinned Aptos / MoveVM sources are never edited in
place — the overlay copies each pinned crate into a throwaway directory.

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


## Transport partition (stacked): removing the tokio socket stack from the guest graph

The follow-up partition (`aptos-transport-zkvm-split.patch`, applied by the
same `prepare.sh`) removes the **tokio `full` socket stack** — the `mio` /
`socket2` compile blockers — from the guest dependency graph by cutting
every upstream Aptos edge into tokio. The adapter itself has no direct
tokio dependency (verified at `97875de` and re-verified at `baa781b`, the
current main base of this branch; its inverse-tree appearance was
only via `aptos-logger`), so the whole cut lives in pinned upstream
crates. Native behavior is retained: every cut is a
`cfg(not(target_os = "zkvm"))` gate, and `cargo tree --target all -i tokio`
still shows the overlay crates depending on tokio exactly as upstream
(re-verified at the completed tip for `tokio`, `dudect-bencher`,
`ring` 0.16.20, `hostname`, `proptest`, `aptos-secure-net`, and
`poem-openapi`: all still resolve from the overlay crates on the
all-targets graph).

| Crate | Cut | Semantics |
| --- | --- | --- |
| `aptos-storage-interface` | `aptos-secure-net` dependency (gRPC transport) and its single `From<aptos_secure_net::Error> for Error` impl | Only a network-error conversion; no state-key or VM semantics touch it. Removes `aptos-protos`, `tonic`, `hyper-timeout`, `h2`, `rustls` (guest path) from the graph. |
| `aptos-logger` | `tokio` dependency, the `spawn_named!` macro and its prelude re-export, the `LoggerFilterUpdater` runtime filter updater, and the `hostname` dependency | `spawn_named!` is a tokio task-spawning helper with zero guest-graph callers; `LoggerFilterUpdater::run` is a tokio::time background task whose only external caller is the host-only `aptos-telemetry` service; the OS hostname is log metadata (the guest field is `None`, omitted from entries). Log macros and the logger itself are unchanged. See "Completion gates". |
| `aptos-runtimes` | `tokio` dependency and the two `spawn_named_runtime*` functions | The rayon thread-pool spawners used by `aptos-vm` (via `aptos-experimental-runtimes`) are kept unchanged; only the tokio-runtime spawners (used by host-only network services) are gated. |
| `aptos-dkg` | `aptos-runtimes` and `criterion` moved to dev-dependencies | Grep-verified: both are used only in `tests/` and `benches/`, never in `src/`. Zero library change; removes the `criterion → clap 2 → atty` path from the guest graph. |
| `aptos-framework` | `prover` module + `move-prover`, `move-prover-boogie-backend`, `move-prover-lab`, `move-prover-bytecode-pipeline` deps | The Move prover is host verification tooling; guest-path crates use only `aptos_framework::natives` (grep-verified). Removes the prover's tokio and criterion edges. |
| `aptos-types` | `poem-openapi` runtime dependency; the three JWK OpenAPI derives become `cfg_attr` | Only the OpenAPI (REST metadata) trait impls are gated; serde, JWK parsing, and every crypto path are byte-identical. Removes `poem → hyper-util → tokio`. |
| `move-command-line-common` | `dirs-next` dependency and the `MOVE_HOME` static (its only `dirs` use) | `MOVE_HOME` is a host CLI filesystem convenience; guest callers would fail to compile (fail-closed). |

Measured result (same pinned compiler, flags, and warm target directory as
above): `cargo tree --target riscv64im-succinct-zkvm-elf -e normal -i tokio`
resolves **nothing** — `tokio`, `mio`, `socket2`, `tonic`, `hyper`,
`hyper-util`, and `poem` are all absent from the guest graph — and the
full-guest `cargo check --release --locked --offline --target
riscv64im-succinct-zkvm-elf` advances past the socket stack. Two further
guest-graph edges surfaced by the coordinated full-guest rebuild of this
overlay are also gated here (see "Completion gates" below): `hostname`
(pulled only by `aptos-logger`) and `proptest`/`rusty-fork`/`wait-timeout`
(pulled by `aptos-storage-interface`'s unconditional `proptest` dev-style
dependency). The remaining measured boundaries are real dependencies, not
host tooling, so they are reported rather than gated: `ring` 0.16.20
(keyless/OIDC validation in `aptos-types`, carried by
[`../ring-rv64`](../ring-rv64)) and `atty` 0.2.14 via
`aptos-framework` → `aptos-sdk-builder` → `serde-generate` → `structopt`
→ `clap` 2 (see the results table and
[`../dkg-partition`](../dkg-partition)).

The gates are all fail-closed: a guest caller of `spawn_named!`,
`spawn_named_runtime`, `LoggerFilterUpdater`, `MOVE_HOME`, or a gated
OpenAPI derive fails to compile rather than silently getting a stub. No
transport is faked, no cryptography or randomness is replaced.

## Completion gates (verified by the coordinated full-guest rebuild)

The first transport handoff's full-guest evidence stopped at `ring`'s
build script, so `aptos-logger` and `aptos-storage-interface` were never
compiled for the guest target. A full-guest rebuild of this overlay
(coordinated with the signed-guest-compiler worker) showed the first
patch was incomplete: three of its cuts left guest-visible references
behind, and one host-only dependency was still in the guest graph. Four
gates complete the partition; all are target-only and native-unchanged:

| Gap found by the rebuild | Completion gate | Semantics |
| --- | --- | --- |
| `aptos-logger::prelude` re-exported the already-gated `spawn_named!` macro, so the prelude itself failed to resolve on zkvm | the prelude re-export is gated with the macro | The macro and its re-export now disappear together; a guest import of the prelude no longer references a nonexistent item. |
| `aptos_logger::LoggerFilterUpdater::run` uses `tokio::time`, which the cut dependency no longer provides | `use tokio::time`, `FILTER_REFRESH_INTERVAL`, the `LoggerFilterUpdater` struct and impl are gated as a unit | A host-only runtime log-filter refresh task (tokio interval). Its only caller outside the crate is the host-only `aptos-telemetry` service, which is not in the guest graph; on the guest the type does not exist. |
| `aptos-logger` still depended on `hostname` (log metadata at `aptos_logger.rs`) with no zkvm implementation | the `hostname` dependency is target-gated and the `HOSTNAME` static is gated; on the guest the metadata field is `None` | The OS hostname is host log metadata. The guest has no OS hostname; the serialized entry omits the field rather than inventing a value. |
| `aptos-storage-interface`'s unconditional `proptest`/`proptest-derive` dependencies pulled `rusty-fork` → `wait-timeout` (no zkvm support) into the guest graph | both move to the `cfg(not(target_os = "zkvm"))` target table | They are used only by `cfg(test)`/`fuzzing`-gated derives and test modules; the guest check never builds them, and native keeps them unchanged. |

## Measured results (pinned compiler, warm target directory)

Environment: `RUSTC` = SP1 `succinct-1.96.0-64bit-v3` `rustc`
(archive SHA-256 `a8e9e9695af87d8d1277e7febb8ca238004d634ff489158b32fe04e71fea63b3`),
host Cargo 1.97.1 driver (Cargo 1.98.0 for the revalidation logs added by
the completion), guest target `riscv64im-succinct-zkvm-elf`, the
pinned SP1 guest `RUSTFLAGS` (lower-atomic, image base, panic=abort,
`getrandom_backend="custom"`, misched args, `tokio_unstable`),
`CARGO_TARGET_DIR` = a warm shared guest target directory
(reused; no new caches), and the installed
`riscv64-unknown-elf-gcc` 15.1.0 (`-march=rv64im -mabi=lp64`) for the
crate's C dependencies. Disk stayed above 10 GiB free throughout.

| Check | Result |
| --- | --- |
| Full guest, rand diagnostic only | Exit 101 at `socket2` 0.6.5 (`Socket2 doesn't support the compile target`); `mio` 1.2.5 fails identically when selected (`io_source.rs:14`, `crate::sys::IoSourceState` missing) — both from tokio `full`'s socket stack, the documented next full-guest blocker after getrandom. Log: `evidence-fullguest-socket2.log`. |
| `-p aptos-crypto`, rand diagnostic only (before) | Exit 101 at `atty` 0.2.14 `src/lib.rs:98` (no `is` implementation for this target) via `dudect-bencher` → `clap` 2.34. 94 packages checked first; `blst`, `libsecp256k1`, `clear_on_drop`, `merlin`, `curve25519-dalek` all compiled. Log: `evidence-crypto-before-atty.log`. |
| `-p aptos-crypto`, + benchmark split (dudect) | Exit 101 advanced past atty/clap to `ring` 0.16.20's build script: panic at `build.rs:358` (`ASM_TARGETS` lookup — no zkvm target-arch support). |
| `-p aptos-crypto`, + noise transport split (ring) | Exit 101 advanced to `aptos-crypto/src/hash.rs:108`: `rand::rngs::OsRng` import — the shared rand diagnostic deliberately excludes OS-entropy APIs on this target. |
| `-p aptos-crypto`, + OS-entropy convenience gate | **Exit 0.** `Checking aptos-crypto v0.0.3 (…/graph2/aptos-crypto)` then `Finished \`release\` profile [optimized] target(s) in 5.40s`. The real pinned cryptographic crate (Ed25519/BLS/secp256k1/hashing/merlin, C code included) type-checks for the SP1 guest target with the actual guest compiler and flags. Log: `evidence-crypto-after-exit0.log`. |
| Full guest, + transport partition v1 (7 crate overlays) | Exit 101 advanced past the entire socket stack (tokio/mio/socket2 no longer in the graph) to `dirs-next` 2.0.0 (`target_unix_not_mac` module missing, 9 errors) via `move-command-line-common`'s `MOVE_HOME` static. Log: `evidence-fullguest-transport-dirsnext.log`. |
| Full guest, + transport partition (8 crate overlays incl. move-command-line-common) | Exit 101 at `ring` 0.16.20's build script (`build.rs:358` `ASM_TARGETS` unwrap — no zkvm arch support), pulled by `aptos-types` directly (`RSA_JWK`, JWK test key pairs) and via `jsonwebtoken` (real OIDC/JWT validation for keyless accounts). **This was the first handoff's honest stopping point**: cutting ring would remove real keyless-transaction validation semantics, so it is not gated here — the `../ring-rv64` diagnostic carries that boundary. Note: this run stopped at ring's build script, so `aptos-logger`/`aptos-storage-interface` were never compiled; their gaps are closed by the completion gates (separate rows below). Log: `evidence-fullguest-transport-ring.log`. |
| `-p aptos-crypto` regression under the transport overlay | Exit 0 — the first partition's verification still passes with the transport crates overlaid. Log: `evidence-crypto-regression-transport-overlay.log`. |
| Full guest, crypto partition only (first handoff) | Still exit 101, now at `mio` 1.2.5 (`io_source.rs:14` `crate::sys::IoSourceState` unresolved, 47 errors) — the exact documented next blocker at that point; in other queue orders `socket2` 0.6.5 fails first with the same class of error (`Socket2 doesn't support the compile target`). Recorded for history: this row predates the transport partition in the same directory, which removes those upstream tokio edges. Logs: `evidence-fullguest-overlay-mio.log`, `evidence-fullguest-socket2.log`. |
| Guest-graph resolution, completed transport overlay (this branch) | `cargo tree --target riscv64im-succinct-zkvm-elf -e normal -i X` resolves nothing for `tokio`, `mio`, `socket2` (0.5.10 and 0.6.5), `tonic`, `hyper`, `poem`, `hostname`, `rusty-fork`, `wait-timeout`, and `dudect-bencher`; `ring@0.17.14` also resolves nothing (its rustls/tonic path is gone). `ring@0.16.20` and `atty@0.2.14` still resolve — real `aptos-types`/`aptos-framework` dependencies, reported above, not gated. Log: `evidence-transport-completion-tree.log`. |
| `-p aptos-crypto` regression, completed overlay re-run (this branch) | Exit 0 — re-verified after the completion gates and the rebase onto current main (`baa781b`). Log: `evidence-transport-completion-crypto.log`. |
| `-p aptos-logger` (guest, completion gates) | Exit 0 — the completed `aptos-logger` (prelude gate, gated `LoggerFilterUpdater`, hostname `None`) type-checks for the guest target with the pinned compiler and flags. Log: `evidence-transport-completion-logger.log`. |

The full signed guest still does not build. With the crypto and transport
partitions (including the completion gates) applied, the guest graph no
longer contains the tokio `full` socket stack, `tonic`, `poem`, `hostname`,
or `proptest` edges, and the adapter has no direct tokio dependency (the
crate-owning cut is complete at the pinned upstream crates). The remaining
measured full-guest boundaries are `ring` 0.16.20 (real keyless/OIDC
cryptography in `aptos-types`, carried by the `../ring-rv64` port) and
`atty` 0.2.14 via `aptos-framework` → `aptos-sdk-builder` →
`serde-generate` → `structopt` → `clap` 2, plus the OS-entropy API
surface of the sequential executor's delayed-field ID namespace, which no
dependency partition addresses. Both partitions claim exactly what the
logs show: dependency-graph cuts that leave native builds unchanged; no
guest run, no key, no proof.

## Patch inputs and exact pins

- `aptos-crypto-zkvm-host-only-split.patch` — the complete semantic diff
  for the first partition (four files of `aptos-crypto`: `Cargo.toml`,
  `src/lib.rs`, `src/hash.rs`, `src/unit_tests/mod.rs`).
- `aptos-transport-zkvm-split.patch` — the complete semantic diff for the
  stacked transport partition (17 files across `aptos-storage-interface`,
  `aptos-logger`, `aptos-runtimes`, `aptos-dkg`, `aptos-framework`,
  `aptos-types`, and `move-command-line-common`, including the completion
  gates for `aptos-logger`'s prelude, `LoggerFilterUpdater`, `hostname`,
  and `aptos-storage-interface`'s `proptest`). Both patches are applied
  to copies; the Cargo cache and the git checkout are never modified.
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

Transport-partition pristine-file SHA-256 (before the patch):

```
8fbcceac9bff12338e912fcc95ab4add1a83707de04fbd818c9cab4653198177  aptos-dkg/Cargo.toml
103d6d235c7b170c39845bab02c5ec842d3353b40bf8bc10e1f9dca46a13787f  aptos-framework/Cargo.toml
c333524eef3829d2ade4b51c1d5b3460beb50b4d93ee2739e5a0fea3e3c05aa6  aptos-framework/src/lib.rs
2986b7c55b6d12670fa1dd187071649fc66f99e1105a89ccfb58307600eb2043  aptos-logger/Cargo.toml
f78e92d1a4151b1b09ffe29aa4fd65b3860a388458d655de73d2d4ffa7b4446d  aptos-logger/src/macros.rs
3314faa25eb6dde2be2075ed3c0fe099779ada92083233bc3497ff37a89da931  aptos-runtimes/Cargo.toml
42353ebd9dd3e1b8effe7d5395d1cb314ddd8fd18888824aa474637edb8e987f  aptos-runtimes/src/lib.rs
fa46053c4e85aef5b4f38a601a4f9a4b605df802493de886bf150397d099b37e  aptos-storage-interface/Cargo.toml
855f89ca9dec27c5f9022745068fb525105d0d16c8d963bd148d208c5776a7be  aptos-storage-interface/src/lib.rs
25d0b0acdc700e18ff2b749662b8650e894e018ab9fe16d14a1e13294da64d19  aptos-types/Cargo.toml
ea55bed7fe068107945a84a5d75ea7822e4c404365fad24ffe14bdc93b278d0f  aptos-types/src/jwks/jwk/mod.rs
3057e93ef9c4ea149ce2aef1b178ab60e3983fcb5aa6367123a31e474540a8e8  aptos-types/src/jwks/rsa/mod.rs
b85565caf0127bc70b7d9a0e2d9a8bd322a47c2fd6ff478ae42698ac245b1da0  aptos-types/src/jwks/unsupported/mod.rs
59c12d511d117485ac3028fc0dde4baae4b9fb5b021dfd7e8d883c8e0e7dfee8  move-command-line-common/Cargo.toml
f05d9285a5532137ef4abd5022a3388cf6703734f3f6da5d37e294bbda326d23  move-command-line-common/src/env.rs
bd0081310731cf1177d4e5897fc5f8830a11240c45f2f0658bdefc7272a00584  aptos-logger/src/aptos_logger.rs
21d3dadd7323e6409f55bc1857707b09b679f6342fa4995815430916d01dc321  aptos-logger/src/lib.rs
```

The overlay copies in the scratch directory differ from the pinned checkout
in exactly the 21 patched files listed above (4 for `aptos-crypto`, 17 for
the transport partition); every `.rs` diff is precisely a cfg gate
(re-verify per crate, e.g. `diff -ru "$checkout/crates/aptos-crypto"
"$scratch/graph/aptos-crypto" -x Cargo.toml`), and each `Cargo.toml` diff is
only the patch's target table plus the resolver's mechanical
`workspace = true` expansion. Two consecutive `prepare.sh` runs — one with
absolute paths from the repository root, one with relative paths for the
archives, scratch directory, and aptos-core checkout from a different
working directory — produce byte-identical scratch overlays
(`diff -r` clean, including the copied probe manifest and lockfile). Log:
`evidence-transport-completion-prepare-repro.log`.

No vendored repository is committed: only the patch, the resolver, the
preparer, and the license live in this directory; the patched copy exists
only inside a throwaway scratch directory.

## Reproduce offline

From the repository root, with the pinned compiler, warm target
directory, and host Cargo 1.97.1 (see `../../docs/evidence/sp1-guest-dependency.md`
for the toolchain pins — download the archive there, verify its SHA-256,
and point `RUSTC` at its `bin/rustc`; set `CARGO_TARGET_DIR` to a
directory with room for guest artifacts; `cargo +1.97.1` is the host
driver, 1.98.0 was used for the revalidation logs in this branch):

```sh
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTC="$RV64_TOOLCHAIN/bin/rustc"              # extracted succinct-1.96.0-64bit-v3
export CARGO_TARGET_DIR="$RV64_TARGET_DIR"            # warm or fresh; several GiB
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
# Once only, resolve the local overlay paths in the copied lockfile:
cargo +1.97.1 tree --offline --target "$target" -e normal -i dudect-bencher
# Guest graph: nothing resolves for the transport/OS surface...
cargo +1.97.1 tree --offline --target "$target" -e normal -i tokio
cargo +1.97.1 tree --offline --target "$target" -e normal -i hostname
# ...while all-target resolution still pulls them from the overlay crates:
cargo +1.97.1 tree --offline --target all -i tokio | head -3
# Verification: the real crypto and logger crates pass for the guest target.
cargo +1.97.1 check --release --locked --offline --target "$target" -p aptos-crypto
cargo +1.97.1 check --release --locked --offline --target "$target" -p aptos-logger
```

The preparer refuses to run against an aptos-core checkout at any other
revision. The `--cfg getrandom_backend="custom"` flag is SP1's supported
guest configuration for getrandom 0.2 (see the sp1-zkvm entrypoint); it
does not feed a constant RNG into anything — the sequential executor's
random delayed-field ID namespace remains unsolved and is not addressed
by this partition.
