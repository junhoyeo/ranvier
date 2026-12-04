# Portable manifest and preparer for the measured SP1 guest overlay graph

This directory assembles, on a new directory, the complete overlay graph that
was actually measured for the signed-transaction diagnostic guest
(`ranvier-sp1-transition-spike`, entry `wire::execute_serial_fixture_payment`,
no public output). The measured graph lived only in scratch trees whose
provenance was not reconstructible (several were rebuilt after `/private/tmp`
was purged, and later trees accumulated live `DIAG` timer instrumentation).
`prepare.py` rebuilds the baseline from immutable inputs only and verifies
every tree byte-for-byte against the recorded baseline
(`expected-trees.json`). Every Aptos input — the overlay crates and the
workspace root manifest the inheritance resolver reads — is staged from the
git tree at the pinned revision, never from the checkout's working tree, so
uncommitted edits or untracked files cannot reach the stage. The
`aptos-framework` baseline digest was re-recorded for this: the previous
digest included ~2,000 gitignored `build/` artifacts (compiled Move
bytecode/ABIs) that only existed in the recording checkout's working tree —
exactly the unrecorded working-tree state this staging rule now excludes.

This is a **diagnostic graph**, not a proof, not a program registration, and
not a settlement authority. The guest must never emit public output or
register a verification key. The fail-closed guards it carries (delayed-field
entropy, `HashValue::random`, layout mismatch) intentionally halt the guest;
they are not a runtime solution.

## Inputs (all immutable)

| Input | Pin |
| --- | --- |
| Aptos git | `e33e3c1b9e8c4780b488df66fed58ee990de8b16` (rev verified before use) |
| Ranvier adapter | `334fcf49f0b3ff0da02819908cfed9bdc5eab214` (`feat/proof-payment-admission`; clean, uninstrumented) |
| `rand-0.7.3.crate` | `6a6b1679d49b24bbfe0c803429aa1874472f50d9b363131f0e89fc356b544d03` |
| `rand_core-0.5.1.crate` | `90bde5296fc891b0cef12a6d03ddccc162ce7b2aff54160af9338f8d40df6d19` |
| `ring-0.16.20.crate` | `3053cf52e236a3ed746dfc745aa9cacf1b791d846bdaf412f60a8d7d6e17c8fc` |
| `jsonwebtoken-8.3.0.crate` | `6971da4d9c3aa03c3d8f3ff0f4155b534aad021292003895a469716b2a230378` |
| merlin | git rev `3454ccc85e37355c729ba40e6dac6e867ddf59f5` (from the guest manifest, cached in the Cargo home) |
| sp1-zkvm | `=6.10.0` (registry, cached in the Cargo home) |

Layer order and per-layer provenance (PR, branch tip, SHA-256, merge status)
are in [manifest.toml](manifest.toml). Patches whose source PR is still open
are vendored under [layers/](layers/) byte-for-byte from the recorded branch
tips and hash-pinned; merged layers are referenced from this repository.

## What the baseline deliberately excludes

The measured scratch trees contained later live instrumentation that is not
part of this baseline: `DIAG` eprintln timers in the adapter and VM trees, the
`move-vm-runtime` timer overlay (baseline resolves it from the pinned git
source, as the frozen measured build did), and timer-numbered ELF variants.
Those remain in the scratch evidence directory and are tracked by the
signed-guest-compiler worker; they are not reproducible from this manifest.
The only unpublished source delta carried here is
[layers/guest-guards.patch](layers/guest-guards.patch), extracted from the
frozen measured trees: fail-closed zkvm guards for `AptosSimulationVM`,
delayed-field `gen_id_start_value`, and `HashValue::random`. It is required
for the measured link and is not proof-eligible; upstreaming it belongs to the
framework/executor partition PRs.

## Reproduce

Prerequisites: the pinned Aptos checkout (the standard Cargo git checkout
works; every Aptos input, including the workspace root manifest the
inheritance resolver reads, is staged from the git tree at the pinned
revision, so the checkout's working tree is never read), a Cargo home
containing the locked dependencies (git checkouts for
merlin, bcs and the unoverlaid aptos-core crates; registry archives above),
the pinned SP1 toolchain and RV64 cross-compiler described in
[docs/evidence/sp1-guest-dependency.md](../../../docs/evidence/sp1-guest-dependency.md),
and a warm or fresh `CARGO_TARGET_DIR` with disk headroom (the graph plus a
from-cold build needs tens of GiB; a warm shared target rebuilds only the
recompiled crates).

```sh
cd <repo>
probe=proofs/signed-transition-check/guest-graph
python3 $probe/prepare.py <aptos-checkout> <registry-cache-dir> <this-repo> <new-stage>
# re-run with --verify to check every overlay against expected-trees.json

cd <new-stage>/guest
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTC=<sp1-toolchain>/bin/rustc
export CARGO_TARGET_DIR=<target-dir>
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc
export CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib
export AR_riscv64im_succinct_zkvm_elf=$AR RANLIB_riscv64im_succinct_zkvm_elf=$RANLIB
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable'
cargo build --release --offline --target riscv64im-succinct-zkvm-elf
```

The linked ELF is `$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-sp1-transition-spike`.
It is not bit-reproducible (paths and artifact ordering affect the image);
identity is established by the tree digests, the lockfile, and interpreter
behavior. Run it offline through the repo runner (`proofs/execute-host`,
source at this revision) on the branded corpus. The recorded run used the
already-built runner binary with SHA-256
`f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`
(`cargo build` inside `proofs/execute-host` rebuilds it from the same source):

```sh
$RUNNER $ELF /tmp/public.bcs <parent.bcs> <batch.bcs>
# expected: exit=1, "time not implemented on this platform", public_bytes=0
```

The corpus inputs for the recorded run are
`parent.bcs` `e7cb6caac1bf74980627ee98fd555d69041f13edbba77bd43d52531d61c8a4cd`
and `batch.bcs` `000177d15926f64f233cf111ed498e88bd37020cbbfb33405dc8596763cfb352`
(#132-compatible branded #108 full input). No network is needed or used.

## Verification recorded for this release

- Two independent fresh `prepare.py` runs produced byte-identical overlays
  (`--verify` exit 0 against `expected-trees.json`).
- Every overlay tree is byte-identical to the frozen measured baseline
  (`dkg-experiment/manifest-261` trees of 2026-12-04), except three
  documented deviations, each a strict improvement from the scratch state:
  1. `aptos-logger` and `aptos-storage-interface` come from the current
     published `host-partition/prepare.sh` (transport completion gates and
     target-table dependency order) instead of the older manually edited
     scratch copies with equivalent gates.
  2. `aptos-scratchpad` and `aptos-experimental-layered-map` use the current
     PR #156 `family.patch` (compile-time cfg gates) instead of the earlier
     `cfg!()`-style iteration present in the measured trees.
  3. The adapter is a clean `git archive` at `334fcf4` (the `DIAG`
     instrumented copy is excluded as live instrumentation).
- `aptos-vm`, `aptos-block-executor`, `aptos-vm-types`, `aptos-dkg`,
  `aptos-framework`, `aptos-types`, `aptos-crypto` (with the guard),
  `jsonwebtoken`, `ring` and the adapter executor are byte-identical to the
  frozen measured trees.

The recorded baseline release build (2026-12-04, warm shared target,
`CARGO_BUILD_JOBS=2`): `cargo build --locked --release --offline --target
riscv64im-succinct-zkvm-elf` exited 0 in 2m19s; the linked ELF is
25,871,008 bytes with SHA-256
`48a4f034cb280787e35bb23f2237ad98a13e22ccededf0e433163f871ab7f5c0`. Through
the pinned runner on the branded corpus it reproduces the known no-output
diagnostic: exit 1, `time not implemented on this platform`, zero public
bytes, `global_clk=96121806` (the frozen measured run: 96118754; the original
measured ELF: 96118651 — deterministic fail-closed halt, not bit-equality).
Evidence logs for the prepare reproduction, build, and corpus run are
committed beside this README as `evidence-*.log`.

## Boundaries

No proof, program key, network, or chain interaction is involved. The
guards panic on guest targets by design; the graph must not be presented as
guest-acceptable execution. The vendored patches duplicate open-PR content by
necessity (this branch is based on `main`); after those PRs merge, the
duplication should collapse to repository-relative references. The measured
scratch trees under `dkg-experiment/` remain the authority for what was
actually run; this manifest makes that graph reconstructible instead of
trust-me-copying it.
