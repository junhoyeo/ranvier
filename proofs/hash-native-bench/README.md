<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Move SHA3 native diagnostic

**Unverified implementation; no build, execution, PGU or proof is claimed.**
This separate diagnostic invokes `0xbec1::work::sha3_chain` through the pinned
Move VM. It registers the real pinned `0x1::hash` native callbacks using the
original Aptos `hash.rs`, with the `SafeNativeBuilder` configuration derived
from existing root-verified fixture witnesses. It is not a settlement guest,
production gas measurement, full Aptos transaction or a proving bound. The
fixed local root is not an accepted chain head and does not authenticate the
installed locally compiled modules. Do not use this program key for settlement. No fake native callback or direct Rust hash substitutes for Move.

The Move function compares its final digest to an expected vector supplied by
the host; the guest requires success and empty return values and account
effects before echoing the record. The independent host generator uses Python
`hashlib.sha3_256` to calculate the expected vector. Change that value as a
negative control. The guest itself does not establish independence of the
expected value: the operator must retain and verify the generator and input.
It reads one raw BCS record `(u64 iterations, vector<u8> input, vector<u8>
expected)`. The host must provide exactly one record and cap it at 8204 bytes
before submission: the guest `read_vec` allocates before the in-guest record
length check. The guest checks record length before BCS deserialization, then
checks decoded vector lengths and iteration count. Guest caps are 100 iterations and 4096 bytes per vector;
those are diagnostic constants, not protocol or proving limits. Test meter
budget is 100,000,000 units, not the production transaction gas schedule.
For the fixture gas feature version 43, the `SafeNativeContext` direct-meter
path applies because `RELEASE_V1_32` is version 36. It evaluates the native gas
expressions and calls test-utils `GasStatus::charge_native_execution`, which is
a no-op. Do not infer a native gas cost from this meter or assume it captures
native charges.
At N=0 the expected bytes are the original input. At N>0 only the first hash
uses the requested input length; every later iteration hashes the preceding
32-byte digest. The N=0 case executes no hash native. There is no matched
`Call` versus `Nop` control; setup and loader overhead remain in total clocks.

## Source and fixture provenance

These fixtures were copied byte-for-byte from the offline Aptos CLI compile
at Ranvier `51a7af402832a013081583116ddaaba63f7a5737`, described in
[the retained compilation evidence](../../docs/evidence/proving-work-move-compile-51a7af4.md).
The source `move-profiles/proving-work-bench/sources/work.move` SHA-256 is
`66b18cf362ef05e5bb77afb3dfcc4e22aaa42d9f58c22bf20148376858f09b5e`.
CLI 7.11.1 SHA-256 is
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`.
Aptos source revision is `e33e3c1b9e8c4780b488df66fed58ee990de8b16`;
the retained BuildInfo reports Move bytecode v8, compiler V2_0, language 2.2,
optimization on. Operator-reported offline flags and limits are not fully
proved by stdout; see the evidence. Artifacts are local pinned-source builds,
not state-authenticated modules or a reproducibility guarantee. The `work`
module imports Ed25519 even though this entry point does not call it. The 11
stdlib files are the transitive `use` closure identified by offline CLI
7.11.1 disassembly, not proof that the VM will accept this graph. Source for
stdlib modules is Apache-2.0; its pinned license is `fixtures/LICENSE-APTOS`.
The first-party work source is AGPL-3.0-or-later.

| Module | SHA-256 of `.mv` | Bytes |
| --- | --- | ---: |
| `0x1::bcs` | `9e39a5354055c2010cc8d2554e8c5d0b52bc67b44b98f7ceeb616d2ff68a69d6` | 231 |
| `0x1::ed25519` | `4c7d5efd99ec507e9abd37c4b09a11ca3d370e94724f3ffbb3042308b415e3ce` | 1468 |
| `0x1::error` | `e9d0079bb5a021f0c2fc17eed22e790dbfa44553631b7e34cffe2456210dba99` | 649 |
| `0x1::features` | `9b676afaa2d3408f2f7fd1f2baae99320bbba8636d1e56aab38e8d68540eceea` | 9020 |
| `0x1::hash` | `4f4647e6fb8a584515b595b2132fa89ebda3ec176a2d9bc9c38b70a589c5c6ca` | 146 |
| `0x1::mem` | `d7d4b44777eaaadaaf3d653b88117a793abe7feadacaf6c2d19b3c6e353d2246` | 193 |
| `0x1::option` | `3a9bc962c164c1f60fdd6cb6998f2ff8a0317891b39bd8e1755e0af643980445` | 1425 |
| `0x1::signer` | `69824ac97516871a940e844c4283d861e76d07da734911dbe3ef31b9a1205445` | 170 |
| `0x1::string` | `ebf27c436ed6f408554b0306f9a374f3fa8dc0deccc856198e32ce54410b446b` | 981 |
| `0x1::type_info` | `8f08924c858fd80bc6bd5443169d0f5dc6bd127ad27986792185f8762c838ada` | 563 |
| `0x1::vector` | `3add5685e4cdc9e3164bcc1a7e89e138f1a235ac77d7cf87bb8b9cdebcc0faff` | 2333 |
| `0xbec1::work` | `010595a6d20bc6cfdcc88d67f90f13496298207288d491111c2a979586b750b5` | 997 |

The exact `work.mv` disassembly shows `call hash::sha3_256` inside the loop;
this is static inspection, not a dynamic execution trace. Preserve the source,
fixture and tool identities and independently inspect them before any result.

## Preparation and build (not run)

Use an isolated checkout. `prepare.py` extracts the entire unchanged upstream
`hash.rs` and Apache license from the pinned Aptos Git object tree, prints both
hashes and refuses changed files. The required sibling native-interface,
configuration and gas-schedule sources are generated by the existing signer
factory preparation. Both commands write generated, ignored files; review them
before running:

```sh
python3 proofs/signer-native-factory/prepare.py /path/to/aptos-core
python3 proofs/hash-native-bench/prepare.py /path/to/aptos-core
```

There is intentionally no lockfile yet. Resolve and inspect one in the
isolated worktree, pin and retain it before using `--locked`; this requires a
populated offline cache and has not been performed. Do not claim a reproducible
build until the exact lockfile and resulting source graph are independently
reviewed. The full stdlib originally had unsupported RV64 dependencies; these
ports were previously checked for signer resolution, not hash invocation.

```sh
cargo +1.97.1 generate-lockfile --offline --manifest-path proofs/hash-native-bench/Cargo.toml
# Review the generated lock and input-source hashes, then freeze them.
# Set SP1_RUSTC to the pinned RV64 rustc; see proofs/keccak-qualification/README.md.
export RUSTC="$SP1_RUSTC" CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR=/absolute/path/to/isolated-rv64-target
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
cargo +1.97.1 build --offline --locked --release --manifest-path proofs/hash-native-bench/Cargo.toml --target riscv64im-succinct-zkvm-elf
```

Build the existing SP1 6.10 `proofs/execute-host` independently with native
Rust and without guest `RUSTC`, `RUSTFLAGS` or target directory. With `RUNNER`
pointing to that host and a new output directory:

```sh
D=$(mktemp -d)
python3 proofs/hash-native-bench/make_input.py "$D/input" 1 136
python3 proofs/hash-native-bench/make_input.py "$D/wrong" 1 136 --wrong-expected
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-hash-native-bench"
"$RUNNER" "$ELF" "$D/public" "$D/input"
cmp "$D/input" "$D/public"
if "$RUNNER" "$ELF" "$D/wrong-public" "$D/wrong"; then exit 1; fi
test ! -e "$D/wrong-public"
```

Run with network denied, actual-process resource monitoring and host-side record
limits. Independently compare N=0 and N=1 at lengths 0, 1, 135, 136 and 137;
for N>1 disclose the 32-byte chain. Also run a missing-native-registration
control and a separate native VM comparison before attributing a result to the
callback. Inspect failures to distinguish a Move abort from an unsupported graph
or host error. Record version, feature configuration, gas, precompile usage,
public bytes and actual exit. Guest global clock, PGU estimates and a verified
proof are different measurements; no PGU or proof follows from these commands.
