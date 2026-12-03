# SOURCE-ONLY chain184 sparse qualification v2

**Unbuilt, unrun, unverified source. Do not use as an executable, proof, VK,
settlement statement, or funded configuration.** This experimental branch is
based on #183 and the unqualified cursor/supply guard, incorporates the #174
sparse witness implementation, and applies the #175 target-only no-prefetch
configuration. No build, interpreter run, sizing run, or proof was performed
for this branch. The existing #174 78-opening / 259,848-byte witness covers the
bare VM path and is only a **seed**, not the completed projection witness.

The v1 `signed-payment-execution/v1` commitment enumerated every module in the
full snapshot. Individual sparse openings cannot prove that enumeration is
complete. This candidate instead uses the distinct v2 domain
`ranvier/qualification/chain184/signed-payment-execution/v2\0` and omits the
all-module digest. **The 91-byte output changes.** It does not echo a cached
module digest. The verifier must separately bind the exact trusted pre-root to
the intended profile by an authenticated checkpoint/inductive history; each
transition must reject every module, feature or gas-schedule write. The measured
v7 module digest `60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a`
is external evidence only, not an in-guest derivation or proof of genesis ancestry.
No such funded checkpoint or accepted history is established here.

The sparse Alpha module is a source-only port of the #173 projection, not a
verified shared implementation. Its signer, typed-grant, event, fee and view
logic must be reviewed against #173 and tested on the full fixture before use;
source similarity is not execution equivalence.

`WitnessState::new` authenticates canonical inclusion/non-inclusion openings
against the fixed v7 root and authenticates sibling node types. Missing reads or
writes fail closed; `ensure_no_extra` rejects unused openings. The candidate
runs the exact signed block once in SequentialOnly (original indices 0 and 1),
then obtains Alpha, supply, payer and holding observations through a cumulative
output overlay over the authenticated witness. Every output write requires an
authenticated old opening; one scratchpad applies them in order for post-root
calculation. Feature/gas and deposit cursor endpoint equality, per-output
module/config/cursor-write rejection, complete full-supply checks and typed
payment/fee restrictions are retained. Net supply equality does not rule out
intra-transaction mint plus burn. Native capture uses the same upstream
on-demand module loading setting as the target-only candidate; native product
defaults otherwise remain unchanged.

The capture example is **source-only**: it seeds from #174, discovers missing
openings across the entire projection (not just the VM), then prunes unused
openings and repeats until the full projection succeeds with no missing or
extra rows. It independently compares the final v2 bytes with the native-facts
reference; it never accepts caller-provided outputs as execution results.
Actual witness size, v2 bytes, post-root, RV64 clocks, and proving cost remain
**unmeasured**. Guest/native access differences can still make the final exact
witness fail closed. SDK `read_vec` allocates before checking the 8 MiB witness
cap; the caller must enforce input-size limits before submission.

## Local v2 encoding

Public bytes are `D || SHA256(D || BODY)`, where `D` is
`ranvier/qualification/chain184/signed-payment-execution/v2\0` (59 bytes).
The body is the #183 v1 body **minus exactly the 32-byte all-module digest**:
instance (32, read from authenticated parent), chain ID u8; framework, features,
gas, Alpha module and vault module hashes (5×32); holding address (32); input
and kept count (2×u64); then the unchanged native-facts/v3 bytes including both
canonical Alpha rows. Fixed-width integers are BE, options carry the existing
00/01 tags. For the previously measured native facts, `BODY` is 1926 bytes and
the public output is 91 bytes. This table and reference are not #123, the signed
vector SHA3 is not `ordered_inputs`, and no predecessor/VK or cumulative fee
counter is supplied.

## Commands after a separate explicit resource go

These are proposed, **not yet executed**. Use a new scratch output directory;
never overwrite an existing witness, log or receipt. A controlling supervisor
must stop the *whole owned build process group* at or before 13 GiB physical
free, abort on monitor failure and use a reviewed headroom budget. Do not run
while another agent uses the same target. Set the paths to the exact locally
retained #174 seed and #173 corpus:

```sh
ROOT=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/chain184-sparse-low-cost
P=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/delayed-field-payment-artifacts
SEED=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/chain184-signed-sparse-witness-final.bcs
OUT=/absolute/new/empty/output-directory
TARGET=/Users/junhoyeo/ranvier-worktrees/taocoin-qualification-9hlr9jb9/identity-target
export RUSTUP_TOOLCHAIN=1.90.0 CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$TARGET"
mkdir "$OUT"
cd "$ROOT/crates/ranvier-aptos-executor"
cargo test --offline --locked --test sparse_differential
cargo build --offline --locked --example chain184_sparse_capture --example chain184_sparse_mutations
python3 "$ROOT/proofs/chain184-sparse-qualification/make_native_reference.py" "$ROOT/proofs/chain184-sparse-qualification/native-facts.bin" "$OUT/expected.public"
"$TARGET/debug/examples/chain184_sparse_capture" "$P/parent.bcs" "$P/transactions.bcs" "$SEED" "$OUT/expected.public" "$OUT/witness.bcs"
"$TARGET/debug/examples/chain184_sparse_mutations" "$P/parent.bcs" /absolute/path/to/canonical-wrong-v7-parent.bcs "$OUT/witness.bcs" "$OUT/negative-witnesses"
```

These Cargo commands must be run **inside** the approved disk-floor process-group
supervisor; they are shown separately only to identify the build arguments.
Do not infer successful controls from process exit alone: confirm capture output,
all four explicit negative tests, native reference equality, and full log.
The positive witness must be independently reviewed and hash-pinned; the seed
file's 259,848 bytes are not the final witness.

For the RV64 build, use the same pinned SP1 6.10 toolchain and staged strict
#169 graph with the warm target from #183. Run this exact Cargo argument under
that same reviewed no-network process-group supervisor, one job, 13 GiB floor:

```sh
export RUSTC=/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/toolchain/bin/rustc
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable'
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib AR_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-ar RANLIB_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-ranlib
cd "$ROOT/proofs/chain184-sparse-qualification"
cargo build --release --offline --locked --target riscv64im-succinct-zkvm-elf
```

Run positive and negative controls only using the **reviewed** actual-PID,
no-network `guarded_interpreter.py` after independently pinning the resulting
ELF and witness SHA-256 values. It requires a unique new directory per run and
compares guest output externally; expected bytes are not guest inputs. This
supervisor is new source and itself requires review before use:

```sh
RUNNER=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/framework-split/proofs/execute-host/target/debug/ranvier-guest-execute
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-chain184-sparse-qualification"
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_interpreter.py" positive "$RUNNER" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/witness.bcs" "$REVIEWED_WITNESS_SHA256" "$P/transactions.bcs" "$OUT/expected.public" - "$OUT/positive"
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_interpreter.py" reject "$RUNNER" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/negative-witnesses/missing.bcs" "$MISSING_SHA256" "$P/transactions.bcs" "$OUT/expected.public" "$REVIEWED_MISSING_MARKER" "$OUT/missing-control"
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_interpreter.py" reject "$RUNNER" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/negative-witnesses/extra.bcs" "$EXTRA_SHA256" "$P/transactions.bcs" "$OUT/expected.public" "$REVIEWED_EXTRA_MARKER" "$OUT/extra-control"
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_interpreter.py" reject "$RUNNER" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/negative-witnesses/altered.bcs" "$ALTERED_SHA256" "$P/transactions.bcs" "$OUT/expected.public" "$REVIEWED_ALTERED_MARKER" "$OUT/altered-control"
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_interpreter.py" reject "$RUNNER" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/negative-witnesses/wrong-root.bcs" "$WRONG_ROOT_SHA256" "$P/transactions.bcs" "$OUT/expected.public" "$REVIEWED_WRONG_ROOT_MARKER" "$OUT/wrong-root-control"
```

For a **no-proving** sizing run, after a passing positive interpreter control
records its exact guest clock count and after reviewing the new process-group
supervisor below, invoke:

```sh
PROBE=/Users/junhoyeo/ranvier-worktrees/native-transition-progress-22am9krj/cpu-core-proof/release-target/release/stream-size
python3 "$ROOT/proofs/chain184-sparse-qualification/guarded_sizing.py" "$PROBE" "$ELF" "$REVIEWED_ELF_SHA256" "$OUT/witness.bcs" "$REVIEWED_WITNESS_SHA256" "$P/transactions.bcs" "$PASSING_INTERPRETER_CLOCKS" 67108864 "$OUT/sizing"
```

`guarded_sizing.py` is source-only, not previously run or reviewed; it must be
audited before use, including process-tree enumeration and RSS sampling. It
fails closed on monitor errors, uses a 13 GiB floor, 6 GiB sampled tree-memory
threshold, 600-second wall limit, no-network sandbox and the upstream probe's
4 GiB executor-child limit. The sizing probe counts execution shards, not a
proof or the complete deferred/global records. Never claim an estimate until
an actual complete run and matching successful interpreter output are checked.
No proof generation, key registration, paid service or funded deployment is
part of these commands.
