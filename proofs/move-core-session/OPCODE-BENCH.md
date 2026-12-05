<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Core Move script repetition diagnostic

This is an execution-only microbenchmark starting point, not a proving-cost
bound, fee model, proof, settlement guest or opcode price. The separate
`opcode-bench` binary leaves the existing `ranvier-sp1-move-core-session`
source entrypoint and intended behavior unchanged. No bit-identical ELF or
reproducible-build comparison has been made. It runs the checked-in precompiled [`fixture/check.mv`](fixture/check.mv)
using the existing core session. The loader deserializes and verifies the script
for each repetition. The script checks a `u64` against 7; an argument of 8
causes Move abort 42. It imports no modules and uses no natives, authenticated
state, prologue or epilogue. This is **not** comprehensive bytecode coverage.

Every repetition creates a fresh storage, loader, meter and transaction cache,
loads and verifies the fixture, executes it, and checks its result. Successful
execution also checks that effects contain no account changes. The abort path
returns the Move error before the existing `execute` function materializes
and checks effects; it is not a production transaction rollback or fee cleanup
measurement. Mode 1 catches and checks `ABORTED` with substatus 42 as an
expected Move result instead of panicking the guest. An unexpected Move result,
bad record, guest panic or executor failure fails the run; these failures must
not be reported as measured Move aborts. Guest exit zero and output mean every
requested result was checked, but a zero-count run has executed no script.

## Input and output

The host must supply exactly one raw record, five bytes long. The guest reads
and checks the first record only; it cannot establish that the host supplied no
additional records. The record format is:

- byte 0: mode, `0` for successful Move execution or `1` for Move abort 42;
- bytes 1–4: repetition count as a little-endian `u32`, from 0 through 1,000.

The 1,000 maximum is only a diagnostic safeguard, not a protocol limit or a
proving resource bound. The host must bound input record size **before** passing
it to the guest: `read_vec` allocates before the guest checks the length. On
success the guest commits those same five bytes after checking all repetitions.
This output is a diagnostic receipt, not an authenticated transaction result.
The host runner must supply a fresh output path; it writes no output after a
nonzero guest exit. Invalid mode, size or repetition count fails closed.

## Build and run

Use the pinned SP1 RV64 compiler and flags documented in
[`sp1-guest-dependency.md`](../../docs/evidence/sp1-guest-dependency.md) and
[Keccak qualification](../keccak-qualification/README.md). Build the existing
[execution host](../execute-host/README.md) independently using the native
compiler. From the repository root, with `SP1_RUSTC` and `RUNNER` set to the
absolute paths to the pinned RV64 compiler and trusted SP1 6.10 execution host:

```sh
export RUSTC="$SP1_RUSTC" CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR=/absolute/path/to/isolated-rv64-target
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
cargo +1.97.1 build --offline --locked --release \
  --manifest-path proofs/move-core-session/Cargo.toml \
  --target riscv64im-succinct-zkvm-elf --bin opcode-bench
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/opcode-bench"
D=$(mktemp -d)
printf '\000\000\000\000\000' > "$D/zero.input"
printf '\000\001\000\000\000' > "$D/one.input"
printf '\000\012\000\000\000' > "$D/ten.input"
printf '\001\001\000\000\000' > "$D/abort.input"
"$RUNNER" "$ELF" "$D/zero.public" "$D/zero.input"
"$RUNNER" "$ELF" "$D/one.public" "$D/one.input"
"$RUNNER" "$ELF" "$D/ten.public" "$D/ten.input"
"$RUNNER" "$ELF" "$D/abort.public" "$D/abort.input"
cmp "$D/zero.input" "$D/zero.public"
cmp "$D/one.input" "$D/one.public"
cmp "$D/ten.input" "$D/ten.public"
cmp "$D/abort.input" "$D/abort.public"
# Negative controls: unsupported mode, malformed length, and count 1001.
printf '\002\001\000\000\000' > "$D/bad-mode.input"
printf '\000\001' > "$D/bad-length.input"
printf '\000\351\003\000\000' > "$D/over-cap.input"
if "$RUNNER" "$ELF" "$D/bad-mode.public" "$D/bad-mode.input"; then exit 1; fi
if "$RUNNER" "$ELF" "$D/bad-length.public" "$D/bad-length.input"; then exit 1; fi
if "$RUNNER" "$ELF" "$D/over-cap.public" "$D/over-cap.input"; then exit 1; fi
test ! -e "$D/bad-mode.public" && test ! -e "$D/bad-length.public" && test ! -e "$D/over-cap.public"
```

These were proposed controls when the harness was introduced. A later local
run and its observed failure reasons are documented in
[the 22d3c54 evidence](../../docs/evidence/proving-work-opcode-22d3c54.md).
Absence of output alone does not establish the reason for failure.
Inspect logs to distinguish input rejection from infrastructure failures.

Use a network-denied environment and appropriate actual-process resource
monitoring. Preserve the exact source diff and commit, dependency locks,
compiler and host runner hashes, ELF and input bytes, run settings and logs.
The host prints guest `global_clk`, not Move gas, a complete precompile cost or
proof time. The difference between counts includes repeated loading,
verification, setup, execution, result checks and cleanup. It **cannot** be
attributed to a single opcode. The zero case is a whole-guest baseline, not a
matched opcode baseline. Mode 0 and mode 1 execute different branches and have
different cleanup. Do not compare them as isolated instruction costs.

Further fixture generators, matched controls, dynamic instruction counting,
production-native registration, witness and publish coverage, independent
native comparison and held-out validation remain work described in the
[benchmark plan](../../docs/design/PROVING-BENCHMARKS.md). No benchmark run or
proof result is claimed by adding this harness.
