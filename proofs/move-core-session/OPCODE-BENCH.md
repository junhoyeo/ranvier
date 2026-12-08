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

In modes 0 and 1, every repetition creates a fresh storage, loader, meter and
transaction cache, loads and verifies the fixture, executes it, and checks its
result. Successful
execution also checks that effects contain no account changes. The abort path
returns the Move error before the existing `execute` function materializes
and checks effects; it is not a production transaction rollback or fee cleanup
measurement. Mode 1 catches and checks `ABORTED` with substatus 42 as an
expected Move result instead of panicking the guest. An unexpected Move result,
bad record, guest panic or executor failure fails the run; these failures must
not be reported as measured Move aborts. Guest exit zero and output mean every
requested result was checked. At zero count, modes 0 and 1 execute no script;
modes 2 through 6 still load and execute the generated script, with zero loop bodies.

## Input and output

The host must supply exactly one raw record, five bytes long. The guest reads
and checks the first record only; it cannot establish that the host supplied no
additional records. The record format is:

- byte 0: mode, `0` for repeated successful script, `1` for repeated Move
  abort 42, `2` for zero-initialized matched `Pop` baseline, `3` for `Add`,
  `4` for `Mul`, `5` for `Xor`, `6` for the one-initialized `Pop` baseline,
  or `7` to export the serialized Mul script with count zero;
- bytes 1–4: repetition count as a little-endian `u32`, from 0 through 1,000.

The 1,000 maximum is only a diagnostic safeguard, not a protocol limit or a
proving resource bound. The host must bound input record size **before** passing
it to the guest: `read_vec` allocates before the guest checks the length. On
success, modes 0 through 6 commit those same five bytes after checking all
repetitions. Mode 7 instead commits the serialized Mul script and requires a
zero count. These outputs are diagnostics, not authenticated transaction results.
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
printf '\010\001\000\000\000' > "$D/bad-mode.input"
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
That historical guest rejected mode 02; mode 02 is now a valid matched baseline,
and the current proposed invalid-mode control uses mode 08. The historical
result does not qualify the current guest. Absence of output alone does not
establish the reason for failure.
Inspect logs to distinguish input rejection from infrastructure failures.

Use a network-denied environment and appropriate actual-process resource
monitoring. Preserve the exact source diff and commit, dependency locks,
compiler and host runner hashes, ELF and input bytes, run settings and logs.
The host prints guest `global_clk`, not Move gas, a complete precompile cost or
proof time. For modes 0 and 1, the difference between counts includes repeated loading,
verification, setup, execution, result checks and cleanup. It **cannot** be
attributed to a single opcode. Their zero case is a whole-guest baseline, not a
matched opcode baseline. Modes 0 and 1 execute different branches and have
different cleanup. Do not compare them as isolated instruction costs.

## Matched arithmetic loop

Modes 2 through 6 construct a script from the embedded fixture's metadata,
replace its signature and code, serialize it, and check the complete
deserialized script against the constructed one. The pinned Move loader must
then verify and load it before execution. This is generated inside the guest,
not a precompiled on-disk `.mv`; source and ELF identify the construction.
The compared pairs differ only at instruction 8: mode 2's `Pop` is replaced
with `Add` in mode 3 or `Xor` in mode 5; mode 6's `Pop` is replaced with `Mul`
in mode 4. Each body loads the accumulator and the nonzero operand 1, then
stores the result. Both baseline scripts discard that operand with `Pop`.
Mode 6 is necessary because the Mul pair starts with accumulator 1; the other
pair starts with 0. The initial count and independently computed expected
accumulator are serialized u64 arguments. The script checks that value and
aborts on mismatch; the guest also requires empty return values and effects. It
commits the original record only after the checks pass.

| Mode | Instruction | Initial accumulator | Expected result after N iterations |
| --- | --- | ---: | --- |
| 2 | `Pop` baseline for Add/Xor | 0 | 0 |
| 3 | `Add` | 0 | N |
| 4 | `Mul` | 1 | 1 |
| 5 | `Xor` | 0 | N modulo 2 |
| 6 | `Pop` baseline for Mul | 1 | 1 |

The bounded counter and operand choices prevent arithmetic overflow. This tests
only multiplication by 1, and XOR with 1, not general operand distributions.
For N=0, 1, 7 and 1000, the expected results respectively are: Add 0, 1, 7,
1000; Mul 1, 1, 1, 1; Xor 0, 1, 1, 0; the two baselines remain 0 and 1.

For N iterations, each body executes exactly one selected `Pop`, `Add`, `Mul`
or `Xor`, plus one `Sub` and the same loads, stores and branch. The loop
condition is executed N+1 times.
These are static code-path counts, not independently measured dynamic traces.
The fixed setup includes script construction, serialization, roundtrip check,
verification/loading and result checking; these occur once per run, not once
per iteration. Their costs can differ by opcode and must not be assumed equal.
A subtraction also includes interpreter, gas metering and replacement-opcode
costs: it estimates **each selected operation relative to Pop in this loop**,
not its absolute cost. Larger matched suites and independent trace counting
remain necessary. Modes 2 through 6 use the same diagnostic iteration cap and a 10,000,000-unit
test meter budget. Modes 0 and 1 use 1,000 test gas units per session. Neither
is a protocol or proving limit. The new Mul and Xor modes and their bytecode
validity have not been built or run. Mul and its Pop baseline both return 1 at
every N, so output equality alone cannot establish that Mul executed. Mode 7
exports the exact serialized bytes from the same constructor that mode 4 calls,
for independent host disassembly. It does not load, verify or execute the script
and is not a measurement or a dynamic trace. Preserve the emitted bytes and
independently inspect their disassembly; obtain a dynamic trace before claiming
executed-operation coverage. The export mode and trace remain unverified.

To capture the Mul script using the same trusted ELF and runner (the count must
be zero), and then independently disassemble `$D/mul-script.mv` using a tool
for the pinned Move binary format:

```sh
printf '\007\000\000\000\000' > "$D/mul-export.input"
"$RUNNER" "$ELF" "$D/mul-script.mv" "$D/mul-export.input"
shasum -a 256 "$D/mul-script.mv"
```

Check the script parameters, locals, loop control and opcode 8, not merely a
substring in the byte stream. No disassembler invocation or observation is
claimed here. A mode-7 output is script bytes, not an echo receipt. The source
change adds a new ELF and is not evidence of byte identity with any older ELF.

Example additional inputs (use fresh output paths as above):

```sh
printf '\002\012\000\000\000' > "$D/baseline-ten.input"
printf '\003\012\000\000\000' > "$D/add-ten.input"
"$RUNNER" "$ELF" "$D/baseline-ten.public" "$D/baseline-ten.input"
"$RUNNER" "$ELF" "$D/add-ten.public" "$D/add-ten.input"
cmp "$D/baseline-ten.input" "$D/baseline-ten.public"
cmp "$D/add-ten.input" "$D/add-ten.public"
```

Compare mode 3 or 5 against mode 2, and mode 4 against mode 6, at multiple
identical counts including zero and one. For each N, also compute the difference
of differences: `(operation(N) - operation(0)) - (baseline(N) - baseline(0))`.
This controls the measured zero-count difference between scripts, but does not
remove all nonlinear or measurement effects. Preserve raw counts, records and exits. Zero executes no
Add. Do not mix these observations with the repeated-session modes. The matched
loader and execution failure messages retain the VM error's debug details,
including its major status and any substatus, for distinguishing verifier,
abort and out-of-gas failures; inspect host logs as well as guest exit.

Further fixture generators, independent dynamic instruction counting,
production-native registration, witness and publish coverage, independent
native comparison and held-out validation remain work described in the
[benchmark plan](../../docs/design/PROVING-BENCHMARKS.md). No benchmark run or
proof result is claimed by adding this harness.
