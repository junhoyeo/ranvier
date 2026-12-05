<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Matched Add versus Pop: diagnostic RV64 execution

This is a local execution experiment, not a proof, PGU measurement, absolute
bytecode price, or proving bound. It uses a signer-free synthetic script, the
upstream test gas meter, and no authenticated state, transaction prologue,
epilogue or Move natives. All runs warned `Using insecure random number
generator.` The result does not qualify a production randomness configuration.

## Method

Ranvier commit `91322e081a08487e9747ad79356410baaee64c2a` was built in a
clean detached snapshot. Each invocation constructs its selected bytecode
script from the checked-in fixture, roundtrips its serialization, and loads and
verifies it in a fresh VM session. The variants have the same control-flow and loop plumbing.
Within each loop body, mode 2 executes `Pop` and mode 3 executes u64 `Add`
with constant 1 at the corresponding position; accumulator values and expected
results differ for nonzero N. Each body also executes other bytecodes. At N=0, a script is
still constructed, verified, loaded and executed, but its loop runs zero times.
Both modes assert their expected result and check that there are no account
changes. See [the harness](../../proofs/move-core-session/OPCODE-BENCH.md) for
its complete limitations and input format. The 1,000-iteration cap and
10,000,000 test-gas budget are diagnostic constants, not protocol limits.

Build used SP1 6.10, the pinned RV64 compiler and flags, Cargo 1.97.1,
`--release --locked --offline`, `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`,
`nice -n 10` and a separate guest target. The build exited 0. A subsequent
no-change build check also exited 0. Guest ELF SHA-256:
`175e3b364b2857cc04b76ab1f5e419a5c68c0046f7cd9dad62a2123bcfd0896e`.
The existing SP1 6.10 local execution-host binary SHA-256 is
`f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`;
its reproducible source build is not established here. Execution used Apple
M1 Max, macOS 26.2, a network-denied sandbox, one raw record per run, and a
new output path. Input/output bytes, execution logs, copied ELF, subsequent
build-check log and operator-recorded invocation manifest are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-evidence-91322e0/`. The
original build output and compiler/host binaries are not in that bundle; their
operator-recorded identity and command are not independently reconstructible
from the bundle alone.

## Results

One run was made for each cell. Every run exited 0, returned five public bytes
matching its input, and emitted the insecure-RNG warning. Clocks are SP1 local
execution `global_clk`; elapsed time, PGU, and proof cost are not represented by
the difference column.

| Loop count N | Pop baseline clocks | Add variant clocks | Difference of differences vs N=0 |
| ---: | ---: | ---: | ---: |
| 0 | 388,355 | 388,841 | 0 |
| 1 | 393,152 | 393,817 | 179 |
| 10 | 436,325 | 438,601 | 1,790 |
| 100 | 868,055 | 886,441 | 17,900 |
| 1,000 | 5,185,355 | 5,364,841 | 179,000 |

For each sampled nonzero N, the observed difference of differences divided by N
is 179 clocks per loop iteration. This is **Add relative to Pop**, including their
VM dispatch and test-gas paths and any effects of differing accumulator values.
It is not an absolute cost of Add, nor evidence of a universal relationship.
There was no independent dynamic instruction trace or negative control in this
run. Single runs and two instructions cannot calibrate the full instruction set,
native operations, precompiles, storage, verifier complexity, allocation, or
batch fixed cost. No worst-case guarantee or fee coverage follows.
