<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Matched Add, Mul and Xor versus Pop: local RV64 execution

**Diagnostic only.** This is not a proof, PGU measurement, absolute opcode
price, universal cost ratio, or proving bound. The guest executes a synthetic
signer-free script using the upstream test gas schedule, without transaction
admission, authenticated state, Move natives, prologue or epilogue. Every
captured run emitted `WARNING: Using insecure random number generator.` This is not a
production-sound randomness qualification.

## Method and identities

Ranvier commit `75454311a08e280ec3fb76d7feb9db3fbe96268d` was built in a
clean detached worktree with SP1 6.10, Cargo 1.97.1, the RV64 compiler and
flags recorded in the [earlier diagnostic](proving-work-opcode-22d3c54.md),
`--release --locked --offline`, `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`,
`nice -n 10` and a separate target. The RV64 build and a no-change rebuild
check exited 0. Guest ELF SHA-256:
`c1cff2b77f76d9163f1a654d3351776a95d343950da917bd8dc821437e19c5ae`.
The original build output and compiler/runner binaries are not in the retained
bundle; the build command and identities are operator-recorded. The existing
SP1 execution-host SHA-256 is
`f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.
The host binary's reproducible source build is not established here. Execution
used Apple M1 Max, macOS 26.2, a network-denied sandbox, one input record per
run and new output paths. The ELF, inputs, outputs, logs and invocation
manifest are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-evidence-7545431/`.

The guest creates a selected script from the checked-in fixture, roundtrips its
serialization, loads and verifies it, executes it and checks the expected
result and empty account effects. Matched variants execute the same control
flow but replace a `Pop` in the loop body with `Add`, `Mul`, or `Xor`. Move
script arguments and arithmetic operands are u64; the right operand is 1. Add and Xor start at 0; Mul and its matching
Pop baseline start at 1. Mul remains `1 * 1`, so its result alone does not
distinguish execution from its baseline. Other bytecodes execute each iteration.
The 1,000-iteration cap and 10,000,000 test-gas budget are diagnostic constants,
not protocol limits. For full mode and input details see
[the harness](../../proofs/move-core-session/OPCODE-BENCH.md).

The same ELF's export mode returned the exact 182-byte Mul script constructed
by the shared guest constructor, with SHA-256
`9adf484274253a42c3e67ce9a76dc65563ce5460dc0fce6e36b42247a8f77567`.
The owner-supplied Aptos CLI 7.11.1, SHA-256
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`,
independently disassembled those bytes as v8; the assembly shows `mul` inside
the expected loop and the expected branches and locals. The `.masm` file and
CLI log are in the evidence bundle. This is static artifact inspection, not an
independent dynamic instruction trace. The older installed Aptos CLI 5.1.0
rejected v8; the bundle notes its captured retry and the reconstructed summary.

## Observations

One captured execution per cell exited 0 and produced the same five bytes as
its input. The original Pop N=100 execution also exited 0 but its log was not
captured; the table uses its separately captured retry. No dynamic opcode trace
was recorded. Values are RV64 `global_clk`, not PGU or proof time.

| N | Pop (initial 0) | Add | Xor | Pop (initial 1) | Mul |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 391,877 | 392,551 | 392,549 | 391,879 | 392,552 |
| 1 | 396,674 | 397,527 | 397,529 | 396,676 | 397,529 |
| 10 | 439,847 | 442,311 | 442,349 | 439,849 | 442,322 |
| 100 | 871,577 | 890,151 | 890,549 | 871,579 | 890,252 |

Subtract each variant's own N=0 clock count, then subtract the corresponding
Pop baseline's N=0-adjusted count. At N=1/10/100, these differences are
179/1,790/17,900 for Add; 180/1,800/18,000 for Mul; and 183/1,830/18,300
for Xor. For these samples only, each scales to 179, 180 and 183 clocks per
loop iteration respectively. The comparisons include VM dispatch and test-gas
paths and can depend on operand values. They cannot establish the absolute
cost of an opcode, a worst-case bound, proof time, PGU, a gas schedule or
fee coverage. Full bytecode, native, storage and verifier coverage remains open.
