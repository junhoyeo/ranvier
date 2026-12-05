<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# SHA3 input-size sweep with zero-iteration comparisons

This local execution-only experiment uses the same frozen `827e24e` guest,
fixture, SDK host, warnings and limitations documented in
[the SHA3 diagnostic](proving-work-sha3-827e24e.md). It does not generate a
proof, measure a production fee, or establish a cost bound. Both modes have
the same initial input length, but **they are not fully matched controls**:
N=0 expects the original input bytes while N=1 expects a 32-byte digest. Their
BCS record sizes, expected-value copies, output sizes and comparison work can
therefore differ. Do not use the subtraction as a pure native-hash price.

Each N=0 and N=1 record was generated from a deterministic input of the listed
length. The 136-byte pair reuses the earlier captured runs. Each cell below is
one RV64 execution and a separate SP1 6.10 mock execution with
`calculate_gas(true)`. All exited 0, returned exact input
records and emitted the insecure-RNG warning. SDK instruction counts matched
the listed `global_clk` for these inputs. Inputs, outputs, logs and an
operator-recorded manifest are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-hash-evidence-827e24e/`.
PGU is normalized SDK execution gas, not Move gas, proof time or money.

| Input bytes | N=0 record bytes | N=0 clocks | N=0 PGU | N=1 record bytes | N=1 clocks | N=1 PGU |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 10 | 9,812,214 | 8,746,546 | 42 | 9,922,726 | 8,843,382 |
| 1 | 12 | 9,815,447 | 8,749,376 | 43 | 9,925,463 | 8,845,842 |
| 135 | 282 | 9,840,057 | 8,770,257 | 178 | 9,931,238 | 8,850,411 |
| 136 | 284 | 9,840,190 | 8,770,354 | 179 | 9,938,310 | 8,857,291 |
| 137 | 286 | 9,840,341 | 8,770,486 | 180 | 9,938,363 | 8,857,339 |
| 256 | 524 | 9,872,138 | 8,798,707 | 299 | 9,967,911 | 8,883,639 |
| 4,096 | 8,204 | 10,907,642 | 9,721,014 | 4,139 | 10,668,292 | 9,526,330 |

For the largest input the N=1 total is **lower** than N=0 by 239,350 clocks
and 194,684 PGU. This demonstrates why the differing record and result work
cannot be treated as a matched baseline. A same-size no-call control and
qualified production-meter execution are still required. Input-size samples,
including the SHA3 block boundary, do not establish a worst-case proving bound,
full native cost, fee parity or coverage. The test meter's direct native gas
charge is a no-op, as explained in the earlier diagnostic.
