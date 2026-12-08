<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# SP1 proving-gas estimates for matched arithmetic diagnostic

**Execution-only diagnostic, not a proof, proof time, monetary cost, absolute
opcode price or worst-case bound.** This complements the
[RV64 clock experiment](proving-work-arithmetic-7545431.md). It uses the same
synthetic signer-free guest ELF and inputs, a test Move gas schedule, and no
transaction admission, authenticated state, production natives, prologue or
epilogue. Every run warned `Using insecure random number generator.` The
warning prevents treating this as a production-sound randomness qualification.

## Method and provenance

The guest is the frozen Ranvier revision
`75454311a08e280ec3fb76d7feb9db3fbe96268d`, ELF SHA-256
`c1cff2b77f76d9163f1a654d3351776a95d343950da917bd8dc821437e19c5ae`.
Guest construction and the static disassembly of its exported Mul script are
documented in the linked clock experiment. The native execution-only host was
built from frozen revision `79fd39ec487c879941784796cce33fd14e5f12e7`; it uses
SP1 SDK 6.10.0's mock client and `calculate_gas(true)`, with no proof setup or
proof generation. Its `report.gas()` is normalized SP1 execution gas (PGU),
not Move gas: SDK normalization is integer `raw_gas * 10 / 191`. The host
rejects a nonzero guest exit and emits a result only when guest exit is zero
and PGU is present. The independently checked public bytes matched each input.

Host SHA-256:
`5fb25308ac47e73aa9ea88007606c127189e886a46f44759096835acff37d462`.
Nested build helper SHA-256:
`317f818033627de6e57efd609a7fff5dc31a942675bc12bb1ef581ef33dddc80`.
The Apple Silicon host uses the portable executor; this helper was built and
copied, but not embedded or used by this host.
Host Cargo.lock SHA-256:
`436eea174eb3ba99d7174c635197eab553de6ce2d88071e47d5aa6b8aa9be684`.
The host was built on Apple M1 Max/macOS 26.2 with Cargo 1.97.1, `--locked
--offline`, `CARGO_NET_OFFLINE=true`, jobs 2, incremental off, nice 10 and
network denied by sandbox. Its nested runner build does not inherit `--locked`;
offline mode and network isolation were retained. No runner override was set.
The copied host and helper, full build log, all input/output logs and an
operator-recorded command manifest are retained under
`/Users/junhoyeo/ranvier-worktrees/proving-cost-evidence-7545431/`.
The helper build target, newly created for this build, was removed after its
binary and hash were retained. These recorded identities alone do not establish
reproducible binaries or a production proving environment.

## Results

One execution was run for each cell; all exited 0, returned expected five-byte
public values and emitted the warning above. The SDK instruction counts in the
logs match the corresponding independently recorded RV64 clocks in the linked
experiment for these inputs; that match is an observation, not a general
identity between metrics. Values below are normalized PGU.

| N | Pop (initial 0) | Add | Xor | Pop (initial 1) | Mul |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 368,100 | 368,660 | 368,659 | 368,101 | 368,661 |
| 100 | 715,393 | 728,989 | 729,766 | 715,395 | 729,241 |

Subtract each variant's own N=0 PGU, then subtract the similarly adjusted Pop
baseline. For N=100, the resulting Add-versus-Pop difference is 13,036 PGU;
Mul-versus-Pop is 13,286 PGU; Xor-versus-Pop is 13,814 PGU. Dividing each by
100 yields 130.36, 132.86 and 138.14 PGU per loop iteration in these two-point
comparisons. The SDK's integer normalization, setup, input values, VM dispatch
and test-gas paths affect these numbers. The measurements are not an absolute
price for any opcode, an exhaustive model, or evidence of a general linear
relationship. They do not isolate precompile, storage, module publication,
verification or native transaction cost; nor do they establish a batch bound or
fee coverage.
