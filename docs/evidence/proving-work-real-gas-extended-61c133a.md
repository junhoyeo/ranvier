<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Extended direct-call real-gas sweep

This extends [the frozen 61c133a real-gas diagnostic](proving-work-real-gas-61c133a.md)
from N=0/1/10/100 to N=1,000/10,000. It uses the same ELF, production-shaped
meter, 500,000 external-gas synthetic budget, input generator and scope.
These are direct Move entry calls, not signed transactions, settlement proofs,
fees, or a worst-case proving bound. The guest configuration root authenticates
its fixture config witnesses, not the locally compiled module set. All guest
runs emitted the insecure-RNG warning. The VM configuration includes local
fixture defaults and has not been qualified as full production equivalence.

Each row is one native call, one RV64 guest run and one SP1 6.10 SDK mock
execution with `calculate_gas(true)`. Native/guest/SDK receipt bytes match;
independent receipt decoding checks fixture root, exact input and `success`.
SDK instruction counts match the RV64 runner's global clocks in these cells.
The numerator is whole-guest clocks or normalized PGU, including unmetered
fixture/config setup; the denominator is only loader + body internal gas.
One external gas is 1,000,000 internal units in the fixture, but transaction
rounding, intrinsic gas, prologue/epilogue, storage and fees are not included.
SHA3 starts with 136 input bytes and then hashes 32-byte digests. Raw inputs,
receipts and logs are in
`/Users/junhoyeo/ranvier-worktrees/proving-cost-work-gas-evidence-61c133a/`.

| Workload | N | Load+body internal gas | Whole guest clocks | PGU | clocks/internal gas | PGU/internal gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arithmetic | 1,000 | 12,116,520 | 18,602,782 | 15,118,279 | 1.5353 | 1.2477 |
| arithmetic | 10,000 | 120,036,024 | 97,754,866 | 72,448,511 | 0.8144 | 0.6036 |
| vector | 1,000 | 22,011,957 | 28,092,330 | 22,278,007 | 1.2762 | 1.0121 |
| vector | 10,000 | 218,913,957 | 192,561,745 | 144,112,486 | 0.8796 | 0.6583 |
| sha3 | 1,000 | 29,773,218 | 25,256,742 | 21,963,005 | 0.8483 | 0.7377 |
| sha3 | 10,000 | 296,443,218 | 163,004,742 | 139,766,987 | 0.5499 | 0.4715 |

The values show these sampled workloads at higher N; they are not a general
upper bound on cycles or PGU per unit of gas. Native APIs, adversarial module
verification, storage/witness shapes, allocation, transaction lifecycle and
proof resources remain incomplete. Do not infer a fee or batch cap from these
cells. No proof was generated.
