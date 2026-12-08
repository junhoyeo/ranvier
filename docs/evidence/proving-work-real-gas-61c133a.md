<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Work-module direct calls with a production-shaped gas meter

**Diagnostic only.** These are local native and RV64 executions of direct Move
entry calls, not signed transactions, settlement proofs, production fee quotes
or worst-case proving bounds. The meter uses the pinned Aptos
`StandardGasAlgebra → StandardGasMeter → MemoryTrackedGasMeter` composition,
verified fixture gas/features and a synthetic 500,000 external-gas starting
budget. It excludes transaction signature/admission, intrinsic gas, prologue,
epilogue, transaction writes/fees and storage-refund processing. The fixture
root authenticates the config witnesses, not the locally compiled module set.
Some VM config values come from local defaulted cells. Both this and the
prior test-meter experiment call the real pinned hash native; here its direct
native gas charge reaches `StandardGasAlgebra`, whereas the test-utils meter's
native charge was a no-op. This does not establish equivalence to a full Aptos
transaction. Failed-effect and OOG
behavior also need separate qualification.

## Method and scope

Frozen Ranvier revision `61c133a26e6a50e4c41f6fbb4afb06fd5fbbb7bb` uses the
pinned Aptos revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16` and locked
prepared ports documented in [the diagnostic README](../../proofs/work-gas-bench/README.md).
The RV64 guest ELF SHA-256 is
`1efaf44481c455259f59ec11152e51b41168ebe4655e5c8d355eca79880798a8`.
Native and guest builds completed offline with jobs 2 and nice 10; the guest
was release and native build debug. The guest host and SDK mock execution ran
network-denied on Apple M1 Max/macOS 26.2. Every captured guest execution
warned `Using insecure random number generator.` No proof or production entropy
qualification is claimed. Full build logs, source preparation logs, binaries,
inputs, native and guest receipts, SDK outputs and operator-recorded manifest
are retained at `/Users/junhoyeo/ranvier-worktrees/proving-cost-work-gas-evidence-61c133a/`.

Each workload was run once at N=0,1,10,100. The SHA3 case starts with 136 input
bytes; later iterations hash a 32-byte digest. Native and guest emitted exactly
matching BCS receipts, independently checked for fixture root, input and
`success`; the SDK output matched the same receipt. The SDK instruction count
matched the separate RV64 `global_clk` for these inputs. The meter's feature
version is 43 and scale is 1,000,000 internal units per external gas. Every row
charged 116,334 internal execution-gas units during loader work; the table's
gas denominator includes loader plus entry body. All observed I/O gas and
storage fee counters were zero; that does not imply no physical reads or a
zero storage fee in a real transaction.

**Ratio scope:** the numerator is the *entire* guest's clocks or normalized
SDK PGU, including config verification, module installation and other work
outside the meter snapshot. The denominator is only the direct entry-function
load plus body internal gas. Ratios are observations of this asymmetrical scope,
not per-opcode costs or a safe upper bound. Results with N=0 still execute setup
and a direct entry call; SHA3 N=0 has different expected/output record size
from N>0. No dynamic trace or independent full Aptos transaction parity has
been established. PGU is an integer-normalized execution estimate, not a
proof or monetary price.

| Workload | N | Load+body internal gas | Whole guest clocks | PGU | clocks/internal gas | PGU/internal gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arithmetic | 0 | 126,052 | 9,808,204 | 8,748,241 | 77.8108 | 69.4018 |
| arithmetic | 1 | 138,183 | 9,817,022 | 8,754,734 | 71.0436 | 63.3561 |
| arithmetic | 10 | 245,892 | 9,896,139 | 8,812,032 | 40.2459 | 35.8370 |
| arithmetic | 100 | 1,326,510 | 10,687,897 | 9,385,554 | 8.0572 | 7.0754 |
| vector | 0 | 133,957 | 9,816,041 | 8,754,397 | 73.2776 | 65.3523 |
| vector | 1 | 155,835 | 9,834,664 | 8,768,603 | 63.1095 | 56.2685 |
| vector | 10 | 352,737 | 9,998,583 | 8,889,622 | 28.3457 | 25.2018 |
| vector | 100 | 2,321,757 | 11,645,769 | 10,108,220 | 5.0159 | 4.3537 |
| sha3 | 0 | 128,970 | 9,864,591 | 8,797,440 | 76.4875 | 68.2131 |
| sha3 | 1 | 172,848 | 9,966,714 | 8,886,654 | 57.6617 | 51.4131 |
| sha3 | 10 | 439,518 | 10,104,462 | 9,004,559 | 22.9899 | 20.4873 |
| sha3 | 100 | 3,106,218 | 11,481,942 | 10,182,602 | 3.6964 | 3.2781 |

The largest *observed* whole-guest ratio in these 12 cells is 77.8108 clocks
per internal gas unit (arithmetic N=0). It is not a universal worst-case ratio:
no exhaustive bytecode/native/storage/verifier coverage, adversarial proof,
allocation bound, or complete transaction metering was tested. External-gas
rounding and fee/refund rules must be handled independently; these figures do
not say what a payer is charged or what a prover receives. Do not set batch
limits solely from this sample.
