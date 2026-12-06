<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# DA hash comparison A: current guest paths

**Execution-only diagnostic.** This compares the current Ranvier software
SHA-256 implementation with the repository-patched SP1 Keccak-256 path. They
are different hash functions, not interchangeable commitments. This is not a
proof, a prover cost, an L1 gas measurement, a production DA specification or
a resource bound. The prospective SP1-patched SHA-256 variant is a separate
experiment and is not included here.

## Inputs and method

The guest was built at frozen Ranvier revision
`2538515`, from `proofs/da-hash-bench`, SP1 6.10.0, jobs 2, nice 10, offline
and network-denied, in an isolated target. The guest ELF SHA-256 is
`1e581643898a4e8e04a5bb2e70547a0b36056b98566623bbc1787077cd82cb3a`;
the guest lock SHA-256 is
`d1f11091f2889a23d6fa42e8e12b95e68b64a96cc75ec1ce0d8c0a0e4e74c0f1`.
Guest mode 0 uses `ranvier_core::sha256::sha256` (software). Mode 1 uses the
repo's patched `tiny-keccak::Keccak::v256`. Both receive separate one-byte mode
and raw-message records and return a 46-byte receipt containing mode, length,
input pointer modulo 8 and digest. The host is responsible for bounding and
providing exactly two records before `read_vec` allocates. Empty input hashes
once; it is not a no-hash baseline.

DA supplied legacy `RVLBAT01` outer-BCS size controls with exact lengths
989, 10,166 and 102,374 bytes, nominally 1, 10 and 100 KiB. Their source
manifest records an outer-framing roundtrip; the 23- and 234-transaction
controls repeat signed blobs/nonces and are invalid as executable batches.
None is a v3 envelope. The 989-byte original payment fixture was used as raw
bytes, not executed or reverified here. Both hash modes used the same exact
message bytes. Nonempty inputs reported alignment 0 modulo 8;
empty-vector alignment is not meaningful. Independently verified SHA-256 and
Keccak digests match every receipt. Full inputs, hashes, receipts, logs and
operator-recorded manifests are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-da-hash-evidence/`.

The RV64 clock runner and SP1 SDK 6.10.0 mock execution host are distinct
binaries; both output receipts matched. The latter used `calculate_gas(true)`
and returned normalized PGU, not proof time or cost. Its separately rebuilt
syscall-reporting binary SHA-256 is
`f6d725b98e5975f049afddc2532bfd92503873d9c9125b3592bb7c53d4ee2c32`.
A separate build helper was retained as a build artifact; Apple Silicon uses the
portable executor and did not embed/use that helper. Both host outputs matched
for all cases. SDK instruction counts matched separate `global_clk` readings
in this experiment; do not assume this for every program. Each cell comprises
one clock run, one original SDK run and one syscall-reporting SDK rerun on
Apple M1 Max/macOS 26.2. No proof was generated.

## Results

A KiB below is exactly 1,024 bytes. Gross per-KiB values divide the full guest
result by the actual input bytes / 1,024, so include fixed I/O and guest
setup. Empty-input values are 10,400 clocks / 12,472 PGU for software SHA-256,
and 5,353 clocks / 8,453 PGU for patched Keccak. The optional empty-adjusted
values subtract those totals before division; this is an empirical estimate,
not an isolated instruction, absolute proving cost or validated model.

| Bytes | SHA clocks | SHA PGU | Keccak clocks | Keccak PGU | SHA clocks / KiB | SHA PGU / KiB | Keccak clocks / KiB | Keccak PGU / KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 989 | 85,033 | 85,228 | 6,561 | 20,106 | 88,042.26 | 88,244.16 | 6,793.19 | 20,817.54 |
| 10,166 | 795,559 | 777,649 | 17,352 | 130,651 | 80,135.00 | 78,330.96 | 1,747.83 | 13,160.20 |
| 102,374 | 7,955,917 | 7,755,246 | 125,832 | 1,247,956 | 79,579.38 | 77,572.16 | 1,258.64 | 12,482.73 |

| Bytes | SHA empty-adjusted clocks / KiB | SHA empty-adjusted PGU / KiB | Keccak empty-adjusted clocks / KiB | Keccak empty-adjusted PGU / KiB |
| ---: | ---: | ---: | ---: | ---: |
| 989 | 77,274.21 | 75,330.78 | 1,250.75 | 12,065.39 |
| 10,166 | 79,087.43 | 77,074.69 | 1,208.63 | 12,308.75 |
| 102,374 | 79,475.35 | 77,447.40 | 1,205.10 | 12,398.18 |

The SDK's reported nonzero Keccak permutation events were 1/8/75/753 for
empty/989/10,166/102,374 bytes, matching `floor(bytes / 136) + 1`. The four
software SHA runs reported no nonzero estimator syscall entries; absence from
this report alone is not a complete syscall trace. The Keccak counts confirm
that this diagnostic used the precompile path on these inputs, not the cost or
security of a proof. These are different hash functions and the data must not be
used as evidence of a drop-in protocol change, a deployed fee advantage, or a
worst-case bound. Runtime-spec-498 L1 gas was not measured here.
