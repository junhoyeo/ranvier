<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# DA hash comparison B: prospective SP1 SHA-256

This is an **execution-only prospective diagnostic**, not current Ranvier
commitment code, a proof, L1 gas, a prover-cost quote, or a production DA
specification. It extends [the A comparison](da-hash-guest-a-2538515.md) using
the same raw legacy hash-size controls. SHA-256 and Keccak-256 are distinct
commitment functions; the comparison does not establish a drop-in protocol
change. The 989-byte original payment fixture was not executed or reverified
as a batch here. The larger 23- and 234-entry vectors repeat transactions and
nonces and are invalid executable batches; none is a v3 envelope.

## Implementation and method

B is a separate ELF from frozen Ranvier revision
`ff17c5a804627dda5403e6c0ab15c676d05e8147`, SHA-256
`fe4f30dbc91b82f01e91c87c427c9e5d722291d816beaebd6f3ad6dbf2099f7a`.
It uses the official SP1 v6.10.0 patch tag
`patch-sha2-0.10.9-sp1-6.10.0`, pinned to Git commit
`e48b656ebc806117554bb33c2f8687e4637e37ff`, without a handwritten hash
adapter. The upstream license is MIT OR Apache-2.0. The lock SHA-256 is
`8de9161b6f29ee2e1862d7e92e58bd7fb1b6bd6c9c4f354d57fa9efbd6769630`.
The pinned source, official tag references, compiler and build procedure are
documented in [the candidate README](../../proofs/da-hash-bench/candidate/README.md).
The guest was built offline in its own target at jobs 2/nice 10 according to the operator; the
operator removed that target after retaining the ELF and log. No proof was generated.

Each input is a separate one-byte mode record and raw-message record. Each
reported receipt is independently checked against Python `hashlib.sha256`;
all nonempty input alignments were zero modulo 8. The RV64 clock runner and
SP1 6.10 mock SDK syscall-reporting host both returned the same receipt and
exit 0 for each input, and SDK instruction counts matched `global_clk` in
these runs. The syscall host reports events; these are not proof costs or a
complete syscall trace. Each cell has one clock-runner execution and one SDK
execution on Apple M1 Max/macOS 26.2; the operator recorded network isolation. Raw inputs, receipt bytes, logs, ELF, build artifacts and manifests are
retained at `/Users/junhoyeo/ranvier-worktrees/proving-cost-da-hash-evidence/`.

## Results

For the three requested size controls, one KiB = 1,024 bytes. Gross per-KiB
values include fixed guest/I/O work. Keccak A is the patched Keccak guest in
[the A evidence](da-hash-guest-a-2538515.md); A and B are different ELFs.

| Bytes | B SHA-256 clocks | B PGU | B clocks/KiB | B PGU/KiB | Keccak A clocks | Keccak A PGU |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 989 | 9,291 | 20,380 | 9,619.80 | 21,101.23 | 6,561 | 20,106 |
| 10,166 | 41,622 | 137,240 | 4,192.50 | 13,823.90 | 17,352 | 130,651 |
| 102,374 | 367,276 | 1,314,420 | 3,673.69 | 13,147.54 | 125,832 | 1,247,956 |

Against Keccak A's gross PGU, B is higher by 1.36%, 5.04% and 5.33% in
these samples. B's empty input is 5,631 clocks / 7,883 PGU; it hashes the empty
message once. Subtracting each ELF's own empty result before dividing by KiB
gives B 3,789.52 / 3,625.30 / 3,617.37 clocks per KiB and 12,939.26 /
13,029.86 / 13,068.69 PGU per KiB. These differences include differing guest
code/layout and input processing; they are not isolated native operation costs.

The SDK reported SHA_EXTEND and SHA_COMPRESS events for every B case, each
matching `ceil((bytes + 9) / 64)`: 1 for empty and 55 bytes, 2 for 56/63/64/65
bytes, and 16/159/1,600 for the three larger controls. The 55-byte run reported
5,629 clocks, two fewer than the empty run; baseline subtraction can therefore
be negative and must not be interpreted as a negative hash cost. The event
counts confirm the diagnostic precompile path for these runs, not proof
security or weighted proving cost.

No runtime-spec-498 L1 gas, real proof, production fee, or worst-case bound is
measured. Comparisons use different functions and separate ELFs; they cannot by
themselves choose a commitment algorithm or establish deployed economics.
