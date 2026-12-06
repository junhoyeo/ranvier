<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# I/O calibration: local 10/100 diagnostic

Frozen source revision: `e4c069d` on `research/io-calibration`.
This is a synthetic local fixture, not an authenticated chain state or proof.
The setup published the same module and seeded 100 distinct small resource
accounts. The measured transactions used the same parent, signer, address
vector, entry point, and encoded lengths; only the count changed from 10 to 100.
Both were `Keep(Success)` with exact expected cold reads and modifications,
native full/sparse output and root equality, and sparse witness closure.
The generic patched guest's public bytes matched the independently pinned
native-prepared expectations in both the proving-gas and clock hosts.

| Metric | 10 | 100 |
|---|---:|---:|
| Signed transaction bytes | 3,424 | 3,424 |
| Signed vector bytes | 3,425 | 3,425 |
| Witness bytes | 135,677 | 232,666 |
| FeeStatement execution gas, external | 7 | 8 |
| FeeStatement I/O gas, external | 11 | 103 |
| Total gas, external | 17 | 110 |
| PGU | 39,162,878 | 61,238,955 |
| `global_clk` | 31,206,380 | 50,338,480 |

Shared parent root:
`66dbdf230c72d5f6ddc9cbfa384fa9eff26e9790c3ebe9b128021c72eceb1a61`.
Post-roots were `a6610126525dee8bf778bdd0bad75a2a793843aa163e0fe9fd2174508532fc77`
and `749283be2969498190ae1e79af48e77c00ad3b4baec685f576d698ab5111ebda`.
The typed FeeStatement storage charge and refund were zero for both cases.
Internal gas units were not captured. External gas components are rounded;
their sum need not equal total gas.

The specified W-covarying residual uses the supplied coefficients 119 per
witness byte and 1,237,514 per execution gas unit:

```text
(22,076,077 - 119 * 96,989 - 1,237,514 * 1) / 92
= 9,296,872 / 92 = 2,324,218 / 23 ≈ 101,052.96 PGU per external I/O gas
```

This is descriptive, not a causal estimate. Witness length, executed loop
work, execution gas, writes, public output size and post-root all changed.
Signed bytes changed even though their length did not. Measurements cover the
complete generic guest wrapper, not isolated storage operations.

The reviewed guest ELF SHA-256 was
`fd54bf7d489fd885893aa0dfde14ede5c0caf3af54a2e17c38f43e0057fedc1b`.
The native Move build used Aptos CLI 7.11.1 SHA-256
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`.
Earlier attempts with CLI 5.1.0 failed and are retained with the logs. The
host warned about an insecure RNG; no entropy or guest-security qualification
is implied. No proof was generated. Pair completion and the complete local logs,
operator receipts and pinned manifests are at
`/Users/junhoyeo/ranvier-worktrees/io-calibration-evidence-6ea4d2c/`.
The pair completion JSON has SHA-256
`8d36cb6b770fd4aada65d5cd8e39d9ee4440fbc369d4aa1c12a638d16eaa9733`.
Receipts record operator-supplied commands, exits and hashes; they are not
independent attestations or proof of log freshness.
