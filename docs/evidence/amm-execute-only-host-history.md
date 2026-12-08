<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical AMM execute-only hosts: #249 and #259

Two local chain-4 fixtures used the same SP1 6.10 gas host and a separate interpreter. Retained files were checked offline; no guest or proof was rerun. The hosts emitted identical public bytes **within each fixture**. They did not execute the same workload across fixtures.

| Retained evidence | #249: 24 transactions, parent v2 | #259: 2 transactions, parent v9 |
|---|---|---|
| Host wrapper commit | `9484290b37234167ab367e80ac5deb2ece4fb36a` | `b8f39a52b55cc1187748b2a2586ae7f7eb7327df` |
| Guest source | #238 `0b81263bbe293385fa946206bc0548a51b0a218f` | #255 `9b5f01085a23f50e2e59227acea8f3ccb77ea1b0` |
| Guest ELF SHA-256 | `9ccbfc750a15230664db8c72919d0e18d3d3e12f0fd7e961f47bdc7c8195adda` | `faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837` |
| Witness SHA3-256 | `ad4a9220b61838fcd41ddf7b17b23da2061180ee5e36743b219052b608d286a3` | `f0c7cae3660b5d45dc8054c6cafeaebca2a9f2b05574c5688be4bddbec43dee5` |
| Public length; SHA-256 | 851,392; `73cf437434978a8170aea03f2feff1b75890d943e04091c637d361f4852b7604` | 88,230; `fe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7` |
| Observation length; SHA3-256 | 445; `7cc313581ade87360755dfd37eab6bc5079cc1eed23409632c81d0546d630389` | 77; `42abafc3553ab39105903c2bd61f44530cb6b94b980a6de0f450c218e8f0cbbf` |
| Interpreter global clock; normalized PGU | 797,574,532; 803,989,471 | 243,940,418; 256,722,324 |
| Independent comparator log SHA-256 | `ef21cb5b42e69ea7f24e2d3a33d3d13dda3da8ca0ff7a5c04758b28e0d46d615` | `c64168d5d1289dc88a5c262dd0e83f1802b4cb84b73fd11f9d283eef9b6ddae7` |

Both gas-host copies have SHA-256 `5fb25308ac47e73aa9ea88007606c127189e886a46f44759096835acff37d462`; both interpreter copies have SHA-256 `f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.

The public files were compared in full, and each observation suffix matched its retained input. That comparison alone does not validate the observations. The separate historical comparators for #238 and #255 each passed: full native outputs, ordered roots and versions, and independently reconstructed observations matched. The native and guest runs share the Aptos VM/SMT; these were not independent execution implementations. Neither host generated a proof. The later minimal-fixture Groth16 verification is recorded separately in `docs/evidence/minimal-amm-groth16-verification.md`; it does not cover the 24-transaction run.

The samples do not establish a generic runner or a proving-cost bound. The
old wrappers are not imported. Bounded logs and a per-file size limit do not
bound wall time or guarantee that external stop cleans up descendants. No
private witness, signed input, executable, or proof is included.
