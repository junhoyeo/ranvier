<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Adversarial Move workload: offline compilation

This is a compilation result, not guest execution, a proof, a gas measurement,
or evidence that any deployed parent state contains these modules. The source
package was frozen at Ranvier revision
`51a7af402832a013081583116ddaaba63f7a5737`. Aptos CLI 7.11.1, SHA-256
`d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`,
compiled `move-profiles/proving-work-bench`. The operator recorded the flags
`--skip-fetch-latest-git-deps` and `--save-metadata`, an isolated output
directory, nice 10, and networking denied by sandbox; the retained stdout does
not independently prove those invocation details. The cached Aptos dependency checkout was observed clean at
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. The command exited 0 and returned
`0xbec1::work`; the frozen source worktree remained clean.

The resulting artifacts include:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `work.mv` | 997 | `010595a6d20bc6cfdcc88d67f90f13496298207288d491111c2a979586b750b5` |
| MoveStdlib `hash.mv` | 146 | `4f4647e6fb8a584515b595b2132fa89ebda3ec176a2d9bc9c38b70a589c5c6ca` |
| AptosStdlib `ed25519.mv` | 1,468 | `4c7d5efd99ec507e9abd37c4b09a11ca3d370e94724f3ffbb3042308b415e3ce` |

The build's `BuildInfo.yaml` records bytecode version 8, compiler V2_0 and
language version 2.2. No `package-metadata.bcs` was found in the retained output. The full compilation output and log are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-evidence-51a7af4/`.
These are locally compiled pinned-source fixtures, not modules authenticated
against a chain root. Reproducibility across compilers or machines has not been
established. These specific arithmetic, vector, SHA3 and Ed25519 entry functions have not
yet been executed in a Move guest or measured for PGU or fees.
