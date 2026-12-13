<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Publication evidence: isolated serial replay (#310)

**Scope:** local execution at `6ef7c42c`, not a proof or a settlement
release. The cold reference uses the uninstrumented generic v3 executor and
checks both its full-state and sparse execution. The staged native and RV64
programs see the same six signed transactions, input frame and pinned state.
The scoped replay is read-only; only the validated cold output advances state.

| Index | Reference result | Committed module | Distinct scoped targets hit |
| --- | --- | --- | ---: |
| 0 | Initializer aborts with code 73 | None | 0 |
| 1 | Same-ID publish succeeds | Created | 0 |
| 2 | Call succeeds | None | 1 |
| 3 | Compatible upgrade succeeds | Modified | 0 |
| 4 | Call observes upgraded behavior (abort 7) | None | 1 |
| 5 | Same call again (abort 7) | None | 0 |

Every signed transaction and complete `TransactionOutput` digest and every
pre/post root and version match the cold reference. The fixture starts at
`8103005ea05e841c455dee8195e4ce3d6f11598da06a9c2d8d87998ee3471613` (state version 3) and ends at
`2058cf0c10e3d55cba95fe9d6fa69fd34c09088d090718a4859a32fd2a3d6ddf` (state version 9).
Native and SP1 execute-only replay produced identical 1,566-byte transcripts.

| Artifact | SHA-256 |
| --- | --- |
| Signed fixture frame | `8697fa9d03f3d3a3d7a0ec3771b401a6d6129e165f7bd852ffff26d493769780` |
| Cold oracle JSON | `a62dcb7258394c6522d97a48df1e79186eb0e4539d9848cb280a727e952554dd` |
| Reference fixture generator | `f0fc1f3b5e588513b9571a7e3392acf5bcdc80f0bf7c75c428d8a6caffafb45e` |
| Native replay/decoder | `901659df4a58e37a5044c0a0f12b51c30d998c1142e02a551557271b0f6c7413` |
| Instrumented diagnostic ELF | `7f7de80875e725e1f6b978063b9eb0fc96a10f0f2dfc5e5a540b682000996207` |
| Execute-only runner | `3c8374df823fe4ad72ea31c0dddc9ac9cbcf5fc46bf39f7b3776e9c46c9564a7` |
| Public bytes, both executions | `459b265dc7051200a56c6879866d371a99591e9400b007f8d0f60930f1d97033` |

The diagnostic VM **source inventory** SHA3-256 was `75db67e48ca6b0dd5e5d179f360582cd80bddb5258c568fd07ba0148b1bf553b`.
It was checked before and after execution. This is not the ELF hash. The
verifier, deserializer and native implementation inventories matched the base
profile. The RV64 build used Succinct `rustc 1.96.0-dev` (executable SHA-256
`5e5a4a4007baba753d22592a48271074f51a486c93f28a25eddbf794ed64880e`); no program key or proof was generated.

Six recorder tests and eleven commit/scoped controls passed on the host,
including the real-fixture control. With the wrong parent version, native
and RV64 exited nonzero and produced no public file. The built-in override
control uses a synthetic configuration; it is not a real override in this
fixture. These results do not establish safety for parallel transactions,
retries, persistent receipts or production activation. See the
[reproduction guide](../../qualification/publication-evidence/README.md).
