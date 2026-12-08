# Config-scoped verify-once diagnostic: independently reviewed results

All runs below are local SP1 mock execution diagnostics using tracked verify-once runtime/executor from detached commit `40b48b34ba9ea12f4f40f6d2b31b3547fd4a6294`, plus separate guest harnesses, machine-local untracked dependency overlays and toolchain inputs. The commit alone cannot reproduce the ELF. Cold and warm use the **same ELF per workload**, same transaction and witness, and differ only by the selector. Reported clocks and PGU include count-gate instrumentation and are not the earlier, separately built measurement ELF results. All runs exited 0 and an independent read-only reviewer decoded each diagnostic record and confirmed extracted full canonical transaction-output bytes equal the native output. Full diagnostic streams differ because miss lists differ. No proof was generated.

| Workload | Cold clocks | Warm clocks | Cold PGU | Warm PGU | Recorded verifier calls cold / warm | Witness rows / bytes | Full output parity |
|---|---:|---:|---:|---:|---:|---:|---|
| CLMM swap, 0 ticks | 130,630,048 | 40,107,918 | 130,428,930 | 46,175,404 | 35 / 0 | 56 / 188,375 | Native exact |
| CLMM swap, 1 tick | 140,697,793 | 44,718,483 | 139,758,695 | 50,569,924 | 38 / 0 | 60 / 198,748 | Native exact |
| CLMM swap, 2 ticks | 143,680,338 | 47,702,457 | 142,065,027 | 52,882,567 | 38 / 0 | 61 / 199,788 | Native exact |
| Aave supply | 153,146,075 | 45,173,160 | 155,051,713 | 55,249,606 | 42 / 0 | 75 / 250,875 | Native exact |
| Aave borrow | 175,133,835 | 54,011,216 | 176,856,798 | 64,998,583 | 48 / 0 | 92 / 289,761 | Native exact |
| Ethereum AA no-op Supply, valid | 161,289,415 | 50,015,707 | 159,318,903 | 55,477,302 | 34 / 0 | 47 / 188,993 | Native exact, Keep(Success) |
| Ethereum AA no-op Supply, altered signature | 128,693,320 | 40,934,678 | 126,583,041 | 44,318,035 | 27 / 0 | 37 / 146,654 | Native exact, Discard(ABORTED) |

The recorded list counts calls reaching the patched local module bytecode verifier entry, not dependency/link checking, script verification, all verifier operations, cache hits or module IDs. The guest rejects a list at the 4096-entry recorder limit, so these observed lists are not silently saturated. The reviewer independently found every cold recorded hash in the corresponding witness bytecode; hash presence alone does not establish prior verification. For Aave, the diagnostics also emit a 171-byte projection, but the table's parity compares the separately embedded complete output vector, not only its digest.

The warm path **assumes** the supplied parent is valid and its modules were previously verified under the applicable verifier configuration. It does not prove a genesis-to-parent chain, deployment or publish verification, configuration provenance, or upgrade safety. Parent roots are caller-supplied. These measurements are not proof-generation costs, production acceptance evidence, or an audit; all runs emitted an insecure-RNG warning. The Ethereum Supply wrapper is a no-op, not an Aave action; the fixture disables delayed fields, which the AA guest does not independently assert. See [the broader measurements](../measurements.md), including Aave liquidation event semantics and separate-ELF results.

## Evidence and reproduction limits

`clmm/miss-manifest.json`, `aave/strong-summary.json` and `aa/count-manifest.json` contain per-case counts, hashes and/or original artifact locations; AA decoded reports and scoped profile logs are retained here. Original manifest paths point at machine-local scratch artifacts, not files guaranteed to be in this repository. `SHA256SUMS` hashes the evidence files copied into this directory. CLMM and AA also have separate-ELF results retained in the broader measurements; they are not the same binaries as the count gate. Input fixtures, compiled ELF binaries and local overlays are not included. Copies of measurement source under `tools/defi-settlement-scratch` are nonportable snapshots, not clean-build claims.
