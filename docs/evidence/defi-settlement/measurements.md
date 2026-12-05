# DeFi scratch execution measurements

Status: local diagnostics, 2026-12-05. These are SP1 mock executions, not generated proofs, prover cost, settlement validation or production readiness. The scratch guests use caller-supplied roots and omit the settlement admission and publication policy. All reported CLMM and AA runs emitted an insecure RNG warning. Aave and AA have not been profiled with the same instrumentation as the CLMM swaps. An independent read-only reviewer checked the reported CLMM, Aave and AA log values, guest exits and the respective output comparisons.

## CLMM signed single transactions

The local parent state has delayed-field optimization disabled. Each action uses its own parent; this is not a proven lifecycle. Mint opens a position and adds liquidity; burn follows a separate unmeasured swap. The tick counts are changed initialized tick rows for the measured wrapper, not a general upper bound.

| Action | Cold clocks | Cold SP1 PGU | Witness rows | Witness bytes | Warm clocks | Warm SP1 PGU |
|---|---:|---:|---:|---:|---:|---:|
| pool create | 128,297,348 | 127,631,031 | 55 | 184,376 | 36,590,059 | 42,347,240 |
| position open + mint | 135,908,768 | 135,784,541 | 63 | 203,482 | 37,394,057 | 44,336,793 |
| burn | 119,192,304 | 119,033,578 | 47 | 171,360 | 29,985,009 | 35,957,456 |
| collect | 119,811,177 | 120,099,256 | 54 | 181,170 | 31,129,984 | 37,550,997 |
| swap, 0 ticks | 129,693,403 | 128,544,808 | 56 | 188,375 | 39,254,029 | 44,377,775 |
| swap, 1 tick | 139,770,772 | 137,818,202 | 60 | 198,748 | 43,911,772 | 48,752,629 |
| swap, 2 ticks | 142,750,479 | 140,121,619 | 61 | 199,788 | 46,864,704 | 51,030,770 |

All 14 runs exited successfully and public bytes matched native transaction outputs exactly, as independently checked. The warm variant marks authenticated parent-module hashes as already verified and rejects module writes after execution. It **assumes**, rather than proves, verified genesis and publication history and a matching verifier configuration. Post-execution write rejection is not publish verification. It is unsound for production. The differences are net of hash seeding and the added output check, not isolated verifier time. Net clock reductions range from 67.17% to 74.84% for these fixtures; these are not deployment or proof-generation savings. Inputs and build dependencies are local scratch artifacts, and source-to-bytecode reproducibility remains to be established.

The [sampled profile](clmm-sampled-profile.md) and [hash caller analysis](clmm-hash-callers.md) describe 0/2 tick traces and attribution limits. No 10/100-swap batch or defensible fixed-versus-marginal decomposition has been measured.

## Aave signed supply

A local Aptos-profile fixture replayed 26 signed setup transactions and one supply. A scratch guest exited 0, reporting 151,680,332 clocks and 152,243,978 SP1 PGU. Its 171 public bytes matched the native expected projection and included the SHA3-256 of the full 5,526-byte native transaction-output vector, plus the post-root. They are not the raw transaction output. The witness has 75 rows and 250,875 bytes; native Aptos gas was 1,137 units, a different measure. The guest checks success and computes a post-root from a caller-supplied root; this is not settlement validation or a proof. Borrow, repay, withdraw and liquidation are not measured.

## Ethereum derivable AA no-op Supply

A local feature-36-disabled fixture executed an EIP-712 derivable-AA transaction. Positive result: 160,205,128 clocks, 157,180,441 SP1 PGU, 47 rows and 188,993 witness bytes; the 1,487-byte output matched the native transaction output. A one-bit signature mutation yielded the native `Discard(ABORTED)` result, 127,788,673 clocks / 124,922,751 PGU and 37 rows / 146,654 bytes. Both guest executions exited 0 because the guest returns transaction outputs including discards. Independent review confirmed outputs, hashes and figures.

This is #198's no-op Supply, not Aave integration. The guest does not establish a post-root, proven head or settlement policy; it does not assert the feature configuration. Native and sparse execution use different next-version values. The ELF used machine-local diagnostic Ring and blst archives; no Ring, BLS, keyless, entropy or reproducible-build qualification is implied.
