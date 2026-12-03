# SP1 v6.10 Keccak calibration (offline)

Upstream patched tiny-keccak 2.0.2 revision `8fca2536a39c02691f2877e838a2e5b016e892cc`; SP1 6.10.0; Rust guest `succinct-1.96.0-64bit-v3`. Native source diff consists only of a target-specific dispatch around the unchanged original permutation, plus the syscall wrapper. The SP1 syscall uses aligned 25 x u64 state, and Keccak AIR constrains 24 rounds and memory interactions. This is an experiment, not a settlement program.

Guest inputs are one algorithm selector byte (0 SHA3-256, 1 Keccak-256), followed by input bytes; output is the 32-byte digest. SHA3 messages are bytes `i % 251` except length 3 is `abc`. Python hashlib supplied independent SHA3 expected digests; the known published Keccak-256 empty vector independently supplied Keccak expected output. Patched and stock outputs matched on SHA3 lengths 0, 3, 135, 136, 137, 272, 409 and Keccak empty. All runs use local deny-network sandbox.

| empty SHA3 | stock crates.io tiny-keccak | upstream SP1 patch |
|---|---:|---:|
| ELF SHA-256 | `283a2218a79c870ee0eb0ea0506d038822645e7ccd013561cc5963faee6d25f8` | `df1e33a255a53cb2a01d2808da5e21fa8452007bc8788ffe17e5d821f4fc1274` |
| interpreter clocks | 11851 | 5273 |
| Keccak permute events | 0 | 1 |
| records / proved shards | 1 | 3 |
| proof bytes | 1450655 | 4245093 |
| proof SHA-256 | `7161c6ccce36159f440f89f00a684c1effdff0ec74f424f991dbf7a9a26c7cb9` | `293f3548cc1022a75e7162da25f723baf32b9525305b456ccea58c8438c5b310` |
| watchdog elapsed | 25.227s | 51.782s after delayed attachment |
| peak sampled RSS / footprint | 2444492800 / 2433128320 | 2423685120 / 2383369920 |

The patched watchdog initially targeted the shell wrapper, not the prover. Approximately the first 3 seconds were unmonitored; the shown peak and duration exclude that interval. The sampled guard is not a hard memory ceiling. Both proofs used #142 `sp1-core-only-experiment`, canonical SP1 6.10 core verifier/Fri config and `SP1CoreOpts::default()`, 2 Rayon and Tokio workers, independent expected digest, and the SDK `LightProver` verification with a changed-bundled-output rejection. Independent `verify-core` succeeded for both proof/ELF/expected triples. These are genuine core proofs, not deposit or settlement proofs. Do not extrapolate small input economics to a full snapshot.

The full guest comparison uses chain-83 genesis file SHA3-256 `5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee`, the same `witness-v1.bcs`, independent native expected public bytes, baseline ELF SHA-256 `35066c5fd101743fa60e0feb0433b2421e3deaf293bb9f8b3ccd2598f637240b`, patched ELF SHA-256 `99c65ae2ab45390267cc7d1bc53671a1ce09338cbbaced6e97db89059b99f661`, and same SP1 compiler and overlay graph. The upstream sp1-lib dependency additionally activates elliptic-curve / hkdf feature edges in the lockfile. Actual two-deposit public bytes match: baseline 247779670 cycles, patched 181412873 cycles. First-only: 215318182 vs 149154493 cycles. The patched guest rejects altered amount, trailing record, wrong instance, wrong version and wrong snapshot, all with no public bytes. This is interpreter evidence only. The local qualification run retained outputs and logs outside git. No full deposit proof or verifier identity was generated.

## Bounded streaming shape estimate, two deposits

The distinct experimental estimator source is [`stream/src/main.rs`](stream/src/main.rs). It replays each minimal trace chunk through SP1 6.10 `GasEstimatingVMEnum` and `SplicingVMEnum`, using default thresholds element 402653184, height 4194304, a 4-GiB executor memory limit, two Rayon threads, and a sampled 6-GiB/600-second guard. It was calibrated against direct generated records for empty SHA3: 1 Keccak event on patched ELF. Its estimated gas trace area sums raw costs across chunks; it is not the final proved AIR trace area. Spliced execution shards do not count extra precompile or global-memory shard packing. No full proof was attempted.

| Metric | stock | patched |
|---|---:|---:|
| Keccak events | 0 | 10091 |
| summed gas-estimator trace area | 11827781732 | 9007601261 |
| spliced execution shards | 34 | 25 |
| minimal trace chunks | 4 | 4 |
| total memory reads | 61673445 | 50813769 |
| fixed program trace area | 26412256 | 26392128 |
| sampled peak RSS bytes | 807501824 | 803291136 |
| sampled elapsed seconds | 9.694 | 7.535 |

These estimates and interpreter cycles are not proof resource measurements. The patched run requires 10091 Keccak permutations, corresponding to 242184 unpadded Keccak round rows across events; padding and other chips are omitted from that row count. Full logs: [`stock-stream.log`](evidence/stock-stream.log), [`patched-stream.log`](evidence/patched-stream.log).

Additional Keccak-256 independent vectors: OpenSSL `dgst -KECCAK-256` was used as an independent oracle for the same messages of lengths 3, 135, 136, 137, 272, and 409. Both baseline and patched RV64 guests matched all six; empty matched the known vector and OpenSSL. These exercise Keccak suffix and rate-boundary padding separately from SHA3.
