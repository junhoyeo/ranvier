# Same-ELF AA verifier-call diagnostic

Scratch-only experiment; not a settlement circuit, proven parent, production feature or proof. The EIP-712 Supply entry copied from #198 intentionally does nothing: this is AA authentication plus transaction overhead, not Aave. Test Aptos genesis uses APT with feature 36 disabled during capture; guest does not assert that feature setting. Parent module validity is an explicit unproven assumption; the authenticated local root does not establish production chain head, verifier configuration provenance or publish induction. No post-state root or proving cost was measured. The runtime printed an insecure-RNG warning.

## Inputs and outputs

One ELF accepts 3 raw records: 33 bytes of root plus selector byte 0 (cold) or 1 (assumed-parent warm), authenticated sparse witness BCS and signed transaction BCS. Both modes derive the same verifier identity, reject module/Features/GasSchedule V1/V2 writes, require all witness rows used and no missing reads, and commit BCS `(Vec<u8> full_output_bcs, Vec<[u8;32]> locally_verified_module_hashes, u64 parent_hash_invocations)`. Guest exit 0 means execution of the diagnostic completed; check TransactionOutput status separately. `decode.py <cold|warm> <diagnostic.bcs> <native-output.bcs>` compares full canonical TransactionOutput bytes, checks limits and prints the hash list/count. The guest clears the bounded module-local verifier-call log before VM execution, drains it afterward, fails if list has >=4096 entries, requires cold >0 parent-hash calls and warm ==0. The list counts calls before `verify_module_with_config`, not script verification, linking checks, cache hits or all verifier work. Parent classification matches hashes, not module identities.

## Results 2026-12-05

Same ELF SHA-256 `ed61e055f0364ed1c45a740a3a0352455700e0f468125671244b6dc5361808b0`. Four fresh interpreter processes using same ELF, case-specific witness/signed transaction and only selector byte changed within each pair. SP1 guest exits 0 and both full outputs byte-match separately captured native outputs. The bad native output is Discard(ABORTED), not acceptance.

| Input | Mode | SP1 cycles | Local PGU | Module-local calls | Calls matching parent hashes |
|---|---|---:|---:|---:|---:|
| Valid | Cold | 161,289,415 | 159,318,903 | 34 | 34 |
| Valid | Warm | 50,015,707 | 55,477,302 | 0 | 0 |
| Invalid signature | Cold | 128,693,320 | 126,583,041 | 27 | 27 |
| Invalid signature | Warm | 40,934,678 | 44,318,035 | 0 | 0 |

Valid full output SHA-256 `e96d39575a5d2a350bfd8b25f21587bcf166706aff016e0428dea2282cee39af`; bad full output `414ad5c7c914001fcc00f81ba78efa4562ce5fca456c18c377bc470035d42830`. This one fixture does not establish general savings or production safety. The previous separate-ELF results are different runs and remain separately reported.

## Provenance and reproducibility limitations

The scoped runtime/executor/Move VM overlay came from detached tracked commit `40b48b34ba9ea12f4f40f6d2b31b3547fd4a6294`; detached tracked source was clean. This guest harness, 16 other compatibility overlays and two RV64 static archives are NOT covered by that commit. Cargo.toml references machine-local paths in `.local-overlays`; build.rs explicitly links `libblst.a` SHA-256 `6bd09126d8fb4309415286d0de2cf25d4ccb133a5274b4b0b4bcab75f3ce5a50` and `ring-core-scratch.a` SHA-256 `78195fc5a10021dab86a181505209e9fff673ece3cac584c7ff6bfcdc75a56df`. The latter was assembled from six patched Ring 0.16.20 generic-C objects because the shared generated archive was empty. These binaries are excluded from the source bundle; no BLS, Ring, RSA, keyless, RNG, or source reproducibility qualification follows. Sixteen other overlay sources were copied from non-Git `single-start-fresh`; per-overlay before/after hashes are supplied as JSON, and matched. Exact deterministic recreation is not established.

The retained machine evidence manifest, logs, inputs, ELF and decoded lists are in `/tmp/aa-selector-40b-results`; manifest SHA-256 `0971718e9e8f8799956353d4d6e4b72769da31ad7bc83b2877c285754ae52be9`. An independent auditor checked all manifest file hashes and output/count results. The manifest uses absolute paths and is a local evidence index, not a portable reconstruction recipe. The repository must preserve upstream third-party licenses for vendored or adapted code.
