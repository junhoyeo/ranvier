<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Direct verifier-boundary experiment

Local research capture on 2026-12-06. The VM environment is deliberately modified
for this experiment: `max_function_definitions = Some(2048)`. The upstream
production constructor at the pinned revision sets this field to `None`. This
is not production ExecutionSpec enforcement, a proof, a universal proving-cost
bound, or a resource/admission limit. Only direct one-transaction publication
was measured. Staged and in-batch publication were not tested.

## Outcomes

| Case | Compiled definitions | Module bytes | Native transaction status | PGU | Guest clock | Interpreter elapsed |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| Fresh limit | 2,048 | 46,969 | `Keep(Success)` | 154,924,140 | 149,022,178 | 15.283 s |
| Fresh over limit | 2,049 | 46,992 | `Keep(MiscellaneousError(Some(MAX_FUNCTION_DEFINITIONS_REACHED)))` | 65,604,660 | 56,748,541 | 6.036 s |
| Incompatible upgrade | 2,048 | 46,983 | `Keep(MiscellaneousError(Some(BACKWARD_INCOMPATIBLE_MODULE_UPDATE)))` | 83,309,669 | 74,310,102 | 7.636 s |

Both guest executors exited `0` in every case. A successful guest execution
carrying a kept VM failure is not a successful publication and is not an invalid
batch. The 2,048 case wrote the exact candidate as a creation. The 2,049 case
returned the explicit verifier status shown above and did not write the module.
The upgrade base publication succeeded; the installed base bytes were checked,
and the replacement removes the base's public `f2047` function. The upgrade
returned the explicit incompatibility status and did not write the target module.
These are individual observations, not a claim about other modules or execution
paths. Times are individual execute-only runs, not a benchmark distribution.

This report is preserved from research PR #273 without importing its VM overlays,
executables, or dependency graph. Its numbers describe the pinned historical
build below, not performance or policy enforcement on current `main`.


For all cases, the cold output matched strict full execution. The sparse replay
matched the exact BCS outputs and ordered post-roots and passed returned-witness
closure. Both the PGU run and the independent interpreter run produced public
bytes exactly equal to the pinned native profile's expected public bytes. Those
public values include the complete verifier config BCS. The guest and host each
observe that configuration using a separately constructed `AptosEnvironment`
over the authenticated view; the strict execution separately requires its
runtime verifier identity to match the pinned feature/gas-derived identity.
These checks do not authenticate a production head or parent verification history.

## Transaction fee statements

A separate typed extractor found one V2 `FeeStatement` in each canonical
output. Its total gas units equal the output's `gas_used` in all three cases.
Execution and I/O values do not necessarily add to the total because of
rounding and storage conversion; storage fields are in octas, not gas units.

| Case | Total gas units | Execution gas units | I/O gas units | Storage fee octas | Storage refund octas |
| --- | ---: | ---: | ---: | ---: | ---: |
| limit | 21,912 | 66 | 11 | 2,183,480 | 0 |
| over | 68 | 66 | 2 | 0 | 0 |
| upgrade | 71 | 69 | 3 | 0 | 0 |

Extractor source is frozen commit `0a33dc9`; its binary SHA-256 is
`322b001ce7a566189a1d1e55d5c801ce45e39c4f36647e4e9e6217304e518e51`.
The local `fee-diagnostic-0a33dc9.log` SHA-256 is
`6b92686c7c5ea67b2a2243e32858328f0882c901aa7f559ffd16490e85ee12a6`.
It was produced after the artifact checksum manifest below and is separately
pinned. These kept miscellaneous failures do not establish fees for discarded,
Move-abort or out-of-gas transactions.

## Provenance

- Source: pushed detached `d4b4f4e9d0816c17260bb69f571ca0538f2e4e85`.
- Aptos input revision: `e33e3c1b9e8c4780b488df66fed58ee990de8b16`.
- Fresh parent root: `a0b492e09410f2cd7b00eb8ac33176caa672b6321ddfe9da3f1900dff5fd3841`, version 0, identical for the 2,048 and 2,049 cases.
- Upgrade parent root: `eac7058f8d1312435386856d892c0ab11258b6c23f38f804641bb723ed321383`, version 1, after the successful base publication. It differs from the fresh parent.
- Canonical verifier config: 136 bytes, SHA3-256 `f9498b036d4233677386b3892bede4e3c82e0a2cf335a6d6707828ae8c71a1e3` in all cases. Feature BCS SHA-256 `9f320b621f2d193e27508b56fce86ad7b325a218889e43765b3adcc7c0777933`; gas-v2 BCS SHA-256 `d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31`; gas-v1 is pinned absent.
- Fixture is synthetic local genesis, chain ID 4, one direct transaction, gas-unit price 100, transaction gas limit 2,000,000 and block gas limit 100,000,000. PGU is SP1 normalized proving gas, not Aptos transaction gas.
- Aptos CLI 7.11.1 SHA-256 `d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`; RV64 rustc SHA-256 `5e5a4a4007baba753d22592a48271074f51a486c93f28a25eddbf794ed64880e`.
- Boundary guest ELF SHA-256 `d65a6b438bfab8d05f4e722e414dacbfec6e3860543dae8d51c905da34467971`; native test binary `b59eee2bc8ca2e48da81ee8e8a092363d3b2dd87dfb8ea62709269a4d8ce3eeb`.
- Execute-only PGU host SHA-256 `5fb25308ac47e73aa9ea88007606c127189e886a46f44759096835acff37d462`; interpreter `f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.
- Build concurrency: `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`, nice 10, separate native and guest targets. The first guest attempt failed before compilation with a different RV32-only rustc; its log is retained. The successful build used the RV64 compiler above. SP1 printed `WARNING: Using insecure random number generator.` No cryptographic proof was generated.

| Case | Signed vector bytes | Signed vector SHA3-256 | Module SHA3-256 | Witness bytes | Witness SHA3-256 |
| --- | ---: | --- | --- | ---: | --- |
| limit | 52,661 | `23c0fcfb6ede9d6587581dc1d605389fdfbae473926ae9e7660bbf40521bb0ef` | `a5bfa2b693ed01baa014f1a1daf78e402e67c69d39a6cc63299c1f7f7e1e9934` | 133,531 | `12909e9a5145cc09d396e1b82f776729f1d5d188d280cabc1f61e4f9d50c7849` |
| over | 52,687 | `2045ee1ff31751cd45fc8d0173aa2abd8545eb0a9dc6617bab87e08d31684522` | `94dde775b462237665e9bae1b9768cf437cbc3a9081d014287c85f10bf851c9d` | 133,531 | `12909e9a5145cc09d396e1b82f776729f1d5d188d280cabc1f61e4f9d50c7849` |
| upgrade | 52,702 | `2e36221194ef2fb8595bf5e076c7e86f723f2a233f294cb2ad59b00ebed46a7f` | `76739f01ef5be83a90ead450860ea6f31fc4a2223cba6bbf17bd20285aab6a87` | 189,769 | `0164cc45cc63259941c23db31eae249247c1c949d26fccc19ec0aaff8442fa8f` |


| Case | Post-root | Profile manifest SHA-256 |
| --- | --- | --- |
| limit | `eac7058f8d1312435386856d892c0ab11258b6c23f38f804641bb723ed321383` | `38f26faa529a605d8ec1bce7f3e6a8035528c80c5f7f8489e9f3d48b3781f94c` |
| over | `5cd87d4445c9922b04a15baf734a677d83377e6129aaf50768d3947b741ec538` | `fcf4ced950a81304e964b7df1c7be11c90e7832b2eedbcddecf08e44c201265e` |
| upgrade | `fcfb2a9b7ec1a2c846544e8f9a9b2d72cead500cc9f36de56e753e75918228fb` | `2cfc63b7a6f3931f671ff7fc1033289a78f9cb04d3b74b2fd6e33b9616b2c171` |

Each signed vector contains one transaction; its BCS vector prefix is one byte.
The fresh-case witness bytes and SHA3 are identical. Signed transactions and
module bytes differ. The upgrade has a different parent and witness.

## Local artifacts and replay checks

All source, build logs, compiled packages, input and output BCS, profiles, both
public outputs and execution logs are preserved under
`/Users/junhoyeo/ranvier-worktrees/verifier-boundary-d4b4f4e-2qbnxya4`.
Its `SHA256SUMS` covers the recorded files; SHA-256 of that manifest is
`34cc56613496d3d0a748e7c21676ed87ff7ef9525f15fa211f40b074f00f6676`.
Artifacts are local, not committed or an independent trust anchor. Preserve and
independently pin them before replay. `capture-{limit,over,upgrade}/report.json`
contains raw statuses, pin values and capture phase; `profile-*/manifest.json`
binds the full guest inputs. For each case, the PGU host and interpreter take,
in order, the ELF, profile BCS, witness BCS, signed transaction vector and
verifier BCS. The interpreter additionally takes a new public-output path after
the ELF. `tools/proving_calibration.py compare` checks each public output against
its separately pinned profile manifest and the captured native inputs.
