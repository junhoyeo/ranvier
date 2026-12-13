<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# #251 policy drafts against the current v6 policy (#309 item 2)

Design input only. Nothing here changes a schema, a profile, a limit or a guest,
and no value is proposed. PR #251 (head `c516de667ced0d6431edc018821f08b11b6accdd`, closed, head kept) is read through
`git show pr/251:...`; no code from it is imported.

## Where each type lives

| Item | Location | What it means for main |
| --- | --- | --- |
| #251 additions | In the #251 head `proving_work_spec.rs:44-126` (five enums, `cleanup_reserve`), checks at `:222-238` | They extend `ProvingWorkSpecV1` (schema 1, per-opcode weights). |
| `ProvingWorkSpecV1` on main | `proving_work_spec.rs:45` | Not referenced by any other file. Only `Calibrated<T>` from that file is used. |
| Policy that main embeds | `execution_spec.rs:42` (`proving_work: ProvingCostPolicy`), schema 6, checked at `:130` | The only proving-cost section in the encoded spec, the profile digest and the guest. |

Adding the #251 fields to `ProvingWorkSpecV1` would therefore change no digest,
profile or guest. Adding them to `ProvingCostPolicy` would append fields to the
canonical BCS, change `full_spec_sha3`, the profile, the ELF and the child key,
and need schema 7 with new exact vectors. The v6 text says earlier drafts are
abandoned and there is no implicit migration (`PROVING-COST-BOUND.md:38-41`).
Each #251 enum has one variant, so a calibrated value is two bytes with no
information. `docs/execution-spec-v1.md` already states that outcome policies
"are not yet represented" in the encoded spec.

## Policy by policy

| #251 field | What main does today | Assessment |
| --- | --- | --- |
| `IntrinsicLimitPolicy::MempoolDiscardSealedBatchInvalid` | An ordinary transaction that fails a byte cap, authenticator shape, signature or price check makes `execute` fail, so the batch is invalid. A forced one becomes a `ForcedDiscard` (`v3_general.rs:688-775`). | Same behavior, fixed by program code, not by the spec. |
| `DynamicLimitPolicy::TransactionFirst...ClampThen...KeepOutOfGas` | No clamp. An ordinary transaction whose reported execution or I/O gas exceeds `max_user_*` returns `LimitExceeded` and the batch is invalid (`proving_cost_policy.rs:361-365`). Forced transactions are limited before execution by their signed `max_gas_amount` (`v3_general.rs:752`), so an out-of-gas forced Keep stays under the forced caps. | **Different** for ordinary transactions: #251 turns an over-limit transaction into a Keep out-of-gas; main requires the sequencer to exclude it. This is the one real semantic decision. |
| `BatchLimitPolicy::InvalidBatch` | `BudgetExceeded` makes the batch invalid (`proving_cost_policy.rs:424-425`, `v3_general.rs:574-582`). | Same. |
| `ForcedOutcomePolicy::KeepFeesAndSequenceDiscardRootUnchangedConsumeQueue` | A forced Keep commits its outputs. A forced Discard adds no output and still advances the cursor (`v3_general.rs:715-771`, `authenticate_prefix`). | Same. |
| `ModulePublicationPolicy::StagedPublishPrecharge...FirstUseAfterCommit` | v6 has no module first-use or access term. Module bytes ride on `W` (they are witness rows) and on Aptos gas; publish bytes ride on `B`. | Not applicable to v6. |
| `cleanup_reserve` (`<= transaction_limit`, `<= batch_limit`) | There is no per-transaction metered work limit to reserve from. Unmetered prologue, epilogue and cleanup work is meant to sit inside the per-Keep allowance `A` (`PROVING-COST-BOUND.md:64-66`), and the forced-prefix inequality uses `max(D_discard, A + C_exec*cap + C_io*cap)` per item (`ProvingCostPolicy::validate_structure`). | Covered by `A` and `D_discard` in intent, not by measurement. `A` is twice a whole-wrapper baseline, not an isolated cleanup measurement. |

## What the witness-size run says about it

[RESULTS.md](RESULTS.md) measures a kept read on the retained ELF. It touches the
`W`, `B`, `A` and gas terms of v6 and nothing of the failure paths:

- It does not exercise out-of-gas, abort, failed publish or large write sets, so it
  holds no data on `cleanup_reserve` or on the dynamic-limit row.
- The v6 total for each cell is reproduced exactly from the pinned coefficients, and
  it is 1.84 to 1.93 times the measured PGU. That is a comparison for one simple
  transaction, not evidence that `A` covers worst-case cleanup.
- The structural inequality of the forced prefix leaves 82,939,352 PGU of headroom
  under the 1,500,000,000 budget (`docs/evidence/proving-work-calibration-draft.md`). A per-item reserve
  would have to fit there, or other values would change. That is arithmetic, not a
  recommendation.
- The cap is enforced twice with independent parameters: `witness.max_bytes` in
  `execute` (`v3_general.rs:288`) and `max_batch_witness_bytes` in `evaluate_cost`
  (`proving_cost_policy.rs:327`). Both are 2,097,152 in the current profile, and
  nothing ties them together. The stricter one binds.
- Both checks run after the request has been decoded. Input-size validation should
  come before expensive decoding. That is a guest change, so it would change the ELF
  and the child key and need requalification. No production change is made here.

## Disposition suggestion

- Keep #251 and #260 heads. Do not import the V1 extension: it targets a type the
  encoded spec does not use, and its meter model was replaced by v6.
- Treat the dynamic-limit row as an open design question for ordinary
  transactions (batch invalid versus Keep out-of-gas at the cap). Decide it only
  with measured out-of-gas and cleanup paths, as a schema 7 proposal with exact
  BCS vectors, a new spec digest and guest tests.
- Do not set a cleanup reserve, a witness coefficient or an upper bound from
  these cells.
