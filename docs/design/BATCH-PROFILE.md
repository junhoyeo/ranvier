<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Batched settlement guest: local profile and gas study

**Diagnostic, local execution only; no proof or proving benchmark.** Revision
`e2773b4`, base `79cb786`. The withdrawal-enabled historical measurements
precede the singleton outbox-index correction; their outbox roots are not
valid claim roots and must not be used for redemption. Original measurement ELF SHA-256
`2a064a6569f2fcfe0fc0bac949cc7571c4472893a6b7a73fdd39b0e2cdde17b7`.
The 256-byte batch-draft public value is not the frozen 873-byte publication-v2
format. This study does not change production guest semantics.

## Method and limits

SP1 core-executor 6.10.0 `profiling`, `TRACE_SAMPLE_RATE=100`; count each
sample as 100 RV64 steps. The original profiled witnesses and signed inputs are
from `batch-settlement-evidence/batch-1`, `batch-10`, and `batch-100`;
**batch-10 has ten payments plus a withdrawal**. The 10 and 100 fixtures each
have one kept abort. The 1 and 100 fixtures have no withdrawal. All runs exit
zero and their 256-byte public streams match the earlier reference; the
committed output digest and post root match the independent full-state replay.

Sample counts are 337,827 / 861,226 / 5,645,118. For every function or edge,
fit `steps = fixed + slope * N` by ordinary least squares using N=1,10,100;
steps are 100 times sample count. The extra withdrawal contaminates the middle
point, and fixed overhead/withdrawals need not be linear. An intercept or
slope can be negative due to sampling and model mismatch; the fixed intercept
is an extrapolation, not directly measured once-per-batch work. The overall
three-point fit is 30,467,700 fixed +
5,342,468 steps/payment; the denominator
below is the independent endpoint slope `(564,511,888 - 33,782,791)/99 =
5,360,900` steps/payment. The N=100 endpoint contains one kept abort whereas N=1 does
not, so all endpoint differences also include that composition and fixture
effect, not just 99 identical payments. Percentages are that denominator, not percentages
of each run. Fixed percentages mean a one-time fixed cost divided by the
per-payment denominator, **not** a per-payment share. Inclusive paths overlap;
self-time and immediate-edge tables are different views, never additive.
Sampling misses precompile-internal proving costs, and timing is not PGU.
Complete function and immediate-caller counts, source traces and input logs:
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/batch-settlement-evidence/batch-profile-study-79cb786/profile-aggregates.json` and adjacent `*.trace.json`. Function
names below are shortened to fit; the JSON retains full names.

## Top 15 per-payment self-time contributors

| Function / caller → callee | Samples: 1 / 10+w / 100 | Fixed steps | Steps/payment | % of 5,360,900 |
| --- | ---: | ---: | ---: | ---: |
| `memcpy` | 45,216 / 101,888 / 624,299 | 4,138,072 | 583,118 | 10.88% |
| `memcmp` | 26,708 / 70,827 / 482,508 | 2,344,528 | 459,196 | 8.57% |
| `<core::hash::sip::Hasher<core::hash::sip::Sip13Rounds> as core::hash::Hasher>::write` | 10,242 / 37,462 / 286,516 | 850,344 | 278,117 | 5.19% |
| `foldhash::hash_bytes_long` | 3,882 / 22,852 / 198,146 | 257,456 | 195,636 | 3.65% |
| `<bcs::de::SeqDeserializer as serde_core::de::SeqAccess>::next_element::<u8>` | 4,274 / 19,020 / 150,914 | 350,033 | 147,484 | 2.75% |
| `<bcs::de::Deserializer>::parse_u8` | 2,568 / 12,997 / 106,053 | 203,333 | 104,070 | 1.94% |
| `sha2::sha512::compress512` | 959 / 10,568 / 95,987 | 48,417 | 95,551 | 1.78% |
| `<move_vm_runtime::frame::Frame>::execute_code_impl::<move_vm_runtime::runtime_type_checks::UntrustedOnlyRuntimeTypeCheck, move_vm_runtime::runtime_ref_checks::NoRuntimeRefCheck, m…` | 1,008 / 9,999 / 91,044 | 50,150 | 90,582 | 1.69% |
| `__rustc::__rust_alloc` | 6,674 / 14,063 / 81,543 | 620,911 | 75,363 | 1.41% |
| `<&mut bcs::de::Deserializer as serde_core::de::Deserializer>::deserialize_tuple::<serde_core::de::impls::ArrayVisitor<[u8; 32usize]>>` | 2,059 / 9,357 / 74,980 | 165,683 | 73,356 | 1.37% |
| `<curve25519_dalek[78ba48ecd991953]::backend::serial::u64::field::FieldElement51>::pow2k` | 701 / 7,685 / 69,797 | 35,433 | 69,477 | 1.30% |
| `<std[1b48957683e4edc]::hash::random::RandomState as core::hash::BuildHasher>::hash_one::<&move_core_types::language_storage::ModuleId>` | 835 / 7,552 / 69,377 | 38,561 | 69,015 | 1.29% |
| `<&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul` | 659 / 7,266 / 65,753 | 34,617 | 65,441 | 1.22% |
| `curve25519_dalek::backend::vartime_double_base_mul` | 615 / 6,706 / 61,374 | 28,500 | 61,117 | 1.14% |
| `<move_vm_types::loaded_data::runtime_types::TypeBuilder>::apply_subst::<<move_vm_types::loaded_data::runtime_types::TypeBuilder>::subst_impl<<move_vm_types::loaded_data::runtime_t…` | 732 / 6,401 / 60,670 | 23,661 | 60,444 | 1.13% |

## Top 15 per-payment immediate caller → callee edges

Each count is for the sampled leaf under that immediate caller, not inclusive
cost of the caller. This partitions sampled self time by immediate call chain.

| Function / caller → callee | Samples: 1 / 10+w / 100 | Fixed steps | Steps/payment | % of 5,360,900 |
| --- | ---: | ---: | ---: | ---: |
| `<lru::LruCache<alloc::vec::Vec<u8>, core::option::Option<alloc::sync::Arc<aptos_types::vm::module_metadata::RuntimeModuleMetadataV1>>>… → memcmp` | 2,937 / 25,708 / 236,268 | 135,967 | 234,986 | 4.38% |
| `<lru::LruCache<alloc::vec::Vec<u8>, core::option::Option<alloc::sync::Arc<aptos_types::vm::module_metadata::RuntimeModuleMetadataV1>>>… → foldhash::hash_bytes_long` | 2,855 / 21,816 / 197,119 | 154,306 | 195,640 | 3.65% |
| `<std[1b48957683e4edc]::hash::random::RandomState as core::hash::BuildHasher>::hash_one::<&move_core_types::language_storage::ModuleId> → <core::hash::sip::Hasher<core::hash::sip::Sip13Rounds> as core::hash::Hasher>::write` | 2,120 / 18,597 / 170,626 | 99,706 | 169,686 | 3.17% |
| `<&mut bcs::de::Deserializer as serde_core::de::Deserializer>::deserialize_tuple::<serde_core::de::impls::ArrayVisitor<[u8; 32usize]>> → <bcs::de::SeqDeserializer as serde_core::de::SeqAccess>::next_element::<u8>` | 4,262 / 19,012 / 150,907 | 349,006 | 147,487 | 2.75% |
| `ranvier_ed25519_core::challenge → sha2::sha512::compress512` | 959 / 10,568 / 95,987 | 48,417 | 95,551 | 1.78% |
| `<move_vm_runtime::interpreter::InterpreterImpl<move_vm_runtime::storage::loader::lazy::LazyLoader<aptos_block_executor::view::LatestVi… → <move_vm_runtime::frame::Frame>::execute_code_impl::<move_vm_runtime::runtime_type_checks::UntrustedOnlyRuntimeTypeCheck, move_vm_runt… [UnmeteredGasMeter]` | 1,008 / 9,999 / 91,044 | 50,150 | 90,582 | 1.69% |
| `<curve25519_dalek[78ba48ecd991953]::backend::serial::u64::field::FieldElement51>::pow22501 → <curve25519_dalek[78ba48ecd991953]::backend::serial::u64::field::FieldElement51>::pow2k` | 681 / 7,479 / 67,891 | 34,611 | 67,579 | 1.26% |
| `<aptos_types::state_store::state_key::StateKey as core::cmp::Ord>::cmp → memcmp` | 2,199 / 7,877 / 68,485 | 135,544 | 67,112 | 1.25% |
| `<curve25519_dalek::edwards::EdwardsPoint>::vartime_double_scalar_mul_basepoint → curve25519_dalek::backend::vartime_double_base_mul` | 615 / 6,706 / 61,374 | 28,500 | 61,117 | 1.14% |
| `<move_vm_types::loaded_data::runtime_types::TypeBuilder>::create_ty_with_subst → <move_vm_types::loaded_data::runtime_types::TypeBuilder>::apply_subst::<<move_vm_types::loaded_data::runtime_types::TypeBuilder>::subs…` | 732 / 6,401 / 60,670 | 23,661 | 60,444 | 1.13% |
| `<move_vm_runtime::interpreter::InterpreterImpl<move_vm_runtime::storage::loader::lazy::LazyLoader<aptos_block_executor::view::LatestVi… → <move_vm_runtime::frame::Frame>::execute_code_impl::<move_vm_runtime::runtime_type_checks::UntrustedOnlyRuntimeTypeCheck, move_vm_runt… [MemoryTrackedGasMeter<StandardGasMeter>]` | 935 / 6,470 / 59,526 | 44,744 | 59,089 | 1.10% |
| `<bcs::de::SeqDeserializer as serde_core::de::SeqAccess>::next_element::<u8> → <bcs::de::Deserializer>::parse_u8` | 1,555 / 6,941 / 54,960 | 128,106 | 53,705 | 1.00% |
| `<&mut bcs::de::Deserializer as serde_core::de::Deserializer>::deserialize_map::<<alloc::collections::btree::map::BTreeMap<_, _> as ser… → <&mut bcs::de::Deserializer as serde_core::de::Deserializer>::deserialize_seq::<<alloc::vec::Vec<_> as serde_core::de::Deserialize>::d…` | 886 / 6,071 / 52,053 | 63,589 | 51,444 | 0.96% |
| `<alloc::boxed::Box<str> as core::clone::Clone>::clone → memcpy` | 1,705 / 6,439 / 49,489 | 141,733 | 48,091 | 0.90% |
| `<hashbrown::map::HashMap<move_core_types::language_storage::ModuleId, (), std[1b48957683e4edc]::hash::random::RandomState>>::insert → <std[1b48957683e4edc]::hash::random::RandomState as core::hash::BuildHasher>::hash_one::<&move_core_types::language_storage::ModuleId>` | 566 / 5,162 / 47,079 | 27,994 | 46,817 | 0.87% |

## Top 10 fixed contributors (self time)

| Function (self time) | Samples: 1 / 10+w / 100 | Fixed steps | % of 5,360,900 | Steps/payment |
| --- | ---: | ---: | ---: | ---: |
| `memcpy` | 45,216 / 101,888 / 624,299 | 4,138,072 | 77.19% | 583,118 |
| `memcmp` | 26,708 / 70,827 / 482,508 | 2,344,528 | 43.73% | 459,196 |
| `<tiny_keccak::KeccakState<tiny_keccak::keccakf::KeccakF>>::update` | 12,874 / 16,954 / 55,004 | 1,257,344 | 23.45% | 42,443 |
| `<sha3::Keccak256>::absorb` | 8,955 / 9,016 / 9,003 | 898,283 | 16.76% | 23 |
| `<core::hash::sip::Hasher<core::hash::sip::Sip13Rounds> as core::hash::Hasher>::write` | 10,242 / 37,462 / 286,516 | 850,344 | 15.86% | 278,117 |
| `move_binary_format::deserializer::load_code_unit` | 6,968 / 7,065 / 6,976 | 701,606 | 13.09% | -35 |
| `<move_binary_format::check_bounds::BoundsChecker>::check_type_parameters_in_signature` | 6,599 / 6,645 / 6,591 | 662,244 | 12.35% | -29 |
| `__rustc::__rust_alloc` | 6,674 / 14,063 / 81,543 | 620,911 | 11.58% | 75,363 |
| `<move_vm_runtime::loader::function::Function>::new` | 5,148 / 5,191 / 5,099 | 517,222 | 9.65% | -71 |
| `move_binary_format::deserializer::load_signature_token` | 5,144 / 5,185 / 5,127 | 516,544 | 9.64% | -36 |

## Specific hypotheses

### State-root updates

`wire/chain184_batch.rs:644` calls `WitnessState::roots_after` once on the
ordered output vector. `authenticated_state.rs:162-200` validates each output
and its old values, applies each output's update at line 198 and records its
root at line 199. Therefore the tree is updated and a root recorded after
**every transaction**, not just once per batch. The inclusive sampled fitted
slope for `roots_after` is **294,667 steps/payment (5.50%)**. Of that, samples
matching `keccak`, `sha3`, `cryptohash`, `sparsemerkleinternalnode` or
`sparsemerkleleafnode` in a stack amount to **54,294 steps/payment (1.01%)**.
This narrow name-matched estimate misses paths such as
`aptos_scratchpad::sparse_merkle::node::InternalNode::calc_hash` and excludes
precompile costs; its fitted slope is not a mathematical bound on total hashing.
A wider predicate that also matches `InternalNode::calc_hash` yields 79,074
steps/payment (1.48%), likewise an incomplete sampled estimate. `batch_update` inclusive is 234,560
steps/payment (4.38%). These categories overlap.

A final-only root requires an implementation that folds writes while preserving
per-write creation/modification/deletion validation and checks against the
original authenticated openings. It must still compute the final root.
Consequently 294,667 is an inclusive fitted baseline estimate, **not** a bound
on achievable savings; no optimized run measures
the actual difference or PGU. `docs/design/BATCHED-SETTLEMENT.md` explicitly
leaves a per-block root digest as an open question, and per-transaction roots
are retained in the prototype observation, while the measurement guest commits
only the final root and output digest. Final-only computation precludes recovering
intermediate roots without reconstructing them; it cannot be adopted if the
chosen protocol commits those roots. Capture, negative controls and output
parity must be requalified.

### Ed25519

The fixture uses **one transaction sender and one distinct fee payer**, with
no secondary signers (`examples/chain184_batch_fixture.rs:188-199,285-312`).
Source-derived counts for an accepted sponsored payment are 2 public-key
parse/decompressions when decoding, plus 6 strict-verifier public-key
A-decompressions and 6 signature-R decompressions. The batch decodes at
`chain184_batch.rs:501-502`, calls `verify_signature` at line 592, and
`vm.rs:97-102` creates `SignatureVerifiedTransaction`, which verifies again.
Each verification tries sender against the zero-fee-payer message, then sender
and fee payer against the actual payer address (`single-start-fresh/aptos-types/src/transaction/authenticator.rs:192-218`).
The fee-payer fixture signs the actual address. The parser decodes each key;
strict verifier decodes both A and R (`patches/ed25519-verify/src/lib.rs:9-30`).
These are **source-derived**, not measured call counts; other paths may add
calls.

The fitted decompressor-path samples are 85,952 steps/payment in the legacy
public-key parse path and 22,801 in the patched strict verifier path. The
latter mixes A and R. Their combined **108,753 (2.03%)** is a sampled fitted
estimate, not an upper bound or a prediction of A-only cache savings.
A byte-keyed per-batch cache would need to preserve the original encodings in
the signed hash, failed decompressions, small-order rejection, canonical S,
noncanonical point behavior, sender/payer role handling, and bounded memory.
No cache prototype, measured saving, PGU delta, or batch signature verification
is claimed. Verify each signature independently.

### Prologue, epilogue and write application

Inclusive fitted slopes: `run_prologue_with_payload` 783,038 steps/payment
(14.61%); `run_epilogue` 757,510 (14.13%); successful transaction cleanup
920,100 (17.16%), which **contains** epilogue and must not be added to it.
`CumulativeOverlay::apply` is 29,374 (0.55%); `roots_after` is 294,667
(5.50%) including tree updates, key hashing, duplicate/old-value checks and
copies. Whole-program `memcpy` self time is 583,118 (10.88%); it appears across
many overlapping operations, so it is not a measured write-set-copy share.
The trace does not isolate all VM write-set application or copy work without
additional instrumentation. Do not infer a total by adding these paths.

## SP1 report.gas and allocator comparison

The SP1 6.10 SDK local **execution** path was invoked through the lightweight
mock client with `calculate_gas(true)`; this executes the real gas estimator,
not a mock proof or proof generation. `report.gas()` is normalized SP1 gas
(PGU), not a paid service or proof. SDK `ExecutionReport::gas()` computes `raw_gas * 10 / 191`
using integer arithmetic. `total_instruction_count()` matched the cycle profiler.
TLSF comparison is an isolated guest using SP1's default embedded allocator
instead of bump. It uses the same guest source and memcmp, Ed25519, BCS and
Keccak paths but a different package name and build, so binary layout can
also differ. TLSF ELF SHA-256
`66fbb308455b02af605c0938c7131d24d048374aff56d88750cdc9c18cdffcf7`.
For each input its entire public value matched bump byte-for-byte.

| Batch | Bump cycles | Bump PGU | TLSF cycles | TLSF PGU | Bump cursor bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 33,782,791 | 40,483,770 | 49,618,425 | 51,285,908 | 9,711,873 |
| 10 + withdrawal | 86,122,682 | 91,114,250 | 115,934,143 | 109,216,549 | 17,634,128 |
| 100 | 564,511,888 | 555,124,021 | 723,463,352 | 642,547,887 | 90,151,728 |

Cursor is the separately instrumented monotonic bump allocation cursor after
public-value commit, relative to `_end`; it includes alignment and input
buffers and excludes any later allocations. This is a separate diagnostic ELF;
at N=100 it runs 564,519,993 steps versus 564,511,888 for the measured ELF. The endpoint growth is
`(90,151,728 - 9,711,873)/99 = 812,524` bytes/payment.
The endpoint PGU slopes are 5,198,386 bump versus 5,972,343 TLSF per payment;
this is an observed comparison for these two fixtures, not a general model.
At N=100 bump uses 87,423,866 fewer PGU (13.61%) and 158,951,464 fewer
cycles (21.97%). Extra bump allocation cannot be assigned a separate PGU cost
from these totals: allocator overhead and access patterns change together.

### Occupied guest-memory words

A separate scratch-only SP1 portable executor counts occupied 8-byte memory
entries after execution via `LimitedMemory::keys`, without changing the guest.
The heap range is `_end <= address < 120,259,084,288` (`2^37 - 2^34`, the
embedded allocator's default reserved-input start). Bump input buffers reside
in this heap range; TLSF input buffers are instead in the reserved region up
to `2^37`, counted separately below. Each entry represents an occupied
8-byte guest word, not live allocated bytes, a host RSS measurement, proof
memory, or an allocation high-water mark. This includes allocator metadata.
Both comparison runs exit 0, match their measured cycles, and produce the same
256 public bytes. The instrumented executor and raw logs are in the evidence
directory, alongside the scratch TLSF guest and gas host.

| Batch | Bump heap-range occupied bytes | TLSF heap-range occupied bytes | TLSF reserved-input occupied bytes | TLSF combined bytes |
| --- | ---: | ---: | ---: | ---: |
| 1 | 6,041,096 | 3,672,888 | 188,216 | 3,861,104 |
| 10 + withdrawal | 9,830,888 | 3,919,632 | 210,024 | 4,129,656 |
| 100 | 44,498,272 | 5,903,152 | 368,984 | 6,272,136 |

Between N=1 and N=100, occupied-word growth is about 388,456 bytes/payment
for bump and 24,354 bytes/payment for TLSF including its input region. At
N=100 bump has 38,226,136 more occupied bytes in these ranges. TLSF's highest
occupied heap address was 24 bytes below the input boundary even at N=1,
because heap setup touches allocator metadata near the end of the reserved
heap; it is **not** a useful high-water measure of live allocations. The bump
cursor is a separate, larger cumulative-allocation measure. Guest memory
entries do not measure prover RAM or total guest memory outside these ranges.

The estimator's `ExecutionReport.touched_memory_addresses` is set to zero in
SP1 6.10 `vm/gas.rs:100-106` and is not a measurement. Its gas path charges
memory-local access events, including per-shard first accesses, but the
`add_global_init_and_finalize_counts` helper in `vm/gas.rs:285-314` has no
caller in the installed SP1 6.10 source. Thus these results do not establish
that globally unique final memory words are separately charged in
`report.gas()`. Bump has many more occupied words yet **lower total PGU** here;
we cannot isolate a PGU contribution of the extra words from the simultaneous
allocator, instruction, and memory-access differences. No counterfactual
PGU saving is claimed.


## Transaction-start and transaction-end detail (79cb786)

This section reuses the same three `TRACE_SAMPLE_RATE=100` runs, unchanged
inputs and three-point OLS described above. The 10-payment fixture has an
additional withdrawal and one kept abort, while the 100-payment fixture has
one kept abort, so
slopes are not measurements of a homogeneous extra successful payment.
**Percentages use 5,360,900 total steps/payment**, not the enclosing phase.
Numbers are sampled estimates, not measured optimization savings. Rows below
are inclusive unless explicitly called self time; nested rows overlap and must
not be added. Rollups for every symbol and caller/callee edge, including exact
samples, are the six `batch-{1,10,100}-{prologue,epilogue}-rollup.json` files
in the evidence directory. The success-cleanup finish/squash/conversion rows
instead require filtering the full traces by `success_transaction_cleanup`;
the phase rollups alone do not contain them. Full original traces remain there.

### Observable Rust and native call chains

The prologue is selected by stacks containing
`AptosVM::run_prologue_with_payload`; the epilogue is selected by stacks
containing `transaction_validation::run_epilogue`. A sample can contain
initialization or descendants as well as the named operation. For the current
fixtures the sampled calls include these representative, abridged *RV64 Rust*
paths (generic types and intermediate frames omitted):

```text
batch::execute_batch -> AptosExecutor::execute -> AptosExecutor::run
 -> AptosBlockExecutorWrapper::execute_block_on_thread_pool
 -> BlockExecutor -> AptosExecutorTask::execute_transaction
 -> AptosVM::execute_single_transaction
 -> AptosVM::validate_signed_transaction -> AptosVM::run_prologue_with_payload
 -> transaction_validation::run_script_prologue
 -> SessionExt::execute_function_bypass_visibility
 -> MoveVM::execute_loaded_function_with_tracing -> InterpreterImpl -> Frame::execute_code_impl

batch::execute_batch -> AptosExecutor::execute -> AptosExecutor::run
 -> AptosBlockExecutorWrapper::execute_block_on_thread_pool
 -> BlockExecutor -> AptosExecutorTask::execute_transaction
 -> AptosVM::execute_single_transaction -> execute_script_or_entry_function
 -> success_transaction_cleanup -> transaction_validation::run_epilogue
 -> SessionExt::execute_function_bypass_visibility
 -> MoveVM::execute_loaded_function_with_tracing -> InterpreterImpl -> Frame::execute_code_impl
```

The epilogue also occurs on kept-abort cleanup, so the second path is the
**successful** branch and does not represent every sample at N=10/100. The
sample counts in the table are for N=1 / 10+withdrawal / 100, respectively.
`run_epilogue` includes both success and failure paths; `success cleanup`
excludes failure paths. Tables do not claim a subtree's inclusive cost is
independently removable.

| Phase and actual Rust subtree / self symbol | Samples 1 / 10+w / 100 | Fit steps/payment | % total | Kind |
| --- | ---: | ---: | ---: | --- |
| Start: `run_prologue_with_payload` | 101,315 / 179,992 / 880,038 | 783,038 | 14.61% | A, C |
| Start → `run_script_prologue` | 91,197 / 169,841 / 869,549 | 782,662 | 14.60% | A, C |
| Start → `SessionExt::execute_function_bypass_visibility` | 91,013 / 168,613 / 859,047 | 772,288 | 14.41% | A, C |
| Start → `MoveVM::execute_loaded_function_with_tracing` | 81,865 / 159,116 / 846,457 | 768,827 | 14.34% | A, C |
| Start → `Frame::execute_code_impl` (unmetered) | 9,128 / 56,050 / 473,276 | 466,707 | 8.71% | A, C |
| Start → `MoveVmDataCache::load_resource_mut` | 7,438 / 39,582 / 325,122 | 319,423 | 5.96% | A, B, C |
| Start → `LayoutConverter::type_to_type_layout_with_delayed_fields` | 7,343 / 26,377 / 195,729 | 189,429 | 3.53% | B, C |
| Start → `get_resource_group_member_from_metadata` | 2,741 / 11,160 / 86,063 | 83,783 | 1.56% | A, B, C |
| Start → `module_metadata::get_metadata` | 2,684 / 10,582 / 80,823 | 78,570 | 1.47% | B, C |
| Start → `bcs::de::from_bytes_seed` | 546 / 6,261 / 57,025 | 56,788 | 1.06% | A, C |
| Start self `memcmp` / `memcpy` | 5,040 / 12,322 / 77,640; 11,330 / 17,604 / 72,152 | 73,026 / 61,101 | 1.36% / 1.14% | C |
| End: `run_epilogue`, success + failure | 12,617 / 88,503 / 765,856 | 757,510 | 14.13% | A, C |
| End → `SessionExt::execute_function_bypass_visibility` | 12,582 / 88,156 / 762,737 | 754,409 | 14.07% | A, C |
| End → `MoveVM::execute_loaded_function_with_tracing` | 12,517 / 87,450 / 756,317 | 748,018 | 13.95% | A, C |
| End → `Frame::execute_code_impl` (unmetered) | 4,256 / 43,547 / 393,538 | 391,457 | 7.30% | A, C |
| End → `MoveVmDataCache::load_resource_mut` | 2,807 / 27,660 / 249,004 | 247,571 | 4.62% | A, B, C |
| End → `LayoutConverter::type_to_type_layout_with_delayed_fields` | 1,042 / 11,488 / 104,401 | 103,930 | 1.94% | B, C |
| End → `get_resource_group_member_from_metadata` | 911 / 10,023 / 91,119 | 90,709 | 1.69% | A, B, C |
| End → `module_metadata::get_metadata` | 812 / 8,916 / 81,102 | 80,738 | 1.51% | B, C |
| End → `bcs::de::from_bytes_seed` | 567 / 6,255 / 56,781 | 56,522 | 1.05% | A, C |
| End self `memcmp` / `memcpy` | 1,156 / 8,416 / 72,982; 1,153 / 6,869 / 58,135 | 72,223 / 57,316 | 1.35% / 1.07% | C |
| Whole-batch `charge_change_set_and_respawn_session` (mixed IO/storage/refund and session respawn) | 277 / 2,621 / 26,111 | 26,097 | 0.49% | A, C |
| Start-session `PrologueSession::new`, whole-batch named symbol | 164 / 1,677 / 15,167 | 15,087 | 0.28% | A, C |
| Start-session `PrologueSession::into_user_session`, whole-batch named symbol | 335 / 3,820 / 34,847 | 34,704 | 0.65% | A, C |
| End-session `EpilogueSession::finish`, all branches | 1,668 / 18,389 / 167,570 | 166,839 | 3.11% | A, C |
| Success cleanup, including `run_epilogue` and finish | 14,298 / 97,993 / 925,577 | 920,100 | 17.16% | A, C |
| Success cleanup → `EpilogueSession::finish` | 1,668 / 16,753 / 165,934 | 165,857 | 3.09% | A, C |
| Success cleanup → `finish_with_squashed_change_set` | 1,652 / 16,587 / 164,258 | 164,180 | 3.06% | A, C |
| Success cleanup → `VMChangeSet::squash_additional_change_set` | 48 / 506 / 5,140 | 5,146 | 0.10% | A, C |
| Success cleanup → `WriteOpConverter::convert_resource_group_v1` | 223 / 2,197 / 21,678 | 21,661 | 0.40% | A, C |

A means required per-transaction behavior, B means a candidate invariant
or memoizable computation, and C means copying/serialization/representation
overhead. The labels identify work present in a mixed subtree; they do not
say the whole subtree can be eliminated, or that every value read is constant.
In particular resource **values** can change after each transaction. Layout
and module metadata can be reusable only under the exact authenticated module
bytes, configuration and feature semantics. The optimizer must retain access
and gas-accounting effects even if it reuses a derived value.

### Mapping to Move framework semantics and unobservable components

The SP1 profiler sees RV64 guest **Rust interpreter frames**, not names or
call chains of the interpreted Move functions. Thus no truthful per-payment
step count can be assigned from these traces alone to each individual
sequence/authentication/payer/gas/refund/event operation. The following
source map identifies what must run, not sampled function-level timing or a
claim about which conditional feature branch was taken. The fixture's compiled
framework source is `batch-settlement-evidence/framework/aptos-framework/sources/transaction_validation.move`;
its module bytes must be authenticated against the fixture parent root, rather
than assuming upstream framework bytecode.

| Requested component | Source and evidence | Class / separate steps |
| --- | --- | --- |
| Sequence, expiry, chain ID, sender authentication | `transaction_validation.move:126-185`; sequence-number and nonce paths are distinct; the guest also enforces signed order | A; isolated Move cost **not resolved**; enclosed in the start rows above |
| Fee-payer authentication, sponsored sender and max-gas coverage | `transaction_validation.move:187-210,762-802`; Rust `single-start-fresh/aptos-vm/src/transaction_validation.rs:107-196` chooses a feature/transaction-specific entry and serializes arguments | A; isolated Move cost **not resolved** |
| Gas schedule and features | Full-trace `AptosGasParameters::from_on_chain_gas_schedule` samples are 10,650 / 10,650 / 10,650, a 1,065,000-step fitted fixed cost and zero fitted slope for this symbol. This does not exclude other feature/config reads or inlining. Writes to Features, GasScheduleV2, CurrentTimeMicroseconds, the deposit cursor and modules are rejected by `chain184_batch.rs:618-643`; other config writes are not generally covered by that statement. | A for correct values; B for derived immutable schedule; separate start/end access cost **not resolved** |
| Per-tx user gas charging / metering | Local `single-start-fresh/aptos-vm/src/transaction_validation.rs:123` invokes the system prologue with `UnmeteredGasMeter`; the run-epilogue subtree likewise calls `SessionExt` with `UnmeteredGasMeter`. User-body intrinsic/execution/IO/storage charges occur elsewhere in `aptos_vm.rs`, not zero. The tiny named `charge_storage_fee` symbol is not a comprehensive measurement because generic functions can inline. | A; total metering and storage charging **not resolved** |
| Fee statement and event emission | `aptos_vm.rs:562-574` constructs the statement; `transaction_validation.rs:590-614` conditionally dispatches emission, and `transaction_fee.move:144-146` emits the event. `transaction_validation.move:804-865` handles settlement and sequence, not emission. Guest output processing also extracts the statement. Whole-batch `TransactionOutput::try_extract_fee_statement` is 1,095 fitted steps/payment (0.02%), **only that extraction**, not event emission. | A; emission and full statement construction **not resolved** |
| Storage fee, refunds and payer debit | `single-start-fresh/aptos-vm/src/aptos_vm.rs:1117-1169`; `transaction_validation.move:804-865` checks gross payer coverage then burns or refunds net amount. | A; isolated fee/refund calculation **not resolved** |
| Write-set conversion, squashing, resource-group serialization | Successful cleanup's `EpilogueSession::finish`, `finish_with_squashed_change_set`, `squash_additional_change_set` and `convert_resource_group_v1` are separately sampled above. The latter two occupy separate branches below finish/squash; the conversion symbol is not the full cost of resource-group serialization. Kept-abort cleanup differs. | A and C; total conversion/serialization **not resolved** |
| VM session creation and teardown | `single-start-fresh/aptos-vm/src/move_vm_ext/session/user_transaction_sessions/prologue.rs` and `epilogue.rs` establish fresh session/cache boundaries and squash changes. Named `PrologueSession::new`, `into_user_session`, and `EpilogueSession::finish` are measured above; they are not the complete lifecycle, and other creation/teardown costs cannot be isolated from these traces. | A for isolation/behavior; possible B/C for proven-safe reuse; total **not resolved** |

All candidate caching or copy elimination requires a separate isolated A/B
run and byte-identical outputs, per-transaction status, abort behavior,
transaction gas, fee statement/events, write sets, old-value/operation checks
and post roots. A snapshot/module-root keyed cache may retain derived module
metadata or layout, but cannot memoize changing balances, sequences or auth
keys, bypass transaction-specific checks, alter cache-related gas charges, or
reuse mutable Move sessions without proving equivalent reset and read effects.
Expected savings for those candidates are **not yet measured**: the inclusive
subtree fits above are profiling targets, not predictions or numerical bounds.
To split the unresolved Move operations, a scratch-only guest needs Move-frame
labels or a calibrated VM tracer with identical public outputs; instrumentation
cost and any changed allocation/trace behavior must be measured separately.

### Perturbative Move-frame call-chain diagnostic

A separate scratch guest built from the 79cb786 source instruments
`run_script_prologue` / `run_epilogue` phase boundaries and each interpreted
Move `Frame::execute_code` segment. Each segment is labelled by its Move
module/function call stack, including the current function; type instantiations
and native dispatch frames are not represented. Paired, equal-label-length
empty tracker spans are subtracted from measured segment spans. Inclusive
function rows below add a function's own and descendant frame segments, so
rows overlap. These counters exclude work done outside frame segments (including
native dispatch that occurs after a frame yields), and are not complete Move
function wall times. The raw logs and scratch source are at
`batch-settlement-evidence/batch-profile-study-79cb786/move-frame-study/`;
`diagnostic-summary.json` contains full unshortened paths and control counts.

This instrumentation is **highly perturbative**: total guest cycles are
46,312,481 / 212,911,255 / 1,708,222,746 versus the original
33,782,791 / 86,122,682 / 564,511,888, for 1 / 10+w / 100. All 256 public
bytes match, but that does not establish timing equivalence. At those sizes,
all Move frame spans sum to 1,687,315 / 13,555,978 / 119,149,520 cycles and
paired empty controls sum to 346,420 / 3,558,970 / 32,150,665. Matching span
and control invocation counts were checked. Two individual path residuals are
negative in every fixture after subtraction; they are retained, not clamped.
For example, the replay → account-exists → default-account-feature path has
adjusted cycles −652 / −7,172 / −65,200. This shows that individual paired
subtractions can be negative and are not exact timings. Subtracting the controls does
**not** undo changed allocation, cache and execution behavior. Therefore the
following are diagnostic *estimates in the modified guest*, not exact original
per-payment costs, numerical bounds, savings predictions, or PGU. Percentages
are only ratios to the uninstrumented 5,360,900-step endpoint denominator.
The same three-point fit and fixture-composition caveats above apply.

| Phase → Move function (includes descendant frame segments) | Control-adjusted fitted steps/payment | Ratio to baseline | Class |
| --- | ---: | ---: | --- |
| Start → `transaction_validation::unified_prologue_fee_payer_v2` | 468,548 | 8.74% | A, C |
| Start → `transaction_validation::prologue_common` | 347,392 | 6.48% | A, C |
| Start → `account::get_authentication_key`, sender and payer paths combined | 218,920 | 4.08% | A, C |
| Start → `transaction_validation::check_for_replay_protection_regular_txn` | 35,988 | 0.67% | A, C |
| Start → `aptos_account::is_fungible_balance_at_least` | 81,315 | 1.52% | A, C |
| Start → `features::is_enabled` | 113,684 | 2.12% | B, C |
| Start → `timestamp::now_seconds` | 19,651 | 0.37% | A, B, C |
| End → `transaction_validation::unified_epilogue_v2` | 392,183 | 7.32% | A, C |
| End → `account::increment_sequence_number` | 123,929 | 2.31% | A, C |
| End → `transaction_fee::burn_fee` | 131,919 | 2.46% | A, C |
| End → `aptos_account::is_fungible_balance_at_least` | 81,040 | 1.51% | A, C |
| End → `features::is_enabled` | 91,549 | 1.71% | B, C |
| End → `transaction_fee::emit_fee_statement` | 586 | 0.01% | A, C; excludes native dispatch |
| End → `event::emit` | 1,057 | 0.02% | A, C; all end-phase callers, excludes native dispatch |

Selected control-adjusted *exclusive segment* Move module/function call chains are
listed next. They are not subtree totals; for example the `get_authentication_key`
rows below exclude the time of the child `features` calls. All are phase-specific
and use `0x1` as an abbreviation of the full 32-byte address:

| Full Move call chain, last frame's own segments | Control-adjusted fitted steps/payment | Ratio to baseline |
| --- | ---: | ---: |
| start: `transaction_validation::unified_prologue_fee_payer_v2 → transaction_validation::prologue_common → account::get_authentication_key` (sender) | 109,447 | 2.04% |
| start: `transaction_validation::unified_prologue_fee_payer_v2 → account::get_authentication_key` (fee payer) | 95,907 | 1.79% |
| start: `transaction_validation::unified_prologue_fee_payer_v2 → transaction_validation::prologue_common → aptos_account::is_fungible_balance_at_least → fungible_asset::is_address_balance_at_least` | 64,477 | 1.20% |
| start: `transaction_validation::unified_prologue_fee_payer_v2 → transaction_validation::prologue_common → transaction_validation::check_for_replay_protection_regular_txn → account::get_sequence_number` | 4,543 | 0.08% |
| end: `transaction_validation::unified_epilogue_v2 → account::increment_sequence_number → account::create_account_if_does_not_exist` | 105,648 | 1.97% |
| end: `transaction_validation::unified_epilogue_v2 → aptos_account::is_fungible_balance_at_least → fungible_asset::is_address_balance_at_least` | 64,756 | 1.21% |
| end: `transaction_validation::unified_epilogue_v2 → transaction_fee::burn_fee → aptos_account::transfer_for_gas → fungible_asset::store_exists` | 61,764 | 1.15% |
| end: `transaction_validation::unified_epilogue_v2 → transaction_fee::burn_fee → aptos_account::transfer_for_gas → fungible_asset::unchecked_withdraw` | 13,708 | 0.26% |
| end: `transaction_validation::unified_epilogue_v2 → transaction_fee::burn_fee → aptos_account::transfer_for_gas → fungible_asset::unchecked_deposit` | 12,738 | 0.24% |

The fee-statement-specific `transaction_fee::emit_fee_statement → event::emit`
path has adjusted totals 338 / 3,718 / 33,800, or a fitted 336
steps/payment. The broader `event::emit` row includes other end-phase event
callers such as transfers; neither value includes native dispatch.

The diagnostic confirms the selected V2 fee-payer branches **for these local
fixtures**, not every feature configuration. The source-level table above
still marks individual native, storage-fee/refund, serialization and
session-lifecycle costs unresolved: Move frame segments alone cannot isolate
them. Account keys, sequence numbers, balances, permissions and fee/refund
amounts must still be read and checked per transaction when they can change.
An immutable-module/type-layout/feature-derived cache is a candidate, not a
measured saving; it must preserve exact VM results and gas accounting. No
production code or guest behavior was changed by this diagnostic.

## Signature-check reuse remeasurement (base c1a37c4)

This diagnostic compares the original 79cb786 guest, a batch guest rebased
on c1a37c4 **without changing the batch caller** (inherited-only), and the
same batch with `CheckedForExecution` collected at the existing early
signature check and passed to `execute_checked` (adapted). The checks remain
ordered after the existing admission/payload gates and retain the
`invalid signature` context. No Move prologue/epilogue behavior is changed.
All guest profile and gas executions exited 0, and all 256 measurement-guest
public bytes matched across variants for each fixture. `report.gas()` is the
normalized SP1 6.10 local execution estimate, not proof or prover cost.

| Fixture | 79cb786 cycles / PGU | c1a37c4 inherited-only cycles / PGU | c1a37c4 batch-adapted cycles / PGU |
| --- | ---: | ---: | ---: |
| 1 payment | 33,782,791 / 40,483,770 | 33,858,653 / 40,537,714 | 33,577,699 / 40,236,159 |
| 10 payments + withdrawal | 86,122,682 / 91,114,250 | 86,208,133 / 91,175,488 | 83,847,659 / 88,253,702 |
| 100 payments | 564,511,888 / 555,124,021 | 564,648,886 / 555,220,186 | 543,803,595 / 529,011,402 |

Against its own inherited-only baseline the adapted 100-payment guest saves
20,845,291 cycles (3.69%) and 26,208,784 PGU (4.72%); this fixture includes
one kept abort. The 10-payment row also has an appended withdrawal. This
A/B comparison cannot attribute the savings equally to every transaction or
predict prover latency. The inherited-only ELF SHA-256 is
`fe7fb70012f93db23588cdbd0e709c24cf65781e4381b677b0f7424a14fb3e9d`;
the adapted ELF SHA-256 is
`25046f290bb90c37812dd6b220674eab7363cb2c4ecdf6e8f7a4aab6c0703a4e`.
The independent code and measurement audits found no blocker. Raw logs are
in `batch-settlement-evidence/signature-reuse-c1a37c4/batch-{1,10,100}`;
the named ELFs are in `batch-settlement-evidence`. Adapted host sparse
replays at 1, 10+withdrawal, 100, and 1+withdrawal passed byte-equal outputs
and post roots against full-state references. The guest-committed output digest
and post root also matched those references at 1, 10+withdrawal and 100. The
Rust 1.97.1 host suite and examples passed with the 10+withdrawal fixture;
external-corpus tests remained ignored.

## Candidate B: metadata memoization (scratch measurement)

The owner selected this candidate after the following N=100 batch measurement;
this table records the candidate patch, not a claim of production deployment or
qualification. B is the target-only metadata memo from patch SHA-256
`3ca5befbaf1d9cf7cc5017b211a32064eeab0cc8588757000e036a01ee4dddb8`,
prepared against c1a37c4. B was applied in an isolated scratch source tree;
all 99 newly added file blobs were checked against the patch. B has two
independent controls: the unchanged inherited batch caller and the
checked-token-adapted caller. Results are SP1 local execute, reported as
cycles / normalized PGU; all exits are zero and all 256-byte draft public
values match the corresponding A baselines and full-state reference digests.

| Fixture | A inherited only | A + B, inherited caller | A adapted batch | A + B, adapted batch |
| --- | ---: | ---: | ---: | ---: |
| 1 payment | 33,858,653 / 40,537,714 | 33,559,453 / 40,275,407 | 33,577,699 / 40,236,159 | 33,438,605 / 40,084,099 |
| 10 payments + withdrawal | 86,208,133 / 91,175,488 | 84,737,409 / 89,807,390 | 83,847,659 / 88,253,702 | 82,546,325 / 87,000,717 |
| 100 payments | 564,648,886 / 555,220,186 | 552,470,674 / 543,706,769 | 543,803,595 / 529,011,402 | 531,808,647 / 517,620,051 |

At N=100 B saves 12,178,212 cycles (2.16%) and 11,513,417 PGU (2.07%)
relative to inherited-only A, and 11,994,948 cycles (2.21%) and 11,391,351
PGU (2.15%) relative to adapted A. To reduce the branch-versus-scratch path
confound, both A callers were then rebuilt in the same scratch tree and target
as B, with the B runtime change and two guest overlay overrides removed. Their
256 public bytes match B. In the matched-path N=100 comparison, inherited A
is 564,597,119 cycles / 555,174,857 PGU versus B 552,470,674 / 543,706,769:
12,126,445 fewer cycles (2.15%) and 11,468,088 fewer PGU (2.07%). Adapted A
is 543,796,391 / 529,005,612 versus B 531,808,647 / 517,620,051: 11,987,744
fewer cycles (2.20%) and 11,385,561 fewer PGU (2.15%). The compared guest
overlay paths themselves necessarily differ, and no proof was generated. N=10 includes one kept abort and an
appended withdrawal; N=100 includes one kept abort. These are fixture-level
results, not universal transaction savings or prover cost. In the first table B was built from a scratch clone while the A ELFs came
from the branch worktree; source paths and binary layout may differ, so small
differences in that table are not an isolated causal estimate. Guest public equality is necessary but does not demonstrate
negative-input or general semantic equivalence. No proof was made.

B inherited ELF SHA-256
`a7794b6c1691d0c7a849efdd3bcc11438978669a6961db9de90c5ee6fd8a535e`;
B adapted ELF SHA-256
`44328fba872fc0a0075777e124a2df33f99c91732e3d64ecfc610a9ec2bc8c4f`.
Raw logs and sources are under
`batch-settlement-evidence/signature-reuse-c1a37c4/`.

## Success-transaction cleanup: call-chain breakdown (79cb786)

This is a deeper analysis of the original 1-in-100 RV64 traces, not a new
un-instrumented profile of the later B guest. `success_transaction_cleanup`
has an inclusive fit of
**920,100 steps/payment (17.16%)** and self fit of 136. The 1 / 10+w / 100
sample counts are 14,298 / 97,993 / 925,577. As above, each sample represents
100 steps and OLS uses payment counts 1, 10, 100; the 10 case also has a
withdrawal and the latter two have a kept abort. Fits are estimates and all
percentages use the earlier 5,360,900 endpoint slope, not the newer B slope.
The direct-child rows below are disjoint at that call-stack level; the nested
rows are **not** additive to their parents or to each other. A/B/C classifications
mean required transaction semantics, possible batch-constant recomputation,
and copying/serialization overhead, respectively; a mixed row is not wholly
removable. Exact raw traces remain in `batch-profile-study-79cb786/`.

| Cleanup call chain / component | Inclusive steps/payment | % of 5,360,900 | Classification and scope |
| --- | ---: | ---: | --- |
| `success_transaction_cleanup → run_epilogue` | 753,075 | 14.05% | A/C: successful fee/refund, sequence and event path; excludes kept-abort cleanup |
| `success_transaction_cleanup → EpilogueSession::finish` | 165,857 | 3.09% | A/C: session finish and final output construction |
| `success_transaction_cleanup → apply_ratio_round_up` | 370 | 0.01% | A: fee/meter arithmetic |
| `success_transaction_cleanup → apply_ratio_round_down` | 315 | 0.01% | A: fee/meter arithmetic |
| `success_transaction_cleanup → memcpy` (self) | 307 | 0.01% | C: direct child only; copies elsewhere are excluded |
| `success_transaction_cleanup → gas-algebra consistency` | 42 | <0.01% | A: consistency check |
| `run_epilogue → SessionExt::execute_function_bypass_visibility` | 749,993 | 13.99% | A/B/C: nested Move interpreter, reads, fees/refunds and event dispatch; cannot split all Move logic from Rust stacks |
| `run_epilogue → event native` | 40,833 | 0.76% | A/C: native subset only; not all event cost |
| `run_epilogue → fee-statement serialization` | 670 | 0.01% | A/C: this named serializer only; not all event/statement handling |
| `EpilogueSession::finish → finish_with_squashed_change_set` | 164,180 | 3.06% | A/C: session finish and squash wrapper, not squash alone |
| `finish_with_squashed_change_set → resource-group metadata lookup` | 86,378 | 1.61% | A/B/C: lookup within finish; changing values and read/gas semantics still matter |
| `finish_with_squashed_change_set → convert_resource_group_v1` | 21,661 | 0.40% | A/C: one conversion subtree, not all resource-group serialization |
| `finish_with_squashed_change_set → into_custom_effects` | 16,794 | 0.31% | A/C: effect and resource-value conversion subset |
| `finish_with_squashed_change_set → squash_additional_change_set` | 5,146 | 0.10% | A/C: squash-specific subtree; distinct from conversion branch |
| `EpilogueSession::finish → UserSessionChangeSet::new` (outside respawn finish) | 1,215 | 0.02% | A/C: output validation subset |

`run_epilogue` executes the conditional fee statement dispatch documented at
`transaction_validation.rs:590-614`; event native work is a subset, not a
full fee/event total. The current source map for cleanup is `aptos_vm.rs:832-885`; its finish path
goes through `move_vm_ext/session/mod.rs:161-218,334-377,435-475`,
`write_op_converter.rs:154-222`, `session/respawned_session.rs:72-108` and
`user_transaction_sessions/epilogue.rs:102-126`. These are current source-map
references in `patches/aptos-vm-guest`, added after the 79cb786 trace; the
historical source is the local `single-start-fresh/aptos-vm` overlay. At N=100
`get_resource_group_member_from_metadata` has 86,425 samples; inside it,
`module_metadata::get_metadata` has 76,544; inside that, `LruCache::get` has
76,202, including 41,410 `memcmp` and 34,391 `foldhash::hash_bytes_long`
samples. Another 146 `memcmp` samples occur directly under `get_metadata`.
These are nested observations, not separate costs to add. The Rust stacks cannot isolate all storage, fee/refund or native-event
work. The separate Move-frame diagnostic above is perturbative and does not
turn these fits into exact cost or expected savings. Any optimization still
requires identical per-transaction status, fee/gas, read behavior, writes,
events and roots, including abort and refund branches.

## Scratch type-layout cache: parked

**Decision: do not enable this cache in production.** The owner parked this
experiment pending per-transaction read/error equivalence and native parallel
safety. This section reports a local prototype, not a proposed runtime toggle
or a proof result.

Aptos already has a global root-struct layout cache used by `LazyLoader` and
`LatestView`; `prod_configs::get_layout_caches()` defaults to false. The
scratch prototype explicitly sets `enable_layout_caches` false or true before
VM environment creation in separate processes. It uses the existing cache's
`StructKey` (interned struct name and ordered type arguments), its environment
and module-cache lifecycle, and upstream replay of defining-module charging.
The scratch converter **bypasses lookup and insertion for all
`check_option_type=true` calls**: upstream's key does not include this argument.
The on/off guests otherwise have the same diagnostic counters and source.
No environment-variable switch, production guest, or native node was changed.
If this ever advances beyond scratch, the cache setting must be a pinned
execution-config value covered by the settlement execution-spec identity,
and native execution and the guest must agree on execution semantics and the
pinned witness/config contract. They use the same setting unless a distinct
guest-only optimization is independently qualified.

| Fixture | Cache off cycles / PGU | Cache on cycles / PGU | On hits / misses | Cycle reduction | PGU reduction |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 payment | 33,377,961 / 40,043,243 | 33,163,396 / 39,840,713 | 13 / 26 | 0.64% | 0.51% |
| 10 payments + withdrawal | 82,494,844 / 86,967,118 | 76,980,311 / 81,664,966 | 317 / 32 | 6.68% | 6.10% |
| 100 payments | 531,874,561 / 517,670,952 | 476,054,051 / 463,940,654 | 3,170 / 26 | 10.50% | 10.38% |

At N=100 the difference is 55,820,510 RV64 cycles and 53,730,298 normalized
SP1 6.10 PGU. Both variants exit zero and produce identical 256-byte draft
public values for all three positive fixtures; their committed SHA3 digest
covers the full BCS transaction outputs, including each transaction's
`gas_used`, status, write set, events and fee statements, subject to hash
security. Both guest variants enforce sparse witness closure. These are
instrumented scratch executables, not prover runs; they do not establish
universal equivalence, actual proving resource savings, or parallel safety.
The 10-payment case includes an extra withdrawal and a kept abort; the 100
case includes one kept abort. Cache-off and cache-on ELF SHA-256:
`eb9e27a7715b7e95e14aaf1532c29a3272d20ed80a94b2830afbc2364207b97e` and
`d16b73d0a581fdb12e10ff3ab8e5996080028ac3df0dcc3bd1d200011f6db790`.
Raw outputs and prototype source are in
`batch-settlement-evidence/layout-cache-study-1d71844/`.

Native **synthetic mock-loader** option controls passed for nested Option in
both unchecked→checked and checked→unchecked order, warm cache hits and
distinct generic type arguments. They do not exercise the real loader's
module-read tracking, gas/error ordering or invalidation. The three positive
guest fixtures report `option_bypass=0`; they do not exercise a checked
capture. Raw structural inspection of the fixture parent and witness feature
resource suggests `ENABLE_FUNCTION_VALUES` (bit 89) and
`ENABLE_CAPTURE_OPTION` (bit 99) are set. This is **provisional**, not a
native authenticated feature decode; if confirmed, the function-value capture
path is potentially reachable and must not be dismissed. The scratch guard
stays in place as defense in depth. Proposed real closure/resource-group/
missing-layout/two-module fixtures are uncompiled and unrun, not evidence.

The independent read-only review identified blockers:

1. **Per-transaction read sets and error ordering are unproven.** Upstream
   `LazyLoader::load_layout_from_cache` replays `charge_module`, but for
   special-address or already-visited modules that can skip an actual module
   storage access. `WitnessState::ensure_no_extra` checks a batch-wide union,
   not the per-transaction read set. Identical public values do not prove the
   same read set or the same first error under invalid inputs and gas limits.
2. **Parallel Block-STM safety is unproven.** `StructKey` has no module
   version, invalidation/clear does not itself prevent a stale concurrent
   insert, and parallel validation checks captured module keys. A cache hit
   that skips a module read may not capture the version needed for validation.
   No incorrect accepted result has been demonstrated by the positive cases;
   the missing safety argument is the blocker.
3. **Module writes and environment scope matter.** The sequential block
   executor flushes layout entries after a module publish; the batch guest
   scans outputs and rejects module writes only after block execution returns.
   An accepted batch therefore contains no module write, but that alone does
   not prove identical error ordering or parallel read-set behavior. Cache
   entries must not escape their environment/interner/config identity or a
   module-version boundary.

Two possible later paths are: (a) guest-only enablement with the native cache
left off, after proving byte-equal sequential guest/native outputs for batches
without module writes and proving the same minimal witness or specifying and
validating a bounded authenticated witness rule for rows the cache-enabled
guest no longer reads; this is not permission to accept arbitrary extra rows.
Or (b) pursue an upstream fix binding cached
layouts to module versions with captured-version validation and safe concurrent
insertion/invalidation. Neither path is implemented or approved here.

### Guest-only enablement (path a), measured at 67ad617

Branch `perf/batch-layout-cache-guest` implements path (a) for the draft batch
guest only. `chain184_batch::GUEST_LAYOUT_CACHES` is a `cfg`-derived constant:
true for the RV64 zkVM target, false elsewhere. `execute_batch_inner` fixes the
process-wide setting to it before the VM environment exists and fails closed
if it was already fixed to another value. There is no environment variable or
runtime switch; the setting is part of the guest program. The converter keeps
`check_option_type=true` calls out of the cache (no lookup, no insert). Native
execution is unchanged and stays cache-off. This is still a measurement guest,
not proof eligible; the owner decision above is not overridden by this branch.

Cache-off is the guest built at 67ad617 (ELF SHA-256 `8ec7184e…5eefdf50`),
cache-on is the same tree plus the two commits (`450879d2…646e12c1`). Same
toolchain, flags, witnesses, transactions and pins; executor-only runs, no
proofs.

| Fixture | Cache off cycles / PGU | Cache on cycles / PGU | Cycle change | PGU change |
| --- | ---: | ---: | ---: | ---: |
| 1 payment | 33,692,666 / 40,336,108 | 33,450,817 / 40,107,547 | -0.72% | -0.57% |
| 10 payments + withdrawal | 83,005,441 / 87,401,758 | 77,453,830 / 82,066,853 | -6.69% | -6.10% |
| 100 payments | 534,241,837 / 519,416,540 | 478,261,623 / 465,572,239 | -10.48% | -10.37% |
| 1 payment + withdrawal | 39,215,119 / 45,680,532 | 38,511,327 / 45,013,441 | -1.79% | -1.46% |

At N=100 the difference is 55,980,214 cycles and 53,844,301 PGU, about
538,443 PGU per payment. All eight runs exit zero with 256 public bytes.
Public values are byte-identical between off and on for every fixture and
equal the retained `outbox-fix-e47e36e` values. The committed outputs digest
equals SHA3-256 of each retained full-state `outputs.bcs`, and the post root
and final version equal the full-state readback. The two withdrawal fixtures
differ from `final-batch-1d71844` only in the outbox root, in both variants:
that is the e47e36e outbox-index change, not the cache.

**Per-transaction comparison (blocker 1).** Two further guests carry identical
print-only instrumentation and differ only in the constant. For batch-1,
batch-10, batch-100 and batch-w1, cache-off and cache-on agree on every
transaction's status, `gas_used`, fee statement, write keys and write-op
hashes, event types and data hashes, and full output hash, including the kept
abort (code 204) at index 5 of 10 and index 50 of 100. The sequence of
witness reads (`WitnessState::get_state_slot`, in order, with repeats) is
identical in every per-transaction segment and before and after execution:
137, 456, 3,299 and 175 reads over 59, 71, 157 and 63 rows. The cache-on guest
reads exactly the rows the cache-off guest reads, in the same order, so the
existing minimal witnesses need no change and no witness rule is relaxed.

The block executor's own per-transaction read summary **does** differ. With
the cache on, every transaction after the first no longer records module
reads of `0x1::guid` (99 of 100 transactions at N=100), `0x1::aggregator`,
`0x1::optional_aggregator`, `0x1::string` (98 each), `0x1::function_info`
(98) and `0x1::coin` (1). Cache-off never records a read that cache-on lacks.
Cause: a layout miss loads each defining module through the module cache,
which records a module read; a hit replays `charge_module`, which skips
special addresses. These modules are already in the per-block module cache,
so no state row is skipped. In sequential mode the summary only feeds the
conflict-penalty block gas limit, which this executor does not configure
(`BlockGasLimitType::Limit`). Under Block-STM the same omission is the missing
captured module read of blocker 2.

**Negative cases.** The batch-100 payments were re-signed with per-transaction
`max_gas_amount` values against the unchanged parent and witness. One batch
scans 94 distinct limits from 3 to 429 gas units (a normal payment uses 434):
94 `Keep(OutOfGas)` with `gas_used` equal to each limit, the kept abort and 5
successes. A second mixes 29 out-of-gas transactions with 2
`Discard(MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS)` and 67
`Discard(UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION)`; each of those 67 reads
the `0x1::error` module row, which this witness does not contain (67 missing
reads of one row). In both, cache-off and cache-on agree on every status,
gas, write and event hash and on every witness read including the misses, and
both guests reject the batch with the same error
(`non-kept status in batch: Keep(OutOfGas)`, exit 1, no public values).

**Not covered.** No fixture reaches a checked-option layout call
(`option_bypass=0` everywhere); the bypass is exercised only by the native
mock-loader control, rerun against the committed converter. No closure,
resource-group-member, two-module same-name or missing-module layout case was
run. No batch contains a module publish (rejected after execution; the
in-block flush path is unexercised). Invalid signatures and wrong sequence
numbers are rejected before the VM runs and were not compared. A layout
error after admission was not constructed. Guest/native equality is the
digest check against retained native full-state outputs for the four positive
fixtures only. Blocker 2 is out of scope: native stays cache-off and parallel
safety is not claimed. No proof was generated; PGU is the SP1 6.10 executor
estimate. Evidence, both ELFs, the instrumentation patches and the comparison
script are in `batch-settlement-evidence/layout-cache-guest-67ad617/`.

## Ranked follow-ups (no savings or PGU asserted without an A/B run)

1. Profile and reduce repeated module metadata cache-key work and `memcmp`:
   the largest immediate edge is 234,986 steps/payment (4.38%), and total
   `memcmp` self time is 459,196 (8.57%). Avoid changing module identity,
   cache validity or equality; profile before and after. PGU delta unmeasured.
2. Reuse the signature-checked token without weakening admission. The measured
   c1a37c4 A/B above saves 20,845,291 cycles and 26,208,784 PGU at N=100 for
   this fixture. Preserve both fee-payer signed-message modes, early rejection,
   transaction identity and order, and all rejection semantics.
3. Test a batch-scoped public-key cache, preserving strict semantics. The
   sampled decompression-path fit is 108,753 steps/payment (2.03%)
   before cache cost; actual A-only saving is unknown. PGU delta unmeasured.
4. Prototype final-only root folding with full validation. All current root
   processing is 294,667 steps/payment (5.50%) inclusive, but the final root
   still costs work and intermediate commitments may be required. PGU delta
   unmeasured.
5. Investigate prologue and epilogue execution (783,038 and 757,510 inclusive
   steps/payment respectively) and repeated state observation. These paths
   enforce replay, gas, fees and state semantics; removing them is not an
   authorized optimization. No estimated achievable step or PGU saving.
