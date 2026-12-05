# Batched settlement guest: local profile and gas study

**Diagnostic, local execution only; no proof or proving benchmark.** Revision
`e2773b4`, base `79cb786`. Original measurement ELF SHA-256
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


## Ranked follow-ups (no savings or PGU asserted without an A/B run)

1. Profile and reduce repeated module metadata cache-key work and `memcmp`:
   the largest immediate edge is 234,986 steps/payment (4.38%), and total
   `memcmp` self time is 459,196 (8.57%). Avoid changing module identity,
   cache validity or equality; profile before and after. PGU delta unmeasured.
2. Remove redundant signature verification only if the existing verified
   transaction object can be safely passed through without weakening admission.
   `SignedTransaction::verify_signature` inclusive is 204,692 steps/payment
   (3.82%); it includes verification work, not a demonstrated elimination
   saving. Preserve both fee-payer signed-message modes and all rejection
   semantics. PGU delta unmeasured.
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
