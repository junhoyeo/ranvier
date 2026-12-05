# CLMM hash_one::<&u16> caller attribution

Read-only analysis of TRACE_SAMPLE_RATE=100 stacks, not a new benchmark. Each
sample is counted once for its leaf, then its full parent chain is walked.
A verifier ancestor means a symbol whose owner begins with
`move_bytecode_verifier[` or `move_borrow_graph[` (including `<...` method
owners), not merely a generic type name containing those strings. Same cold
scratch guest, local fixture, no proof. 0-/2-tick guest outputs matched native.

| case | total samples | exact hash_one leaf samples | leaf % of total | leaf samples with verifier/borrow-graph owner ancestor |
| --- | ---: | ---: | ---: | ---: |
| 0 ticks | 1,296,935 | 201,603 | 15.545% | 201,603 (100% of this leaf) |
| 2 ticks | 1,427,505 | 211,128 | 14.790% | 211,128 (100% of this leaf) |

The exact leaf is `<std::hash::random::RandomState as
core::hash::BuildHasher>::hash_one::<&u16>` including compiler hash suffixes.
Nearest callers for the leaf (counts and % of all samples, ordered for 0 tick):

| immediate caller | 0 tick count / % | 2 tick count / % |
| --- | ---: | ---: |
| HashMap rehash, RawTable::reserve_rehash | 73,527 / 5.669% | 76,537 / 5.362% |
| HashMap<FunctionHandleIndex, FunctionDefinition>::insert | 52,419 / 4.042% | 53,811 / 3.770% |
| VMControlFlowGraph::new | 21,157 / 1.631% | 22,568 / 1.581% |
| VMControlFlowGraph::instr_indexes | 9,756 / 0.752% | 10,380 / 0.727% |
| VMControlFlowGraph::successors | 9,738 / 0.751% | 10,348 / 0.725% |
| VMControlFlowGraph::block_end | 9,706 / 0.748% | 10,378 / 0.727% |

The nearest verifier-owner ancestor (mutually exclusive choice per stack):

| verifier function | 0 tick count / % | 2 tick count / % |
| --- | ---: | ---: |
| CodeUnitVerifier::verify_module | 128,156 / 9.881% | 132,778 / 9.301% |
| control_flow::verify_function | 21,157 / 1.631% | 22,568 / 1.581% |
| locals_safety::verify | 16,333 / 1.259% | 17,311 / 1.213% |
| reference_safety::verify | 15,598 / 1.203% | 16,591 / 1.162% |
| DuplicationChecker::verify_module | 5,165 / 0.398% | 5,514 / 0.386% |

Other verifier descendants account for the remainder. Percentages are sampled
instruction share, not wall time or PGU, and stack attribution does not count
module verifier invocations or identify modules. Names are symbol-level and
inlining may affect ownership. The cold guest did not pre-mark modules. These
results show this specific hash leaf was entirely below verifier frames in both
samples; they do NOT prove that a warm-cache implementation will remove all of
it, and are not a predicted saving. Hashing/priming overhead, verifier-config
provenance, publication rules and cache behavior require independent evidence.
Compare matched cold/warm execution under identical inputs and exact outputs.

Trace paths and full provenance: `/tmp/defi-clmm-profile.md`.
