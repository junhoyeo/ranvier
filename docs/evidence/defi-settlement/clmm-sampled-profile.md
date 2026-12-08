# Scratch CLMM: sampled execution profiles

Baseline scratch guest, single real signed swap per execution, no proof. 0 and
2 initialized ticks, guest exit 0, output exactly byte-equal to independent
native output. SP1 mock execution cycles: 129,693,403 and 142,750,479. The
guest prints an insecure RNG warning. Root and full provenance are in the
scratch README; delayed fields were explicitly disabled in authenticated state.

Sample rate 100 instructions, giving 1,296,935 / 1,427,505 sampled stacks. All
percentages below use *total* samples as denominator, not interpreter samples.
This is sampled symbol attribution, not measurement of proof cost, wall time,
or a partition of logical costs. Native Rust stack frames do not expose Move
function names. Inlining and generic monomorphization obscure some costs.

## Largest exclusive sampled leaf symbols (% of total)

| Symbol or group, exclusive leaf | 0 tick | 2 ticks |
| --- | ---: | ---: |
| RandomState::hash_one::<&u16> | 15.545 | 14.790 |
| memcpy | 6.158 | 5.963 |
| SipHasher::write | 3.728 | 3.584 |
| HashMap<FunctionHandleIndex,...> | 3.310 | 3.142 |
| RawTable<FunctionHandleIndex,...> | 3.164 | 3.005 |
| __rust_alloc | 2.102 | 2.069 |
| VMControlFlowGraph::new | 1.934 | 1.868 |
| memcmp | 1.925 | 1.852 |
| DefaultHasher::write | 1.776 | 1.731 |

These leaves can be reached under verifier, loader, or other callers; e.g. the
hashing and memcpy rows are not independent evidence of CLMM arithmetic cost.
Full symbol strings and more leaf rows are in `sampled-traces/summary.json`.

## Conservative interpreter-related self-symbol buckets

We assigned each *leaf* to at most one owner-name category, matching concrete
Rust names, independent of inclusive stack categories. These are visible
self-symbol samples only, not complete costs of the named operation:

| Leaf symbol category | 0 tick | 2 ticks |
| --- | ---: | ---: |
| Frame::execute_code* loop self | 1.197% | 1.787% |
| runtime_type_checks owner self | 1.215% | 1.890% |
| named gas-meter/charge owner self | 0.799% | 1.171% |
| other named Frame methods self | 0.181% | 0.269% |
| named VM value/vector methods self | 1.131% | 1.479% |
| U256::checked_mul leaf alone | 0.0368% | 0.0379% |

The dispatch-loop row includes inlined loop work, not just dispatch. Other
Frame methods include type lookups and frame creation; it is not pure call
frame cost. Value/vector symbols include gas size visitors, references, and
arithmetic and are not pure struct/vector operations. The U256 leaf is only
one visible method; compiler builtins and inlined u128/u256 work are omitted.
Generic memcpy/memmove cannot be identified as operand stack, locals, or other
copies without additional context. Per-instruction metering, stack/locals
copying, exact call-frame cost, full u128/u256 arithmetic, struct/vector costs,
and CLMM full_math/sqrt_price_math/swap_math/tick_math/liquidity_math are
therefore unresolved. Instrument the Move VM/interpreter to distinguish them.

For context only, broad overlapping inclusive Rust-stack substring flags were:
verifier/borrow graph 70.19% / 67.60%; loader/deserializer/bounds 91.92% /
92.31%; config/gas 2.10% / 2.10%; witness/BCS 5.78% / 5.58%; and
signature/prologue/epilogue 57.96% / 52.64%. Generic type names may inflate
matches and calls nest across categories. None is an exclusive breakdown.

## Warm-up applicability and savings

This CLMM baseline did **not** prewarm any module verification hashes. The
profile supports investigating verifier reuse because a large fraction of
sampled stacks include verifier frames. It does not establish which modules
were verified or how often: the profiler lacks module ID/call-count events.

A separate scratch warm variant is prepared but unbuilt/unmeasured. It marks
all authenticated parent module hashes as verified. Root authentication alone
does not establish prior bytecode verification, verifier configuration, or
accepted publication provenance. The variant assumes that evidence; it is
unsound as production admission. Its output-module-write rejection is not a
proof that same-byte or intra-range publishes were verified. A deployable
variant needs accepted-genesis/publish induction, pinned matching verifier
configuration provenance, full verification on in-range publishing, and tests.
See `proofs/clmm-signed-warm/EXPERIMENT.md`.

**No quantitative savings estimate is justified yet.** The inclusive verifier
percentage is neither removable work nor a causal upper bound for an actual
cache scheme. An honest estimate requires a warmed build and matched cold/warm
runs on identical input/root, exact native output parity, and separate verified
publication/config negative controls. Warming also incurs hashing overhead.

## Artifacts and method

Traces: `/Users/junhoyeo/ranvier-worktrees/clmm-signed-measure-scratch/scratch-artifacts/sampled-traces/ticks-{0,2}/trace.json`.
Trace SHA256 0 `378fa165254c4bc993c2a4e051f0c14c003378a7ccd41c07a82ed253659d06df`,
2 `7bab2c40b9e8b0a44215613a04b38037a1c9f06f9ea1b5e101822081bff9f390`.
Profiler SHA256 `cdb2dc30b6ba588db8ecf36e12d50dd0fb097b9a412e9ba8aac4ef576704d4c4`;
ELF SHA256 `e20357e983119677201b8e97bdfb588a9c7d715ea2d852585111f8a5231c7f74`.
Full results, matching patterns and traces are retained in that scratch folder.
