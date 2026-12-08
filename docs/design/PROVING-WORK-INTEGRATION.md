<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Proving-work integration and calibration proposal

**Research proposal, not a production limit.** The existing meter is inert,
its spec section cannot finalize, and native/guest hooks are not integrated.
The numbers below are observations and an explicitly experimental arithmetic
comparison, not a proving bound, admission policy, fee, or authorization to
open deployments.

## Shared execution hooks

The shared adapter and strict module scope are separate, changing branches;
this describes proposed integration points, not qualified behavior. The
reviewed snapshots were #229 `5543bf0` and #236 `c489e47`. Recheck all paths
and line locations against the actual integrated commit before implementing.
The canonical `ExecutionSpec` v1 is owned by the open-deployments workstream and
must be obtained from independently pinned configuration, never from a witness.
Its work section remains placeholder/fail-closed until all semantics, hooks,
coefficients and limits are qualified.

1. **Before decoding and witness authentication.** The current diagnostic
   adapter receives an already constructed `WitnessState` and decodes signed
   batch input before any proving-work budget. Its caller must enforce the
   budget before `read_vec` and `WitnessState::new`, not after those allocations.
   Enforce independently pinned bootstrap byte/count/nesting/allocation caps
   before allocation. Precharge bounded input scan, witness bytes, rows,
   proof nodes, hashes, index construction and fixed setup before the expensive
   work. Protect the pre-scan itself. Malformed, duplicate, redundant, oversized
   and unused openings must not escape the attempt-resource budget.
2. **Before transaction work.** Reserve intrinsic work before signature checks
   and VM entry. Dynamic bytecodes, natives, input-dependent sizes, resource
   access, module access, first use, allocation and precompile events must be
   emitted from shared native/guest semantic hooks with deterministic ordering,
   independent of process-local caches. A per-module access is flat; first use
   is keyed by authenticated exact ID, effective bytecode hash and committed
   generation, not a process-local cache-generation counter. Count repeated
   metadata/absence lookups. The present core meter
   does not enforce event timing, cardinality or authentication. Dynamic OOG,
   rejected intrinsic inputs and reserved cleanup need explicit consensus and
   fee behavior; do not rewrite VM outputs after execution.
3. **Before publication.** Bounded parsing obtains module bytes and structural
   counts; its own work must be bounded and prepaid. Before each verifier call,
   charge the full non-refundable per-module fixed/byte/function/dependency/
   handle amount, including failure. The pinned config must require full
   verification and equal finite function/module meter limits. Bound separate
   deserialization, other verifier passes, native checks, linking, upgrade
   compatibility and staged hashes; verifier-meter units alone omit them.
4. **Before commit/finalization.** Bound and precharge publication evidence
   bijection, create-vs-upgrade metadata, forced read-before-write, root/proof
   updates, output commitment and cleanup. Index present and proven-absent
   witness openings distinctly; unknown is an error. Bind immutable bytes,
   metadata, ID, root, config and overlay generation. The BTreeMap avoids
   collision-dependent lookup but does not by itself bound repeated probes or
   construction. Keep VM writes and overlay staged until all checks succeed.
   Complete the fresh per-attempt audit closure after all final observation
   reads. Commit the accepted output and qualified overlay atomically. Retain and
   separately bound prepaid attempt-resource work even when VM effects roll
   back; physical work cannot be undone. Batch-cap overflow closes/splits a
   batch before acceptance; it must not reclassify a transaction merely because
   it arrived near the end. An item that cannot fit an empty batch must be
   explicitly rejected or handled by the forced-input policy, never retried
   without bound. Forced-input reservations and
   mandatory deposits must fit the same independently pinned batch envelope.

Required acceptance tests include exact caps and overflow, native/guest event
and output parity, warm/cold caches, malformed and missing vs absent witnesses,
repeated probes, aliased/stale entries, in-batch upgrades and aborted publishes,
OOG/cleanup, batch split and forced-input replay. A BTreeMap lookup or a hash
commitment alone does not make any of these paths bounded or sound.

## Proposed charge decomposition

1. **Per-transaction intrinsic work by authenticator type.** Charge signatures,
   admission and bounded prologue/epilogue/cleanup separately from Move body
   work. Historical #187 `dc51737` measured 33,443,404 clocks / 40,087,490
   PGU for one payment and 531,749,589 / 517,578,724 for 100; the 100 case
   contains one kept abort. The endpoint differences divided by 99 are
   5,033,395.81 clocks and 4,823,143.78 PGU per added payment in those two
   fixtures. These slopes include VM body, state/root and other marginal work;
   they do **not** isolate authenticator or fixed transaction cost. No
   authenticator-specific coefficient is measured here.
2. **Witness, reads/writes and roots.** Charge authenticated witness bytes,
   rows and proof nodes once at batch load, then canonical logical reads,
   writes and state-root work by bounded sizes and operations. #187 reports
   59 rows / 186,874 bytes for N=1 and 157 rows / 267,555 bytes for N=100.
   Both batch size and witness shape changed, so this does not isolate a
   per-byte or per-read cost. Reserve separate work for absent proofs, overlay
   updates, metadata and final output commitments.
3. **Move body and publication.** Charge each bytecode/native/size and logical
   allocation via the same native/guest rules, plus the non-refundable
   structural publish precharge. The direct-call experiments below measure
   only three workloads; they omit signed transaction and full settlement work.
   For contrast, [#208's assumption-only warm CLMM swap batches](https://github.com/junhoyeo/ranvier/blob/0744994e2f497355e025cada66550e3a580bfd48/docs/evidence/defi-settlement/measurements.md) measured
   39,298,383 / 143,578,427 / 1,190,459,940 clocks and
   44,434,888 / 131,033,422 / 1,002,442,519 PGU at N=1/10/100. The 1→100
   endpoint increase is about 11,627,894.52 clocks and 9,676,844.76 PGU per
   additional swap. Its guest and workload differ from #187, its parent roots
   are caller-supplied, and it is not a settlement proof. Neither observed
   slope is a safe transaction charge or general bound.

The payment fixture's gross fee includes refundable storage principal; it is
not all prover revenue. Neither the decomposition nor a cross-fixture ratio
establishes fee coverage. Per-authenticator costs, proof/path-size costs, each
native and verifier path, failed/OOG work and real transaction fee effects
remain unmeasured under one qualified guest.

## Measured anchors and an experimental calculation

The twelve direct-call guest cells in
[the real-gas evidence](../evidence/proving-work-real-gas-61c133a.md) are from
`61c133a`: N=0/1/10/100 for arithmetic, vectors and SHA3. Their largest
observed whole-guest clocks/internal-gas ratio is 77.8108 (arithmetic N=0),
and largest PGU/internal-gas ratio is 69.4018. The denominator is only loader
plus entry-body internal gas; the numerator includes whole-guest setup. One
external gas equals 1,000,000 internal units in this fixture, but external
rounding and real transaction charges are not represented. SHA3 N=0 has a
different record/output size from N>0. These ratios are not a worst-case bound.

For transparency, here is a deliberately **non-production fit** to just these
twelve cells. The maximum observed N=0 total is 9,864,591 clocks and 8,797,440
PGU. Across each workload's N=0→1/10/100 differences, the largest observed
incremental clocks/internal-gas ratio is 2.3275 (SHA3 N=1), and the largest
PGU/internal-gas ratio is 2.0333 (same cell); both are rounded upward here.
The integer coefficient 3 is the ceiling of both maxima, not an approved
proving-work price. For these cells only, the following two formulas exceed or
equal every observed whole-guest total, with `G` the *total* direct-call
loader+body internal gas (thus double-counting some setup):

```text
experimental_clock_estimate = 9,864,591 + 3 * G
experimental_pgu_estimate   = 8,797,440 + 3 * G
```

These are not consensus coefficients. A new operation or state can exceed
them; no held-out set or algorithmic upper bound has been shown. Applying them
to a batch or a different guest is an unverified extrapolation.

As a **comparison only**, historical #187 tip `dc51737` reported a 100-payment
diagnostic batch at 531,749,589 RV64 clocks and 517,578,724 PGU, including one
kept abort; it was not a batch proof or memory measurement
([status](../STATUS.md)). If one hypothetically uses those historical totals as
`B_clock` and `B_pgu`, the arithmetic gives:

```text
floor((531,749,589 - 9,864,591) / 3) = 173,961,666 internal units
floor((517,578,724 - 8,797,440) / 3) = 169,593,761 internal units
minimum                                      = 169,593,761 internal units
```

This is approximately 169.593761 external units at the fixture's scale before
rounding. It is **not** a candidate admission limit: the historical batch and
synthetic direct-call guest have different programs, state, contexts and
overheads, and gross transaction gas includes work and fees absent here. At that hypothetical value, the formulas leave 13,103,715 clocks and 1 PGU
below those historical references; this is not measured safety headroom.
No claim of proof feasibility, fee coverage or supported payment throughput follows. A real cap
requires an explicit resource/SLA target, complete bounded paths and conservative
coefficients validated on held-out adversarial batches and qualified proofs;
until then the spec must remain unfinalized.
