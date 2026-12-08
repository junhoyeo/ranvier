<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Attempt-owned proving-work context

**Proposal only.** This does not implement hooks, select production weights or
limits, authorize a profile, or establish a proving bound. Wait for #238's AMM
guest parity at the exact selected tip before integrating with its lab path.
The shared native/guest path and verifier provenance remain unqualified for
production. The independently authenticated canonical execution spec, never a
witness, supplies the eventual work policy.

## Proposed ownership and interface

One invocation owns one `AttemptContext`; no global or thread-local meter. A
single sequential transaction borrows it, and postchecks borrow the same
context and fresh witness. The following signatures describe the intended
boundaries, not existing Rust APIs:

```rust
struct AttemptContext<'spec> { /* private, execution-owned state */ }
struct TxContext<'attempt, 'spec> { /* exclusive attempt borrow */ }
struct PendingAttempt<'spec> { /* attempt, fresh witness, staged results */ }
struct ClosedAttempt<'spec> { /* private, bound to this attempt and witness */ }
struct ModuleAccessToken<'attempt> { /* private, bound to attempt/tx/id/kind */ }
struct ResolvedPresent<'attempt> { /* private, same authenticated view */ }
struct ResolvedAbsent<'attempt> { /* private, authenticated absence proof */ }
struct AuthorizedCodeUse<'attempt> { /* private, bound to the same ID/view/generation */ }
enum LookupResult<'attempt> { Present(ResolvedPresent<'attempt>), Absent(ResolvedAbsent<'attempt>) }

impl<'spec> AttemptContext<'spec> {
    fn new(spec: &'spec TrustedWorkSpec) -> Result<Self, Error>;
    fn precharge_batch(&mut self, event: BatchEvent) -> Result<(), Error>;
    fn begin_tx<'a>(&'a mut self, index: u32) -> Result<TxContext<'a, 'spec>, Error>;
    fn seal_for_postchecks(self, /* same fresh witness, staged output and roots */)
        -> Result<PendingAttempt<'spec>, Error>;
    fn discard(self, cause: Error) -> DiscardedCandidate;
}
impl TxContext<'_, '_> {
    // Raw module-access/first-use events are not accepted by this interface.
    fn precharge(&mut self, event: NonModuleEvent) -> Result<(), ChargeFailure>;
    fn begin_module_access(&mut self, id: &ModuleId, kind: AccessKind)
        -> Result<ModuleAccessToken<'_>, ChargeFailure>;
    fn finish(self, disposition: TxDisposition) -> Result<StagedTxReceipt, Error>;
}
impl<'attempt> ModuleAccessToken<'attempt> {
    // Performs the lookup under this token's bound attempt, transaction, ID and kind.
    fn resolve(self, view: &'attempt AuthenticatedIndex) -> Result<LookupResult<'attempt>, Error>;
}
impl<'attempt> ResolvedPresent<'attempt> {
    // The identity and generation come from the same authenticated view.
    fn precharge_code_use(self) -> Result<AuthorizedCodeUse<'attempt>, ChargeFailure>;
    fn finish_metadata_only(self) -> Result<(), Error>;
}
impl ResolvedAbsent<'_> {
    fn finish(self) -> Result<(), Error>;
}
impl<'spec> PendingAttempt<'spec> {
    fn observe_and_close(self, /* authorized observations */) -> Result<ClosedAttempt<'spec>, Error>;
}
impl ClosedAttempt<'_> {
    fn finalize(self) -> Result<AttemptReceipt, Error>;
}
```

`TrustedWorkSpec` represents independently authenticated, validated policy;
its production construction and calibration are not implemented.
`AuthenticatedIndex` contains authenticated parent and validated committed
overlay entries; lookup binds the returned result to the exact requested ID,
access kind, attempt and transaction epoch. The context keeps an in-flight
and fatal-error latch: unresolved, forgotten, stale or unknown accesses block
transaction finish and attempt closure even if a caller ignores an error.
Correctness must not depend on `Drop`, which cannot run after process abort.
Resolution must reject the wrong view or generation, and a code-use token
cannot be completed as metadata. After precharge, code execution uses the
returned authorized handle; it must not perform an unchecked second lookup.
Ignored provenance/invariant errors poison the attempt; a legitimate OOG
requires its explicitly specified consumed disposition and cleanup instead.
A proven-absent result remains distinct from an unknown opening. The closure token has private construction and
must be bound to the specific fresh witness and attempt; a token from another
attempt, an earlier closure, or before all authorized observation reads cannot
finalize it. `observe_and_close` must encompass the full approved observation
set and `ensure_no_extra`, with no later reads allowed. A borrow-based or
opaque identity design must enforce that relationship; a caller-provided
boolean or public token constructor does not. The signatures and error mapping
remain subject to integration review.

The context owns a **consensus candidate meter**. A separate **host-only
attempt guard** surrounds the local proving attempt; it is not an input to
the deterministic guest context. Candidate charges and outputs are provisional until all
consensus checks pass. The host guard limits local retries and physical work;
it is not a consensus charge and cannot select a transaction result or change
proof validity. Its exhaustion may stop local construction without publishing
an accepted result; that is a liveness limit, not a consensus rejection. Deterministic
protocol limits and transaction outcomes come only from the pinned consensus
rules. Record failed attempt consumption without implying that it was billed.

The current core meter at `e5c02e6` mutates on each accepted event, retains
prior charges, and has no transaction checkpoint. Implement bounded candidate
journaling with atomic commit/discard, including first-use and precompile
counts. On batch-split or postcheck failure, discard provisional VM effects
and candidate changes, retain host attempt costs separately outside this
consensus context, and use **whole-scope replay**
from the authenticated parent in a fresh scope if needed. Do not reuse a scope
whose cache, overlay or witness audit was affected by an abandoned attempt.
Bound and precharge the journal, replay and bookkeeping themselves. A kept
abort retains the work and first-use attribution specified by consensus while
rolling back body writes; a failed publish within an included transaction
retains its full non-refundable precharge. A discarded candidate must not bill
the payer merely for an unsuccessful inclusion attempt. Exact transaction OOG, cleanup, batch split and host retry rules are
still unresolved.

## Deterministic module accounting

At `e5c02e6`, core `ModuleAccess` charges each logical lookup, including
metadata and proven absence. `FirstUse` is once per exact `ModuleKey` in a
batch: authenticated address, canonical bounded name, byte hash, and committed
logical generation. It rejects duplicate events and does not expose a public
membership query. Charge the flat access before the authenticated index lookup;
then charge first-use before the first deterministic semantic code/body use
for the committed module version, regardless of actual process cache state;
a metadata-only probe does not mark first use. The module bytes, hash and
generation come from that same authenticated view, not caller-chosen values. Use a staged access token and a core-owned controlled first-use query or
transition; do not mix raw and combined APIs or maintain an unsynchronized
second first-use set. The tentative combined helper is not sufficient because it
requires a key after lookup and can mark first use too early. A rejected charge
must not claim the key. Staged or aborted publication work requires its
own precharges; a successful commit updates overlay generation. Neither
process-local cache hits nor verifier cache generation define consensus work.
Unknown witness openings are not proven absence.

## Call-site plan and unresolved ordering

The following are snapshot references, not integration claims:

1. #238 `9a3a957`, `proofs/lab-open-user-publish/src/main.rs:28–34,81–83`:
   create the attempt before input is read. The current SP1 `read_vec` allocates
   before the length check. A bounded transport or equivalent independently
   pinned bootstrap limits must precede input allocation. Charge bounded input
   scanning, bytes, rows, nodes, index construction, hash and allocation work
   before it occurs. `WitnessState::new` in #236
   `crates/ranvier-aptos-executor/src/authenticated_state.rs:187–210` currently
   decodes before checking row count; bound declared lengths before reservation.
2. #237 `de84184`, `crates/ranvier-aptos-executor/src/lab_publish_batch.rs:
   52–94,107–123`: precharge signed bytes and bounded parsing before decode,
   then intrinsic and authenticator work before signature verification.
   `AuthenticatedParent::from_witness` builds the strict inventory before
   `checked_batch`; meter its hashes and authenticated present/absent metadata.
   Today all signatures are checked before the VM executes any transaction.
   Decide whether signatures are a separately metered admission phase or the
   flow can be restructured without changing results; one live `TxContext`
   cannot simultaneously span all signatures and later sequential execution.
3. #236 `36b9030`, `crates/ranvier-aptos-executor/src/vm.rs:442–495`:
   pass context through config preflight, scoped sequential execution, fresh
   witness and output/root validation. The independently pinned lab config and
   parent-validity assumption are not production authority. Charge before
   expensive operations, not after returned `TransactionOutput`.
4. #236 `patches/aptos-block-executor-verify-once/src/executor.rs:2320–2344,
   2379–2410,2638–2664` at `c489e47`: begin each logical transaction before
   execution; stage results and charge/validate publication evidence, hashes,
   metadata and required work before advancing the attempt-local overlay. The
   current executor advances this overlay before its infallible observer, and
   root/postvalidation happens later. Attempt-local overlay visibility is needed
   for the next transaction but is not durable commitment; no accepted batch or
   durable state is published until all postchecks and witness closure pass.
   Integrate real VM gas/native/storage callbacks and postchecks under the same
   context. Native and guest must derive identical events irrespective of cache
   state. The current APIs do not provide this propagation.
5. Output roots are validated in the lab path, but AMM observations and witness
   closure can occur after it returns. Keep `PendingAttempt` alive through all
   authorized reads and close it only afterwards; no accepted receipt before
   successful closure and all reserved finalization work.

VM native function callbacks may be inlined into cached modules. **Never capture
an attempt `Arc` in native registration closures**: a cached module could retain
one attempt and charge a later execution to stale state. Resolve the current
context fallibly through the active session, or prove modules carrying callbacks
are attempt-local with their entire cache lifecycle. Missing context fails
closed; it must not silently run unmetered. A `SessionListener` is not a
transaction commit signal. Commit only after the actual executor's outcome,
publication bijection, overlay and output checks succeed.

## Qualification required

Resolve stable semantic event definitions, tx OOG versus batch-limit precedence,
forced-input and empty-batch behavior, mandatory cleanup reserves, authenticated
spec/config binding, native input units, module and proof size bounds, host
retry policy, and all read/write/native/precompile/allocator coverage. Bound
physical work even when logical accounting coalesces a cache access. Include
panic/abort and partial-work handling; a process abort cannot run a destructor.
Test native/guest equality of events, gas, statuses, outputs and roots; cold and
warm caches; exact caps, overflow, signature and verification failure, OOG,
rollback, split/replay, staged and upgraded modules, absent versus missing
witness, cross-attempt callback leakage, stale closure tokens and failure after
observation. Test a forgotten unresolved token, wrong-key result, nested lookup
across a phase change, same root with a different attempt, and optional or extra
observations that could otherwise satisfy closure. The measured arithmetic ratios and experimental fit in
`PROVING-WORK-INTEGRATION.md` are not calibrated production coefficients or
proof-resource bounds.
