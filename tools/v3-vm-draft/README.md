# Inert v3 VM ABI draft

This is **not an executable refund integration**. The diagnostic opener pins
the exact local `144082c3` secondary-holder genesis bytes and checks its
module/config hashes. The VM does not independently recompute the genesis
sparse-Merkle root; the adapter checks it separately. Public preview and commit
methods are explicitly non-authoritative. The normal diagnostic gate pins the
owner-approved synthetic publication and five byte-audited refund cases. Within
`RootCheckedDiagnostic`, control is available only through a post-abort fork,
so the original runner stays there for a later independently audited OOG case.
This fork isolation does not apply to raw `DiagnosticExecutor`: direct use is
non-authoritative and can advance its own state with the pinned control. No
production profile is admitted.
Generic legacy VM construction retains the upstream path.

`python3 tools/v3-vm-draft/prepare.py <aptos-checkout-at-e33e3c1> <new-output-dir>`
disables Git replacement refs, verifies the pinned commit tree and every extracted
source blob, resolves workspace inheritance with `resolve.py`, applies the
contextual patch, and verifies the generated tree digest. It reads Git objects,
not the checkout worktree. Workspace dependency features and dev-dependencies
are preserved. The generated path is selected only by the isolated diagnostic
workspace described below; legacy root and standalone executor graphs are
unchanged. This graph is locked but not qualified for execution or admission.
Do not use a caller-selected path or chain ID as a substitute for authenticated
profile admission. No claim is made that the generated VM unit tests compile.

The isolated diagnostic workspace points to the prepared `generated/aptos-vm`
member. Its lockfile is separate from the root and standalone executor locks.
It was resolved from the standalone lock and retains its overlapping registry
versions, except that unused `mio 0.8.11` drops out. Thirteen registry names
also gain additional versions, so the graphs are not equivalent. The 886-package
lock has 124 package names absent from the standalone lock; the added graph
includes the VM's dev dependencies, notably `aptos-language-e2e-tests`. There is one
path-sourced `aptos-vm`, and the Aptos Git dependencies remain at e33e3c1.
`cargo metadata --locked` resolved successfully. At commit `5d92356`, the
patched VM compiled and the older primary-holder genesis passed both diagnostic
checkers in a locked test. That result does not test the new secondary pins,
refund execution or VM unit tests.
Prepare the generated VM at the manifest's relative path and run tests at the
exact pushed tip with `--locked`.

The patch also copies the tested per-key metadata observer into the VM as a
private module. The draft diagnostic cleanup path calls its helpers for native
metadata reads, checked fee bounds and charged/final footprint comparison. Their
readers still require authenticated prestate. Aggregator-v1 writes and deltas
are rejected until their dedicated resolver read is integrated. The preview
contains a private diagnostic VM constructor call after the empty allowlist check;
it requires a private capability and marks epilogue sessions as requiring charged
state. Draft success and failure
cleanup paths capture metadata, call the v3 ABI, and check the post-squash map;
diagnostic invariant failures are discarded rather than reentering kept cleanup.
The state-owning single-transaction preview is non-authoritative. Its exact
parent/signed-hash/step allowlist contains the reviewed publication and five
reviewed refund cases; no OOG or execution-limit transaction is pinned yet.
Step-specific actor pairs, positive gas price, expected outcomes and Ed25519
fee-payer authenticators are checked separately. Future approved steps also
require exact expected module/registry or slot operations and nonzero deposit,
refund or control effects. These are diagnostic assumptions, not exact fixture
qualification: fresh publication assumes registry creation, publication deposit
is aggregate rather than module-specific, control assumes positive growth, and
the refund bound does not by itself prove the exact earlier deposit. First create
may also create the sender account, and its principal is tracked separately. The actual
fixture expectations must be pinned and tested before qualification. A kept
output stages a private successor without advancing current state. Direct commit
does not validate its root. The separate `RootCheckedDiagnostic` wrapper stages
one output, replays it and checks the complete successor/root before commit; it
is diagnostic-only and untested with signed inputs.
The draft rejects table/raw writes, multisig, lazy-account abort hooks and writes
outside a narrow key allowlist. It checks full typed escrow authority fields,
raw secondary-holder and payer flows, and exact escrow deltas. The secondary
fixture bytecode is pinned to the same-host CLI/Rust BuiltPackage match. These
checks are untested and do not audit capability confinement or authorize
production execution.
These restrictions may block valid diagnostics. The wrapper's internal replay
and root consistency check do not establish an externally expected successor
root or an authorized sequence. Fixed synthetic issuance is staged in two
two-record batches, each actor receiving 1,000,000,000 raw rao with refund=receiver
and indices 0–3 in publisher/creator/create-sponsor/delete-sponsor order. These
public diagnostic amounts are nonredeemable. The owner approved pinning the
same-host `45180d13` candidate after an independent byte-level audit; the runner
requires all reviewed parent/output/next hashes and both boundary roots for each
record. The audit is not independent VM execution or L1 evidence. The VM checks
the independently computed Consumed prefix before and after each record, plus
earlier actor store stability. `capture_issuance` is a non-authoritative raw
preview; its `issuance-N.post-parent.bcs` files are poststates. Output encoding
rejects in-memory auxiliary data or write-set hotness because upstream BCS omits
those fields. A fixed-input publication candidate ran at `499bbe92`, and its
bytes were independently audited; the owner approved its diagnostic pins. This
is not independent VM execution, an L1 claim or production authority. The
capture driver creates its output directory only after preview succeeds, so an
earlier error produces no artifacts; preserve the separate stderr log. A separate
private candidate clone may stage the six fixed fixture cases, root-check each
output before advancing only that clone, and fork OOG/control from one post-abort
parent. The current max-iteration branch is a separate execution-limit case:
the observed VM outcome is `EXECUTION_LIMIT_REACHED` and the transaction is a
kept miscellaneous error. A true out-of-gas branch remains disabled until its
budget is derived from the pinned gas schedule and reviewed. The owner approved
one fixed non-authoritative max-gas-5 zero-iteration trace; its source records
the finished user slot bytes and original post-payload charge calls without
extra charges or resolver reads. Its armed VM is private to a single observer
call with a fresh trace and fixed parent recheck. It records storage processing
as `storage_outer` only, not a proven inner debit. The driver retains raw binding
hashes and reports inconclusive unless the actual append, one terminal allowed
post-payload OOG charge, kept OOG, no committed slot change, zero principal and
root-consistent output are all observed. Root consistency is not an independently
expected root. It is unbuilt, unrun and not an OOG pin. Candidate
execution does not authorize or mutate the approved runner;
each result needs independent audit and owner approval before normal-step pins.
The source-only fixed-case driver and adjacent signing helper are copied from
`331d2dd6`; a failed run may leave a partial output directory, so preserve the
separate logs and never infer success from directory existence. The five-case
pins use the independent byte audit `refund-dc929b27-a-partial-independent-audit/
audit.json` (SHA-256 `414b2a18fa44eba6421b8a0d6824557170f12333919bfbb3844c1c79eb283177`).
The audit's per-row `supply` value is constant, not a measurement: the separate
supply evidence comprises an unchanged 0xa supply key and two direct reads at
4,000,000,000 rao. The pins are not independent VM execution, L1 evidence, or
production authority; replay and negative tests of this exact tip are pending.
