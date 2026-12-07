# Inert v3 VM ABI draft

This is **not an executable refund integration**. The pinned `8a6d2b9`
genesis and primary-holder framework predate the reviewed `0d00843a`
secondary-store design and cannot qualify that design. Fresh framework, genesis,
host and guest artifacts and pins are required before any activation.

The diagnostic opener pins
the exact local genesis bytes and checks its module/config hashes; it exposes no
execution method. Its byte hash authenticates all state and metadata but the VM
does not independently recompute the sparse-Merkle root. The adapter separately
checks the root. The internal v3 VM call sites are reachable only from the
uncalled crate-private diagnostic step; no v3 profile is qualified by this patch.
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
patched VM compiled and the fixed genesis passed both diagnostic checkers in a
locked test. That test did not exercise refund execution or VM unit tests.
Prepare the generated VM at the manifest's relative path and run tests at the
exact pushed tip with `--locked`.

The patch also copies the tested per-key metadata observer into the VM as a
private module. The draft diagnostic cleanup path calls its helpers for native
metadata reads, checked fee bounds and charged/final footprint comparison. Their
readers still require authenticated prestate. Aggregator-v1 writes and deltas
are rejected until their dedicated resolver read is integrated. A private,
currently uncalled diagnostic VM constructor requires a private capability and
marks all epilogue sessions as requiring charged state. Draft success and failure
cleanup paths capture metadata, call the v3 ABI, and check the post-squash map;
diagnostic invariant failures are discarded rather than reentering kept cleanup.
A state-owning single-transaction preview remains crate-private and uncalled.
The exact-signed-transaction hash allowlist is empty, so no signed transaction
is accepted; candidate actor pairs and Ed25519 fee-payer authenticators are
checked separately. A kept output stages a private successor without advancing
current state; no commit API exists until a root-checking harness is wired.
The draft also rejects table/raw writes, multisig, lazy-account abort hooks and
writes outside a narrow diagnostic key allowlist, and checks escrow deltas. It
checks the fixture bytecode against the same-host CLI/Rust BuiltPackage match;
this is diagnostic evidence, not independent compiler or production authority.
These restrictions may block valid diagnostics. Successor-root validation,
fixed issuance setup and real failure-flow tests remain unimplemented. The
locked genesis-only test does not qualify those paths.
