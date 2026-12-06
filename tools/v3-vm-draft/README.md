# Inert v3 VM ABI draft

This is **not an executable refund integration**. The diagnostic opener pins
the exact local genesis bytes and checks its module/config hashes; it exposes no
execution method. Its byte hash authenticates all state and metadata but the VM
does not independently recompute the sparse-Merkle root. The adapter separately
checks the root. There is no v3 selector or VM call site, and no v3 profile is
qualified by this patch. Legacy VM behavior is unchanged.

`python3 tools/v3-vm-draft/prepare.py <aptos-checkout-at-e33e3c1> <new-output-dir>`
disables Git replacement refs, verifies the pinned commit tree and every extracted
source blob, resolves workspace inheritance with `resolve.py`, applies the
contextual patch, and verifies the generated tree digest. It reads Git objects,
not the checkout worktree. Workspace dependency features and dev-dependencies
are preserved, but this is not a locked Cargo build graph. Workspace-root patches,
lockfiles, feature unification, and generated output integration have not been
qualified. The generated directory is not selected by any Cargo manifest. Do not
use a caller-selected path or chain ID as a substitute for authenticated profile
admission. No claim is made that the generated VM tests compile.

The patch also copies the tested per-key metadata observer into the VM as an
uncalled private module. It adds uncalled helpers for native metadata reads,
checked fee bounds and comparison of charged and final footprints. Their
readers still require authenticated prestate. Aggregator-v1 writes and deltas
are rejected until their dedicated resolver read is integrated. An optional
post-squash check and required/ready session states are present, but no execution
path selects the required state or sets its charged snapshot, so they do not
activate. Invariant errors can enter upstream kept-failure cleanup,
which currently creates an unguarded session; the optional guard is therefore
not transaction-wide protection. A future v3 path must require charged state in
every cleanup session and discard accounting mismatches without falling back to
an unguarded epilogue. D/R derivation in the VM flow, failure cleanup, native
graph selection, and authenticated admission remain unimplemented. This patched
VM has not been compiled or tested.
