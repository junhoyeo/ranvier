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
are rejected until their dedicated resolver read is integrated. A private,
currently uncalled diagnostic VM constructor requires a private capability and
marks all epilogue sessions as requiring charged state. Draft success and failure
cleanup paths capture metadata, call the v3 ABI, and check the post-squash map;
diagnostic invariant failures are discarded rather than reentering kept cleanup.
The state-owning serial execution method, successor validation, locked native
graph and real failure-flow tests remain unimplemented. Nothing can call the
private diagnostic VM constructor yet. This patch has not been compiled or tested.
