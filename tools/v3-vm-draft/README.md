# Inert v3 VM ABI draft

This is **not an executable refund integration**. It has no compiled framework
identity, authenticated profile/anchor, selector, metadata accounting, cleanup
checks, or VM call site. The added function cannot be reached. No v3 profile is
qualified by this patch. Legacy VM behavior is unchanged.

`python3 tools/v3-vm-draft/prepare.py <aptos-checkout-at-e33e3c1> <new-output-dir>`
extracts the pinned Git tree, checks its root manifest digest, resolves workspace
inheritance using the existing overlay resolver, and applies the draft patch.
It reads Git objects, not the checkout worktree. The generated directory is not
selected by any Cargo manifest. Do not use a caller-selected path or chain ID as
a substitute for authenticated profile admission.

The patch also copies the tested per-key metadata observer into the VM as an
uncalled private module. Its readers still require authenticated prestate.
Neither helper is connected to transaction execution. D/R derivation in the
VM flow, failure cleanup, post-squash checks, native graph selection, and
authenticated admission remain unimplemented. This patched VM has not been
compiled or tested.
