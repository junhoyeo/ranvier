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

The ABI helper is only a building block: all D/R derivation, failure cleanup,
post-squash checks, native graph selection, and authenticated admission remain
unimplemented. It has not been compiled or tested.
