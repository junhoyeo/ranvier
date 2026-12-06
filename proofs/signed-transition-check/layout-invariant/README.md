# zkVM Move layout invariant diagnostic

This target-only patch to Aptos `aptos-vm-types` at revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` checks layout equality every
time on zkVM and panics on a mismatch. Native targets retain the original
sampled comparison and returned error behavior. A mismatch can no longer be
converted into an ordinary transaction status in the diagnostic guest.
This is stricter proof eligibility; it is not a claim that all transaction
execution is equivalent.

On a pinned SP1 RV64 compiler, the `control.rs` guest was built with this
patch and run under the local SP1 6.10 portable interpreter. The independent
control ELF SHA-256 was `f676f7830514219054c443bcd6531d2203aa49ede0d6b1e57c32521d316b5187`.
Inputs 0 (None/None) and 1 (identical nested vectors) exited 0, each with
public bytes `0100000000000000`. Inputs 2 and 3 (both presence mismatch
directions), and 4 (different nested element types) exited 1 with zero public
bytes. The ELF and guest graph are not published here; these numbers are a
local diagnostic, not a signed transaction or proof.

Reproducing that exact control also requires the DKG partition (#143), the
transport overlay (#146), the pinned ring RSA overlay, the local resolved
`aptos-types` overlay and the SP1 compiler. Apply `layout.patch` to a copy of
the pinned `aptos-move/aptos-vm-types` crate and resolve its Cargo workspace
inheritance before using it as a Cargo patch. These files alone are not a
complete reproducible build harness; no consensus acceptance should rely on
them until the full overlay graph is published and checked.
