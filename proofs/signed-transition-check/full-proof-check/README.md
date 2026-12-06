# zkVM state-summary full-proof check

Diagnostic overlay for pinned Aptos `aptos-storage-interface` revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. It depends on the transport
partition #146. Apply `full-proof-check.patch` to the prepared storage-interface
overlay with `patch -p1 -d <overlay>/aptos-storage-interface`.

On native targets the existing 1-in-10000 sampling is unchanged. On zkVM,
the sampled branch runs on every call: it fetches the full proof at depth 0,
verifies the value against `global_state_summary.root_hash()`, and returns
that proof. Invalid proofs fail before the caller receives them. This is
stricter eligibility, not authentication of the root itself; callers must
separately authenticate the state root. The upstream code already returns the
same full-proof form when its native sample is selected. The zkVM-only clock
timer gate removes metrics only, not a proof check.

Actual local SP1 6.10 RV64 interpreter controls (`control.rs`; ELF SHA-256
`5f02384ead4f08fa7734c6adfab24d70944a1e9e4f093a0ef6fbf9f5a1d21d51`):

- Empty-tree non-inclusion proof against the actual empty root: exit 0,
  eight public bytes, 41,852 clocks.
- Claimed present value paired with non-inclusion proof: exit 1, zero public
  bytes, 42,089 clocks.
- Forged sibling yielding the wrong root: exit 1, zero public bytes, 56,404
  clocks; error reports the root mismatch.

The mock rejects the unchecked partial-proof method, so the success control
exercises the full-proof endpoint. This is a small empty-tree control, not a
complete storage or transaction replay. The successful guest printed SP1's
insecure RNG warning; this requires separate investigation. It makes no claim
about guest cryptographic entropy or proof generation.

Reproducing the exact control needs the unpublished family identity overlay,
#146 transport, #143 DKG and the other pinned scratch overlays; these files
alone do not provide a complete standalone build harness. No full signed
guest ELF or proof is claimed.
