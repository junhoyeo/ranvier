# Reconstruct the historical move-vm-metrics overlay

This stages the chain184 guest's historical `move-vm-metrics` source, not the
whole settlement dependency graph. It does not qualify the guest or establish
output or cycle equivalence. The guest timer removes wall-clock measurement;
the host implementation is unchanged. The patch is the exact source delta
against the pinned Aptos file, rather than a change to its behavior.

```
python3 proofs/chain184-settlement-draft/repro-move-vm-metrics/prepare.py \
  <aptos-git-checkout> <new-output-directory>
```

Requires Python 3.11+, `git`, and `patch`. The checkout must contain commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`; its working tree is not used.
The preparer archives that commit's root manifest and
`third_party/move/move-vm/metrics`, resolves workspace inheritance with the
existing `proofs/signed-transition-check/host-partition/resolve-workspace-inheritance.py`,
then applies `guest-timer.patch`. It refuses an existing output directory and
checks the complete set of output file hashes against the historical overlay.
A failed run can leave a partial output directory; use a new path to retry.

| Input or output | SHA-256 |
| --- | --- |
| Pinned upstream `src/lib.rs` | `bb3217520b794d7d67fbed873f1fee667f9ce395494bcfdbb4a55e0b52855633` |
| `guest-timer.patch` | `18a358dad383af461538e70f02255b4b1ce4c97724bc93e0c98b06c30fbf3d13` |
| Staged `Cargo.toml` | `6f143e194a194ed827bb8e4b0f0d63a6f08856b102124b5894a649404924c1bd` |
| Staged `src/lib.rs` | `f1efc40360ccc9340d0212c5e180a42d34f2fa13efc14eef858d409854b5db3e` |

The output digests were compared with both files of the historical
`single-start-fresh/move-vm-metrics` tree. The settlement Cargo manifest still
uses the old path until the full staging integration is available. Native and
RV64 builds and public output/cycle comparisons remain required under #197.
