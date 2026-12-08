# #326 v3 Aptos VM overlay

`aptos-vm-v3-escrow.patch` is applied only to the reconstructed chain184
`aptos-vm` input. It supplies the v3 storage-escrow epilogue ABI and the
compile-time graph marker:

```rust
pub const RANVIER_V3_ESCROW_ABI_VERSION: u32 = 1;
```

The marker is not a mode flag. The generic executor's profile-specific Cargo
feature references it so a v3 executor cannot compile against an ordinary
legacy `aptos-vm` crate.

The implementation uses the authenticated, hash-bound
`AptosEnvironment::uses_v3_storage_escrow()` decision. In that mode it:

- dispatches successful and kept-abort/OOG user cleanup to
  `transaction_validation::unified_epilogue_v3`;
- calculates refundable-principal deltas from authenticated prestate metadata
  after native storage charging;
- reconciles additions/refunds against the native `FeeStatement`, without
  minting or inferring refunds;
- checks every affected key after epilogue squash; and
- fails closed for accounting failures and currently unsupported multisig or
  abort-hook cleanup paths.

Legacy environments retain the upstream epilogue behavior unchanged. There is
no host switch, environment variable, diagnostic allowlist, charge probe, or
fixture-specific state in this overlay.

Materialize it with:

```sh
python3 proofs/general-move-v3/vm/prepare.py \
  .chain184-guest/aptos-vm .v3-guest/aptos-vm
```

`proofs/general-move-v3/prepare_overlays.py` must invoke that command while it
stages `.v3-guest`, and the v3-only Cargo patch must point `aptos-vm` to
`.v3-guest/aptos-vm`. The ordinary native graph remains on its legacy VM path.
