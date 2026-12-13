# TaoCoin v3 integration profile

This directory is the source-controlled recipe for the #326 local integration
genesis.  It is intentionally instance-independent: the framework has no
deployment instance in its source, compiled bytecode, bundle, or zero-state.
The sole instance write is the private first-transition
`0x1::tao_deposit::bind_instance(vector<u8>)` in
[`sources/tao_deposit.move`](sources/tao_deposit.move). It changes the explicit
`BindingState::Unbound` value to `Bound { instance }` without minting or moving
principal. Ordinary deposit consumption requires the bound state.

`tools/materialize_v3_integration.py` starts from the pinned Apache-2.0 Aptos
revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, applies only the copies
under this directory, and writes a source SHA3 manifest.  The inherited
TaoCoin baseline patch and its checked reference inventory live in
`provenance/`, so it never imports another profile or worktree at execution
time.

Overlay provenance, in order:

1. `provenance/taocoin-base.patch` — tracked TaoCoin package renaming baseline
   and its accompanying `provenance/coin-references.json` inventory.
2. `patches/base-combined.patch` — tracked #222 TaoCoin/reserved-account base,
   with its fixed instance and legacy deposit module removed.
3. `patches/publisher.patch` — creates the immutable `0xa11ce` publisher.
4. `patches/escrow.patch`, `patches/secondary.patch`, and
   `patches/governance-hardening.patch` — historical #276 secondary-holder
   fee custody, transfer-ref confinement, and testnet signer closure.
5. `patches/zero-bootstrap.patch` — genesis handoff to the secondary holder.
6. `sources/tao_deposit.move` and `sources/tao_withdraw.move` — #326
   unbound cursor and the native-recipient withdrawal guard. Both are installed
   at `0x1` in this genesis, including the qualified #283–#296 candidate. The
   first line of `tao_withdraw.move` still calls it an isolated prototype "not
   present in any qualified genesis". That line is stale, but it stays as it is:
   package metadata carries the module source, so editing it would change the
   bundle and the qualified genesis root. In an isolated rebuild that changed
   only that line to `/// V3 withdrawal module in the local integration genesis.`,
   all 162 module hashes matched, but the root was `f9e10abf…` instead of
   `cbc24b90…`. The committed profile rejected that parent. Apply the comment
   fix with the next deliberately requalified genesis, not as a source-only fix.
7. `exit-recipient/` — immutable `0xa11ce::exit_recipient` package.

The materializer removes the upstream test derivable authenticator module.  Its
generated host source applies `host/no-derivable-authenticators.patch`, so the
four upstream derivable-authenticator registrations are absent at genesis.

The required feature profile retains flags 28, 65, and 91, and disables flags
36, 50, 67, and 68.  The profile contains no fixture Alpha module, metadata,
capability, supply, or fixed deployment instance.  It is local integration
evidence, not production-finalization or funding authorization.


The #283–#296 consolidation makes the exit package's `upgrade_policy` explicit
in its Move manifest, and the genesis builder enforces immutable policy 2.
The earlier #326 builder accepted the CLI default compatibility policy 1; its
retained genesis and real proofs remain tied to that historical metadata.
The rebuilt candidate (root `cbc24b90…`, profile SHA3 `d924ba56…`) has been
requalified with real SP1 proofs, private native settlement and stored-GRANDPA
verification; see `docs/evidence/issues-283-296-integration.md`. Any further
recipe change produces a new root that needs its own requalification. Do not
overwrite historical artifacts or substitute an old proof for a changed root.
