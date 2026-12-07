# V3 secondary storage escrow framework draft

This overlay is unqualified and must not be activated or used for funded
execution. It supersedes the earlier primary-holder draft. The code has not been
compiled or runtime-tested. Historical #222 and legacy materializers are not
changed; this overlay applies `escrow.patch`, `secondary.patch`, and
`governance-hardening.patch` in order. The last patch disables the testnet-only
signer helper and its epoch wrapper in this v3 profile; governance authority
inventory and ordinary proposal resolution require independent audit.

`unified_epilogue_v3` accepts VM-derived D and R after the two signers. The VM
must bind the exact framework and use surviving per-key metadata, not user
arguments or the informational fee statement. The diagnostic settlement
requires `H == E + earned`, `R <= E`, `D <= G`, gross payer affordability,
and checks `Hpost + R == Hpre + G` in widened arithmetic. It transfers only the
net between the actual payer and a raw frozen secondary `FungibleStore` using
its private FA TransferRef; equal net makes no asset operation. There is no
mint, payout, donation allocation, permissioned-signer support or legacy fee
fallback. V3 requires FA gas mode. These controls still require native signed
and adversarial tests, a complete capability audit and VM integration.

The friend-only genesis handoff now has signature
`initialize_storage_escrow(framework: &signer, freeze_cap: FreezeCapability<TaoCoin>)`.
Genesis must call the new `tao_coin::initialize_with_fee_freeze_cap`, create the
TaoCoin pairing, then hand the single capability to this initializer. It creates
the named nondeletable, untransferable holder, takes the paired FA TransferRef
once, freezes the holder, and sets both counters to zero. It does not establish
that all existing live storage deposits are zero, that no other ref or
capability exists, or that system writes are accounted for. Independently
verify those conditions and the exact holder at new genesis before any admission.
Existing primary-holder diagnostic hashes do not apply.

Materialize with `python3 tools/materialize_v3_storage_escrow.py --upstream
/path/to/pinned-aptos-core --out /path/to/new-source`. `source-sha3.json` identifies the pre-overlay baseline, not final source.
The materializer writes `v3-escrow-final-source-sha3.json` after all overlays;
release evidence must also hash the actual compiled bytecode. The native
selector, serial VM footprint, signed tests, genesis/host/guest identities, and
independent review remain outstanding. This work does not establish absence of
TaoCoin BurnRef or withdrawal BurnCapability; their custody and all privileged
burn paths need independent audit. See `docs/design/v3-secondary-fee-holding.md`.
