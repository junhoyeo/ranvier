<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 secondary fee holding

Status: the recipe as implemented. Local integration evidence, not a proof or
funding authorization. It replaces the primary-store design (#222) and the
#276 draft. Candidate: `docs/evidence/issues-283-296-integration.md`.
Sources, on Aptos `e33e3c1b9e8c4780b488df66fed58ee990de8b16`:
`move-profiles/taocoin-v3-integration/patches/{escrow,secondary,zero-bootstrap,governance-hardening}.patch`
and `proofs/general-move-v3/vm/aptos-vm-v3-escrow.patch`.

## Holder

- A named object from `0x1` with seed `b"ranvier v3 fee escrow secondary"`,
  address `0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d`.
  `secondary.patch` asserts it at genesis. `audit-genesis`
  (`tools/v3-integration-native/src/bin/audit_genesis/inventory.rs`) recomputes
  it from the seed. `v3_accounting::read`
  (`crates/ranvier-aptos-executor/src/wire/v3_accounting.rs`) compares to the
  literal `HOLDER` and does not recompute it.
- It holds a frozen TaoCoin `FungibleStore`, owned by `0x1`, made
  untransferable at creation, with no concurrent balance.
- One `fungible_asset::TransferRef` for TaoCoin is kept in the private
  `0x1::transaction_fee::StorageEscrow { reserved, earned, holder, transfer_ref }`.
  It is not an object `TransferRef`. It can act on every TaoCoin store, so
  confinement relies on that resource staying private.
- Genesis (`zero-bootstrap.patch`) passes the `FreezeCapability` by value to
  `initialize_storage_escrow`. `coin::take_fee_transfer_ref` extracts the paired
  ref once and destroys that capability. A second take aborts.
  `FreezeCapability` is `copy`, so one consumed value does not show no copy exists.
- The address can have its own derived primary store. A deposit to the holder
  address credits that separate store, not the holder
  (`transfer_to_holder_address_credits_distinct_primary` in
  `tools/v3-integration-move-tests/transaction_fee_tests.move`).

## Invariant

Per charged transaction: G = gas price × gas used, D = storage deposits,
R = storage refunds, H = holder balance. `settle_storage_fee` requires
H = reserved + earned (frozen holder) on entry and exit, R ≤ reserved, D ≤ G,
and u64-representable results. It sets `reserved' = reserved − R + D` and
`earned' = earned + G − D`, and checks `H' + R = H + G`. Only G − R moves:
payer to holder if G > R, holder to payer if R > G, nothing if equal. No mint
or burn. With H0 = 0 this gives H = ΣG − ΣR. The VM passes D and R; events are not inputs.

## Outcomes

- **Success and kept abort/OOG:** the VM calls the private
  `unified_epilogue_v3` (`escrow.patch`, `aptos-vm-v3-escrow.patch`) with D and
  R computed from authenticated prestate metadata and the native
  `FeeStatement`. A kept failure commits only the cleanup output, with its own
  D, R and holder delta G − R.
- **Cleanup failure:** in v3 mode an accounting failure is not routed to a
  legacy epilogue. The patch returns a discarded output.
- **Discard and Retry:** a final Discard commits no holder change. Retry is not
  committed. This is the VM patch's behavior; no test in this repo drives it.
- **Unsupported:** multisig cleanup and abort-hook account creation error in
  v3 mode. Simulation is not admitted as a committed transition.
- **Legacy writers:** `epilogue*`, `unified_epilogue(_v2)` abort with
  `EV3_LEGACY_EPILOGUE_DISABLED`; `transfer_for_gas`, `burn_fee`,
  `convert_to_aptos_fa_burn_ref` and the testnet governance signer paths abort.
  The Move tests for these run through `tools/v3-integration-move-tests/run.py`.

## Issuance and payout

Principal enters through the implemented `tao_deposit` consume path
(`tools/v3-integration-move-tests/tao_deposit_tests.move`). Payout of `earned` is
not implemented: nothing debits `earned` or pays it out. Any such path must
keep H = reserved + earned and is out of scope here.

## Evidence

- Move unit tests: public deposit, transfer, withdrawal and object transfer on
  the holder abort (`transaction_fee_tests.move` and `secondary.patch`), the
  single ref take, and settlement with R > G and R = G.
- `v3_accounting::read` checks holder owner, untransferable marker, no ungated
  transfer, no concurrent balance, frozen TaoCoin store and
  H = reserved + earned. `audit-genesis` also checks the holder address, the
  absent primary-store group of the holder's derived address, the concurrent
  features being off and zero genesis storage principal.

## Not proven

- No complete review of friend, native and `create_signer` paths, so no claim
  that the holder or the ref is unreachable. The tests and readers cover the
  paths found so far.
- No audit that no other copy of the freeze capability or any TaoCoin
  transfer, burn or mint ref is user-reachable.
- Discard, Retry and failed-cleanup outcomes above are read from the VM patch,
  not tested here. Guest-side per-transaction checks of G, D, R, H are not
  shown here (see `docs/design/V3-INTEGRATION.md`).
- Any recipe change gives a new root that needs requalification.
