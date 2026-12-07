<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 genesis: alpha absence and governance closure

Companion evidence section for the #269 integration plan
(`docs/design/V3-INTEGRATION.md`, branch `docs/v3-integration-plan` at
`9718eaf3`, lines 32-42). That plan pins the empty alpha-effects commitment
`ALPHA_EMPTY = Keccak256("ranvier/v3/alpha-effects/none/v1") =
0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7` and
requires complete kept-output classification before the pin may be claimed
comprehensive. This section supplies the genesis-state half of that
argument for the retained #222 v3 genesis snapshot: which assets, which
capabilities, which signer paths exist at genesis, and which do not.

Status: evidence-backed typed readback plus pinned-source review. It is not
a proof, not an admission check, and not a live-chain claim. Effective
access-path reachability is NOT closed here; see "Gaps" below.

## Evidence inputs

- `#222` typed alpha inventory:
  `~/.local/share/ranvier/evidence/v3-genesis-alpha-inventory-9613a5f9-20261207/`
  (provenance: source commit `9613a5f93717e0a553a877aae9c19d95c8955b26`,
  exit 0; `inventory.txt` sha256
  `0b25f585ce9701c991bfdb6bf4cc1552eaf4fb160a78ca437ba2d7ae1907e766`).
- Custody typed readback `f8f7f0e6`
  (open-deployments-2):
  `~/.local/share/ranvier/evidence/v3-genesis-custody-f8f7f0e6-20261207/`
  (provenance: source commit `f8f7f0e6afcfeb5939d1212dc86c43b942b48566`,
  exit 0; `inventory.txt` sha256
  `fcf87e8c5195e6433df887409c68a3f80dc4b621ab7c34c4dcc48082fd584ee3`).
- `#276` secondary-holder diagnostic genesis evidence:
  `~/ranvier-worktrees/v3-secondary-evidence-144082c3/` (commits
  `84f0bc5ecdb1572ba13994f92c496118fc34e995` and `144082c3`).
- Pinned framework source for the `#222` parent:
  `~/ranvier-worktrees/v3-genesis-evidence-800842e/materialized-source/`
  (`Move.toml` header: "Modified for Ranvier local TEST from Apache-2.0
  aptos-core e33e3c1b9e8c4780b488df66fed58ee990de8b16"; builder commit
  `800842e0bfd82dd3e7ebbbbf89503e1319791a79`, bundle source commit
  `f58c78c9`, measured `framework_digest=558cf90cd194839b787f1cbc31c27b76783f76eaa8673a86c9c2fa4b23101000`).
  Line numbers below refer to this tree, abbreviated
  `FW/aptos-framework/sources/`.

Both typed readbacks run against the same snapshot and both pin it before
reporting: parent BCS sha3-256
`35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e`,
state root `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`
(`v3_genesis_alpha_inventory.rs` at `9613a5f9` lines 30-32, 76, 83; custody
tool chain check line 228). State identity: chain 184, version 0, 239 rows
= 162 modules + 68 resources + 4 groups + 5 table rows, 0 untyped raw
values (alpha inventory lines 1, 258; custody line 1, 60).

## 1. The only coin/FA is TaoCoin at 0xa; no alpha exists

- Case-insensitive grep over all 239 typed rows for `alpha`: 0 hits. No
  module, resource, group member, or table row carries an alpha tag
  (alpha inventory lines 1-258; counts line 258).
- Exactly one `CoinInfo`:
  `0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>`, name "Tao Coin",
  symbol "TAO", 9 decimals, supply tracked by aggregator (line 133).
  The aggregator limit is `u128::MAX` with value 0 (line 132).
- Exactly one fungible-asset metadata: address `0xa`, "Tao Coin"/"TAO"/9
  (lines 238); paired both directions with the coin type, one-to-one
  (`forward_pair` line 257, `reverse_pair` line 235). Metadata icon/URI
  SHA3-256 are the empty-input digest
  `a7ffc6f8...434a`.
- Exactly one `FungibleStore` exists in the whole state: object
  `0x28818d7441382063bd91379e67407917368a4adeacc36b9d11a7816882ce4527`,
  metadata `0xa`, balance 0, `frozen=false` (lines 246-248). Its address
  recomputes exactly as `sha3_256(owner || metadata || 0xFC)` for owner
  `0x14732031...676d` and metadata `0xa`
  (`FW/primary_fungible_store.move` line 94; `FW/object.move` lines 75,
  227-235): it is the independently derived TAO primary store of the
  self-offer account, not an escrow or secondary-holder object (the
  `#276` secondary holder `0xc81398...` with derived store `0x1df85329...`
  belongs to the other diagnostic root). Zero
  `CoinStore` resources exist. Within the genesis address set
  (`0x1`-`0xa`, `0xa11ce`, `0x14732031...676d`), no account holds a
  store other than the `0x14732031...676d` primary store above; no other
  account has a primary store or any FA balance (resources lines
  150-245). The `0x5d35f415...5db9` object group holds only an
  `ObjectCore` (lines 250-251).
- The `#276` diagnostic genesis independently prints
  `coin::supply = Some(0)`, `coin::coin_supply = Some(0)`,
  `fungible_asset::supply = Some(0)` at its root
  `e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae`
  (`genesis-output.log`). Its `features_sha3=7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0`
  and `gas_sha3=55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc`
  are byte-identical to the audited root's `Features` and `GasScheduleV2`
  value digests (alpha inventory lines 150 and 158), so the two snapshots
  share framework feature/gas configuration.

Conclusion (asset half): at this root the ledger's only monetary asset is
TaoCoin/`0xa`, supply zero. Any alpha effect in a v3 batch would have to
create alpha state ex nihilo; the guest-side `ALPHA_EMPTY` pin and the
`#269` kept-output classification exist precisely to reject that.

## 2. GovernanceResponsbility is absent; resolution cannot issue signers

- The typed inventory contains no `GovernanceResponsbility` resource
  (grep over both spellings: 0 hits). The `aptos_governance` module
  bytecode is published (line 91) and its state resources are
  `VotingRecords`, `VotingRecordsV2`, `GovernanceConfig`,
  `GovernanceEvents`, `ApprovedExecutionHashes` (lines 165-170), plus the
  empty `VotingForum<0x1::governance_proposal::GovernanceProposal>`
  (line 144). The `governance_proposal` module in this pin is a trimmed
  stub: `struct GovernanceProposal has store, drop {}` carries no
  payload or metadata (`FW/governance_proposal.move` lines 7-9).
- In the pinned source, `GovernanceResponsbility` is created only by
  `store_signer_cap` (``FW/aptos_governance.move`` lines 192-208), which
  asserts `assert_aptos_framework` (line 196) - it needs a signer for
  `0x1`, which transactions cannot produce except through governance
  resolution itself or a stored capability. Genesis did not call it, so
  the map of stored signer capabilities is empty.
- The only module functions that reach `get_signer` (lines 746-749)
  are `resolve` (lines 635-642), `resolve_multi_step_proposal`
  (lines 645-662), and `get_signer_testnet_only` (lines 722-728). When
  control reaches `get_signer`,
  `borrow_global<GovernanceResponsbility>(@aptos_framework)` fails
  because no such resource exists at any address (typed inventory). This
  section does not assert which check fails first and does not claim a
  universal abort code: earlier voting, permission, and approved-hash
  checks may fail before `get_signer`. The claim is narrower: no
  resolution path can complete and return a signer at this root, because
  its terminal signer-issuing step depends on state the ledger does not
  contain.

## 3. No core-resources account and no reachable mint capability

- No row at `0xa550c18` exists: no account, resource, or module
  (grep `a550c18`: 0 hits). The named address is pinned by the
  materialized `Move.toml` (`core_resources = "0xA550C18"`) and
  `FW/system_addresses.move` lines 14-24. The `#276` log prints
  `account 0x...0a550c18: no explicit resource` at its root as well.
- `tao_coin::MintCapStore` (`FW/tao_coin.move` lines 25-27) exists
  nowhere in state (grep `MintCapStore`, `Delegations`: 0 hits). The
  only writers are genesis-only: `initialize` installs the cap at
  `0x1` (line 53) and `destroy_mint_cap` destroys it (lines 65-69);
  `configure_accounts_for_test` is `public(friend)` and is the only
  code that could place `MintCapStore` plus `Delegations` under
  `@core_resources` (lines 74-90).
- The user-facing mint paths abort on the missing state:
  `tao_coin::mint` requires `MintCapStore` at the caller
  (lines 94-109, assert at 101-104);
  `delegate_mint_capability` and `claim_mint_capability` borrow
  `Delegations` under `@core_resources` (lines 113-135), which does not
  exist and cannot be created post-genesis (only the friend-only genesis
  function writes it).
- The sole `MintCapability<TaoCoin>` in the ledger sits inside
  `0x1::tao_deposit::Mint` under `0x1` (custody line 9; alpha inventory
  line 155). Its module states the design: "The only deposit mint
  authority. Installed by qualified setup code that already holds the
  capability; no entry accepts or extracts it, and only the module
  account may host it" (`FW/tao_deposit.move` lines 20-23). The only
  use is the module-private `consume` (lines 47-67), callable only by
  the fixed host dispatch (comment lines 44-46), and each mint is bound
  to one consumed L1 deposit in the `ranvier/tao-deposit/v1` prefix
  chain (lines 53-66). Installation is `public(friend) initialize`,
  callable only by `genesis` (lines 33-39; friend declared line 3).
- The sole `BurnCapability<TaoCoin>` sits inside
  `0x1::tao_withdraw::Authority` under `0x1` (custody line 10; alpha
  inventory line 159). Its only use is the `withdraw` entry, which
  burns coins the caller withdrew from their own balance
  (`FW/tao_withdraw.move` lines 53-65); installation requires the
  framework signer (lines 33-36). The burn path reduces supply on
  user-initiated withdrawal and grants no access to other accounts'
  funds.
- No `FreezeCapability` or second mint/burn cap exists. At this root
  both paired refs are present: the custody readback reports typed
  candidates at `$.mint_ref_opt.e` and `$.transfer_ref_opt.e` (custody
  lines 49-50; the `.e` path denotes an inhabited `Option` element). The
  `paired transfer_ref_opt=None` line in the `#276` `genesis-output.log`
  belongs to the diagnostic root `e3e63359...` (a different genesis
  recipe) and is not evidence about this root. The inhabited
  `TransferRef` at `0xa` is exactly the freeze/transfer-path assumption
  the `#269` plan flags as unqualified
  (`docs/design/V3-INTEGRATION.md` lines 58-60); whether a public
  transaction can reach it is part of the open access-path review
  (section 7).

## 4. The v3 testnet signer helper cannot return at this root; the escrow profile disables it (#276)

At the `#222` pin (`800842e`), `aptos_governance::get_signer_testnet_only`
(`FW/aptos_governance.move` lines 722-728) requires (a) the caller to
authenticate as `@core_resources` (`assert_core_resource`, line 724) and
(b) `tao_coin::has_mint_capability(core_resources)` - a `MintCapStore`
under `0xa550c18` (line 726). Neither condition can hold at this root
(section 3): only a signer of `0xa550c18` passes the address assert, and
no `MintCapStore` exists under any address. `get_signer_testnet_only`
therefore cannot return in this state, and neither can
`force_end_epoch_test_only` (lines 708-712), its only caller.

The v3 storage-escrow profile removes the path outright: commit
`84f0bc5e` ("fix: disable v3 testnet signer helper") adds
`move-profiles/taocoin-v3-storage-escrow/governance-hardening.patch`,
which replaces the body of `get_signer_testnet_only` with an
unconditional `abort error::permission_denied(EUNAUTHORIZED)`, drops the
`GovernanceResponsbility` acquisition from `force_end_epoch_test_only`,
and adds two Move tests with `core_resources = @0xa550c18` both expecting
`abort_code = 0x5000b` at `Self`:
`v3_testnet_signer_is_disabled` and
`v3_force_end_epoch_testnet_path_is_disabled`; the spec block becomes
`aborts_if true`. `tools/materialize_v3_storage_escrow.py` applies
`escrow.patch`, `secondary.patch`, then `governance-hardening.patch`.
This hardening is part of the `#276` diagnostic framework (commit
`144082c3`, `framework_digest=0cab40ce...`), not byte-identical to the
`#222` framework digest (`558cf90c...`); the `#222` close rests on the
state absence plus the asserts at its own pin, and the hardened profile
closes it structurally. The `#276` genesis is labelled in its own log:
"ZERO ESCROW DIAGNOSTIC (NOT AUDITED OR FUNDED)".

## 5. Every stored capability/ref (typed custody readback)

Custody summary at the same parent/root: `candidate_values=32
unknown=0 table_rows=5 attempted_table_rows=5` (custody lines 60);
24 capability-offer wrappers (23 inactive, 1 active) plus 8 capability
values. Every `Account`'s rotation offer is inactive; the only active
signer offer is `0x14732031...676d` offering to itself
(`self_offer=true`, `offerer_auth_key_zero32=true`; custody lines 2-3,
59).

| Value (type) | Storage location | Custodian (defining module) | Pinned-source access points |
|---|---|---|---|
| `RotationCapability` offers (inactive, 12 accounts) | `Account.rotation_capability_offer` at `0x1`-`0xa`, `0xa11ce`, `0x1473...` | `0x1::account` | `offer_rotation_capability` (line 763), rotation proof challenge (lines 1015+) |
| `SignerCapability` offers (inactive, 11 accounts) | `Account.signer_capability_offer` at all accounts except `0x1473...` | `0x1::account` | `offer_signer_capability` lines 909-933; claim path `create_authorized_signer` lines 987-999 |
| `SignerCapability` offer (ACTIVE, self) | `Account.signer_capability_offer` at `0x14732031...676d` -> same address | `0x1::account` | as above; claim requires a signer of `0x1473...` itself (section 6) |
| `SetVersionCapability` | resource at `0x1` (alpha inventory line 148) | `0x1::version` | `FW/configs/version.move` |
| `MintCapability<TaoCoin>` | field of `0x1::tao_deposit::Mint` at `0x1` (custody line 9) | `0x1::tao_deposit` | private `consume` lines 47-67 (host dispatch only); friend `initialize` lines 33-39 |
| `BurnCapability<TaoCoin>` | field of `0x1::tao_withdraw::Authority` at `0x1` (custody line 10) | `0x1::tao_withdraw` | `withdraw` entry lines 53-65 (burns caller-own funds) |
| `BurnRef` | field of `0x1::transaction_fee::AptosFABurnCapabilities` at `0x1` (custody line 11) | `0x1::transaction_fee` | fee-burn paths in `FW/transaction_fee.move` (published bytecode; source in pin) |
| `MintRef` (Some) / `TransferRef` (Some) | `ObjectGroup` member `PairedFungibleAssetRefs` at `0xa` (custody lines 49-50) | `0x1::coin` / `0x1::fungible_asset` paired-FA paths | `FW/coin.move`, `FW/fungible_asset.move` |
| `DeriveRef` | `ObjectGroup` member `DeriveRefPod` at `0xa` (custody line 51) | `0x1::primary_fungible_store` | store derivation under metadata `0xa` |
| `ExtendRef` | field of `0x7::confidential_asset::FAController` at `0x7` (custody line 36) | `0x7::confidential_asset` | extend paths under `FW/../../../aptos-experimental` pin |

"Storage location is not effective authority" (custody scope line 61):
the custodian column states which module owns the type and where the
value sits; whether a public transaction can reach a use of each value is
the open item in "Gaps".

## 6. Signer paths at the Move layer (scoped)

No genesis row provides a `SignerCapability`: the typed inventory lists
no `SignerCapability`/`RotationCapability` resource anywhere (grep: 0
hits), and the state paths that would mint one - governance resolution
and the testnet helper - cannot complete at this root (sections 2, 4).
This pins the Move layer at genesis; it does not rule out later state
changes or non-Move/native paths (section 7).

The only active offer is a self-offer. Claiming it
(`account::create_authorized_signer`, `FW/account/account.move`
lines 987-999) requires the caller already to be a signer of the
recipient, i.e. of `0x14732031...676d` - the offeror itself. That
account's stored authentication key is exactly 32 zero bytes
(custody line 2; the custody tool checks
`account.authentication_key() == &[0u8; 32]` at
`v3_genesis_custody_inventory.rs` lines 262-264), which matches no
public-key-derived authentication key, so no Ed25519 or multi-Ed25519
authenticator can create the required signer, and its rotation offer is
inactive, so no rotation proof path applies. The self-offer grants no
additional signer authority by itself: at this genesis nobody holds a
signer of the recipient through it, and holding it would already mean
holding the authority the offer appears to grant.

Consequently this section does not claim the absence of usable signer
paths overall. It shows that, at the pinned genesis state and under
Move-layer rules, no stored capability or offer hands a party a signer
that the party does not already need independent authentication for.
Whether native, host-dispatch, or account-abstraction reachability can
produce a signer is exactly the open question delegated to the
reachability audit (section 7).

Modules whose bytecode is published but that grant no signer at genesis:
`0x3`/`0x4` token modules, `0x7` experimental modules (24, including
`confidential_asset`), `0xa11ce::exit_recipient` (1). None of them
defines a resource holding a signer capability (alpha inventory lines
91-257; custody candidates cover all 32 typed capability values with
`unknown=0`).

## 7. Gaps and blockers (stated honestly)

1. Effective access-path reachability is NOT closed. The custody scope
   states it: "selected and name-matched types only, not exhaustive
   authority detection; byte vectors and access reachability need
   separate review; storage location is not effective authority"
   (custody line 61). open-deployments-2 confirms: byte vectors/unknown
   names and effective access paths are not exhaustive; there is no
   closed comprehensive access-path inventory. The alpha-guard audit of
   privileged/native signer reachability is parallel and pending.
2. Native/host paths: `tao_deposit::consume` is reached by the fixed
   host dispatch, outside Move visibility rules. Binding that dispatch
   to the accepted-transition proof path is the deposit-boundary
   workstream's qualification, not this section's claim.
3. Account abstraction: `0x1::account_abstraction::DerivableDispatchableAuthenticator`
   configuration exists at `0x1` (alpha inventory line 176). Whether any
   dispatchable authenticator is reachable for the genesis accounts is
   part of the pending native-signer audit. Feature bits in the shared
   config include 65 (`OPERATIONS_DEFAULT_TO_FA_APT_STORE`, pinned
   `FW/../move-stdlib/sources/configs/features.move` line 548) and 91
   (`DEFAULT_ACCOUNT_RESOURCE`, line 684) enabled; 50/67/68 (concurrent
   FA balance paths, lines 409, 559, 569) disabled; 28 and 36 have no
   constant in this pinned framework.
4. Opaque values: `ObjectCore` owner fields (for the `0x2881...4527`
   primary store and `0x5d35...5db9`) are not decoded in the typed
   readback; the store-to-account attribution in section 1 rests on the
   recomputed derivation, not a decoded owner field. Effective control
   of stores and refs belongs to the escrow/boundary workstream
   (`#272`/`#274`), which separately notes the frozen-holder transfer
   bypass is not qualified (`docs/design/V3-INTEGRATION.md` lines
   58-60).
5. Bytecode-to-source re-verification: the bundle digest
   (`framework_digest=558cf90c...` at root `a57b8a04...`) and module
   identity checks (`v3_genesis_alpha_inventory.rs` lines 233-241; the
   custody tool re-derives and matches all 162 modules) pin the
   bytecode, but a per-module disassembly diff against the pinned
   sources was not performed in this section.
6. The `#276` abort evidence (section 4) lives on the escrow-profile
   framework, not on the `#222` framework digest. If the funded v3
   genesis recipe selects the escrow profile, `84f0bc5e` closes the
   helper structurally; otherwise the section-4 state-based close
   applies at the audited root.

## Citation index

- Alpha inventory: `inventory.txt` lines 1 (root pin), 91, 106, 132-133
  (coin), 144, 148, 150, 155, 158-159, 165-170, 176, 229-257 (0xa FA,
  store objects and refs), 258 (counts), 259 (scope); sha256
  `0b25f585...`.
- Custody readback: `inventory.txt` lines 1, 2-3 (active self-offer,
  zero auth key), 4-59 (all 24 offer wrappers and 8 capability
  candidates), 60 (32/0/5 summary), 61 (scope); sha256 `fcf87e8c...`.
- `#276` evidence (all facts below belong to the diagnostic root
  `e3e63359...`, not the audited `a57b8a04...` root): `genesis-output.log`
  (diagnostic readback twice, holder `0xc81398fe...`, frozen/untransferable
  store, `transfer_ref_opt=None`, `a550c18` no resource,
  `features_sha3=7f0aebd6...`, `ZERO ESCROW DIAGNOSTIC` label); commit
  `84f0bc5e`
  (`governance-hardening.patch` lines: abort replacement, two tests
  `@0xa550c18` expecting `0x5000b`, spec `aborts_if true`).
- Pinned framework source:
  `~/ranvier-worktrees/v3-genesis-evidence-800842e/materialized-source/aptos-move/framework/aptos-framework/sources/`:
  `aptos_governance.move` 82, 192-208, 635-662, 708-712, 722-728,
  746-749; `tao_coin.move` 23-27, 40-61, 65-69, 74-90, 94-109, 113-135;
  `tao_deposit.move` 3, 13-23, 33-39, 44-67; `tao_withdraw.move` 18,
  32-36, 53-65; `system_addresses.move` 14-24; `account/account.move`
  86-90, 909-933, 987-999; `object.move` 75, 227-235;
  `primary_fungible_store.move` 94; `governance_proposal.move` 7-9;
  `../move-stdlib/sources/configs/features.move` 409, 548, 559, 569,
  684; `Move.toml` `core_resources = "0xA550C18"` and upstream pin
  `e33e3c1b9e8c4780b488df66fed58ee990de8b16`.
- Tools: `crates/ranvier-aptos-executor/examples/v3_genesis_alpha_inventory.rs`
  at `9613a5f9` lines 30-32, 76, 83, 233-241;
  `crates/ranvier-aptos-executor/examples/v3_genesis_custody_inventory.rs`
  at `f8f7f0e6` lines 228, 252-270.
