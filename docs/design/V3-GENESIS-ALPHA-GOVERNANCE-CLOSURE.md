<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 genesis #222: empirical inventory and open authority questions

Companion evidence section for the #269 integration plan
(`docs/design/V3-INTEGRATION.md`, branch `docs/v3-integration-plan` at
`9718eaf3`, lines 32-42). That plan pins the empty alpha-effects commitment
`ALPHA_EMPTY = Keccak256("ranvier/v3/alpha-effects/none/v1") =
0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7` and
requires complete kept-output classification before the pin may be claimed
comprehensive.

Status: this section is an empirical inventory of one retained genesis
snapshot plus the authority questions that inventory leaves open. It is
not a closure proof, not an admission check, not a qualification, and not
a live-chain claim. Everything below describes the reported `#222` root
`a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5` under
its pinned code and feature profile, and nothing else. Effective
transaction-level reachability is not established here; see section 7.

## Evidence inputs

- `#222` typed alpha inventory:
  `~/.local/share/ranvier/evidence/v3-genesis-alpha-inventory-9613a5f9-20261207/`
  (provenance: source commit `9613a5f93717e0a553a877aae9c19d95c8955b26`,
  exit 0; `inventory.txt` sha256
  `0b25f585ce9701c991bfdb6bf4cc1552eaf4fb160a78ca437ba2d7ae1907e766`).
  Abbreviated "alpha:LINE" below.
- Custody typed readback `f8f7f0e6`:
  `~/.local/share/ranvier/evidence/v3-genesis-custody-f8f7f0e6-20261207/`
  (provenance: source commit `f8f7f0e6afcfeb5939d1212dc86c43b942b48566`,
  exit 0; `inventory.txt` sha256
  `fcf87e8c5195e6433df887409c68a3f80dc4b621ab7c34c4dcc48082fd584ee3`).
  Abbreviated "custody:LINE".
- Same-root readback: `~/ranvier-worktrees/v3-genesis-evidence-800842e/genesis-output.txt`
  (labelled there "UNPINNED V3 MEASUREMENT (NOT AUDITED, NOT AN ADMISSION
  GATE)"; two identical runs, lines 1-18 and 19-36). Abbreviated
  "go:LINE".
- `#276` secondary-holder diagnostic genesis (a DIFFERENT root
  `e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae` and
  a different framework profile): `~/ranvier-worktrees/v3-secondary-evidence-144082c3/`,
  commits `84f0bc5ecdb1572ba13994f92c496118fc34e995` and `144082c3`.
  Every `#276` fact in this section belongs to that root, not to `#222`.
- Pinned framework source for the `#222` parent:
  `~/ranvier-worktrees/v3-genesis-evidence-800842e/materialized-source/`
  (`Move.toml` header: "Modified for Ranvier local TEST from Apache-2.0
  aptos-core e33e3c1b9e8c4780b488df66fed58ee990de8b16"; builder commit
  `800842e0bfd82dd3e7ebbbbf89503e1319791a79`). Line numbers below refer
  to this tree, abbreviated `FW/ =
  aptos-move/framework/aptos-framework/sources/`. Upstream references are
  to the same `e33e3c1b...` pin.

Both typed readbacks run against the same snapshot and both pin it before
reporting: parent BCS sha3-256
`35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e`,
state root `a57b8a04...` (alpha tool pins at lines 30-32, 76, 83; custody
tool pins parent hash, root and chain 184 at lines 211-228). State
identity: chain 184, version 0, 239 rows = 162 modules + 68 resources +
4 groups + 5 table rows (alpha:1, 258; custody:1, 60).

Two distinct digests must not be conflated: the compiled bundle
`bundle.mrb` has sha3-256
`60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1`
(go:18, provenance), while the measured `framework_digest` of the same
root is `558cf90cd194839b787f1cbc31c27b76783f76eaa8673a86c9c2fa4b23101000`
(go:17, provenance). The `#276` diagnostic has its own framework digest
`0cab40ce0de19bfa7d22cb909a413b9adc55b6eb925ece27a2f17bd4b7adfd93`
(genesis-output.log).

## 1. Observed assets: TaoCoin only; no alpha-labeled state under the reported classifiers

- Case-insensitive grep over all 239 typed rows for `alpha`: 0 hits
  (alpha:1-258). This is a name-grep over typed rows under the reported
  classifiers; it is not semantic identification of every asset or of
  generic fungible-asset events (section 7).
- Exactly one `CoinInfo`:
  `0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>`, name "Tao Coin",
  symbol "TAO", 9 decimals (alpha:133); aggregator limit `u128::MAX`,
  value 0 (alpha:132). Same-root readback prints
  `coin::supply = Some(0)`, `coin::coin_supply = Some(0)`,
  `fungible_asset::supply = Some(0)` (go:1-3, go:19-21).
- Exactly one fungible-asset metadata: address `0xa`, "Tao Coin"/"TAO"/9
  (alpha:238); paired both directions with the coin type
  (alpha:235, 257); icon/URI SHA3-256 are the empty-input digest.
- Exactly one `FungibleStore` exists in the state: object
  `0x28818d7441382063bd91379e67407917368a4adeacc36b9d11a7816882ce4527`,
  metadata `0xa`, balance 0, `frozen=false` (alpha:246-248; go:4-6
  `holding primary_store_exists verified`, `holding balance verified`,
  `holding FungibleStore metadata=0xa, stored balance=0`). Its address
  recomputes as `sha3_256(owner || metadata || 0xFC)` for owner
  `0x14732031...676d` and metadata `0xa`
  (`FW/primary_fungible_store.move` line 94; `FW/object.move` lines 75,
  227-235), so it is the holding account's TaoCoin primary store. It is
  NOT the `#276` secondary/untransferable holder: that holder
  `0xc81398...` with derived store `0x1df85329...` exists only at the
  diagnostic root (its genesis-output.log). Zero `CoinStore` resources;
  no other account in the genesis address set (`0x1`-`0xa`, `0xa11ce`,
  `0x14732031...676d`) has a store or FA balance (alpha:150-245). The
  `0x5d35f415...5db9` object group holds only an `ObjectCore`
  (alpha:250-251).
- The `#276` root separately reports zero supplies; its
  `features_sha3=7f0aebd6...` and `gas_sha3=55ac7ee1...` are
  byte-identical to this root's `Features` (alpha:150) and
  `GasScheduleV2` (alpha:158) value digests, so the two snapshots share
  framework feature/gas configuration. The `#276` log's shorter enabled
  list does not restate this root's full feature set (see section 6 for
  the flags relevant to authority).

Conditional asset observation: no observed Alpha `CoinInfo`, FA
`Metadata`, or Alpha-labeled state under the reported classifiers at this
root. This is not proof that no alpha-shaped asset, generic FA event, or
later transition effect can exist.

## 2. Governance: capability absence and the named paths that reach get_signer

- The `GovernanceResponsbility` resource is absent from the state: 0 hits
  in either spelling across all typed rows. The `aptos_governance` module
  is published (alpha:91) and its state rows are `VotingRecords`,
  `VotingRecordsV2`, `GovernanceConfig`, `GovernanceEvents`,
  `ApprovedExecutionHashes` (alpha:166-170) plus
  `VotingForum<0x1::governance_proposal::GovernanceProposal>` (alpha:144).
  Absence is observed, not a proven present-but-empty map.
  `VotingForum`'s proposals live in a `Table` plus `next_proposal_id`
  (`FW/voting.move` lines 129-136); the typed readback did not classify
  that table's rows, so nothing here claims the forum is empty.
- Why absent: `FW/genesis.move` lines 85-110 create the framework and
  reserved accounts (`0x2`-`0xa`) and explicitly drop their signer
  capabilities (`let _ = aptos_framework_signer_cap;` line 100;
  `let _ = framework_signer_cap;` line 107); line 110 states the
  publisher "has no retained signer capability and no known signing
  key". Genesis never calls `store_signer_cap`, so
  `GovernanceResponsbility` is never created.
- `store_signer_cap` (`FW/aptos_governance.move` lines 192-209; the
  framework-signer assert is line 197) requires a `0x1` signer plus a
  capability argument; it is the only creator of the resource.
- The only module functions that reach the private `get_signer`
  (lines 746-749) are `resolve` (lines 635-642),
  `resolve_multi_step_proposal` (lines 645-662), and
  `get_signer_testnet_only` (lines 722-728). The two resolve routines
  call voting and approved-hash handling before `get_signer`;
  `get_signer_testnet_only` performs only its address and mint-cap
  checks (section 4). When control reaches `get_signer`,
  `borrow_global<GovernanceResponsbility>(@aptos_framework)` fails
  because the resource does not exist. A missing global borrow reports
  `MISSING_DATA` (pinned `third_party/move/move-vm/types/src/values/values_impl.rs`
  lines 4172-4175 at `e33e3c1b...`), not a Move-level `EKEY_NOT_FOUND`
  abort. This section does not claim a universal abort code or which
  check fires first: proposal-specific checks can fail earlier. The
  narrow claim: neither resolve routine can complete and return a signer
  at this root.
- `governance_proposal.move` (materialized) is byte-identical to the
  upstream pinned source (sha256
  `41a858825e043da9c41b55d0d4d3a4f5d95b7b024a5be74ddb78b35fab9a2607` for
  both). Its `GovernanceProposal` marker struct is empty by upstream
  design (lines 7-9); proposal metadata and execution hash live in the
  generic `Proposal` inside `VotingForum` (`FW/voting.move`), not in
  this struct. This is not a locally trimmed governance implementation.

## 3. Core-resources and mint capability: observed absences, not impossibilities

- No explicit state rows exist at `0xa550c18` (grep `a550c18`: 0 hits;
  go:15 `no explicit resource`). The named address is pinned by the
  materialized `Move.toml` (`core_resources = "0xA550C18"`) and
  `FW/system_addresses.move` lines 6, 14-24. With feature 91
  (`DEFAULT_ACCOUNT_RESOURCE`) enabled, account existence is not gated
  on an explicit `Account` row (`FW/account/account.move` lines 337-350:
  `exists_at` returns true for any address), so this evidences absence
  of explicit resources and capabilities at that address, not
  impossibility of account existence or signer authority there.
- `tao_coin::MintCapStore` (`FW/tao_coin.move` lines 25-27) and
  `Delegations` are absent from state. The writers are: genesis-only
  `initialize` (installs at `0x1`, line 53) and `destroy_mint_cap`
  (lines 65-69); `public(friend) configure_accounts_for_test`
  (lines 74-90), the only code that could place `MintCapStore` plus
  `Delegations` under `@core_resources`; and the public entry
  `claim_mint_capability` (lines 125-135), another `MintCapStore`
  writer, gated here by absent prerequisites (`Delegations` under
  `@core_resources` do not exist and cannot be created post-genesis
  outside genesis-only friend code).
- The only `MintCapability<TaoCoin>` among the observed typed candidates sits inside
  `0x1::tao_deposit::Mint` under `0x1` (custody:9; alpha:155).
  `tao_deposit.move` documents it as the only deposit mint authority
  with no entry accepting or extracting it (lines 20-23); installation
  is friend-only from `genesis` (lines 33-39). Its use is the
  module-private `consume` (lines 47-67), reachable only via the fixed
  host dispatch (comment lines 44-46). `consume` enforces the
  contiguous-cursor and prefix-chain pins (lines 53-66); the prefix
  chain alone does not bind an L1 deposit - only the independent
  host/proof boundary can do that.
- The only `BurnCapability<TaoCoin>` among the observed typed candidates sits inside
  `0x1::tao_withdraw::Authority` under `0x1` (custody:10; alpha:159).
  Its only use is the `withdraw` entry, which burns coins the caller
  withdrew from their own balance (`FW/tao_withdraw.move` lines 53-65);
  installation requires the framework signer (lines 32-36).
- The `transaction_fee` path does not demonstrate a reachable fee burn:
  `burn_fee` (friend, `FW/transaction_fee.move` lines 85-87) only
  transfers fees to the holding resource address
  `account::create_resource_address(&@aptos_framework,
  b"ranvier fee holding")` (lines 80-83: zero authentication key, no
  retained signer capability); `store_aptos_coin_burn_cap`
  (genesis-friend, lines 94-110) converts the burn capability into the
  stored `BurnRef` (feature-65 branch, lines 104-106); the
  `convert_to_aptos_fa_burn_ref` entry (lines 112-123) requires a `0x1`
  signer. The stored `BurnRef` (custody:11; alpha:165) has no observed
  public consumer in this review.
- No `FreezeCapability` or second mint/burn cap instance appears among the observed typed candidates.

## 4. The testnet signer helper: per-profile behavior

At the `#222` pin, `aptos_governance::get_signer_testnet_only` is a
`public` non-entry function (`FW/aptos_governance.move` lines 722-728)
with two sequential checks: the address assert
(`system_addresses::assert_core_resource`, lines 14-23) fails for a
wrong-address caller with
`error::permission_denied(ENOT_CORE_RESOURCE_ADDRESS = 1)` = `0x50001`
(`FW/../../move-stdlib/sources/error.move` line 37,
`PERMISSION_DENIED = 0x5`); a correct-address signer without
`MintCapStore` fails the next assert (line 726) with
`error::unauthenticated(EUNAUTHORIZED = 11)` = `0x4000b`
(error.move line 34, `UNAUTHENTICATED = 0x4`; `EUNAUTHORIZED` at
`aptos_governance.move` line 60). At this root no caller can pass both
checks (section 3), so the function cannot return a signer; which code
a given caller observes follows the order above, and this is not an
abort-code claim about other states. `force_end_epoch_test_only`
(lines 708-712), its only caller, inherits that.

The v3 storage-escrow profile changes the picture for its own framework
only: commit `84f0bc5e` ("fix: disable v3 testnet signer helper") adds
`move-profiles/taocoin-v3-storage-escrow/governance-hardening.patch`,
which replaces the body of `get_signer_testnet_only` with an
unconditional `abort error::permission_denied(EUNAUTHORIZED)`, drops the
`GovernanceResponsbility` acquisition from `force_end_epoch_test_only`,
and adds two Move tests with `core_resources = @0xa550c18` both
expecting `abort_code = 0x5000b` at `Self`
(`v3_testnet_signer_is_disabled`,
`v3_force_end_epoch_testnet_path_is_disabled`); the spec block becomes
`aborts_if true`. `tools/materialize_v3_storage_escrow.py` applies
`escrow.patch`, `secondary.patch`, then `governance-hardening.patch`.
This hardened profile is the `#276` diagnostic framework (commit
`144082c3`, framework digest `0cab40ce...`), not byte-identical to the
`#222` framework digest (`558cf90c...`). Only `#276` aborts
unconditionally at `Self` with `0x5000b`; at `#222` the function is
gated by the two checks above. The `#276` genesis is labelled in its own
log: "ZERO ESCROW DIAGNOSTIC (NOT AUDITED OR FUNDED)".

## 5. Stored capability/ref observations (typed custody readback)

Custody summary at the same parent/root: `candidate_values=32
unknown=0 table_rows=5 attempted_table_rows=5` (custody:60); 24
capability-offer wrappers (23 inactive, 1 active) plus 8 capability
values. `unknown=0` covers selected and name-matched candidates only
(custody:61) - it is not a claim that every byte vector or table cell
was classified.

| Value (type) | Storage location | Module holding the enclosing resource | Pinned-source observations |
|---|---|---|---|
| `RotationCapability` offers (inactive, 12 accounts) | `Account.rotation_capability_offer` at `0x1`-`0xa`, `0xa11ce`, `0x1473...` | `0x1::account` | `offer_rotation_capability` (line 763), rotation proof challenge (lines 1015+) |
| `SignerCapability` offers (inactive, 11 accounts) | `Account.signer_capability_offer` at all accounts except `0x1473...` | `0x1::account` | `offer_signer_capability` lines 909-933; claim path `create_authorized_signer` lines 987-999 |
| `SignerCapability` offer (ACTIVE, self) | `Account.signer_capability_offer` at `0x14732031...676d` -> same address | `0x1::account` | as above; claiming requires an eligible existing signer of `0x1473...` itself (section 6) |
| `SetVersionCapability` | resource at `0x1` (alpha:148) | `0x1::version` | `FW/configs/version.move` |
| `MintCapability<TaoCoin>` | field of `0x1::tao_deposit::Mint` at `0x1` (custody:9) | `0x1::tao_deposit` | private `consume` lines 47-67 (host dispatch only); friend `initialize` lines 33-39 |
| `BurnCapability<TaoCoin>` | field of `0x1::tao_withdraw::Authority` at `0x1` (custody:10) | `0x1::tao_withdraw` | `withdraw` entry lines 53-65 (burns caller-own funds) |
| `BurnRef` | field of `0x1::transaction_fee::AptosFABurnCapabilities` at `0x1` (custody:11) | `0x1::transaction_fee` | stored/converted at genesis (`store_aptos_coin_burn_cap` lines 94-110); no observed public consumer; fee flows transfer to the holding address (`burn_fee` lines 85-87) rather than burn |
| `MintRef` (Some) / `TransferRef` (Some) | `ObjectGroup` member `PairedFungibleAssetRefs` at `0xa` (custody:49-50) | `0x1::coin` (defines `PairedFungibleAssetRefs`) | field order `mint_ref_opt, transfer_ref_opt, burn_ref_opt` (`FW/coin.move` lines 269-273); at this root both `.e` candidates are inhabited and `burn_ref_opt` is `None`; the reviewer reproduced the BCS triple `(Some(0xa), Some(0xa), None)` matching alpha:236. Presence is not any user's control. The `#276` root alone has `(Some, None, Some)` with its captured TransferRef held privately elsewhere |
| `DeriveRef` | `ObjectGroup` member `DeriveRefPod` at `0xa` (custody:51) | `0x1::primary_fungible_store` | store derivation under metadata `0xa` |
| `ExtendRef` | field of `0x7::confidential_asset::FAController` at `0x7` (custody:36) | `0x7::confidential_asset` | module-private signers `get_fa_store_signer` (lines 1066-1070) and `get_fa_config_signer` (lines 1092-1099) in `FW/../../aptos-experimental/sources/confidential_asset/confidential_asset.move` derive signers for the extended FA-store/FAConfig objects, not for arbitrary addresses |

"Storage location is not effective authority" (custody:61): the third
column is the module hosting the enclosing resource, which for the
capability types themselves differs from their defining module
(`MintCapability`/`BurnCapability` are defined in `0x1::coin`,
`MintRef`/`TransferRef`/`BurnRef` in `0x1::fungible_asset`, and
`DeriveRef`/`ExtendRef` in `0x1::object`); the row names where the value
sits and which module can move it. Whether a public transaction can
reach a use of each value is the open item in section 7.

Type definitions are not instances: the published `0x7::veiled_coin`
module (alpha:205) defines `VeiledCoinMinter { signer_cap:
account::SignerCapability }` (`FW/../../aptos-experimental/sources/veiled_coin/veiled_coin.move`
lines 207-211). No `VeiledCoinMinter` instance is identified in this
state; the type definition alone grants nothing, and any future
instantiation would be new state to classify.

## 6. Signer authority at the Move layer: named paths only

No concrete `SignerCapability` or `RotationCapability` value is
reported by either readback: the offer-wrapper type names do appear
(12 `CapabilityOffer<SignerCapability>` wrappers in the custody output),
but no capability value is stored. The named state paths that would
return a signer from an existing stored `SignerCapability` - governance
resolution and the testnet helper - cannot complete at this root
(sections 2, 4). These paths do not mint a capability; they would borrow
the stored capability to return a signer; the capability stays stored.
Genesis also drops the framework and reserved account capabilities by
construction (`FW/genesis.move` lines 87-108).

The self-offer adds no new or cross-address authority by itself:
`create_authorized_signer` (lines 987-999) checks an existing eligible
signer of the caller against the self-offer. At this genesis nobody
holds such a signer through the offer; holding one would already mean
holding the authority. The holding account's stored authentication key
is exactly 32 zero bytes (custody:2; check at
`v3_genesis_custody_inventory.rs` lines 262-264), which no
public-key-derived authentication key is known to produce - this is
computational preimage resistance, not impossibility. Its rotation offer
is inactive, which excludes that one delegated rotation route, not all
key rotation or signer creation routes.

Account existence and signer authority are different questions. With
feature 91 enabled, an address without an explicit `Account` row is
treated as an implicit account (`FW/account/account.move` lines 337-350)
whose expected authentication key falls back to `bcs::to_bytes(&addr)`
(lines 424-433). "No explicit resource at `0xa550c18`" therefore does
not prove "no signer authority can ever exist there"; it shows no
capability or key material is stored there at this root.

Account abstraction is a live admission surface at this profile:
features 85 (`ACCOUNT_ABSTRACTION`, `FW/../../move-stdlib/sources/configs/features.move`
line 629) and 88 (`DERIVABLE_ACCOUNT_ABSTRACTION`, line 656) are both
enabled in the serialized `Features` whose value digest
`7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0`
matches this root (reviewer-verified against the serialized value; the
digest binds this root and the `#276` root). The `DerivableDispatchableAuthenticator`
registry resource exists at `0x1` (alpha:176); its registered function
contents are not classified by either readback. The admission path
enforces registry membership and derived-address equality
(`FW/account/account_abstraction.move` lines 264-302), but what the
registered functions return is exactly the open native/authenticator
question (section 7).

Accordingly, this section makes no claim about signer paths beyond the
named ones: the governance and testnet routes cannot return a signer at
this root, and the self-offer can return only a same-address signer to
an already eligible caller, conferring no new or cross-address
authority. Whether any native, host-dispatch, account-abstraction, or
future-transition route can create usable signer authority is open
(section 7).

## 7. Open questions (not closed by this section)

Layered explicitly, since they fail differently:

1. Root inventory (what this section covers). Limits: the alpha grep is
   a name-level classifier, not semantic identification of every asset
   or generic FA event; `raw=0` (alpha:258) counts no raw state KEYS,
   not absence of opaque bytes inside typed values; `unknown=0`
   (custody:60) covers selected and name-matched candidates only
   (custody:61); table rows beyond the 5 attempted and `ObjectCore`
   owner fields are undecoded.
2. Move definitions and the friend graph (partially covered). Type
   definitions that could hold authority but show no instance:
   `VeiledCoinMinter` (section 5). Genesis capability drops are pinned
   (`FW/genesis.move` lines 87-108). Package-registry, module/upgrade,
   metadata, store-creation, and table policies after genesis -
   including who may create new objects, stores, or capability-holding
   resources - are not inventoried here.
3. Native/host dispatch and authenticator admission (open).
   `tao_deposit::consume` binding to accepted transitions is the
   deposit-boundary workstream's qualification; AA features 85/88 are
   enabled and the registry contents are unclassified (section 6);
   accepted VM/authenticator modes and any system/privileged updates
   need their own review. This is the alpha-guard/native-signer audit's
   scope.
4. Effects reachable in future accepted transitions (open). Every final
   kept write and event - including newly created objects, generic FA
   events, and any state a future governance or AA change could mint -
   must be classified with unknown cases failing closed. `#269`
   specifies that guest-side check; this section neither implements nor
   proves it.

Qualification steps that would upgrade this evidence: a whole-bundle
byte-hash reproduction from the pinned sources and compiler, plus an
embedded-snapshot module crosscheck (source-to-bytecode identity beyond
module-ID checks - the custody tool decodes module identities at its
lines 229-244 but does not compare rebuilt bytes), and the reachability
audit above. Extrapolations from this snapshot bind the selected
genesis, the live code at its digest, and the exact VM/feature profile;
none of the observations here transfers to other roots or later
versions without re-verification.

Conditional narrower conclusion: no observed Alpha `CoinInfo`, FA
`Metadata`, or Alpha-labeled state under the reported classifiers at
`#222` genesis; the named governance/testnet paths do not yield a signer
at that root; and the self-offer confers no new authority, though it can
return a same-address signer to an already eligible caller. This is not
proof of exhaustive asset, signer, or lifetime governance closure.

## Citation index

- Alpha inventory: `inventory.txt` lines 1 (root pin), 91, 106, 132-133
  (coin), 144, 148, 150, 155, 158-159, 165-170 (fee BurnRef at 165;
  governance rows 166-170), 176, 205 (veiled_coin module), 229-257
  (0xa FA, holding store objects and refs), 236
  (`PairedFungibleAssetRefs`), 258 (counts: raw state keys), 259
  (scope); sha256 `0b25f585...`.
- Custody readback: `inventory.txt` lines 1, 2-3 (active self-offer,
  zero auth key), 4-59 (all 24 offer wrappers and 8 capability
  candidates; 49-50 both paired refs), 60 (32/0/5 summary), 61 (scope);
  sha256 `fcf87e8c...`.
- Same-root readback: `genesis-output.txt` lines 1-3 (zero supplies),
  4-6 (holding primary store verified, balance 0), 7-10 (tao_deposit
  state), 12-13 (feature/gas digests), 14-16 (account rows),
  17 (`framework_digest=558cf90c...`), 18 ("UNPINNED V3 MEASUREMENT
  (NOT AUDITED, NOT AN ADMISSION GATE)"; root, `bundle=60173a81...`,
  parent), repeated at 19-36.
- `#276` evidence (all facts belong to root `e3e63359...` and its own
  framework profile): `genesis-output.log` (holder `0xc81398fe...`,
  frozen/untransferable store, `transfer_ref_opt=None`,
  `a550c18` no explicit resource, `ZERO ESCROW DIAGNOSTIC` label);
  commit `84f0bc5e` (`governance-hardening.patch`: unconditional abort,
  two tests `@0xa550c18` expecting `0x5000b`, spec `aborts_if true`).
- Pinned framework source:
  `~/ranvier-worktrees/v3-genesis-evidence-800842e/materialized-source/aptos-move/framework/aptos-framework/sources/`:
  `aptos_governance.move` 60, 82, 192-209 (assert at 197), 635-662,
  708-712, 722-728, 746-749; `tao_coin.move` 23-27, 40-61, 65-69, 74-90,
  94-109, 125-135; `tao_deposit.move` 3, 13-23, 33-39, 44-67;
  `tao_withdraw.move` 18, 32-36, 53-65; `transaction_fee.move` 80-87,
  94-123; `genesis.move` 85-110; `system_addresses.move` 6, 14-24;
  `voting.move` 129-136; `coin.move` 269-273; `fungible_asset.move`
  184-207; `account/account.move` 86-90, 337-350, 424-433, 909-933,
  987-999; `account/account_abstraction.move` 264-302;
  `configs/version.move`; `governance_proposal.move` 7-9;
  `FW/../../move-stdlib/sources/configs/features.move` 409, 548, 559,
  569, 629, 656, 684;
  `FW/../../move-stdlib/sources/error.move` 34, 37, 43;
  `FW/../../aptos-experimental/sources/veiled_coin/veiled_coin.move`
  207-211;
  `FW/../../aptos-experimental/sources/confidential_asset/confidential_asset.move`
  1066-1070, 1092-1099; `Move.toml` `core_resources = "0xA550C18"` and
  upstream pin `e33e3c1b9e8c4780b488df66fed58ee990de8b16`; upstream VM
  `third_party/move/move-vm/types/src/values/values_impl.rs` 4172-4175
  (MISSING_DATA) and `types/src/on_chain_config/aptos_features.rs` 48,
  56 (flag names 28/36).
- Tools: `crates/ranvier-aptos-executor/examples/v3_genesis_alpha_inventory.rs`
  at `9613a5f9` lines 30-32, 76, 83 (pins), 113-124 (module identity
  checks); `crates/ranvier-aptos-executor/examples/v3_genesis_custody_inventory.rs`
  at `f8f7f0e6` lines 211-228 (parent hash/root/chain pins), 229-244
  (module identity decode only, no rebuilt-byte comparison), 252-270
  (active offers and zero-key check).
