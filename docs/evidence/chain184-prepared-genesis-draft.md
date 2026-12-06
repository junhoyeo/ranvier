# Chain-184 prepared genesis: unaudited local candidate

This projected candidate is not an accepted genesis, a proof, or an L1
settlement. Zero-priced setup was rejected by the base chain's minimum gas
price; see `chain184-zero-price-setup.md`. The parent authorized this narrower
comparison after that failure. It is **not** whole-state equality with the
priced setup state.

At frozen `ac4e6e6`, the five freshly signed setup transactions ran after
local diagnostic deposits. A separate native process verified all five
signatures, re-executed them, compared the complete output BCS and entire
post-state BCS, and obtained root
`4c95956ea57abdd280f2ab4245b09b0a4e977b7316375b2c6693fcf09ea2f610`.
Those fixture deposits are not real finalized inbox records. The retained
files are in `~/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/`:

| Artifact | SHA-256 |
| --- | --- |
| `setup-parent.bcs` | `cf8b51b22602cbb7b04e172ecda3fe794655b20b91abdef33eafaafe637f0ea0` |
| `setup-transactions.bcs` | `98e30770ca34f7fcd6686125b773b4b27aaec40dbcdfecefba11d3254e76bc4d` |
| `setup-outputs.bcs` | `344079a4df3cc992478dda6f62b4fd66a516def48eb4ee833206bf2de3fc4e24` |
| `parent.bcs` (priced setup post-state) | `fa8ac3919732ffd015947522ab75244561c4adc3b512efffd52a338dd8448f55` |
| `prepared-genesis-c899f4e.bcs` | `2dceb0e0e6c0c322838a39a551108cb70566e6881c3b2045d06dba02bb573790` |

At frozen `c899f4e`, `chain184_prepared_genesis` copied the priced post-state
and restored exactly five keys from the strict-zero base. The exact BCS keys
are in the retained `prepared-genesis-c899f4e-report.json`:

1. `0x1::tao_deposit::Consumed` resource: restored empty prefix.
2. TAO metadata `0xa` object group: only `ConcurrentSupply` differs; all other
   members and outer metadata must match. Supply changes from 1,000,100,000 to
   zero; the maximum is unchanged.
3. Fee-holder primary TAO store group at `0x28818d…`: only `FungibleStore`
   differs; other members and outer metadata must match. It removes the
   799,900-rao priced-setup holding balance.
4. Owner primary TAO store group at `0x6510ee…`: absent in base; the observed
   priced state held 100,000 rao.
5. Sponsor primary TAO store group at `0x9de3fc…`: absent in base; the observed
   priced state held 999,200,100 rao.

The builder checks the recipient object owners, metadata, frozen/transfer flags,
GUID and event-handle identity, and zero slot/byte deposits on these new store
slots. It verifies `999,200,100 + 799,900 = 1,000,000,000`. It compares all
non-excluded values byte-for-byte with the priced setup state and checks zero
full TAO supply and empty deposit cursor on the candidate. Its resulting root
is `51f819d1385fc48adf67c21959999a1a524fe4d7e0b22f7350968e98a5fb62f8`.
Two runs on the same machine and build produced byte-identical candidate bytes;
this is not cross-machine reproducibility.

**Blocking audit finding:** an independent review found 11 copied setup slots
carry 794,480 rao of storage deposits in the current full-state decode, while
the projection restores the fee-holder balance to zero. The owner directed a
source-level correction: reconstruct every candidate value with genesis-style
no metadata, compare non-excluded value bytes exactly, list all normalized keys,
and assert zero storage deposits on every candidate key. The `c899f4e`
candidate above predates that correction and must not be promoted.

The corrected builder at frozen `6f3ec52` produced
`~/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/prepared-genesis-6f3ec52.bcs`
(SHA-256 `6ca090a8e12959d531f23068aac3017b57564d3fcc74be45799d7ee546f4e1b0`,
SHA3 `0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647`,
root `ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7`).
It asserted 248 V0 no-metadata slots and compared every non-excluded value
byte against the priced replay. The adjacent `.report.json` lists the five
TAO data-key exclusions and 11 metadata-only normalized keys. The former
metadata summed to 440,000 slot plus 354,480 byte rao. An independent reviewer
predicted the same output hash and root before this run. This is a private
TEST candidate; independent code/authority review remains open.

## Vault-account binding

The unified context includes the native AccountId32 of the predicted
redemption vault. The guest derives the ExecutionSpec digest from the fixed
profile pins plus that account and rejects a withdrawal to the same account.
Before a private deployment, derive the account through the pinned runtime's
`0x80c.addressMapping(address)` for the predicted vault address; pin that
exact spec in the vault. After deployment, verify the actual address and mapped
account match the prediction, and read back the verifier, vkey, genesis root,
and ExecutionSpec. A caller-supplied account is not authentication: the
immutable contract spec and the deployment checks are the binding boundary.
At the pinned Subtensor v498 source commit `24df82f16984c684f0380344c27c3715995cb1dd`,
[0x80c delegates to the runtime AddressMapping](https://github.com/opentensor/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/address_mapping.rs),
which [first looks up a registered Hashed alias, then uses the legacy mapping](https://github.com/opentensor/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/evm_origin.rs#L74-L99).
The legacy mapping is [Blake2b-256 of `evm:` followed by the H160](https://github.com/opentensor/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/frame/evm/src/lib.rs#L996-L1007).
Alias registration is not predicated on an H160 ECDSA signature: a signed
sponsor can register a descriptor whose derived AccountId32 has that 20-byte
prefix. The runtime's registration hook rejects an already-used address with
EVM code, code metadata, storage, or nonce, among other checks. Thus a live
deployed contract is protected while those checks and the runtime remain in
force; an alias could in principle pre-exist before deployment. Check alias
absence and mapping before deployment, address and mapping after deployment,
and mapping again at claim. This is source analysis tied to the pinned release,
not an independent source-to-Wasm build proof.

## Scope of the proposed private TEST profile

The imported `RanvierBatchFixture` package has a compatible upgrade policy,
not an immutable one. The planned guest must reject every module write on
every admitted path, and a signed upgrade transaction must be tested against
that exact guest. The current issuance-only draft and native batch controls do
not yet establish that end-to-end mitigation.

This is a closed two-stage private fixture. A consumes exactly two visible,
eligible deposits. B consumes no deposits and requires that no later records
are visible. The guest rejects later heights and any additional pending or
eligible deposit; operators must not send further deposits to this pair.
A payment-only B has an empty outbox but still consumes height 2; submitting
it would permanently preclude this fixture's withdrawal. Run it as a control,
not as the settlement B. Supporting continuing deposits or additional signed
batches requires a separately qualified successor.
Inbox block maturity selects eligible records; it is not GRANDPA finality.

The signed batch also checks the Alpha grant expiry when processing a direct
TAO withdrawal. Thus an expired Alpha grant can block an otherwise valid TAO
withdrawal. The prepared fixture uses an expiry of `u64::MAX`; this is a
private-profile availability limitation, not an asset-conversion rule.

Owner sequence 4 and provider sequence 1 are explicit genesis allocations;
they are not claimed as executed zero-genesis history. TESTALPHA is an
unbacked non-TAO test asset: 51 units are held in Move's
`payment_vault::Vault<fixture_alpha::Alpha>`, not the native TAO redemption
vault. The redemption leaf has no asset selector and the vault transfers native
TAO only; the unified guest must prove that TESTALPHA cannot become an accepted
TAO obligation. Required controls include payment-only zero outbox, TAO burn
with unchanged Alpha, and type-swapped withdrawal rejection.

The owner explicitly authorized the following **local private test keys** for
this private TEST profile only. The file hashes are over the 32-byte local key
files; no secret key material is included here. Each address below is
SHA3-256(public key || `00`), the Ed25519 Aptos authentication-key scheme.

| Role | Public key | Derived address | Key file SHA-256 |
| --- | --- | --- | --- |
| Owner | `e12294163995b05992746ff081a1eea6dd07f89f06db6e2c1c9ceee05eaaa4c7` | `76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554` | `9eea247d3ec8e900d3999f6fc8cfdf69083509620bdcda3b153654b997f072d4` |
| Sponsor | `e837508a9bac45be7012d31720a6ff96316ac900292206d96f8567f11197590b` | `9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6` | `ea268f099b99be829e334e53405408cdf99b9cec609b4284b6496e3f1ffafae9` |

The local files are `private-withdraw-probe-dec3/sender.key` and `sponsor.key`;
provider and agent use deterministic public fixture keys in
`examples/support/tao_genesis.rs`. The profile does not claim that nobody can
sign or upgrade the package. Never use these keys or this profile on a public
or production network.

The separately built `bb93b22` guest binds this normalized candidate through
its ExecutionSpec preimage; see `chain184-unified-native-draft.md` for its ELF
and vkey. The isolated vault was provisionally deployed with those pins, but
its later finality, transaction/receipt authentication, actual inbox records,
proof acceptance and claim remain open. Production v3 has separate, stricter
requirements.
