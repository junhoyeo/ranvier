# Chain 184 genesis authority inventory: diagnostic draft

This is a local, unbacked historical candidate, not the later v3 fix, a
production qualification, or a proof of authority non-extractability. It
examines version-zero parent SHA3-256
`927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923`
with state root
`6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`.

## Static decoder observations

The draft example `chain184_authority_inventory` builds layouts from the
snapshot modules with the pinned Aptos resource viewer. On one local run it
processed 162 module keys and 92 typed values, including the keys and values
of five table rows associated with eight discovered handles. Six typed values
were decoded from standard `Any` payloads, including one nested `Any`.
It reported no unclaimed table rows, conflicting discovered handle types,
unknown state-key variants, decode errors, closures, or raw structs.

The decoded struct paths included:

- One `0x1::coin::MintCapability<0x1::tao_coin::TaoCoin>` in
  `0x1::tao_deposit::Mint.capability`, stored at `0x1`.
- One `0x1::fungible_asset::MintRef` in the `0xa` object group's
  `0x1::coin::PairedFungibleAssetRefs.mint_ref_opt`; its decoded metadata
  address was `0xa`.
- `0x1::coin::BurnCapability<0x1::tao_coin::TaoCoin>` in
  `0x1::tao_withdraw::Authority.burn`, stored at `0x1`.
- No direct annotated `0x1::account::SignerCapability` instance. The account
  at `0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d`
  has a populated signer capability offer pointing to itself, a 32-byte zero
  authentication key and an empty rotation offer. Upstream pinned
  `account.move::create_authorized_signer` checks offering permission and that
  the supplied signer has the offer recipient's address. If the snapshot
  bytecode matches that source, this self-offer requires a signer for the same
  address; it does not establish how such a signer could be obtained. Snapshot
  bytecode/source equivalence and native behavior have not been proven. A global
  `account_abstraction::DerivableDispatchableAuthenticator` at `0x1` has four
  decoded root entries: `0x1::ethereum_derivable_account::authenticate`,
  `0x1::solana_derivable_account::authenticate`,
  `0x1::sui_derivable_account::authenticate`, and
  `0x7::test_derivable_account_abstraction_ed25519_hex::authenticate`. These
  describe the historical candidate, not an approved v3 set. Abstraction,
  permissioned signer and delegation routes remain unaudited. No `0xa11ce` account resource was observed;
  this is not proof that the address cannot authenticate or be created.
- Other observed authority-related values include `fungible_asset::BurnRef` in
  `transaction_fee::AptosFABurnCapabilities` at `0x1`,
  `fungible_asset::TransferRef` in `coin::PairedFungibleAssetRefs` at `0xa`,
  `object::DeriveRef` in `primary_fungible_store::DeriveRefPod` at `0xa`,
  `object::ExtendRef` in `0x7::confidential_asset::FAController` at `0x7`,
  and `version::SetVersionCapability` at `0x1`. Their reachable effects have
  not been audited.

These are observations from this decoder, not a claim that these are the only
possible minting or signing authorities. In particular arbitrary byte vectors
and other application-level serialization are not generally typed and decoded.
The standard `Any` implementation's stored type name is used to interpret its
payload. Its authenticity, nested payload semantics, decoder treatment of all
layouts and exact parity with the production VM require independent review.
The example fails on malformed or unresolved typed data, unknown state keys,
unclaimed table rows and opaque closure/raw-struct values; it is not an
admission gate. Its fixed 100,000 limit counts dequeued typed payloads, not all nested nodes or queued items.

The combined overlay source declares `tao_deposit::initialize` friend-only and
`consume` private, and the latter borrows the cap for `coin::mint`. This is a
source-level observation, not a reachability proof about the snapshot bytecode
or host dispatch. `MintCapability` is copyable; its observed count does not
prove it cannot be copied later. The FA MintRef is separate from that cap.
Review all relevant bytecode, public/friend/entry/native paths, table and Any
semantics, account authenticators and signer offers, policy configuration,
reserved publication guards and upgrades before any security conclusion.
Genesis snapshot evidence alone does not establish later state or ancestry.

## Local reproduction

From `crates/ranvier-aptos-executor` with the exact parent file:

```sh
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_authority_inventory -- /absolute/path/to/parent.bcs
```

The local run succeeded; the report was retained at
`/tmp/chain184-authority-inventory-v4.txt`. A copied parent with its last byte
flipped was rejected with `unexpected parent bytes`. This tests the fixed byte
pin only, not an isolated root check. Two synthetic tests passed with
`cargo +1.90.0 test --locked --offline --example chain184_authority_inventory`
using the same target and resource settings. They cover a valid `Any` payload,
invalid type name, truncated and trailing payload bytes, and claimed,
unclaimed and conflicting table handles. They do not exercise nested-table
traversal end to end; the local snapshot run did traverse a nested `Any`. No
full negative test suite, VM-parity comparison, or independent review has been
completed.
