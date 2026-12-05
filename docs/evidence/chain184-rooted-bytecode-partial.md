# Chain 184 rooted mint bytecode: partial inspection

This is a diagnostic, not a qualification, complete call graph, or proof of
mint authority exclusivity. No conclusion about absence of a leak follows.
`chain184_module_extract` pins each parent byte hash, checks canonical BCS,
chain ID 184 and the computed state root, then extracts canonical module-key
bytes, checks each module's self ID and writes pinned `move-binary-format`
`CompiledModule` debug representations. It does not verify all modules or
establish production loader/native parity. Module discovery assumes canonical
code keys. The installed `aptos move disassemble` rejected bytecode version 8;
the observations below were resolved manually from debug tables, not that CLI.

The historical, v3 and TEST profiles yielded 162, 162 and 164 modules. In all
three, rooted SHA3-256 hashes for the inspected modules are identical:

| Module | SHA3-256 |
|---|---|
| `0x1::tao_deposit` | `d2cac448b535c8052eb9a3947380401716a2bc2ec7244563141293c87b51190a` |
| `0x1::coin` | `3695c81aa9fe37f6a98b8125491d1293df0f57fe0d0863bdb8d7cedf5ad27d52` |
| `0x1::fungible_asset` | `eb0e6126641a80e7d3a224e9331bc670210c81db286117ec846805efabafb9db` |

Local output, including all module hashes and debug dumps, is at
`/tmp/ranvier-bytecode-ac436ea186-{historical,v3,test-setup}` and adjacent
`.log` files. These temporary files are not a durable proof artifact. Profile
pins are in `crates/ranvier-aptos-executor/examples/chain184_module_extract.rs`.

## Resolved observations

Offsets below are zero-based instruction indexes in the debug code sequence.
Assume the verifier and VM enforce the relevant Move rules; this review has
not independently established the production verifier/VM profile.

| Function | Rooted instructions and boundaries |
|---|---|
| `tao_deposit::initialize` | Friend, non-entry. It receives a `MintCapability<TaoCoin>` by value; it packs it into `Mint` and `MoveTo`s that resource. The rooted friend table names `0x1::genesis`. |
| `tao_deposit::consume` | Private, non-entry. The struct definition is `Mint { capability: coin::MintCapability<tao_coin::TaoCoin> }`. It borrows global `Mint` then its capability field and calls `coin::mint<TaoCoin>` followed by `coin::deposit<TaoCoin>`. No `ReadRef` or `CopyLoc` of the capability value appears in this sequence. Other locals and references are copied; that is not a capability-value copy. |
| Other issuer functions | Public non-entry `next_index`, `cumulative_rao`, `mint_installed`, `prefix_digest`, `step_digest`; private `be_u64`, `step_preimage`. `mint_installed` executes `Exists<Mint>` although its acquire metadata is empty; an empty acquire list does not mean it never tests the resource. Presence/visibility is an inventory, not a proof of all transitive effects. |
| `coin::initialize_internal<T>` | Private. `ExistsGeneric` on `CoinInfo<T>` branches to abort before the later `MoveToGeneric` of `CoinInfo<T>` and `PackGeneric` of `MintCapability<T>`. Other signer/type-address checks also require independent review of full bytecode and future state transitions. |
| `coin::mint<T>` and `mint_internal<T>` | `mint` is public non-entry; offsets 0–4 pass amount to private `mint_internal`, discard the cap reference and return. Internal offsets 0–6 return a zero Coin; 7–26 borrow `CoinInfo<T>` supply, call `optional_aggregator::add` when the option is Some, and pack a Coin. If the option is None the add is skipped. Internal mint receives no cap argument. |
| `coin::deposit<T>` and `coin_to_fungible_asset<T>` | Public non-entry. Deposit offsets 0–4 call conversion then `primary_fungible_store::deposit`. Conversion offsets 0–4 call `ensure_paired_metadata<T>`, `burn_internal<T>`, then `fungible_asset::mint_internal`. |
| `fungible_asset::mint_internal` | Friend non-entry, offsets 0–6 call `increase_supply` and pack the fungible asset. It takes no MintRef. Rooted friend table names `0x1::dispatchable_fungible_asset`, `primary_fungible_store`, `coin`, and `aptos_account`. Do not claim all FA mint operations require a MintRef: coin conversion uses this friend path. |
| `primary_fungible_store::deposit` | Public non-entry, offsets 0–8 obtain asset metadata, ensure the primary store exists, and invoke `dispatchable_fungible_asset::deposit`. Dynamic hooks and deeper callees remain to be checked. |
| `coin::get_paired_mint_ref<T>` | Public non-entry. Offsets 0–3 call `paired_metadata<T>` and discard the passed cap reference; 13–27 check and mutably borrow `PairedFungibleAssetRefs`, borrow its ref option, call `option::extract` and pack a receipt; offset 28 returns the MintRef with that receipt. The input cap reference remains a required argument. |
| `coin::return_paired_mint_ref` | Public non-entry. Offsets 0–14 unpack receipt, compare metadata, mutably borrow paired refs, and fill the option; mismatch aborts. |

A provisional debug-table signature search for `coin` struct handles named
`MintCapability` or `PairedFungibleAssetRefs` found historical/v3 candidates
`genesis`, `coin`, `tao_coin`, `managed_coin`, `tao_deposit`,
`transaction_fee`, and `stake`; TEST additionally has `fixture_alpha` at
`0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554`.
This search includes generic instantiations, has not independently resolved
every address or validated its parser, and is not a complete authority-flow
analysis. Candidate functions and recursive calls remain unreviewed.

## Candidate value-confinement argument: not closed

| Layer | Rooted observation | Missing proof |
|---|---|---|
| L1: new caps | In the inspected `coin` debug table, the only `PackGeneric` for its `MintCapability<T>` instantiation is in `initialize_internal`; the same table's `CoinInfo<T>` instantiation is checked for existence before this pack. The three local attributed inventory outputs show `CoinInfo<TaoCoin>` at `0x1` and a populated supply option. No `MoveFromGeneric` of that CoinInfo instantiation was observed in the parsed `coin` function definitions. | Validate the parser and all relevant struct/variant opcodes, code verification and module ownership. The snapshot observation does not prove that `CoinInfo<TaoCoin>` cannot be removed or replaced through any admitted future state/code/host/native transition. A fresh initialization is not ruled out without that preservation proof. |
| L2: existing issuer cap | Rooted `initialize` stores the passed cap; rooted `consume` borrows `Mint.capability`, passes a reference to `coin::mint<TaoCoin>`, and `coin::mint` drops that reference. The public issuer views do not have a Mint resource acquire; all nine issuer definitions are listed above. | A complete instruction and transitive call review, return/closure/native/serialization analysis, verifier rules and preserved code/state are still required. The observed sequence is not a proof of invariant. |
| L3: other cap stores | The three attributed inventory outputs contain the issuer cap path and no decoded `stake::AptosCoinCapabilities`, `tao_coin::MintCapStore`, or `managed_coin::Capabilities<TaoCoin>` resource path. The local inventory's decoding and completeness limitations apply. `tao_coin::configure_accounts_for_test` is friend non-entry and requires a cap **value**; if L1/L2 and all other cap routes were proven, that requirement would conditionally constrain it. | An absent resource at three snapshots does not rule out later creation, a hidden or untyped capability, signer or host access, or unknown admitted transitions. The candidate direct paths below must all be traced, including every actual caller of test setup and all genesis/system/bypass roots. A literal search of pinned `aptos-move/vm-genesis/src`, `aptos-move/aptos-vm/src`, and `move-profiles/taocoin-combined-experiment/combined.patch` found no `configure_accounts_for_test` text. `move-profiles/taocoin-local-test/local-test.patch:86` contains a removed upstream `aptos_coin::configure_accounts_for_test` line, not a live call in that patch. Neither observation is a whole-program call-graph or non-reachability proof. |

For the three attributed snapshot outputs, the following scoped checks have
the same result in each profile. They depend on that diagnostic's decoding and
coverage; they are not independent state proofs:

| Value at the snapshot | Historical | v3 | TEST |
|---|---|---|---|
| `0x1::coin::CoinInfo<TaoCoin>` | Observed | Observed | Observed |
| `0x1::tao_deposit::Mint.capability` | Observed | Observed | Observed |
| `0xa550c18` account resource / authentication-key field | Not decoded / none reported | Not decoded / none reported | Not decoded / none reported |
| `tao_coin::Delegations` / `MintCapStore` | Not decoded | Not decoded | Not decoded |
| `stake::AptosCoinCapabilities` | Not decoded | Not decoded | Not decoded |
| `managed_coin::Capabilities<TaoCoin>` | Not decoded | Not decoded | Not decoded |

Rooted `tao_coin` constant-pool index 3 resolves to `0xa550c18`, and its
friend declaration resolves only to `0x1::genesis`. Even a usable core signer
and a delegation would not by themselves let the current claim function copy
the cap if its source `MintCapStore` is absent. This is conditional on the
observed code/state; an absent account resource does not prove that a signer
cannot be created or authenticated, and no later-state invariant follows.

The three local inventory evidence files were
`/tmp/chain184-historical-attributed.txt`,
`/tmp/chain184-v3-68c1c76-attributed.txt`, and
`/tmp/chain184-test-setup-attributed-v2.txt`. Temporary outputs are not
independent production attestations. None of L1–L3 establishes the proposed
invariant yet.

## Additional direct Coin mint call sites

A provisional direct-call scan of the candidate modules identified paths other
than the deposit issuer. It does not cover indirect dispatch, native calls or
future code. In particular, issuer-only code reachability is not established.

| Rooted caller | Observation |
|---|---|
| `stake::distribute_rewards` | Private; offset 25 calls `coin::mint<TaoCoin>` using the mint-cap field of `0x1::stake::AptosCoinCapabilities` borrowed at `0x1`. |
| `stake::update_stake_pool` | Private; offsets 128 and 138 call `coin::mint<TaoCoin>` using that same resource and field. These follow a transaction-fee distribution feature branch. Reward distribution also invokes the preceding function. |
| `tao_coin::mint` | Public entry; derives the signer address, checks for and borrows its `0x1::tao_coin::MintCapStore` resource and its cap field, then calls `coin::mint<TaoCoin>` at offset 12. |
| `tao_coin::configure_accounts_for_test` | Friend; borrows a passed cap value to call `coin::mint<TaoCoin>`, then stores that cap. Trace actual friend callers and genesis construction. |
| `tao_coin::claim_mint_capability` | Public entry; offsets 0–16 find and remove the claimant's delegation; 18–21 borrow `MintCapStore.mint_cap` at the core-resource address and use `ReadRef` to copy the cap value; 23–26 pack and store a new `MintCapStore` for the claimant. `delegate_mint_capability` is public entry, requires the core-resource signer, and appends a delegation; the delegation enables this conditional cap-copy path. The claimant must not already have a `MintCapStore` for `MoveTo` to succeed. |
| `tao_coin::initialize` | Friend; calls `coin::initialize_with_parallelizable_supply<TaoCoin>`, copies the returned cap local into `MintCapStore`, and returns the cap value. Its actual genesis and later friend callers require review. |
| `stake::store_aptos_coin_mint_cap` | Friend; receives a cap value and stores it in `AptosCoinCapabilities` after a framework signer check. Its actual callers require review. |
| `managed_coin::initialize<T>`, `managed_coin::mint<T>`, `managed_coin::remove_caps<T>` | Initialization and mint are public entry; initialization calls `coin::initialize<T>` and stores its returned cap, while mint borrows a stored cap. Public non-entry `remove_caps` moves out and unpacks the caller's `Capabilities<T>`, returning caps. Generic T may be `TaoCoin`, subject to actual initialization and resource availability. |

The three local attributed outputs also contain no decoded
`tao_coin::Delegations` resource path and no decoded `MintCapStore` path.
That is a snapshot observation subject to the inventory's decoding and coverage
limits, not proof that a delegation or cap store cannot later be created. The
inventory draft did not observe a stake-held `MintCapability<TaoCoin>` at
the candidate genesis. This does not prove that no accepted path can create,
copy, retain or restore one later, or that all relevant representations were
found. Reachability and all caller/state/upgrade conditions remain open.

## Direct FA mint and burn sites

`tools/chain184_debug_calls.py` parses debug-table indexes and scans direct
`Call`/`CallGeneric` instructions in the FA module and its four named friends.
Its known-answer controls compare issuer mint/deposit and the two internal FA
call targets against manually resolved raw tables. They passed on all three
extracted profiles. This is a small check of this parser, not independent
validation of its completeness, type substitutions, module addresses or VM.
The parser reads mutable debug files and does not authenticate them: results are
root-linked only when the input comes directly from a fresh, controlled extraction
from a pinned parent. The parser alone cannot establish that link.
The following results are limited to those five modules and direct calls:

| Caller | Offset | Target | Observed argument path |
|---|---:|---|---|
| `fungible_asset::mint` | 4 | `mint_internal` | Public non-entry; reads metadata from its `&MintRef`, passes metadata and amount. `mint_to` calls `mint` at offset 7, then deposits. |
| `coin::coin_to_fungible_asset<T>` | 3 | `mint_internal` | Obtains paired metadata for T; consumes `Coin<T>` with `burn_internal` and passes its returned amount. |
| `fungible_asset::burn` | 8 | `burn_internal` | Public non-entry; checks the `BurnRef` metadata equals the asset metadata before burning. `burn_from` withdraws and calls `burn`. |
| `coin::fungible_asset_to_coin<T>` | 17 | `burn_internal` | Private; checks `PairedCoinType` against T, burns the FA and passes the returned amount to Coin `mint_internal`. |

No matching direct call was found in the other three FA friends by this parser.
For Coin-to-FA conversion, rooted Coin `burn_internal` unpacks the Coin and
subtracts its amount from monitored Coin supply when the supply option is Some;
FA `mint_internal` passes the same amount to `increase_supply` and packs the
asset. In the reverse direction FA `burn_internal` unpacks the asset, passes
its amount to `decrease_supply`, and returns it for Coin minting. Rooted FA
supply code uses `aggregator_v2::try_add`/`try_sub` for `ConcurrentSupply`, or
updates ordinary `Supply` with a maximum check on increase when the maximum option is Some. These operations
support a conditional conservation argument, not a complete proof: pairing
state, monitored-supply option, aggregator and native semantics, abort/commit
behavior, and all other routes must be checked at the relevant roots.

## Selected host bypass call targets

These are pinned host-source call arguments, not proof the sites are reachable
in the deployed system. Paths are under `aptos-move/aptos-vm/src/` unless stated.

| Site | Target and selection |
|---|---|
| `aptos_vm.rs:1245,1337,1431` | Fixed multisig payload lookup and success/failure cleanup constants. |
| `aptos_vm.rs:2441,2524,2589` | Fixed block prologue, extended prologue and epilogue constants. |
| `aptos_vm.rs:3361,3389` | Fixed account creation and account-abstraction authentication constants; authentication later dispatches dynamically. |
| `transaction_validation.rs:234,378` | Transaction-validation module with selected prologue function name. |
| `transaction_validation.rs:432` | Fixed multisig validation constant. |
| `transaction_validation.rs:494,541,577` | Transaction-validation module with feature-dependent unified epilogue or selected `func_name`. |
| `transaction_validation.rs:606` | Fixed transaction-fee statement emitter. |
| `validator_txns/dkg.rs:120`, `validator_txns/jwk.rs:150` | Fixed DKG completion and JWK update constants. |
| `aptos-move/vm-genesis/src/lib.rs:453` | Generic `exec_function` parameters; enumerate its callers and genesis inputs. |
| `crates/ranvier-aptos-executor/src/tao_system_dispatch.rs:60` | Fixed `0x1::tao_deposit::consume`; this wrapper does not authenticate deposits. |

This does not enumerate indirect host calls, all native dispatch, or dynamic
transaction validation choices. Resolve constants and caller guards against the
exact production binary and accepted transaction set.

## Reproduction and test scope

Build and test the separate example using the project's pinned offline toolchain:

```sh
cd crates/ranvier-aptos-executor
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 test --locked --offline --example chain184_module_extract
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 build --locked --offline --example chain184_module_extract
```

Run the resulting executable with `historical`, `v3`, or `test-setup`, an
exact profile parent and a **new**, nonexistent output directory. Run
`python3 -O tools/chain184_debug_calls.py <output-directory>` from the repository
root. The Rust test checks profile selection; it does not test forged parent,
module discovery or op decoding. The Python known answers and exact four-site
check passed on all three extracted profiles under `-O`; a copy with the issuer
mint/deposit call indexes swapped was rejected. These controls are limited to
the listed calls and cannot authenticate mutable dump files. Both tools are
diagnostics, not admission checks.

## Open boundaries

Inspect all candidate functions and call edges, capability/ref field operations,
generic substitutions, closures, native/host and dynamic calls, serializer and
`Any` behavior, and all dispatch sites. Include construction of fresh authority,
other FA ref holders and every reachable friend caller. Source-level bypass
inventory and signer/upgrade gaps are in
`chain184-source-authority-reachability.md`. Check actual admissible system and
user roots, verifier rules, native registrations and code/config upgrades; prove
preservation for accepted transitions. Without those steps this partial table
neither establishes a leak nor excludes one.
