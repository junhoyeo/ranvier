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
| L2: existing issuer cap | Rooted `initialize` stores the passed cap; `consume` borrows `Mint` at offset 27 and its capability field at 32, passes a reference to `coin::mint<TaoCoin>` at 33, and `coin::mint` drops that reference. The other issuer functions are getters, `Exists<Mint>`, or codec helpers; all nine definitions are listed above. No cap-value copy was observed in issuer instructions. | A complete instruction and transitive call review, return/closure/native/serialization analysis, verifier rules and preserved code/state are still required. The observed sequence is not a proof of invariant. |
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

For the local opcode inspection, all 60 `coin` function definitions in each
identical rooted module parsed in the debug representation. The only
`MoveFromGeneric` found was in `maybe_convert_to_fungible_store`, using
instantiation 2 (`CoinStore<T>`), not instantiation 1 (`CoinInfo<T>`); no
non-generic `MoveFrom` was found. The cap pack is `PackGeneric(5)` in
`initialize_internal`. These are scoped text/table observations, not an
independently validated exhaustive bytecode or host-write analysis. In
particular, treating access by other modules as impossible requires the actual
production verifier and Move ownership rules, and does not constrain native or
privileged writes and upgrades.

Each attributed output contains one annotated
`MintCapability<0x1::tao_coin::TaoCoin>` path, the issuer field shown above.
That count describes annotated values in the local diagnostic, not all
possible opaque serialized bytes or a future-state claim.

The three local inventory evidence files were
`/tmp/chain184-historical-attributed.txt`,
`/tmp/chain184-v3-68c1c76-attributed.txt`, and
`/tmp/chain184-test-setup-attributed-v2.txt`. Temporary outputs are not
independent production attestations. None of L1–L3 establishes the proposed
invariant yet.

## Genesis host calls and temporary cap store

Pinned `aptos-move/vm-genesis/src/lib.rs:604,872` uses its bypass helper for
`genesis::initialize_aptos_coin` and the separate
`genesis::initialize_core_resources_and_aptos_coin` path. Which functions run
and in what order depends on the selected genesis construction. The rooted
`genesis::initialize_aptos_coin` calls `tao_coin::initialize` at offset 1,
sets up the conversion and burn paths, then passes the returned mint cap to
`tao_deposit::initialize` at offset 17. `tao_coin::initialize` also copies that
cap into the framework `MintCapStore`. Rooted
`genesis::create_initialize_validators_with_commission` calls
`tao_coin::destroy_mint_cap` at offset 27, then `stake::on_new_epoch` at 28.

The other rooted initializer calls `tao_coin::initialize` at offset 1 and
`coin::destroy_mint_cap` on the returned cap at offset 12. Destroying that
returned value alone does not demonstrate deletion of the separate copied
`MintCapStore`. These instruction observations do not establish which genesis
sequence each parent executed, its exact ordering or successful completion.
The temporary authority and all host invocation/transition boundaries remain
part of the proof obligation.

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

## TEST fee-payer prologue and epilogue selection

The exact TEST parent readback, using the pinned extractor, reports
`account_abstraction=true`, `derivable_account_abstraction=true`,
`transaction_payload_v2=true`, and `simulation_enhancement=true`.
Frozen `chain184_unified.rs:109–115` pins the feature bytes by SHA3;
`chain184_batch.rs:660–675` requires Ed25519 sender and fee-payer
account authenticators, with no secondary signers. Pinned
`aptos-move/aptos-vm/src/transaction_metadata.rs:42–59` derives the sender
and payer authentication proofs from those authenticators;
`types/src/transaction/authenticator.rs:55–65,822–834` maps Ed25519 to
`AuthenticationProof::Key`, whose optional key is present. Under that source
and feature configuration, `aptos-move/aptos-vm/src/transaction_validation.rs:125–127,150–195`
selects `unified_prologue_fee_payer_v2`; `:465–500` selects
`unified_epilogue_v2`. This is a source and rooted-feature selection, not a
production runtime-parity result.

Rooted `unified_prologue_fee_payer_v2` calls `prologue_common` and
`multi_agent_common_prologue` and checks the payer authentication key. Rooted
`unified_epilogue_v2` calls `transaction_fee::burn_fee` at offset 55. In its
non-simulation path, offsets 34–37 require `storage_fee_refund == 0` and
100–102 abort otherwise. The syntactic `mint_and_refund` call at 81 requires
the gas charge to be less than that now-zero u64 refund, so it is unreachable
on this inspected path. The simulation shortcut skips both fee branches only
when simulation is true and the payer address is `0x0`; other simulations
enter the zero-refund path. Its rooted body would abort as not implemented. Rooted `burn_fee` calls
`aptos_account::transfer_for_gas`: for a nonzero amount it derives primary
store addresses, creates the destination primary store if missing, then calls
`fungible_asset::unchecked_withdraw` and `unchecked_deposit` at offsets 22–23
rather than dispatchable hooks. Store creation and all nested/native paths
still need review. In pinned `aptos_vm.rs:577–647,832–885`, kept failures use
a new failure cleanup session and successful execution runs success cleanup;
`transaction_validation.rs:620–680` routes both through `run_epilogue`.
Do not infer that all failure/status, special transaction, native or storage
paths have been covered. Frozen `chain184_batch.rs:749–756` reads supply and
Alpha metadata in the authenticated prestate; `:964–965,1000–1005` rereads
and checks supply for payments, while `:1008–1017` checks the application
module hashes. This scoped review did not find an explicit signed-output
equality check for the TAO/Alpha hook stores, ObjectCore, or conversion-map
and table rows. That is not evidence they change; proving their preservation
requires the actual allowed nested calls, inputs, verifier and native behavior.

For this readback, source SHA-256 values were
`0d443844e733a6ec4ee753edf78fb95ca1f3e386c72ed8135ed6d3cf01f23e83`
for `chain184_module_extract.rs` and
`00416a973ed5be72e97d8269a41c7832b42749630a799ba980436ea1c8fad240`
for `tools/chain184_debug_calls.py`. The exact extractor source was built and
its one profile-selection test passed. These are local diagnostic hashes,
not a guest ELF or vkey.

## Concrete dispatch-hook boundary

The frozen TEST guest admits `fixture_alpha::pay`. In rooted TEST bytecode its
`pay` offset 7 calls `payment_vault::execute_payment<Alpha>`; that function
extracts a Coin at 114 and calls `coin::deposit<Alpha>` at 118. Deposit reaches
`primary_fungible_store::deposit`, then
`dispatchable_fungible_asset::deposit`: it checks the metadata's deposit
function at offsets 4–8. If present and enabled, it loads the target and
requires `TransferRefStore` at the metadata address (existence check at 27;
missing store aborts at 43) before native `dispatchable_deposit` at 37. If a
hook is present but the feature is disabled, it aborts rather than falling
back. If the hook is absent, it calls `fungible_asset::unchecked_deposit` at
50. This is a concrete path needing hook-state and target analysis, not
evidence that a cap escapes. Pinned
`aptos-move/framework/src/natives/dispatchable_fungible_asset.rs:22–55,62–72`
registers four names to `native_dispatch`; the implementation extracts the
`FunctionInfo`, checks visitation and features, charges gas and signals
`FunctionDispatch` to the VM. Registration or a call site alone does not prove
that the target ran in an accepted transition.

The TEST attributed inventory identifies the Alpha paired metadata object at
`0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100`;
TAO's is `0xa`. Across the three local inventories no
`0x1::fungible_asset::DispatchFunctionStore` or
`0x1::fungible_asset::DeriveSupply` path was decoded; Alpha is present only in
TEST. Rooted `DispatchFunctionStore` fields are `withdraw_function`,
`deposit_function`, and `derived_balance_function`; rooted `DeriveSupply`
contains `dispatch_function`. The derived-balance function returns `u64`;
the derived-supply function returns `Option<u128>`. The inventories also
report no decoded `0x1::dispatchable_fungible_asset::TransferRefStore`.
Thus the reported absence covers those typed stores as decoded, not an
independent proof about every possible hook
representation. This observation is subject to inventory completeness and
does not prove later absence, nor rule out an untyped or privileged path.

Rooted `object::ConstructorRef` has only `Drop`, not `Copy` or `Store`.
Rooted `fungible_asset::register_dispatch_functions` is friend-only: it takes
a constructor reference, resolves that reference's address, checks metadata
exists and the dispatch store does not, generates the signer from that same
reference and stores the dispatch configuration at offsets 60–86. At 63–69
it also rejects the fixed `0xa` address and deletable objects; the separate
`register_derive_supply_dispatch_function` performs the same checks at
23–29. Rooted
`object::create_object_internal` checks `ObjectCore` absence before creating
it and returning a constructor reference; named and sticky creation call that
function. Under the actual verifier/native rules, this supports a conditional
argument that a constructor reference cannot be persisted as an ordinary
stored value and the object cannot be recreated while its core exists. It does
not establish that all accepted transitions preserve the core, or exclude
privileged writes, deserialization/native forging, other constructors,
upgrades or alternative registration routes. In particular, rooted public
`object::delete` takes a `DeleteRef` and executes `MoveFrom<ObjectCore>` at
offset 3; ObjectCore is not intrinsically undeletable. The same function
also moves `Untransferable` if present; deleting ObjectCore alone does not
establish deletion of FA Metadata or every resource-group member. Rooted
`generate_delete_ref` checks the constructor's `can_delete` field. Named and
sticky creation pass false; ordinary `create_object` and the GUID path pass
true. The inventories decode the TAO ObjectCore in all three profiles, the
Alpha ObjectCore in TEST, and no `object::DeleteRef` path. Those decoded
snapshot values do not prove that a ref cannot be forged, obtained, or added
later. The #205 four-key issuance check and non-supply metadata-member
equality constrain the TAO group in that one transition, subject to proof and
key assumptions. The signed batch does not blanket-prohibit ObjectCore or
metadata writes. Derived-supply registration and all allowed nested payment,
withdrawal, fee, native and system paths need a complete caller and
state-preservation audit. No allowed metadata-deletion transition has been
demonstrated here.

For the allowed withdrawal, rooted `tao_withdraw::withdraw` calls
`coin::withdraw<TaoCoin>` at 37, then borrows its burn capability and calls
`coin::burn<TaoCoin>` at 39–41. The withdrawal path goes through the primary
store and dispatchable withdrawal: without a hook,
`dispatchable_fungible_asset::withdraw` calls `unchecked_withdraw` at 55 after
sanity and permission checks. A present, enabled withdrawal hook additionally
requires `TransferRefStore` at offset 32 before the native call at 42;
a present hook with the feature disabled aborts. FA-to-Coin conversion burns FA supply and mints
the corresponding Coin amount; the subsequent Coin burn decrements monitored
Coin supply. This remains conditional on the relevant pairing, supply,
native/VM semantics and accepted-state preservation. It is not a full audit
of fee, hook, or native paths.

An exploratory direct-call walk from the rooted TEST pay and withdrawal
entries also reaches `coin::ensure_paired_metadata`, which can call named or
sticky object creation when a pairing is absent, and primary-store
`ensure_primary_store_exists`, which can call
`object::create_user_derived_object` for a derived store. A constructor for a
store is not automatically a constructor for its metadata object; equality,
pairing preservation and hash/address assumptions still need verification.
This exploratory walk is not a coverage proof: the temporary parser matched
module names without full addresses. In a separate reviewer replay, the
checked-in decoder parsed 162 of 164 modules and rejected two empty
`function_defs` modules (`bls12381_algebra` and `bn254_algebra`); module-name
collision groups were `token` and `property_map` at both `0x3` and `0x4`
(four files). These are measured limits of that replay. The exploratory
walk also omitted dynamic/closure/native
edges and did not include all prologue/epilogue paths. Pinned
`aptos-move/aptos-vm/src/transaction_validation.rs:192–228,290–307,494–577`
selects prologue/epilogue functions according to transaction and feature
state. Resolve the actual configuration and these rooted callees before
claiming the permitted transitions preserve hook state.

## Deserialization and `Any`: open construction paths

In all three extracted profiles, the following rooted module hashes match:

| Module | SHA3-256 |
|---|---|
| `0x1::from_bcs` | `22cb004c162f08e191a1c089c66c0ecc72ce10106ac9994eb0e8d4ce9e5c543b` |
| `0x1::util` | `f134776935f269f485c2da16b261614753d108080e2e34ad2f49a2bff998a355` |
| `0x1::any` | `cc34849dba33b758011e26ad842d934bd8988f996906ad73c917d7fc4fc1b247` |
| `0x1::copyable_any` | `8fde124d692d99dcbcabed1159d2c815d611fc26c7d5a6fc1ff11c1e18ee1f92` |

Rooted `from_bcs::from_bytes<T>` is a native friend function with no ability
constraint on T; its declared friends are `0x1::any` and `0x1::copyable_any`.
Rooted `util::from_bytes<T>` is also a native friend function with no ability
constraint; its declared friends are `0x1::gas_schedule` and `0x1::code`.
Rooted public `any::pack<T>` requires `Drop + Store`, and public
`copyable_any::pack<T>` requires `Copy + Drop + Store`. Their public
`unpack<T>` functions have no generic ability constraint: each compares the
stored type name and then calls `from_bcs::from_bytes<T>` at offset 9.
`MintCapability<T>` has `Copy + Store`, not `Drop`. The ordinary pack bounds
therefore do not by themselves permit packing that type, but unpack's bound
alone does not exclude it. No exploit is established.

A scoped scan of the rooted `any` and `copyable_any` definitions found three
functions in each: `type_name`, `pack`, and `unpack`. Their only `Pack(0)` is
in `pack` at offset 3, after `type_info::type_name<T>` and
`bcs::to_bytes(&x)`. This scan saw no mutable field borrow, `WriteRef` or
global write in these modules. It is conditional on correct debug-table parsing,
private-struct verification and type-name/serialization semantics; it does
not rule out privileged writes, different code or other construction routes.

The rooted `util::address_from_bytes` also calls its own `from_bytes` at
offset 1. The rooted `from_bcs` wrappers `to_bytes`, `to_address`, `to_bool`,
`to_string`, `to_u8`, `to_u16`, `to_u32`, `to_u64`, `to_u128`, and `to_u256`
also call their own `from_bytes` at offset 1. The friend-only table below is
not an inventory of all direct calls.

A direct-call scan of the two rooted `util` friends found the following
instantiations. It does not prove completeness for indirect calls, function
values, native implementations or a different verifier:

| Caller | Offset(s) | `util::from_bytes` type argument |
|---|---:|---|
| `code::publish_package_txn` | 2 | `code::PackageMetadata` |
| `gas_schedule::initialize` | 6 | `gas_schedule::GasScheduleV2` |
| `gas_schedule::set_for_next_epoch` | 6 | `gas_schedule::GasScheduleV2` |
| `gas_schedule::set_for_next_epoch_check_hash` | 6 | `gas_schedule::GasScheduleV2` |
| `gas_schedule::set_gas_schedule` | 15, 43 | `gas_schedule::GasScheduleV2` |

Each of the three local attributed inventory outputs reports six decoded
standard `Any` payload paths: `jwks::PatchUpsertJWK`, `jwks::RSA_JWK`,
`randomness_config::ConfigV2`, `jwk_consensus_config::ConfigV1`,
`reconfiguration_state::StateInactive`, and a nested `jwks::RSA_JWK`. None
is an annotated cap payload. This is a snapshot result, not a claim about
future payloads or arbitrary bytes.

In pinned native source, `aptos-move/framework/src/natives/mod.rs:71–72` binds
`util` and `from_bcs` to `util::make_all`; `natives/util.rs:30–60` obtains the supplied
type's runtime layout and deserializes the supplied bytes through
`ValueSerDeContext`, with legacy signer and function-argument extensions.
`natives/util.rs:68–73` registers the `from_bytes` name to that function. No
ability or authority check is visible in the implementation. This source observation
is not evidence of exact production native-registry parity or a demonstrated
exploit; verify layout/deserialization behavior and all call paths.

The local inventory attempts to decode standard typed `Any` payloads and fails
on malformed or unresolved typed data, but it does not interpret arbitrary
byte vectors as typed values. Arbitrary bytes must not be assumed inert:
establish the provenance and construction rules for each `Any` and its type
name, all accepted byte-to-value constructors, util's friends, native
implementations and other serialization, storage or host write paths. Their
behavior under the actual verifier and across accepted transitions remains an
open authority premise.

## Frozen unified TEST guest: conditional continuity boundary

At source revision `5d7451855a99c7af02bc83a0907b7184082aecd5`,
`proofs/chain184-settlement-draft/src/main.rs:1,9–25` is marked source-only.
It reads witness, envelope and context, dispatches by height, and commits
public values derived by the guest; it does not accept a host-supplied
expected output as a guest input. No qualifying ELF, verification key or
vault deployment binding is established by this source inspection.

- `wire/chain184_unified.rs:12,39–52` selects the prepared **TEST** root
  `ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7`,
  height 1, genesis boundary and exactly two deposits.
  `wire/sparse_deposit_transition.rs:119–147,167–207` pins that root/version,
  authenticates each opening against the previous computed root, calls the
  fixed system dispatch and applies its exact issuance output guard. This
  TEST root is not the historical or v3 root.
- `wire/chain184_unified.rs:97–108,139–146` uses the supplied signed
  continuation's pre-root/version and requires height 2 and predecessor;
  `wire/chain184_batch.rs:650–716,719–743` checks the narrow signed entry,
  actor and authenticator profile, reexecutes transactions in the VM, and
  rejects writes to profile/cursor/clock keys or any recognized module key
  across the resulting outputs. This is not a blanket rejection of writes to
  `Mint`, `MintCapStore`, `CoinInfo`, or paired-ref resources. Host-side
  materialization helpers described below do not imply that an external host
  can inject arbitrary writes into this guest: the frozen source derives and
  applies its own VM outputs. `chain184_batch.rs:911–965,1000–1005` applies
  each payment output and requires unchanged TAO total, Coin and FA supply
  components for each payment; `chain184_unified.rs:144–146` additionally
  checks the batch-end total against the withdrawn amount. These arithmetic
  checks do not constrain capability resources or exclude transient
  mint-and-burn behavior. Verify that the actual proof and every accepted
  transition use that exact guest path rather than a native-only helper.

A possible deployment precondition is independent authentication of the
actual vault runtime and verifier, verification that its immutable vkey and
execution spec match the reviewed ELF and intended profile, and authentication
of the genesis root/version supplied at construction. In
`TaoProofSettlement.sol:33–39,96–105,129–156`, vkey and execution spec are
constructor-selected immutables; the genesis root/version initialize mutable
`acceptedRoot` and `acceptedVersion`, which advance. Current getters alone
cannot establish their initial values: authenticate creation arguments or
historical deployment-block state. The source at `:190–202` checks statement
identity and continuity of both pre-root and pre-version. Check the actual
derived contract, verifier, all accepted successor and alternate paths, and
independently verify the deployment values.
Even with these preconditions, source-only code is not an RV64 execution or
proof, and continuity plus all relevant VM/native/signer/state-write
preservation premises must be established. No conditional theorem is claimed
while those premises remain unverified.

## Later #205 source guard (not in the frozen tip above)

At later source revision `5f586ec58502db6d066f65b590dd93dc792c0367`,
`wire/chain184_batch.rs:567–629,823–828` adds a per-output authority and
metadata guard. It rejects writes matching a list of authority/CoinInfo struct
tags. On writes to TAO metadata and a hardcoded TEST Alpha metadata group, it
requires modification, unchanged slot/byte deposit liabilities, present and
unchanged ObjectCore/Metadata, and absence of the three named hook/derive/ref
stores in the new group. For TAO it additionally preserves the paired refs and
all other non-supply group members and requires unchanged supply maximum and
a current-value decrease equal to expected burn; positive burn requires the
supply write. Alpha's branch does not require equality of all other members.
The group rules run when the group is written; they are not an unconditional
prestate absence check.

This revision improves on, but must not be attributed to, frozen `5d74518`.
The guard hardcodes Alpha metadata address `0xc91c…`, while the same file reads
`alpha_metadata(&state, pins.owner)` at `:820`; this scoped inspection found
no explicit equality assertion tying that value to the hardcoded address or a
blanket table-write rejection. The observed initial mapping may be correct;
its preservation and any relevant mapping-write path require separate proof.
This is an unclosed induction question, not a demonstrated bypass. Verify key
classification, all intermediate outputs and accepted transition classes.
Tests and a qualifying guest build, proof, ELF/vkey and deployment binding are
not established by this source review.

## Subsequent conversion guard source

At later #205 source revision `7f0f0098577f76c84c2ca96958d2a3d679663d51`,
`wire/chain184_batch.rs:567–601,863,912,1041–1042` checks both forward
pairings (TAO to `0xa`, TEST Alpha to `0xc91c…`) and reverse `PairedCoinType`,
requires paired refs, ObjectCore and Metadata to be present, and rejects the
three named hook stores in the initial and each post-output state. It derives
the two conversion-table keys from the decoded map handle and rejects writes
to those rows; the authority guard also denies direct `CoinConversionMap` and
`PairedCoinType` writes (`:616–639`). For either protected metadata-group
write it requires all members other than `ConcurrentSupply` unchanged and
checks an exact expected supply delta with unchanged maximum (`:642–681`).
This addresses the hardcoded-Alpha mapping question above **at source level**,
not retroactively for `5f586ec` or `5d74518`.

The checks depend on correct authenticated witness, key and BCS semantics and
all applicable paths invoking them. Paired-ref member presence alone is not
semantic verification of its embedded metadata; the initial typed inventory
and its limitations remain relevant. The guard does not globally prohibit
all other table writes or arbitrary group representations. Native/VM parity,
accepted transition coverage, successful tests, guest ELF/proof/vkey and
deployment binding are not established by this source inspection.

Subsequent source commits include: `eb4b3293eb0b1083a65262b4aba32cd70389825e`
adds `0x1::transaction_fee::AptosCoinMintCapability` to the denied direct
resource tags and corresponding mutation test;
`bb93b22d1b519a0d940dca9ed4625b332b611f95` adds an independently constructed
fixture comparison for the two distinct conversion row keys. These are
source-level changes; exact-tip test results were pending this review. They do
not establish a global capability-table inventory or a guest proof.

## Per-transition and host-write conditions

The source-only #223 head `0858e6ec6ed7c2d2e52b5bdc4e909f5c177b301a`,
`crates/ranvier-aptos-executor/src/wire/general_user_output.rs:45–104`,
examines a user output's writes. For `Path::Code`, it checks address
consistency and rejects special addresses, `0xa11ce`, and the caller-supplied
`additional_reserved` list, which is expected to be authenticated. Its resource checks cover a named configuration
list and specific keyless group members, not a blanket guard for `Mint`,
`MintCapStore`, `CoinInfo`, or paired refs. It is explicitly source-only, not
an activated admission path, and says nothing by itself about every system,
setup, configuration or other admitted transition. No universal module-write
protection is established here.

The separately reviewed #205 `de7cfe308496b83ffbd074d47377b08789b08664`
`wire/chain184_issuance_effects.rs:23–48` restricts **one system issuance
output** to four named keys, including a caller-supplied coin supply key
derived from authenticated `CoinInfo`. It is not a guard for unrelated transitions.
In this checkout, `crates/ranvier-aptos-executor/src/snapshot.rs:12–27`
materializes every supplied output write by inserting or removing a state
value, without a semantic key guard. `authenticated_state.rs:127–145`
folds supplied output writes into a computed root; `wire.rs:288` and
`wire/ledger.rs:179,316` call the materializer. These are scoped implementation
observations, not proof that their callers accept arbitrary outputs. Trace
all actual host/bootstrap/database writes, output provenance, system signer
creation and transition admission, including ways to alter the four
capability-related resources or their code. A future induction must prove that
**each** admitted transition preserves the required code and state properties;
no such induction is established here.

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
