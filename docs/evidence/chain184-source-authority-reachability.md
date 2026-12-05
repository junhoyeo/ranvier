# Chain 184 mint authority: source-level reachability notes

This is a read-only, partial source audit, not a qualification or a proof of
exclusive authority. The candidate parent is the historical version-zero
snapshot identified in `chain184-genesis-authority-inventory-draft.md`. The
inventory's decoding is an observation, not independent proof of production VM
parity or of authority non-extractability. These notes do **not** establish that
the source below matches the rooted bytecode. Aptos source references are to
`aptos-move/framework/aptos-framework/sources/` at aptos-core revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`, unless otherwise stated.

| Path | Source-level observation | Boundary and unresolved conditions |
|---|---|---|
| Issuer | `move-profiles/taocoin-combined-experiment/combined.patch:380–416,425–445,478–496` declares `Mint` containing the Coin cap, friend-only initialization, private `consume`, and public read-only views. `consume` borrows the cap to mint and deposit; the shown source has no cap accessor. | This is a source observation, not an exhaustive rooted-bytecode call graph. Check every function, friend and call edge, ability, reference escape and copy in the loaded modules. |
| Coin cap | `coin.move:247,458–485,1122–1125`: `MintCapability<T>` has `copy, store`; public `mint` needs a cap reference; public `get_paired_mint_ref` takes a cap reference, extracts the paired ref and returns a receipt. `return_paired_mint_ref` checks metadata and fills the option. | A caller that can obtain or borrow the cap may mint or borrow the paired ref; one observed instance does not rule out future copies. Audit all ways to obtain references and all serialization, native and host paths. |
| New Coin cap | `coin.move:1013–1097` public `initialize` returns capabilities only after checking signer permission, that signer address equals the type's defining address, and that `CoinInfo<T>` does not exist. | This does not prove those checks remain true under arbitrary state, code, or privileged changes; trace the actual TaoCoin type, state and every admitted transition. |
| Paired FA ref | `coin.move:314–318,325–388` creates a pair and stores its refs when the mapping is absent; the public entry requires the framework signer. `fungible_asset.move:184,520,1048–1062` defines `MintRef` with `drop, store`, generates it from a `ConstructorRef`, and requires a ref to mint. | A ref observed in `PairedFungibleAssetRefs` is not by itself a public accessor or proof of usable authority. Audit constructor/ref acquisition, all callable entry/friend paths, resource access and code upgrades. |
| Local host dispatch | `crates/ranvier-aptos-executor/src/tao_system_dispatch.rs:39–73` calls the fixed `0x1::tao_deposit::consume` with visibility bypass, no signer and no type arguments; it rejects returned values and mutable-reference outputs. | The function explicitly does not authenticate deposits, select a chain or enforce a proof. This inspection does not exclude other host bypass calls, native effects or privileged transaction types in production. |
| Self-offer and signer | The inventory draft records a signer-capability offer at `0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d` pointing to itself. In `account/account.move:987–998`, `create_authorized_signer` first requires a signer at the offer recipient address and checks offering permission. | Conditionally, if this source governs the rooted module and the decoded offer is accurate, the self-offer alone does not bootstrap a signer. It does not prove the account cannot authenticate or that another route cannot obtain a signer. The absent `0xa11ce` account resource likewise does not prove inability to authenticate or create an account. |
| Delegated authentication | `account/permissioned_delegation.move:52–70,89–108` creates and retrieves permissioned handles from a non-permissioned master and has a separate account-abstraction authenticate function. `code.move:119–126` uses a publishing permission for permissioned signers. | Trace feature configuration, actual registered authenticators, signer offers, permission grants, delegation state, expiry and native implementation. Do not infer authentication or publication control solely from the account resource. |

## Derived addresses and source-registered authenticators

In pinned `account/account_abstraction.move:40–42,110–117`, a derivable
account-abstraction address is
`SHA3-256(BCS(FunctionInfo) || BCS(abstract_public_key: vector<u8>) || 0x05)`.
The derivable authentication branch checks the feature, derived address,
registered function, and returned signer address (`:281–299`). Dispatch itself
is native. This is a source-level account, not an independently verified
statement about the rooted bytecode or production native implementation.

The resource-account scheme is different: `account/account.move:162–167,1107–1113`
hashes `BCS(source address) || raw seed || 0xff`. The overlay's
`combined.patch:34–36,55–63` uses source `0x1` and seed `ranvier fee holding`.
Independently computing SHA3-256 of the 32-byte address, the ASCII seed and
`0xff` yields
`0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d`,
the observed holding address. The source's resource-account constructor sets
a zero authentication key and a self-offer (`account/account.move:1125–1151`),
consistent with the decoded account. This consistency is not proof of creation
history, exact rooted code or signer unreachability. Different suffixes
separate hash inputs, not their output ranges: ruling out equal outputs relies
on the appropriate SHA3 preimage/collision assumptions and verified encoding.

The pinned `aptos-move/vm-genesis/src/lib.rs:719–794` registers these four
function identifiers in source:

- `0x7::test_derivable_account_abstraction_ed25519_hex::authenticate`
- `0x1::solana_derivable_account::authenticate`
- `0x1::ethereum_derivable_account::authenticate`
- `0x1::sui_derivable_account::authenticate`

The separate [historical genesis inventory](chain184-genesis-authority-inventory-draft.md)
decoded all four `FunctionInfo` field values from the pinned historical state;
they match this list. This is a rooted static-decoder observation, not proof of
source/bytecode or native parity. It is not the approved v3 registration set,
which is empty and must be checked against the actual v3 state. Verify feature
flags, function code and native dispatch before drawing reachability conclusions.

`0xa11ce` is a fixed literal in `move/Move.toml:7`; the overlay removes a test
publisher setup at `combined.patch:350–371`. Neither establishes a
resource-account derivation, signer provenance, or impossibility of
authentication at that address. Its absent account resource in the local
snapshot does not close those questions.

## Feasibility of a rooted bytecode analysis

The draft `tools/genesis-module-audit/src/main.rs` checks module, dependency and
native-registry properties; it does not implement a capability-flow analysis.
A useful next tool would use its rooted canonical-key `CompiledModule` map,
report module hashes, definitions, abilities, visibility and friends, and
resolve direct and generic calls with type substitutions. It would track global
resource access and cap/ref construction, copies, moves, borrows, return values
and escapes across functions, starting from all externally callable, genesis,
system and host entry points. It must also conservatively model function
values and `PackClosure`, `PackClosureGeneric` and `CallClosure` (pinned
`third_party/move/move-binary-format/src/file_format.rs:2736–2810`), dynamic
dispatch, serializers, natives and newly admitted scripts or modules. A
partial call graph or a disassembly text search is **not sufficient** to prove
non-reachability. The analysis must bind the rooted code and verifier/loader
to the production implementation and cover all permitted future state, code
and configuration transitions. No such complete analysis has been run here.

A literal search for `execute_function_bypass_visibility` covered project
`crates/ranvier-aptos-executor/src` and `crates/ranvier-aptos-executor/examples`,
and pinned aptos-core `aptos-move` and `third_party/move`. The matching sites
below are source text, not a complete production-host inventory or a conclusion
that any particular site is reachable in deployment:

- Project: `crates/ranvier-aptos-executor/src/tao_system_dispatch.rs:60`;
  examples `native_prologue.rs:137`, `fee_candidate_sponsored.rs:231`, and
  `reserved_signer_boot.rs:118,140,159` under the same crate's `examples/`.
- Pinned `aptos-move/aptos-vm/src/aptos_vm.rs:1245,1337,1431,2441,2524,2589,3361,3389`;
  `transaction_validation.rs:234,378,432,494,541,577,606`;
  `validator_txns/dkg.rs:120`; and `validator_txns/jwk.rs:150`.
- Genesis: `aptos-move/vm-genesis/src/lib.rs:453`; this must be included
  in genesis reachability and not dismissed as a test path.
- The bypass wrapper is defined in
  `aptos-move/aptos-vm/src/move_vm_ext/session/mod.rs:109`.
- Separately, simulation and test sites excluded from the production-path list
  are `aptos-move/aptos-release-builder/src/simulate.rs:342`,
  `aptos-move/e2e-tests/src/executor.rs:1390,1399,1485,1546,1590`, and
  `third_party/move/move-vm/integration-tests/src/tests/mutated_accounts_tests.rs:54,70,83,99`.
  Their classification is based on their source roles, not a deployment audit.

Classify each site's targets, inputs, guards and actual deployment reachability;
search the full production dependency graph for other APIs, indirect calls,
native dispatch and privileged write paths. The installed `aptos move disassemble` command can display bytecode, but its
version/loader parity and
safe extraction of the exact authenticated modules must first be established.
No rooted-bytecode reachability proof or exclusivity conclusion follows from
this source inventory.

## Remaining evidence needed

Independently decode the rooted modules and match their bytecode, function
visibility, abilities, friends and call graph to the reviewed source. Audit all
native implementations, serializers, dynamic invocation and host paths that can
construct, copy, move or borrow these values or bypass Move visibility. Verify
production verifier, loader and native configuration, authenticated admission,
package provenance and upgrade policy. Prove that accepted state, code,
configuration and signer-control transitions preserve the desired property at
each relevant root. The present notes establish neither a capability leak nor
exclusive mint authority. No builds or production executions were performed for
this source review.
