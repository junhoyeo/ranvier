# Focused source and artifact audit: private settlement deployment

## Scope and conclusion

This is a source-level audit under explicit assumptions that the pinned Solidity compiler implements the sources correctly and that the pinned runtime source corresponds to the executing runtime. It is not an opcode scan, an authenticated execution trace, or proof of unique execution in blocks 164 and 165. It does not establish finality. It covers the deployed verifier, vault, and constructor-created inbox and their source-level external targets, not all other runtime hooks or pallet queues.

The audited source has one contract creation: the vault constructor creates its inbox. The inbox constructor has no external call or contract creation. No other contract creation, assembly CREATE/CREATE2, DELEGATECALL, or per-call user-selected target after deployment was found in the audited source dependency closure; memory array allocation is not contract creation. The verifier is a constructor parameter, not a universal constant: its binding depends on the exact recorded constructor input and the immutable checks below. The verifier's inline assembly calls only fixed arithmetic precompile constants. This is a source-level inventory under compiler semantics, not an artifact-level certificate of every literal EVM CALL target. Correct compilation can still generate helper calls; exact bytecode reproduction alone does not establish an exhaustive executable call-target set. The conclusion relies on compiler correctness and immutable bindings below; it is not a claim based on searching raw bytecode.

## Sources and build

- Solidity: `/Users/junhoyeo/ranvier-worktrees/publication-withdrawal-test-128eda2/contracts/tao-proof`, repository commit `128eda2493f3efb2798f775ebb91581185058744`. Audited `src/NativePublicationRedemption.sol`, `src/NativePublicationInbox.sol`, `src/NativePublicationSettlement.sol`, `src/TaoProofSettlement.sol`, `src/TaoProofStatement.sol`, the imported interfaces, and `upstream/src/v6.1.0-498/{SP1VerifierGroth16,Groth16Verifier}.sol` plus its interface.
- Subtensor source: `/Users/junhoyeo/ranvier-worktrees/subtensor-v498-source-24df82f`, commit `24df82f16984c684f0380344c27c3715995cb1dd`. This source is not independently proved to build to the on-chain Wasm.
- Independently invoked `/Users/junhoyeo/Library/Application Support/svm/0.8.30/solc-0.8.30 --standard-json` with all sources supplied on stdin: solc `0.8.30+commit.73712a01`, Paris, via IR, optimizer enabled with 200 runs, IPFS bytecode metadata. Output had no errors. No network, transaction, or file writes were used for compilation.
- Freshly compiled creation and runtime templates exactly match the existing Foundry artifacts for all three contracts: `out/NativePublicationRedemption.sol/NativePublicationRedemption.json`, `out/NativePublicationInbox.sol/NativePublicationInbox.json`, and `out/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json`, relative to the Solidity root. The nested verifier path matters: the bare `out/SP1VerifierGroth16.sol/SP1Verifier.json` is a different version. The verifier creation bytecode exactly matches the recorded verifier transaction input. The vault creation bytecode exactly matches the recorded vault transaction input prefix; the remaining 448 bytes match recorded `constructor_arg_bytes`. For vault and inbox, zeroing the artifact's immutable-reference ranges in the saved RPC runtime bytes gives an exact match to the freshly compiled runtime templates. The verifier has no immutable references. RPC records are not themselves proofs.

SHA-256 of compiled bytes, without constructor arguments:

| Artifact | Creation | Deployed runtime template |
|---|---|---|
| Vault | `edb7918a34d7c91ffbfae8ea42ba1cc6241c1303773fa75b66befc597f92e0dd` | `1405ccc495af9dbd30334201edda7fb367459230a5f878a3beaa607ceb88b6e9` |
| Inbox | `10d0bdda6d8d8a83f8ace1890c730cf8efa453f35be52e44d365a30066c7566f` | `ca6123ea1a28c030c92247e4965dc7f56ad13884b13ebcfa5cf9a66e6b669489` |
| Verifier | `e2252a0b58c52a86a1d46661341975e5a5a1a7fa4431edd65fe91d894142a3ed` | `25d380eebcdcc05c2aede376985f46f5a8607b51e24ff197c0f207006fef5d34` |

Saved RPC runtime SHA-256: vault `9da24b8bd99260fb032b2a5d5f1cfa9db306a07316c356e5ba50e86b9a3d5365`; inbox `b082c86b69640b3d75ee968e9f97d971b0a1850288ed749ecb7a3e1aa137468a`. Runtime templates with zero immutables do not have those hashes.

## Source-level external calls

All line references in this section are relative to the Solidity root above. Selector labels below identify Solidity ABI calls; SHA-256 and the verifier arithmetic precompiles use raw precompile inputs rather than ABI selectors.

**Vault constructor.** `NativePublicationRedemption.sol:142-155,168-185` creates exactly one `NativePublicationInbox`; its source and initcode are embedded in the compiled vault creation code. The inherited constructor invokes inbox `instance()` (`0x022ec095`, `TaoProofSettlement.sol:135`), inbox `vkey()` (`0xc69b0eb1`) and `verifier()` (`0x2b7ac3f3`, `NativePublicationSettlement.sol:75`), and SHA-256 at `0x02` (`NativePublicationSettlement.sol:69`). The vault then calls inbox `VAULT()` (`0x411557d1`, `NativePublicationRedemption.sol:164`). The verifier constructor has no external call. The inbox constructor checks verifier code/identity but has no external call.

**Vault runtime.** The immutable inbox is called for `instance()` (`0x022ec095`), `VAULT()` (`0x411557d1`), `count()` (`0x06661abd`), `prefix(uint64)` (`0xfc6e6606`), `publication(bytes32)` (`0xf1d81f14`), `limit()` (`0xa4d66daf`), and `window()` (`0x461645bf`); see `NativePublicationRedemption.sol:210-221,242-265,290-291`, `NativePublicationSettlement.sol:90-105`, and `TaoProofSettlement.sol:207-211`. The immutable verifier receives `verifyProof(bytes32,bytes,bytes)` (`0x41493c60`); `this.outboxOf(uint64)` (`0xea9d24e9`) targets the vault itself. `addressMapping(address)` (`0x0494cd9a`) targets `0x80c`, `getFreeBalance(bytes32)` (`0x4fad055d`) targets `0x80e`, and `transferKeepAlive(bytes32,uint256)` (`0xac6ac4c4`) targets `0x800`. Solidity `sha256` targets `0x02`.

**Inbox runtime.** The immutable vault receives `acceptedHead()` (`0x9a009534`) and the empty-calldata value-forwarding call (`NativePublicationInbox.sol:121-143,162`). `addressMapping(address)` (`0x0494cd9a`) and `getFreeBalance(bytes32)` (`0x4fad055d`) target `0x80c` and `0x80e`; SHA-256 targets `0x02` (`NativePublicationInbox.sol:143,189`). The forwarding recipient is the immutable vault, not the deposit caller or receiver argument.

**Verifier runtime.** The wrapper uses SHA-256 `0x02` and calls itself via `this.verifyProof(uint256[8],uint256[5])` (`0x2a07d99a`, `SP1VerifierGroth16.sol:44,80`). Its arithmetic implementation uses fixed constants `0x05` modexp, `0x07` multiply, `0x08` pairing and `0x09` addition (`Groth16Verifier.sol:25-30,110-118,377-417,499-500,528-557`). It does not target generic dispatch `0x06` in this source.

## Immutable bindings observed in saved RPC bytes

Every occurrence within each artifact immutable-reference group agrees. The vault runtime contains immutable inbox `0x5eba1c5821de8fc5db70336b286c226120dff497` and verifier `0xc01ee7f10ea4af4673cfff62710e1d7792aba8f3`; its instance, vkey, proof system, execution spec, fee policy, and reserve agree with recorded constructor arguments. The inbox runtime contains that verifier, vault `0x970951a12f975e6762482aca81e57d5a2a4e73f4`, and recorded instance, vkey, epoch 7, maturity 2, window 10000, and limit 2. The vault's inbox-codehash immutable is `0xd112c6c6c4ef512c969962e116aa85985bf71366ca4ab9d5be276a134a0e2390`, equal to Keccak-256 of the saved inbox runtime bytes. These are comparisons against recorded RPC bytes; authenticate those bytes and the creation transactions before treating them as chain facts.

## Pinned runtime source: precompile semantics

`runtime/src/lib.rs:1363-1366` selects `HashedAddressMapping` and `Precompiles<Runtime>`. `precompiles/src/lib.rs:306-316,335-339,377-384` maps the relevant addresses; `runtime/src/evm_origin.rs:53-80` implements the selected address mapping.

- `0x02`, `0x05`, `0x07`, `0x08`, `0x09` map to SHA-256, modular exponentiation, BN128 multiplication, pairing, and addition. Their source is respectively `vendor/frontier/frame/evm/precompile/simple/src/lib.rs:95-104`, `modexp/src/lib.rs:132` onward, and `bn128/src/lib.rs:79` onward. These function bodies perform hashing/arithmetic, not RuntimeCall dispatch. Generic dispatch is instead at `0x06`.
- `0x80c`, selector `addressMapping(address)`: `precompiles/src/address_mapping.rs:41,68-75` returns the mapped account; no runtime call is dispatched by this selector.
- `0x80e`, selector `getFreeBalance(bytes32)`: `precompiles/src/balance.rs:42,69-75` reads the balance; no runtime call is dispatched by this selector. **Do not generalize this to all of 0x80e:** `upgradeAccounts(bytes32[])` (`0x5c223df8`) at lines 84-95 dispatches a balances call. The audited contracts call only the read selector.
- `0x800`, selector `transferKeepAlive(bytes32,uint256)`: `precompiles/src/balance_transfer.rs:43,110-127` dispatches the fixed `pallet_balances::transfer_keep_alive`, signed by the mapped EVM caller, with caller-provided recipient and amount. It dispatches a fixed RuntimeCall, not a caller-selected arbitrary RuntimeCall. The dispatch can be guarded or fail; this source audit is not evidence of a successful transfer.

## Unresolved evidence and assumptions

- This report did not verify GRANDPA finality, roots, transaction-body inclusion, the pending-counter proofs, or code proofs, including any later #512 proof. Those must be checked separately against the intended trust anchor; an RPC receipt, trace, or saved code byte sequence is an observation, not an authenticated proof.
- At minimum, authenticate the exact block bodies, parent and poststate roots, constructor transaction inputs, the relevant deployed code and immutable values, and pending counter at both sides of each block. Other deferred hooks and scheduler/pallet queues require their own exhaustive audit or authenticated replay. A zero pending counter alone does not cover them.
- A source-level compiler correspondence result does not prove compiler correctness or EVM/runtime semantics. The runtime Wasm hash and proofs do not by themselves prove reproducible correspondence to commit `24df82f`, eliminate native executor overrides, or authenticate host functions. Those remain stated trust assumptions unless independently established.
- The result does not prove a positive settlement proof or authorize deposits or payouts.
