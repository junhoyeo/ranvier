# Unverified batch announcements

`BatchAnnouncements` publishes exact batch bytes and a claimed transition to an EVM log. Anyone can publish, including conflicting claims. A Rust reference encoder lives in `ranvier_core::settlement`. The EVM test and Rust test agree on the same statement identifier. Nothing here deploys to a chain, verifies a proof, holds assets, records an accepted root, or authorizes a withdrawal.

| Evidence | What it establishes |
| --- | --- |
| Miner receipt or validator checkpoint | A key attested to a claim. Native finalized readback would prove publication, not execution validity. |
| `UnverifiedBatch(candidateId, publisher, publicValues, batchData)` | On the canonical chain, the publisher submitted these bytes. The full bytes are included even for internal contract calls. A digest alone would not publish data. |
| Validity-proof acceptance | **Unavailable.** Requires a pinned correct guest, a sound verifier and a finalized settlement contract enforcing the rules below. |

Publication on an EVM in a test does not establish Subtensor support or receipt retention. Before production, measure the target runtime's gas, calldata and receipt limits; verify historical recovery of finalized bytes independently of the publisher. Never release funds based on an announcement, checkpoint, committee signature or an ordinary node's local head.

## Wire format v1

All hashes are SHA-256. Concatenate fields with no padding; strings below are ASCII with one trailing NUL. Integers are unsigned, fixed-width and big-endian. EVM addresses are raw 20 bytes; roots, digests, program keys and native AccountId32 values are raw 32 bytes. Domain bindings are immutable constructor values except `address(this)` and `block.chainid`, which the inbox reads during announcement. The registration counter distinguishes successive subnets on a reused netuid. Providing any of these constants is **not** evidence that they are correct.

```
domain = H("ranvier/rollup-domain/v1\0" || subtensorGenesis || chainId:u256 ||
           inbox || settlement || vault || netuid:u16 || subnetRegistration:u64 || programVKey)
withdrawalsHash = H("ranvier/withdrawals/v1\0" || domain || height:u64 || count:u64 ||
                    ordered entries, each: intentId || assetHotkey || beneficiary || grossRao:u64 || feeRao:u64)
publicValues = "ranvier/transition/v1\0" || domain || height:u64 || predecessorId ||
               preState || postState || depositCount:u64 || depositsHash || H(batchData) ||
               withdrawalCount:u64 || withdrawalsHash
candidateId = H(publicValues)
```

The predecessor is the **identifier of the last proven transition**, not just its state root: state can remain unchanged in consecutive blocks. `depositCount` and `depositsHash` identify a cumulative vault deposit prefix. `withdrawalsHash` commits to the complete ordered list for one batch, including its count; it is not a Merkle tree and cannot be opened with a Merkle branch. Readable account strings and EVM address truncation are not valid native account encodings. `grossRao` includes `feeRao`, in the same subnet Alpha asset and units. There is no second fee debit implied by this encoding.

`Transition::extends_head` checks the next height without wraparound, the exact predecessor ID and pre-state, and a nondecreasing deposit count with an unchanged hash if the count is unchanged. It is a continuity precheck, **not** execution, deposit authentication or consensus. The publisher can claim arbitrary roots and supply arbitrary data bytes. V1 does not prescribe an executable transaction format, authenticate a deposit prefix, or check that any withdrawal actually occurred.

## Conditions for a future proof-checked root

A design for acceptance is `submitProof(transition, batchData, proof)` with **no** trusted-signer alternative, root setter, upgrade key or optional-proof path. No such function is implemented in this contract. A compatible finalizer must:

1. Start from an independently authenticated genesis `(height, id, stateRoot, depositPrefix)`; pin the rollup domain, genesis state, subnet incarnation, vault, execution spec, guest verification key and the audited verifier implementation. Check the verifier really has the expected immutable code and is not an upgradeable proxy. A configurable callback or a successful low-level call to an empty address is not proof verification.
2. Compare the submitted predecessor and height to the **currently accepted** head in settlement storage. Require its post-state to be this transition's pre-state. Authenticate the consumed deposit prefix against the actual vault's ordered L1 inbox, reject cursor rollback or duplicate consumption, and verify the live subnet registration. Define the deposit record encoding/accumulator and canonical batch decoder before assigning a production program key.
3. Require the full ordered batch bytes in the proof transaction, recompute their digest and the exact public values on-chain from pinned context, and publish enough finalized data to reconstruct the transition and withdrawals. Do not trust an event supplied by the prover: contracts cannot read historical EVM logs directly. A DA hash does not prove external availability.
4. Invoke the pinned verifier on the exact public values and real proof under the pinned program key. The guest must **derive** those values by running the agreed VM, authenticating the pre-state, validating transaction signatures/ordering and all inputs, consuming the actual deposit prefix once, and deriving post-state and eligible withdrawals from the executed transition. It must enforce balance conservation, fee authorization, units, and unique intent IDs. Proving a guest that merely echoes values or hashes a miner receipt cannot secure settlement.
5. Only after every check, atomically advance the head and record the verified withdrawal commitment by batch ID; reject sibling branches, even after a no-op transition. A vault would authenticate the whole ordered withdrawal list and count against that accepted commitment, consume a domain-separated unique intent exactly once before any external call, and atomically apply gross debit, net credit and bounded fee burn. The custody runtime must actually support these operations, and a failed transfer/burn must not permit partial settlement. Off-chain consumers must wait for native finalized readback.

No reproducibly built guest for the Ranvier transition, production verification key, Subtensor-compatible audited proof-verifier deployment, vault deposit inbox, or proof acceptance and payout test vector is present here. Installing an SP1/RISC Zero CLI does not supply them. Unlock acceptance only after proving a real batch, checking its proof on the pinned runtime with measured costs, and independently testing altered public values, competing predecessors and duplicate claims. Until then there is no accepted withdrawal root to query.

## Local verification

```
cargo test -p ranvier-core settlement --locked
cd contracts/rollup && forge fmt --check && forge test -vv
```
