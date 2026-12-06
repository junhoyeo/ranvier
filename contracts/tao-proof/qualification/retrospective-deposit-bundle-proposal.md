# Proposed #205 retrospective deposit evidence bundle

Status: `retrospective_deposit_bundle.py` is a draft offline verifier; it has
focused unit tests but no cryptographic end-to-end fixture and no real positive
bundle yet. The owner accepts this limitation for an isolated private test.
The real post-deposit bundle must pass the independently reviewed verifier or
settlement stops and no qualified deposit is claimed. There are no deposit
journals in the current private run. JSON/RPC fields are witness inputs, never
proof by themselves. The verifier must not sign or send transactions.

## Bundle inventory

A new immutable directory should contain:

* `manifest.json`: schema version, chain/run identity and the two journal names;
  pinned deployment manifest digest, vault/inbox addresses, native mapped
  account, runtime and contract code hashes; expected deposit parameters and
  proofs listed below. These declarations are not trust anchors: the verifier
  derives the fixed values from the pinned #205 configuration, checks the
  manifest digest and signed journal bytes, and derives every storage key.
* `deposit-0-intent.json`, `deposit-1-intent.json`, and their corresponding
  `deposit-*-tx.json`: the exact existing journal format from
  `private_settlement.tx`. Validate each signed legacy transaction offline,
  its recovered pinned dev signer, chain ID 42, nonce and transaction hash,
  the exact inbox destination, `append(bytes32)` calldata and rao-to-wei
  value. Bind intent metadata to the signed bytes. Receipt and transaction
  JSON claims alone have no evidentiary weight. Journal bytes and hashes must
  be retained in the output.
* `finality/capture.json` and `finality/export.bin`: a single export extending
  from the pinned genesis to an actually justification-bearing finalized
  header at or after both deposits. The capture can suggest the target hash,
  but the pinned GRANDPA verifier must authenticate its justification and
  ancestry from the spec-derived genesis. Never infer a target by height or
  assume it is block 1024. If the next available justification/export is
  missing, qualification fails. The authenticated chain must include the
  exact first deposit parent, both inclusion blocks, and the chosen post-state
  block. Require the parent hash and number to match the first inclusion
  header, including when both transactions share a block.
* `receipt-0.json` and `receipt-1.json`, the evidence input format consumed
  by pinned `frontier-receipt-f48e25c`: export, finalized hash, block hash,
  SCALE header and body extrinsic/index, signed-journal transaction hash,
  ordered complete allowlisted journal transaction hashes for that block,
  `Ethereum.CurrentReceipts` proof, and `:code` and
  `MevShield.CounterForPendingExtrinsics` proofs for its parent and target.
  Each proof must name the exact block it proves. Authenticate through the
  offline verifier, then compare returned block and parent hashes, EVM block
  hash, transaction hash, index and success status to authenticated journal
  context. Compare the entire returned logs array to the exact expected
  `Deposit` event(s), including emitter and no unexpected logs. The event topic
  for `Deposit(uint64,bytes32,bytes32,uint64,bytes32)` is
  `0x75eb29374a28c77992c235d7c77582c123768d42bb879bb8fe3b16ef0d212582`.
  Topics 1-3 are 32-byte ABI words for index, beneficiary and refund; data is
  the 32-byte ABI uint64 rao word followed by the digest. Derive digest from
  pinned instance, ordered journal fields, mapped refund and preceding prefix.
* `parent-proofs/` and `post-proofs/`: one read-proof object per derived key,
  each containing `key` and `result: {at, proof}` in the format accepted by
  `private_settlement.optional_proved`. Authenticate roots using the GRANDPA
  verifier, then verify every proof against its exact header state root and
  exact block hash. Capture the proof inventory used by
  `native_deposit_outcome.verify`: runtime `:code`, verifier/vault/inbox code,
  vault slots 0-22, inbox slots 0-1 and nine array words for prefixes 0-2,
  native vault and Alith `System.Account`, plus both EVM aliases. Derive
  Solidity array base as keccak256 of the 32-byte zero slot, and use three
  words per Prefix (digest, total, height). Prove absence where the expected
  EVM word or alias is zero, rather than assuming it. Bind runtime SHA-256,
  code hashes, address mappings and account decoding to the pinned runtime
  and deployment. At the exact parent prove the expected unadvanced, empty
  inbox and vault state; at a verified post-state prove two ordered prefixes,
  expected inclusion heights and total. In addition, collect `first-proofs/`
  against the first inclusion header root: prove the first prefix, its exact
  inclusion height, native vault account and both aliases. Verify the native
  free balance rises by exactly deposit 0 between the exact parent and first
  inclusion state. Also authenticate `second-parent-proofs/`, require its
  relevant state to match the first inclusion, and verify the deposit 1 delta
  between that parent and the final inclusion. Bind each prefix height and each proof `at` to the
  corresponding independently authenticated inclusion header/hash. Prove the
  refund alias is absent at the relevant roots so the pinned legacy mapping
  yields the signed sender's refund account. A block-level state proof says
  nothing about intermediate state within that block. Until execution proofs
  are supported, reject both deposits in one block and reject intervening
  changes that prevent the per-block deltas from matching exactly. The parent
  root is the state before the entire first block, not the state immediately
  before an extrinsic within it. These are state proofs, not evidence that a
  different later block had the same state.

## Receipt-verifier limits

The reviewed source is `qualification/subtensor-frontier-receipt` at
`f48e25c7770ec7588ebbff14a0a0072ea8a20fcf` in the receipt-proof worktree.
It authenticates receipt bytes against the inclusion header state root,
checks the Frontier digest ordering and transaction body inclusion, and emits
status and logs. It is restricted to a pinned runtime, legacy Alith dev-key
transactions, one timestamp and one shield announcement, an explicit body
allowlist, and empty parent/target shield counters. Other block shapes fail
closed, not as proof that a deposit failed. Source test
`synthetic_finality_transaction_and_receipt_mutations` already includes a
nonempty synthetic log, but it is not a test of the future deposit event or
this proposed bundle.

## Verification limits and acceptance

The draft verifier snapshots its inputs and invokes pinned receipt, GRANDPA and
trie verifiers. Its focused unit tests do not exercise a full cryptographic
positive bundle. The pinned #247 verifier has a synthetic nonempty-log test,
but that test does not cover this Deposit event or the whole bundle.

The owner accepted skipping a separate full synthetic fixture for this isolated
private test. This is a test-coverage limitation, not a substitute for proof.
Do not sign test transactions with the live development key. After the deposits,
verify the real bundle against an actually justified descendant. Stop if any
verification fails; never call the deposits qualified on RPC observations or
unit tests. Preserve the snapshot input hashes and pinned verifier hashes.
