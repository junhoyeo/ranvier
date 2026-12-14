# Verify a Ranvier checkpoint on Bittensor Testnet (#4)

This is a manual acceptance procedure for the dedicated [issue #4 wallet](https://github.com/junhoyeo/ranvier/issues/4). It does not register or fund a subnet, request faucet tokens, start a validator, or run from CI. The native Rust encoder still does **not** broadcast. An accepted checkpoint is a signed public claim about archived data; it does not prove a native Aptos ledger transition or authorize settlement.

**In short.** This guide answers one question: how would the owner of the issue #4 wallet publish one checkpoint commitment (and afterwards one weight vector) on Bittensor Testnet, and then show from finalized chain state alone that exactly those bytes landed? The tool is `python -m ranvier.testnet` ([`python/ranvier/testnet.py`](../python/ranvier/testnet.py)) with five subcommands: `status`, `preview`, `submit`, `verify-checkpoint` and `verify-weights`. At the last recorded check below the wallet was unfunded and owned no subnet, so no Ranvier transaction has been sent: everything after the preflight is a written procedure, not a record of a completed run.

*Last verified against commit `63def1e`: subcommands, flags, endpoint, genesis hash, metadata digests, SDK pins and wallet names match `python/ranvier/testnet.py`. The live-chain steps were not re-run.*

**Needed but not in this repository:** `uv`; the `bittensor` and `bittensor-core` wheels from PyPI; a funded, owner-created Testnet subnet; the validator's exported `CheckpointManifest`; and the encrypted wallet. The wallet location is hard-coded as `~/Library/Application Support/Ranvier/Testnet-Issue4/wallets` (wallet `ranvier-owner`, hotkey `ranvier-validator`); there is no flag or environment variable to point the tool elsewhere.

## Public preflight (no wallet access)

From the repository root, install the reviewed SDK in the project environment:

```sh
cd python
uv venv --python 3.12
uv pip install -e . bittensor==11.3.7 bittensor-core==0.1.14
btcheck() { .venv/bin/python -m ranvier.testnet "$@"; }
btcheck status
```

Only `wss://test.finney.opentensor.ai:443` is used. No fallback, archive endpoint, alternate wallet, raw seed, or mainnet option exists. The SDK encoder's metadata must equal V15 bytes fetched at the block. The genesis must be `0x8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105`; the spec name is `node-subtensor` and transaction version is 2. Reviewed metadata SHA-256:

| Spec | Metadata SHA-256 |
| --- | --- |
| 497 | `1ffb59d86a20e91a229149a8a1a01cc09333ed1480a7beb408b552c7d9e5c5fa` |
| 498 | `5f96cd1fd85d9ad50209d9090efa9b172665aacec9f60e2ae31cefd5f1bc106f` |

The runtime changed during the read-only checks. For [498](https://github.com/RaoFoundation/subtensor/pull/3369), the relevant commitment and weight call bytes, storage descriptors and ordered signed extensions matched 497; the spec in the signing payload changed. See [commitments](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/pallets/commitments/src/lib.rs) and [weights](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/pallets/subtensor/src/subnets/weights.rs). Re-audit a new runtime, including dispatch behavior, before admitting a new digest. An unreviewed runtime is reported by `status`; it cannot sign. A pruned historical read or an upgrade-boundary codec mismatch is an error, not permission to use current state instead.

At finalized Testnet block **8,574,857**, `0xebd31112f0a9dc9d792bf5958860335c13f9b292fec7d170b22087fcbd9cb841`, the dedicated coldkey and hotkey each had **0 spendable rao**, with **no owned NetUID or registered UID**. No Ranvier transaction, reveal, checkpoint readback or recovery confirmation was obtained. No real NetUID, hashes, keys or scores should be fabricated to run the examples below.

For commands that take `--manifest`, the CLI checks the local UTF-8 reference
checkpoint, its canonical digest, supported version, subnet range and validator
identity **before opening its Testnet connection**. Pretty-printed JSON is
accepted. Passing this local check is not evidence of registration, stake,
execution or chain inclusion. `status` needs no manifest.

## Operator prerequisites

1. Verify offline backup **and recovery** of `ranvier-owner` / `ranvier-validator` privately; keep the encrypted keys and passwords separate. Never submit passwords, mnemonics, key material or wallet backups in an issue. The owner, not this CLI, obtains Testnet funding and creates/starts the Ranvier subnet.
2. Confirm the dedicated public identities from `status`. The subnet must be owned by the published coldkey; it must also own the registered hotkey. The registered UID must map back to the dedicated hotkey. A validator permit and effective stake checks apply **only to weights**, after a verified checkpoint transaction; the coldkey balance is informational. The hotkey must cover the current quoted fee, existential deposit, and conservative commitment deposit budget. Do not register on another operator's subnet to get past these checks.
3. Export the actual validator's **v1 `CheckpointManifest` JSON** from its archive; set `MANIFEST` to that file and `DIGEST` to its separately recorded canonical SHA-256 (64 lowercase hex characters). Do not hash indented JSON: `CheckpointManifest.digest` hashes the canonical full manifest. Entries must name the dedicated validator. Inspect their evidence before approving. The transaction writes **one `BigRaw` field**: exact UTF-8 `CheckpointManifest.commitment_bytes()`, containing `kind`, `digest`, `height`, `state_root` and `entries`. It sends neither the full manifest nor a bare digest; it does not use channel commitments.

## One transaction at a time

**Read only:**

```sh
btcheck preview checkpoint --manifest "$MANIFEST" --digest "$DIGEST"
```

`preview` derives the public call, fee, mortal nonce/era and a payload hash. It never opens a wallet or requests a signature. Stop on any missing prerequisite. `submit` constructs its own fresh preview. The owner must run it on a private terminal, inspect all values, **confirm recovery and type `RELEASE` followed by the displayed digest of that exact signing payload**, and then unlock the dedicated encrypted hotkey. There is no unattended confirmation option. The coldkey is never unlocked. Successful preview, SDK construction, signing, or pool acceptance are not receipts.

```sh
# Owner-only: run ONLY after recovery, funding, eligibility and specific transaction release.
btcheck submit checkpoint --manifest "$MANIFEST" --digest "$DIGEST"
```

Every `*_BLOCK` and `*_TX` value in the commands below is a hash written as `0x` followed by 64 lowercase hex characters. A block height is rejected with `expected a block or extrinsic hash`.

Record the hash printed before submission. If the connection drops, fee or prerequisites change, dispatch fails, or readback fails, stop. A timeout is not proof that the transaction was dropped; do not resubmit blindly. Recover the hash and exact inclusion block via a Testnet explorer or node. Independently reread the result with no wallet access:

```sh
btcheck verify-checkpoint --manifest "$MANIFEST" --digest "$DIGEST" \
  --checkpoint-block "$CHECKPOINT_BLOCK" --checkpoint-tx "$CHECKPOINT_TX"
```

This checks the canonical finalized height/hash, finds the exact hashed extrinsic in that block, matches its signer and entire call, requires its indexed `System.ExtrinsicSuccess`, and compares `Commitments.CommitmentOf[(netuid, hotkey)]` at **that hash** to the exact bytes and registration height. Never substitute a best head, a pool hash or the latest state for this read.

## Weights, only after the checkpoint receipt

`Validator.commit_weights` and the local reveal/legacy hash helpers do not submit weights. The operator CLI's `submit` uses neither their deterministic default salt nor their hash. For a direct `set_mechanism_weights`, verify the stored row at finalized inclusion. For `commit_timelocked_mechanism_weights`, a matching queue entry at inclusion proves only that the commit was queued. To verify a later auto-reveal, check the events, weight row and parent queue at the reveal block as described below.

The tool uses the checkpoint's accepted integer `score_micro` entries and resolves raw hex or SS58 miner identities to current UIDs (and back) at the same snapshot. It sums scores per miner, rejects duplicate miner/batch rows, clips to the subnet's weight limit and uses SDK u16 quantization. The UID vector is sorted; it does not fill out the row with unrelated miners. Check registration, effective stake, permit, version, rate, mechanism count and row limits. The caller's weights version key defaults to 0; pass `--weights-version-key "$VERSION"` only when it describes the validator's actual implementation. A cryptographic signature on a checkpoint is not independent verification that the off-chain scores were deserved.

```sh
weights() { btcheck "$1" weights --manifest "$MANIFEST" --digest "$DIGEST" \
  --checkpoint-block "$CHECKPOINT_BLOCK" --checkpoint-tx "$CHECKPOINT_TX"; }
weights preview
# Owner-only second, separate release, only for the reviewed weight transaction:
weights submit
```

For plaintext weights the tool checks the exact `SubtensorModule.Weights[(netuid, validator_uid)]` row at inclusion. For Yuma timelock v4 it checks the exact signer, inclusion block, reveal round and ciphertext in the mechanism-zero queue. **Queued is not revealed.** The chain reveals automatically; the tool does not send a `reveal_weights` transaction. Null consensus uses different timelock queue admission and replacement rules and is **not supported** for encrypted weights. If #4 specifically requires *legacy* `commit_weights` / `reveal_weights`, neither adaptive mechanism call is that evidence. Do not change subnet settings or submit arbitrary legacy calls to make this test pass.

```sh
btcheck verify-weights --manifest "$MANIFEST" --digest "$DIGEST" \
  --checkpoint-block "$CHECKPOINT_BLOCK" --checkpoint-tx "$CHECKPOINT_TX" \
  --plan-block "$PLAN_BLOCK" --weight-block "$WEIGHT_BLOCK" --weight-tx "$WEIGHT_TX"
# To verify a later automatic reveal, repeat with: --reveal-block "$REVEAL_BLOCK"
```

`PLAN_BLOCK` is the finalized `block` from the *submitted* unsigned preview, not a later head. Use the same weights version key when verifying a plaintext transaction. The encrypted commit alone cannot prove a particular plaintext row; after auto-reveal, verify the queue transition, matching event(s), UID identities and exact stored vector at the reveal block. If attribution is ambiguous, leave reveal verification open. Preserve the public checkpoint digest, NetUID, signer/UID, call method, fee quote, finalized inclusion height/hash, extrinsic hash/index, storage readback, and separate reveal evidence in issue #4. Do not attach unpublished private records.
