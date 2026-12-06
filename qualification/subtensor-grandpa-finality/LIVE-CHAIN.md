<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Live private-chain capture (draft)

This is a raw evidence collector, not a completed settlement run. It does not deploy contracts, submit transactions, or verify captures. The only validator uses the public `//One` Aura and GRANDPA development keys. The pinned genesis is unchanged. No real key, funds, remote endpoint, or network is needed. The chain database lives in a 1 GiB container tmpfs; it is lost if the container stops. Docker logs are limited to two 10 MiB files. Archive state is retained only while that capped database remains available. Monitor disk and database usage during long proof runs.

Run the node with the pinned fixture Wasm, using an otherwise nonexistent absolute output directory:

```sh
uv run --offline --script qualification/subtensor-grandpa-finality/live_chain.py start /absolute/run-dir qualification/subtensor-grandpa-finality/fixtures/subtensor.wasm
```

Keep the machine awake for the lifetime of the node, for example by running `caffeinate -i docker wait <container-id>` in a persistent supervised shell. The container has `--network none` and no published port. Read RPC through `live_chain.py rpc /absolute/run-dir METHOD '[JSON, parameters]'`; this endpoint intentionally disallows transaction submission. Only a separately reviewed development-key transaction helper should submit. The container and all phase records must stay alive on one chain for the entire settlement run. `stop` is destructive to the in-memory database.

Record pre-deployment and deployment proofs promptly, rather than assuming later availability:

```sh
uv run --offline --script qualification/subtensor-grandpa-finality/live_chain.py proof /absolute/run-dir 0xBLOCK 0xKEY /absolute/proof.json
uv run --offline --script qualification/subtensor-grandpa-finality/live_chain.py capture /absolute/run-dir /absolute/capture-dir --minimum BLOCK_NUMBER --key 0xKEY
```

The offline `verify_bundle.py` composes the GRANDPA, membership, and #234 alias-absence binaries. It takes a JSON array of assertions, each with `block_hash` and `proof`; `kind: "present"` also requires `key` and an exact non-null `value`; `kind: "storage"` requires `key` and exact `value` (use JSON null for proven absence); `kind: "alias_absent"` requires `vault`. Pass paths to the three separately built binaries with `--finality`, `--membership`, and `--alias-absence`. The assertion list and expected values must come from the settlement flow; the verifier does not decide which deposits or deployment blocks are required. It prints authenticated roots and proof hashes only after every requested assertion succeeds. Preserve and hash that output separately.

The GRANDPA verifier also accepts `--extrinsic-index N --extrinsic-hex 0xFULL_SCALE` together, optionally with `--ancestor-hash`. It checks the selected block's ordered V0 extrinsics root and exact SCALE bytes and index, and outputs their Blake2-256 digest. This authenticates inclusion of those bytes, not their Ethereum transaction meaning, successful execution, or a receipt. Without those flags, it does not verify exported block bodies.

Repeat `--key` for each storage key. Capture walks back from the RPC-finalized head to a stored justification at or after the requested minimum and exports headers and signed blocks through live `chain_getBlock`; it does not stop the node. The pinned node normally persists the first GRANDPA justification and every 512 blocks thereafter. If there is no suitable justification yet, capture fails and the caller must wait. `sha256.json` lists capture files; it is not a signature and does not authenticate evidence. `verified: false` is deliberate. A caller must independently verify the contiguous export, the pinned genesis and authority set, the FRNK justification, the selected state root, each proof's exact `at` hash and key/value, and ancestry of any earlier proof block. Use the #234 alias absence verifier rather than treating a missing RPC value as proof. Do not use these raw files as settlement evidence until all checks pass.
