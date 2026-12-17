# Ranvier Autopilot

Run an Ethereum-wallet mandate, a signed Move transaction through the Ranvier CLMM, a recurring agent, a replayable receipt and an optional SP1 policy proof with test-ledger settlement. The companion app lives in [ranvier-website](https://github.com/junhoyeo/ranvier-website/tree/feat/ranvier-autopilot). The API and all signing/proving processes run locally. No public deposits, external wallet funds, mainnet trading or public Subtensor settlement.

## Start a lab

Use Python 3.11+, Rust 1.97.1 and Aptos CLI 7.11.1. Use a clean Aptos checkout at `e33e3c1b9e8c4780b488df66fed58ee990de8b16` (the build also searches Cargo's checkout cache). To run the optional prover use a working `protoc`, Go, Foundry, the [SP1 6.10.0 RV64 compiler](../../docs/evidence/sp1-guest-dependency.md) and the SDK's native Gnark v6.1.0 artifacts. This worker is CPU-intensive. Reserve a separate machine for prolonged runs; it never sends inputs to a third-party prover.

From the Ranvier root, run the commands individually. Pass `--offline` only when the pinned dependency caches are present. For a VM-only build omit `--sp1-rustc`.

```sh
python3 tools/autopilot/build.py --aptos /path/to/aptos --upstream /path/to/aptos-core --sp1-rustc /path/to/rv64/bin/rustc
python3 tools/autopilot/server.py --data target/autopilot-lab
```

From the sibling website checkout:

```sh
npm ci
npm run dev
```

Open [the local app](http://127.0.0.1:4321/app/?runtime=http://127.0.0.1:29813). Connect an **EVM test account** in an EIP-1193 wallet with signing-domain chain ID 1. Approve a typed message only. The browser and API reproduce the same typed fields and the Move verifier checks the owner's signature. No request for a seed phrase, ERC-20 approval or Ethereum transaction is made. A lab binds the first valid owner. The faucet seeds their vault once, with 20,000 tUSDC and 0.06 tBTC. Re-granting changes permissions, not assets. Each new data directory generates a new instance and agent/relayer identities. Never share the SQLite files or serve that directory. Treat the loopback machine, its other processes and the configured UI origin as trusted: the API controls a delegated **test** agent, not an internet-facing multi-tenant service.

Use **Run swap**, inspect balances and the receipt, try each **Simulate attack** choice and use **Start agent** to place periodic exact-input orders. It spends at most the remaining authorized amount, not a discretionary AI trading strategy. The API host must stay up, but the browser can close. Stop scheduling to pause new orders, or sign **Revoke** to invalidate the grant in Move. Rejected swaps retain an abort code and can consume test gas from the sender. Defaults are `127.0.0.1:29813` and website port `4321`; pass `--port` and `--origin` for a different local pairing. The public website runs in demo mode only.

## Prove and settle

In two more terminals in the Ranvier checkout, keep the same data directory and Anvil chain:

```sh
anvil --silent --host 127.0.0.1 --port 18545 --chain-id 31337 --state target/autopilot-lab/anvil-state.json
python3 tools/autopilot/policy.py --data target/autopilot-lab --rpc http://127.0.0.1:18545
```

Omit `--rpc` for proof only. `--once` processes the current queue; `--prepare-only` replays pending native evidence and emits the unproved input instead. Use a fresh deployment for a new program key or incompatible market. Reusing a data directory with a reset Anvil instance fails rather than re-crediting wallets.

1. The HTTP coordinator executes the signed BCS batch on a private copy of the last SQLite head using [the native example](../../crates/ranvier-aptos-executor/examples/autopilot.rs). The ledger uses a lab clock and unbacked local fungible assets, with a fixed reference price of 80,000 tUSDC/tBTC. It is not a canonical rollup clock or price oracle. State, receipt, idempotency key and pending proof payload commit together; older outbox entries are republished on startup if delivery was interrupted.
2. For accepted swaps only, the worker checks the signed BCS, prestate, batch, outputs, roots, policy, wallet, amounts and nonce through independent serial replay. Each job is processed in committed order. The proof frame contains SHA-256 of `ranvier:autopilot:lab:v1`, a zero byte and canonical sorted compact JSON (`profile, artifacts, txHash, preRoot, postRoot, action`), followed by 15 big-endian u64s as specified in [the guest](../../proofs/autopilot-policy/src/main.rs). The proof covers **policy arithmetic** over these public fields. The native runner checks signatures and VM execution; the digest is a public commitment, not cryptographic proof of the VM replay.
3. The bounded CPU worker uses the pinned SP1 SDK and verifies the proof. The optional local Anvil adapter deploys the stock verifier, an operator-published receipt registry and a synthetic per-vault ledger, rejects changed public bytes and proof bytes, checks the previous balances, settles each digest once and reads back both balances. Only `settled-local` indicates this local operation. It transfers no ERC-20 or real assets. The publisher is trusted for the native evidence and epoch terms. If a process is interrupted during submission, reconcile the local contract and journal before resuming. No automatic rebroadcast of ambiguous sends.
4. Inspect `GET /api/v1/state` and `GET /api/v1/receipts/{id}`. Trade IDs are SHA-256 of the signed BCS, not public Aptos explorer hashes. `events` lists the latest 100; stable numeric IDs access older receipts. A queued job without a worker remains queued.

## Full Move v3 boundary

The separate `proof_worker.py` imports **operator-pinned private v3 captures only**. It never converts Autopilot lab inputs to v3 and skips `kind: policy`. Use `python3 tools/autopilot/proof_worker.py --data target/v3-lab --print-contract` for the manifest. Supply a pre-authorized single-user Execute envelope (no deposits or forced prefix), the [private v3 capture](../v3-integration-native/src/main.rs), matching signed-transaction and execution digests, and the source-pinned [recursive runner](../../proofs/settlement-aggregator-host/README.md). Private submission additionally requires the original [checked private-chain deployment](../recursive-integration/README.md) and its Python dependencies. This adapter never claims GRANDPA finality. The strategy market, authenticated time and multi-asset exit policy require a separately qualified v3 profile before this path could settle real trades. Test-asset receipts cannot unlock TAO.

## Verify

Install the existing fixture dependency with `npm ci --prefix examples/typed-actions` and use Node 22.18+ and Foundry. With a built lab, from the repository root:

```sh
aptos move test --package-dir move-packages/strategy-vault --skip-fetch-latest-git-deps
node --experimental-strip-types examples/typed-actions/strategy-permit.ts
python3 -m unittest discover -s tools/autopilot -v
forge test --root contracts/tao-proof --offline --match-contract 'Autopilot.*Test'
```

The Python lifecycle check starts an isolated lab, mutates signed limits, tests crash/retry and nonce controls, runs a real autonomous swap and checks revocation. The Solidity tests include a genuine 356-byte Groth16 policy proof and 152-byte public statement for a 100 tUSDC trade that received 124,937 tBTC base units. The [website proof download](https://github.com/junhoyeo/ranvier-website/blob/feat/ranvier-autopilot/site/app/verified-swap.json) carries these same bytes. The browser test in that repository can sign with a disposable provider against a fresh API.
