# Ranvier Autopilot

Run an Ethereum-wallet mandate, a signed Move transaction through the Ranvier CLMM, a recurring agent, a replayable receipt and an SP1 policy or Move execution proof with optional local settlement. The companion app lives in [ranvier-website](https://github.com/junhoyeo/ranvier-website/tree/feat/ranvier-autopilot). The API and all signing/proving processes run locally. No public deposits, external wallet funds, mainnet trading or public Subtensor settlement.

For the shared two-asset market, use the [Native Market wallet and settlement guide](NATIVE_MARKET.md). It has a separate ordered Move state, daily caps, two-token escrow, direct recovery, and RVNM batch proof. [Recheck the recorded private order commitment](../../docs/evidence/native-market/README.md) without starting the gateway.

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

Use **Run swap**, inspect balances and the receipt, try each **Simulate attack** choice and use **Start agent** to place periodic exact-input orders. It spends at most the remaining authorized amount, not a discretionary AI trading strategy. The API host must stay up, but the browser can close. Stop scheduling to pause new orders, or sign **Revoke** to invalidate the grant in Move. Rejected swaps retain an abort code and can consume test gas from the sender. Defaults are `127.0.0.1:29813` and website port `4321`; pass `--port` and `--origin` for a different local pairing. The public page defaults to the simulation. Select **Connect wallet** to sign in to a local gateway or [verify a recorded execution](https://ranvier-network.vercel.app/app/#execution) without a wallet.

**Start agent** sets an order size and interval and optionally a target tBTC balance. For example, submit `{"automatic":true,"nonce":1,"intervalSeconds":60,"orderUSDC":25,"targetBtc":6070000}` to `POST /api/v1/agent` on an authorized ledger. Use the current mandate nonce and a fresh idempotency key. The example buys 25 tUSDC per interval until the first fill reaching at least 0.0607 tBTC. Targets are in tBTC base units. A fill can exceed a target. Order sizes are whole tUSDC; the final order is capped at the remaining spend. Omit both fields for the original per-trade maximum. These local preferences persist on restart but never expand the signed mandate. Manual fills can also meet the target. Revoking or replacing the mandate clears the schedule.

## Sign in with a wallet

Use this mode to serve multiple test wallets on one gateway. Build the runtime as above, install the existing ethers dependency with `npm ci --prefix examples/typed-actions` and run the following from the core repository:

```sh
python3 tools/autopilot/stack.py --wallet-origin http://127.0.0.1:4321 --api-port 29815 --rpc-port 18547 --data target/autopilot-wallets --capacity 8
```

Open [wallet sign-in](http://127.0.0.1:4321/app/?wallet) from the running website, select a test Ethereum account on chain 1 and sign the one-use **Ranvier Sign In** message. This establishes an in-memory 30-minute session for that wallet. It binds the app origin, gateway audience, wallet, timestamp and a random nonce expiring within five minutes. No transaction permission is created at sign-in. **Sign mandate** separately to authorize the agent. The local market is seeded once per wallet with non-redeemable test tokens.

To use the [public app](https://ranvier-network.vercel.app/app/?wallet) with a local engine, run the same stack command with `--wallet-origin https://ranvier-network.vercel.app` instead of the development website origin. Leave the engine address set to `http://127.0.0.1:29815`. Allow local network access for this app in the browser. No public API or public testnet asset is required.

The API accepts sessions only from the configured origin. With no allowlist, the first `--capacity` verified wallets can create a workspace. Repeat `--allow-wallet 0x…` to limit admission. Every wallet has separate agent keys, SQLite state, proof jobs, nonces, reserves and execution history under `DATA/vaults/<lowercase address without 0x>`. A single supervised prover processes wallets in turn, honoring the previous settlement in each ledger. `--execution` uses the full VM guest. By default the wallet gateway uses synthetic balances. Add `--reserve` when serving a loopback gateway to enable fixed-supply test-token deposits and exits for each owner. Signing out invalidates the browser session but does not revoke or pause the agent. The API restores schedules on restart; sessions must be signed again.

For a Vercel preview, set `--wallet-origin` to its exact HTTPS origin, keep the default loopback audience on the same computer or set `--audience` to the externally served HTTPS engine origin. Build the website with `RANVIER_WALLET_API` set to that same engine origin. See [the Linux and Caddy recipe](deploy/README.md). Keep the HTTP server and Anvil on loopback.

To reproduce the two-wallet Chrome test, start a **disposable** `server.py` with `--wallet-origin https://ranvier.test --port 39715 --capacity 4 --data /path/to/new/data`. From the website run `npm run build` then `RANVIER_TEST_WALLET_API=http://127.0.0.1:39715 npm run check:wallet`. Use `fleet_worker.py --data /path/to/new/data --execution --prepare-only` to independently replay the first pending job of each wallet without launching a proof.

For an isolated hosted session with no engine on the visitor's computer, use the [protected preview launcher](deploy/PREVIEW.md). The signed relay is available only in wallet mode with matching HTTPS origin and audience. Its temporary secret authenticates the deployment, not an owner: each user still signs in and separately grants permission to trade.

A shared wallet gateway limits each wallet to eight unfinished proofs. A missing job file still counts. The next scheduled order pauses the agent at capacity. Resume with **Start agent** after a proof completes; signature revocation and receipt access remain available. This limit does not apply to a standalone lab.

### Preview and confirm an order

In a connected vault, **Run swap** accepts a whole tUSDC amount up to the smaller of the per-trade cap, remaining budget and available balance. **Preview swap** runs the signed CLMM call against a disposable copy of the current Move state. No account sequence, ledger, retained transaction or proof job changes. The preview shows the actual simulated fill, the mandate price floor, gas units, new budget and expiry. Confirmation submits the reviewed amount only if the ledger head, grant nonce, action nonce and fill still match. A quote expires after 60 seconds or at the mandate expiry, whichever comes first.

Scheduled orders continue to spend up to the authorized cap, using the exact remainder on the last order. For example, after a manual 37 tUSDC trade under a 200 tUSDC budget and a 100 tUSDC cap, the next two scheduled fills are 100 and 63. If the agent advances the ledger while you are reviewing an order, preview it again.

## Pair the hosted app

Build the policy prover and contracts, then start a private engine and persistent test chain with one command. Use the **exact HTTPS origin** of the deployed page you trust (no path or trailing slash). Use a fresh directory and unoccupied ports. The API, test wallet RPC and keys stay on your machine.

```sh
python3 tools/autopilot/stack.py --data target/paired --pair-origin https://your-deployment.vercel.app --pair-file target/paired/pair.secret --paired-only
```

Open `/app/?connect` on that deployment. Select **Connect engine**, use `http://127.0.0.1:29813` and paste the contents of the generated file. The file is mode 0600. The browser keeps the key in memory and sends it only in the authorization header. Allow the browser's local network prompt. Reloading disconnects the UI; it does not stop a running agent. To rotate, stop the stack, move the old pairing file out of the way and restart. A private HTTPS reverse proxy must forward the exact browser origin and authorization header and set `Host` to the loopback upstream host:port. Keep the deployment single-user. Do not expose Anvil.

When running several stacks on one prover machine, set `RANVIER_PROVER_LOCK` to the same absolute lock file in a private local directory for each process. Jobs remain queued until the previous proof and settlement finish. Keep the file in place while the workers are running. Prepare-only replays do not acquire it.

The stack starts the API, Anvil 31337 and the supervised proof worker. `--api-port` and `--rpc-port` change the listening ports (defaults 29813 and 18545). Stop with Ctrl-C. Reuse the same data directory, RPC port, guest and funding mode to resume. If the proof worker exits, the API and Anvil stay up so the owner can inspect receipts and recover the settled reserve. A receipt reports elapsed proving time and its last update, not a completion estimate. Restart the stack to resume an interrupted proof; reconcile failed jobs and uncertain submissions before retrying.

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

## Move execution receipts and token reserves

Build once using the same toolchains as above plus `riscv64-unknown-elf-gcc` and binutils. The local verifier for the owner signature uses the repository's existing ethers install (`npm ci --prefix examples/typed-actions`).

```sh
python3 tools/autopilot/build.py --aptos /path/to/aptos --upstream /path/to/aptos-core --sp1-rustc /path/to/rv64/bin/rustc --execution
python3 tools/autopilot/stack.py --data target/reserved-lab --reserve
```

For multi-wallet test deposits on the same computer as the browser:

```sh
python3 tools/autopilot/stack.py --wallet-origin https://ranvier-network.vercel.app --data target/funded-wallets --api-port 29816 --rpc-port 18548 --reserve --capacity 8
```

Open [Token deposit](https://ranvier-network.vercel.app/app/?wallet&funded) on that computer. The default gateway for this option is `http://127.0.0.1:29816`. Use a separate, fresh data directory. Each signed owner gets a unique contract set. The Anvil operator serializes deployments and settlements to avoid nonce collisions. Only the owner can approve the exact token deposits or close and withdraw. Switching between the two supported chains retains a reserve session; account changes sign it out. A remote gateway, preview relay or synthetic private Subtensor market cannot be combined with these deposits.

For the single-owner mode, add the pairing flags from above for a hosted app. Every mode has a separate data directory. `--execution` on the stack uses the full guest with a synthetic ledger; `--reserve` implies `--execution` and also requires on-chain test-token deposits. New genesis snapshots turn off delayed fields before publication. Old snapshots are never rewritten; use the policy prover for an older lab.

- Sign the grant using a **test wallet** on chain ID 1. The reserve mode automatically deploys the stock verifier, execution ledger, reserve and two fixed-supply test tokens to loopback Anvil. The operator provides gas on Anvil; the maker escrows 0.30 tBTC. The owner receives exactly 20,000 tUSDC and 0.06 tBTC on the private chain. The matching Move balances are staged and trading is disabled pending the deposit.
- On each new reserve, the engine replays the sealed Move grant, reconstructs the original typed data, checks its signer and compares its digest with [AutopilotMandatedExecution](../../contracts/tao-proof/src/AutopilotMandatedExecution.sol). The operator relays that same signature once to the isolated Anvil contract; no second permission is requested. The wallet checks the bound instance, vault, agent, epoch, terms and registration before approval or deposit. The digest and both transaction IDs are in `reserve.authorization`. Existing older contracts retain their original recovery path; use a fresh data directory to try the new authorization.
- Add your local Anvil RPC (`http://127.0.0.1:18548` in the multi-wallet command above or `http://127.0.0.1:18545` by default for a single vault, chain ID 31337, symbol ETH) to your wallet. On Anvil use **Fund vault** for two exact token approvals and one deposit. Only your wallet submits these transactions. Return to chain ID 1 for the Move controls. The worker submits successful swaps in SQLite order. With a reserve, another trade cannot run until the balances match settlement.
- Save the reserve address shown in the funding dialog. If the trading API is offline, use [wallet recovery](https://ranvier-network.vercel.app/app/?recover) on the original Anvil chain. It reads the owner's settled balances directly from the execution ledger, checks the reserve binding and pinned program key, and can freeze and withdraw without a Ranvier session.
- For exit, stop the schedule and wait for pending trades. On Anvil, **Close vault** freezes the execution ledger permanently. **Withdraw** sends its last settled balances to the fixed owner. The maker can independently call `exitMaker()` on the reserve to claim the remaining tokens. Neither party can redirect payouts. If the other deposit never arrives, the maker can call `cancelUnmatchedMaker()`; the owner can freeze and call `cancelUnmatchedOwner()`. Addresses are in `anvil-execution.json`. A freeze outside the app while a proof is pending prevents its settlement; the frozen ledger alone determines the claim.

The [execution guest](../../proofs/autopilot-execution/README.md) replays a signed singleton Move batch, checks its successful vault event, and commits an independent 282-byte RVAE statement. The host compares the public bytes against native replay, proves with SP1 and verifies the Groth16 proof before submission. On Anvil the operator pins the parent snapshot for each trade (the lab clock advances between transactions). The [execution ledger](../../contracts/tao-proof/src/AutopilotExecution.sol) verifies that program key, receipt binding, epoch, nonce and spending before applying balances. This proves a transition from the supplied snapshot, not ancestry or public-chain finality. Test tokens have no external backing.

The reserve stack asks Anvil to preserve historical state across restarts. Keep the state file private. After a trade, select **Verify proof on this device**, then **Check settlement in wallet** on Anvil 31337. Without the gateway, open [Verify a saved swap](https://ranvier-network.vercel.app/app/#verify), choose a completed receipt and use the reserve address you saved when funding. The browser compares the mined call, exact `ExecutionSettled` event, five contract runtimes and immutable fields, replay flags, post-root, counters, balances and (when registered) the signed limits at the original block hash. The selected wallet must support historical EIP-1898 reads. No signing or automatic network change is involved. The proof alone works without a wallet.

If an execution worker stops between mining and writing the JSON receipt, restarting it on the original deployment searches for exactly one matching event. It independently replays the sealed Move trade and checks the SDK proof, original calldata, event, registration and historical ledger before restoring the receipt. No settlement is sent from this recovery path. A missing or ambiguous result holds the queue for that wallet. Review the deployment and node history before intervening.

The execution contract checks that the SP1 receipt's epoch, trade size, cumulative spend, price floor and execution time satisfy the registered EIP-712 grant. The signed nonce is zero-based; the authorized epoch is nonce + 1. Revoke stops new Move actions but does not undo an already executed fill. Wait for its settlement before replacing a grant. Freeze blocks settlement even for a pending proof. The permission journal (`authorizations/<epoch>.json`) holds only public references. On startup a missing or `submitting` record for an already registered epoch is reconstructed only when a unique mined `MandateAuthorized` event matches the signed Move grant, exact calldata, operator, contract and block. This lookup never requests a signer. An ambiguous or unmined interrupted registration stays on hold. The operator-chosen parent and clock remain a lab trust assumption.

Use `policy.py --execution --data DIR --prepare-only` to replay and inspect without proving. The execution queue and proof bundles live in `execution-jobs/` and `execution/` separately from `jobs/` and `policy/`. Queued work is not a proof. The app reports both under `proofs` and lets you download a public receipt. Do not share your private workspace.

## Record receipts on isolated Subtensor

For a local spec-498 node, follow the [private chain instructions](../../qualification/subtensor-grandpa-finality/NATIVE-CHAIN.md) and [development account setup](../recursive-integration/README.md). The helper accepts only a checked run directory; there is no public RPC or wallet option. The code checks the process, genesis, runtime, peer isolation, actual chain-ID precompile and deployed verifier bytecode. All sends are signed by the public development account with zero value and use a write-before-send journal.

```sh
forge build --root contracts/tao-proof --contracts upstream/src/v6.1.0-498 --out out-native-326
forge build --root contracts/tao-proof src/AutopilotNativeReceipts.sol src/AutopilotNativeMarket.sol upstream/src/v6.1.0/SP1VerifierGroth16.sol
uv run --offline tools/recursive-integration/allow_local_deployer.py "$CHAIN" "$RUN/allow.json"
uv run --offline tools/autopilot/native_receipts.py deploy "$CHAIN" "$RUN/registry"
uv run --offline tools/autopilot/native_receipts.py worker "$CHAIN" "$RUN/registry" "$DATA" --kind policy
```

`CHAIN` is the supervised private node directory. `RUN` is a fresh private directory and `DATA` is the engine data directory. Run the last command alongside the stack; use `--kind execution` for RVAE or `--once` for a single pass. The worker reads only completed proof jobs, re-verifies the downloaded format independently, checks the event and storage readback, and attaches `proofs.<kind>.privateReceipt` to the API. After an uncertain submission inspect the journal under `native-records/` instead of resending.

Add `--settle-market` to the worker to apply each registered trade to a separate, fixed-supply [private market](../../contracts/tao-proof/src/AutopilotNativeMarket.sol). The worker checks the on-chain statement digest, validates the deployment and operator, opens the epoch, pins the parent for execution receipts, and reads back the settlement event, nonce, budget and both sides of the market. Combined supply is fixed at 20,000 tUSDC and 0.36 tBTC. The market has no transfer, deposit or withdrawal methods. It accounts for test balances only. The worker uses distinct immutable ledgers for policy and VM execution; the operator binds each policy commitment to the selected wallet. Results live under `native-market/{policy,execution}` and appear as `privateSettlement` on the matching proof. The [observed policy settlement](../../docs/evidence/autopilot-swap/private-policy.json) in block 290 consumed the worker's block 32 record. Run the finality command separately with `--market` instead of `--registry` and that market transaction's capture and submission journal.

### Run the wallet gateway with private settlement

Start a checked spec-498 node and deploy the registry as above. Use a new data directory, a running node and the Frontier verifier binary from the next section. This single command supervises the wallet API, Anvil, ordered proof worker, private-chain publisher and read-only finality worker:

```sh
python3 tools/autopilot/stack.py --data "$DATA" --wallet-origin https://ranvier-network.vercel.app --api-port 29815 --rpc-port 18547 --native-chain "$CHAIN" --native-deployment "$RUN/registry" --native-verifier target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification --trie-verifier target/autopilot-frontier/debug/read_proof
```

The stack starts exactly one proof profile. Add `--execution` for RVAE. Omit `--native-verifier` to stop at observed private settlement. The synthetic Subtensor market and the wallet-funded Anvil reserve are separate modes. Shared wallets have separate market deployments. The publisher validates the owner, agent and instance against the ledger, replays the trade and checks its proof before submitting it. A chain-wide writer lock serializes the shared development signer. One pass handles at most one new fill per wallet, in ledger order. Check `privateDelivery` for pending registration, pending settlement or `needs-review`. If an attempt fails, preserve all journals and reconcile each existing transaction hash with the private node before retrying. A stale or incomplete submission is never automatically resent.

The finality worker authenticates the two exact signed transactions and their events against a single stored GRANDPA justification. It waits for the next 512-block checkpoint and caches the history across the gateway. Only a verified result adds `privateFinality` to the receipt. With `--trie-verifier` it additionally authenticates deployed program bytes and both sides' balances, counters, replay flags and policy terms from parent/target storage proofs. The result includes `privateFinality.marketProof`. Omitting this flag verifies only events; supplying it later rechecks previously finalized events before attaching the stronger result.

A verified pair also produces a compact browser witness. `GET /api/v1/receipts/{id}/chain` uses the same wallet session or pairing rules as the receipt. It includes every header from genesis, the final justification, two transaction bodies and their state proofs. It omits other bodies, submission journals, operator paths and keys. The web worker verifies both receipt IDs, logs and the compiled code identities independently. Only exports up to 2 MiB and bundles up to 3 MiB are offered for browser replay; larger histories keep native verification and SP1 checking. To recheck a previously issued settlement from a fresh working directory with known history:

```sh
uv run --offline tools/autopilot/finalize_jobs.py "$CHAIN" "$RUN/registry" "$DATA" --kind policy --fleet --once --checkpoint "$RUN/grandpa" --verifier target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification --trie-verifier target/autopilot-frontier/debug/read_proof
```

To reproduce the [archived policy run](../../docs/evidence/autopilot-swap/private-policy.json) on an **empty** registry:

```sh
uv run --offline tools/autopilot/native_receipts.py record "$CHAIN" "$RUN/registry" ../ranvier-website/site/app/verified-swap.json "$RUN/receipt.json" --kind policy
```

This is an inclusion record, not an authenticated rollup predecessor, GRANDPA finality or a payout. The app's policy archive and the newer signed execution fixture use distinct trades. The [registry](../../contracts/tao-proof/src/AutopilotNativeReceipts.sol) cannot accept deposits or authorize transfers.

### Check private receipt finality separately

Verify the [archived settlements](../../docs/evidence/autopilot-swap/README.md#verify-the-private-policy-settlement-offline) without a Subtensor node. Run `uv run --offline tools/autopilot/verify_archive.py --kind execution` after the listed builds for the signed Move receipt (781/786, checkpoint 1024). Use `--kind policy` for the policy proof (32/290, checkpoint 512). Each checks Groth16, finalized calls and events, contract templates, immutables and account state.

The optional [finality tool](finality.py) checks one direct legacy registry or market call per block against its signed submission journal. It uses this repository's [narrow private Frontier verifier](../../qualification/subtensor-frontier-receipt/README.md), not a public light client. Keep the matching `.submitted.json` beside the mined transaction. Use a new output directory for each verification attempt.

```sh
cargo build --locked --offline --manifest-path qualification/subtensor-trie-proof/Cargo.toml --bin read_proof --target-dir target/autopilot-frontier
cargo build --locked --offline --manifest-path qualification/subtensor-frontier-receipt/Cargo.toml --bin subtensor-frontier-receipt-qualification --target-dir target/autopilot-frontier
uv run --offline tools/autopilot/finality.py capture "$CHAIN" "$MINED" "$RUN/capture.json"
uv run --offline qualification/subtensor-grandpa-finality/native_chain.py capture "$CHAIN" "$RUN/grandpa" --minimum "$BLOCK"
uv run --offline tools/autopilot/finality.py verify "$MINED" "$ARCHIVE" "$RUN/capture.json" "$RUN/grandpa" "$RUN/verification" --registry "$REGISTRY" --kind policy --verifier target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification
```

Use the original registration receipt (`MINED`), registered proof download (`ARCHIVE`), ledger block number (`BLOCK`), and independently pinned deployment address (`REGISTRY`). The GRANDPA export needs a stored justification at or beyond the registration block. An earlier checkpoint fails. Only a successful verify command writes `verification/verified.json`. This authenticates the receipt and exact event on the private development history; verifier deployment identity and proof validity must be checked separately.

## Full Move v3 boundary

The separate `proof_worker.py` imports **operator-pinned private v3 captures only**. It never converts Autopilot lab inputs to v3 and skips `kind: policy`. Use `python3 tools/autopilot/proof_worker.py --data target/v3-lab --print-contract` for the manifest. Supply a pre-authorized single-user Execute envelope (no deposits or forced prefix), the [private v3 capture](../v3-integration-native/src/main.rs), matching signed-transaction and execution digests, and the source-pinned [recursive runner](../../proofs/settlement-aggregator-host/README.md). Private submission additionally requires the original [checked private-chain deployment](../recursive-integration/README.md) and its Python dependencies. This adapter never claims GRANDPA finality. The strategy market, authenticated time and multi-asset exit policy require a separately qualified v3 profile before this path could settle real trades. Test-asset receipts cannot unlock TAO.

## Replay the recorded swap

After building with `--execution`, run `python3 tools/autopilot/replay.py`. This checks the [saved signed transaction](../../docs/evidence/autopilot-swap/README.md) in the native VM and SP1, including the complete public statement. Use `--native-only` to skip the SP1 host or `--verify-proof` to verify the saved SDK proof and Solidity seal as well. This does not start a prover. The [public execution receipt](https://ranvier-network.vercel.app/app/#execution) includes both private settlement transactions.

### Replay a private wallet journal

Run `python3 tools/autopilot/audit_ledger.py /path/to/DATA/vaults/<owner-without-0x>` with the operator's local evidence (or use the single-vault data directory). The read-only audit verifies signed grant and revoke calls against both Move and ethers; replays the two initial test-token mints, accepted fills and rejected strategy calls; and compares the recorded VM outputs and final head. It checks the deployed vault, mandate, asset, pool, swap math and tick math module bytes against the local package build. Each adjacent snapshot must agree after normalizing just the test clock, which must be nondecreasing. The audit starts at the supplied first grant parent; it does not prove a public genesis or a public clock.

Older journals discarded the two initial mint transactions. For these only, `--allow-missing-seed` explicitly reports `testFundingReplayed: false`, comparing the vault authority resource across the gap and resuming full state checks afterwards. A partially missing seed pair fails. Keep this directory private: the raw Move grants include wallet signatures. The printed report contains hashes and action results only. The proof worker still uses the exact original SP1 statements.

## Verify a downloaded receipt

The app also supports **Verify proof on this device** for completed swaps and the archived policy example. A [WebAssembly build](../../proofs/sp1-groth16-independent-a/README.md#autopilot-browser-verifier) of the already pinned SP1 verifier checks the public statement and proof locally, without trusting a green server response. Use the independent CLI below when checking a downloaded file outside the website.

Use Foundry and the built SP1 verifier artifact (`forge build --root contracts/tao-proof upstream/src/v6.1.0/SP1VerifierGroth16.sol`). No running API, account, or external RPC is required.

```sh
python3 tools/autopilot/verify.py ../ranvier-website/site/app/verified-swap.json
python3 tools/autopilot/verify.py /path/to/ranvier-receipt-2.json --kind execution
```

For a receipt from your own running Anvil ledger, also pass `--rpc http://127.0.0.1:18545 --market 0x…` with the ledger address from your local `anvil.json` (policy) or `anvil-execution.json` (execution). This compares the mined call, proof binding, transaction, post-state and counters at the settlement block. When an authorization is attached, it also checks the digest against the terms, owner, agent, vault, instance and epoch and requires the matching registration event. It needs historical state from that node and cannot validate a different or reset chain.

The verifier checks the selected public statement against the trade, deploys a fresh verifier to a temporary loopback Anvil chain, and requires proof verification to pass and both mutated inputs to revert. It pins the known policy and execution keys. For a different trusted build, pass `--expected-key` derived independently from the reviewed guest, never copied from an untrusted download. A policy receipt binds the archive but proves only policy arithmetic; an execution receipt proves the transition from its supplied parent. Neither authenticates unrelated JSON metadata or establishes L1 inclusion.

After both claims, use the **last** execution receipt, the owner’s independently saved reserve address and the same local Anvil node:

```sh
python3 tools/autopilot/funded_lifecycle.py /path/to/ranvier-receipt-2.json --rpc http://127.0.0.1:18548 --reserve 0x… --output lifecycle.json
```

This read-only check compares the mined settlement to the receipt, both deposits and payouts to the token transfer logs, the frozen claims and the final balances to the entire fixed supply. It does not replace the separate SP1 check. Its output contains public references and amounts only; it does not carry the node history.

## Verify

Install the existing fixture dependency with `npm ci --prefix examples/typed-actions` and use Node 22.18+ and Foundry. With a built lab, from the repository root:

```sh
aptos move test --package-dir move-packages/strategy-vault --skip-fetch-latest-git-deps
node --experimental-strip-types examples/typed-actions/strategy-permit.ts
uv run --offline --with eth-account==0.13.7 --with xxhash==3.6.0 python -m unittest discover -s tools/autopilot -v
forge test --root contracts/tao-proof --offline --match-contract 'Autopilot.*Test'
```

The Python lifecycle check starts an isolated lab, mutates signed limits, tests crash/retry and nonce controls, runs a real autonomous swap and checks revocation. The Solidity tests include a genuine 356-byte Groth16 policy proof and 152-byte public statement for a 100 tUSDC trade that received 124,937 tBTC base units. The [website proof download](https://github.com/junhoyeo/ranvier-website/blob/feat/ranvier-autopilot/site/app/verified-swap.json) carries these same bytes. The browser test in that repository can sign with a disposable provider against a fresh API.
