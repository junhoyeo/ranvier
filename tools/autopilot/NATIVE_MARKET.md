# Native Market v1

One shared, protected Move CLMM; a resource-account vault, delegated signer and allowance for each test owner. The [browser](https://ranvier-network.vercel.app/app/?wallet&native) is static. The local gateway executes the same signed Move code in both modes. Only escrow mode imports token transfers and publishes proofs.

## Local wallet demo

Use the [Autopilot build prerequisites](README.md#start-a-lab), including Aptos CLI 7.11.1, Rust 1.97.1 and the pinned Aptos revision. From the repository root:

```sh
python3 tools/autopilot/build.py --native-market --aptos /path/to/aptos
uv run tools/autopilot/native_server.py --data target/native-local --wallet-origin https://ranvier-network.vercel.app
```

Open **Native Market** on the same computer. Select an EIP-1193 test wallet on Ethereum chain 1 for its **signing domain**. Sign in, record local test credits, set a budget and sign Grant. Try 1,000 tUSDC, 100 per trade, 150 per UTC day, 0.5% slippage and 24 hours. A second wallet sees different reserves after the first fill. With the default fixture price, repeated one-way trades eventually hit the price limit. There is no automatic refill. Local credits cannot be redeemed.

Use **Start agent** to buy once a minute while the gateway is running. Logout ends the session but leaves scheduling active. Stop pauses scheduling, Revoke invalidates the permission in Move, and Withdraw signs a separate fixed-owner burn. Do not discard or serve the data directory. It contains private agent, relayer and test reporter keys as well as wallet signatures. Restart on the same data directory with the original owner roster and configuration. The market lease rejects a concurrent writer.

For development use `--wallet-origin http://127.0.0.1:4321` with the sibling website's `npm run dev`. Default API port: 29817. Different data directories generate independent instances. Reusing this directory for the older single-swap gateway is unsupported.

## Share a disposable local chain

This is a separate test-credit service for the matching Ranvier website build. A visitor needs
only the link and a browser wallet. No RPC port is exposed. The host runs the shared Move
market, an isolated Anvil chain (31337), and a temporary HTTPS tunnel. The browser wallet
uses chain ID 1 **only for signing**. Test credits have no cash value. Returning them removes
the credits; it does not pay out tokens.

Build the Native Market as above. Install the locked `examples/typed-actions` dependency,
Foundry and cloudflared. Run `npm run build` in the matching website checkout and pass
the Next.js static export directory (`out/`; legacy builds use `public/`). Replace the paths
below with absolute paths. The private session root must be outside the repository and
website. The launcher snapshots the dashboard and its static resources and starts a new
market each time. Only this gateway adds the test-market marker to the served dashboard.

```sh
forge build --root contracts/tao-proof --contracts src/LocalTestMarket.sol
python3 tools/autopilot/deploy/share_market.py --site /absolute/website/out --state-root /absolute/private/ranvier-sessions --hours 24
```

Share the printed URL with testers. The browser-only planner is at `/app/`; the signed
market is at `/app/?wallet&native`. Anyone with the URL can try a fresh wallet until the
15 slots fill. Use disposable accounts. The tunnel terminates TLS. Anvil, signing material,
and the ledger directory stay on the host. Stop with Ctrl+C. The session ends after the
configured period (1 to 24 hours), if the host stops, or if either process fails. Restarting
creates a new origin and ledger; it does not carry over test orders.

For every committed Native Market trading outcome, the operator submits the Move hash, roots, version,
and before/after balances to `LocalTestMarket`. The host reads back the resulting block,
hash and balances. If the chain falls behind, new risk pauses while publication retries.
This is an operator-posted test ledger, not an SP1 settlement or a bridge. For proof-backed
test-token custody use the separate escrow profile below.

## Pool analytics and LP positions

The 0.05% maker position remains protected. The executor reads its actual CLMM
resource, signed tick bounds, raw token ordering, Q64 square-root price and
fee-growth counter. The gateway records the initial pool and successful swaps in
the same SQLite transaction as each execution. Quotes, blocked attempts, credit
deposits and withdrawals are excluded from trading volume.

For personal LP positions, build the [independent 0.30% Move market](../../move-profiles/native-liquidity/README.md).
Rebuild the `autopilot` example for the 0.05% metrics. After the trading and
website prerequisites above, run:

```sh
uv run --offline tools/autopilot/test_liquidity_service.py
python3 tools/autopilot/deploy/share_market.py --site /absolute/website/out --state-root /absolute/private/ranvier-sessions --hours 24 --liquidity
```

Add `--lending` to host all three products. Open `/app/?tab=clmm&pool=lp` to view
the pool before connecting a wallet. Only the dedicated test gateway exposes
the live feeds. The anonymous reads `GET /api/v1/clmm/pool` and
`GET /api/v1/clmm/liquidity` return aggregate ranges and anonymized activity,
without allocating owner slots. Historical charts are bounded to recent
observations; 24-hour totals aggregate all committed swaps in that interval.

LP actions use separate test credits and signed Move receipts. They neither
consume the protected mandate nor produce Anvil records. EIP-712 `LiquidityAction`
authorizes a single preview's pool, range, position, fees and token movements.
The host runs the corresponding local Move signer. A changed shared head
requires a new preview. Removing liquidity releases principal into the position;
collecting credits that principal and any accrued fees to the owner's LP balance.
See `GET /api/v1/liquidity/state`, `POST /api/v1/liquidity/prepare`,
`POST /api/v1/liquidity/actions` and `GET /api/v1/liquidity/receipts/:id`.
Retry the same signed request with its original idempotency key after a lost response.

## Enable the Lending tab

Build the trading market, website and Anvil contract as above. The optional
Aave Move executor uses a separate snapshot per wallet. From the core checkout:

```sh
python3 tools/native-lending/build.py --aptos /path/to/aptos-7.11.1
cargo build --manifest-path crates/ranvier-aptos-executor/Cargo.toml --example lending
RUN_REAL_LENDING=1 uv run tools/autopilot/test_lending_service.py
python3 tools/autopilot/deploy/share_market.py --site /absolute/website/out --state-root /absolute/private/ranvier-sessions --hours 24 --lending
```

The builder needs the pinned Aptos source checkout (use `--upstream` if it is
not in Cargo's cache). The launcher prepares the reserve before accepting
traffic. Open `/app/?wallet&native&tab=lending` on the printed HTTPS origin.
One wallet login covers all five tabs. The trading grant does not confer any
lending permissions. The gateway validates a separate EIP-712 LendingAction for
each request and uses its private local Move owner or agent key. This is a
host-managed test account, not an Ethereum wallet signing a Move transaction.

The [vault walkthrough](../../move-profiles/native-lending/README.md#signed-dashboard-workflow)
explains amounts and recovery. Lending reports its own Move receipts, without an
Anvil record or SP1 proof. The signed trading API can reconcile a lost response
with `GET /api/v1/orders/:idempotencyKey` under the same wallet session.

## Test-token escrow

Use a new directory, a separate local chain, and an explicit list of up to 15 owners. The first participant is the fixed dev maker. For local testing the deployment distributes fixed supplies to the roster. Token approvals and payouts are Anvil 31337 wallet transactions; switch back to chain 1 only for EIP-712 signatures. Only disposable test assets are supported.

```sh
python3 tools/autopilot/build_native_prover.py --sp1-rustc /path/to/rv64/bin/rustc
forge build --root contracts/tao-proof
anvil --host 127.0.0.1 --port 18549 --chain-id 31337 --no-cors --state target/native-anvil.json --state-interval 5
```

In a second terminal set `TEST_OWNER` to an Anvil test address with test gas, different from its first account. Pass `--allow-wallet` again for each additional owner. The API always checks the deployment's program key against the local guest.

```sh
uv run tools/autopilot/native_server.py --data target/native-funded --wallet-origin https://ranvier-network.vercel.app --rpc http://127.0.0.1:18549 --allow-wallet "$TEST_OWNER" --deploy --prove --window 300
```

`--deploy` creates or resumes a journaled deployment. `--prove` opts into a long CPU job. Omitting it exercises escrow, signing, Move and recovery only: unanchored orders expire after ten minutes. Never delete a submitted journal or reinitialize a chain to retry a call. Use `RANVIER_PROVER_LOCK` with the same absolute path across all local proof workers. Wait for the machine to have a free prover before collecting orders. Set `RANVIER_PROVER_THREADS` to give one proof more than the default four CPU threads.

`--await-proofs` instead of `--prove` leaves the proving to another program, which puts each proof into its batch folder. [The proof subnet](../../python/ranvier/subnet/README.md) does that with many GPUs at once, so up to 16 batches can wait.

To stop a run and resume it later, start Anvil with `--preserve-historical-states` as well. Without it the restarted chain cannot trace the original deposits, and the sealed batch fails its deposit check. An interrupted proof starts again from the beginning.

Save the recovery card. The wallet verifies the tokens, escrow and verifier bytecode plus immutable fields before approving exact amounts. The first escrow deposit seeds a single nontransferable range. After that only roster owners can deposit. A valid Move deposit must match the next finalized escrow event, including sender, input and both transfer deltas.

## Proving and settlement

A single SQLite transaction stores the next VM head, wallet state, canonical input and output, event and request key. Manual quotes run against a disposable snapshot. A submitted swap must match the quoted head, grant/action nonces, reference round, expiry and output. An automatic order uses the remaining minimum of budget, balance, daily and per-order limits.

Each window contains 1–16 signed transactions with at least one successful effect. Up to two slots are reserved for controls/exits. The worker seals the inputs, independently replays the batch and fixes the signed ordering on the escrow. New orders keep running while earlier batches wait for their proofs. The escrow holds up to 16 ordered batches. Their proofs can be made in any order and at the same time, and they settle one after another. New orders, including new Move exits, pause only when too many batches are waiting or the worker has stopped on an error. The local CPU prover allows four, because they all have to be proved within 48 hours. A local stop and direct L1 recovery remain available. All action timestamps must be within 600 seconds before the anchor. The development operator selects a recent block time; this is a bounded clock, not a per-action consensus timestamp proof. Proof submission expires after 48 hours. The CPU supervisor has a 40-hour limit, a 56 GiB footprint limit and an 8 GiB disk floor.

The [RVNM guest](../../proofs/native-market/src/main.rs) replays canonical transactions serially. The host checks exact public values and SDK verification. The on-chain verifier checks the SP1 proof and precommitted order before applying deltas, consuming deposits and issuing withdrawal claims. The API returns `queued → proving → proven → included → settled` (Anvil skips included). Settled means a checked node reports canonical acceptance, not an independent finality certificate. Use `GET /api/v1/receipts/<id>/chain` with the owner's authenticated session to retrieve a proven batch. The proof binds the public records of **all** owners in that window. No private signing material or raw VM witnesses are exported by this route.

A failed attempt preserves the immutable work directory and halts that stream: every later batch builds on the failed one. Stopping the gateway normally first anchors the open orders, so they still settle after a longer pause. After a crash, restart within ten minutes of the oldest open order. Check the supervised attempt receipt, L1 head, anchors and transaction journals before restarting the same gateway. A restart must reconstruct the exact sealed inputs and reconcile any previously sent transaction. Never re-anchor a stale order. An expired anchor takes the ones behind it with it. If the anchor expires or the operator is gone, use wallet recovery. A successful owner withdrawal burn creates an L1 right **only after settlement**. An issued claim can be paid once, to its owner.

## Independent exits

[Recovery](https://ranvier-network.vercel.app/app/?recover&native) needs the saved public card and the original Anvil account, not a gateway session. The wallet reads current rights again at one block and rechecks immutable code bindings. A participant with exposure can request recovery. Anyone can freeze after three days without accepted settlement or three days after the first request, whichever is earlier. A freeze stops that deployment permanently. The contract's bounded owner ledger is the rights index; there is no off-chain Merkle file to reconstruct.

For an independent read-only inventory set `ESCROW` and `INSTANCE` to the pinned address and salt:

```sh
uv run tools/autopilot/native_recovery.py --rpc http://127.0.0.1:18549 --escrow "$ESCROW" --instance "$INSTANCE" --out target/rights.json
```

The inventory reconciles free balances, unpaid claims, maker residual and never-consumed deposits to actual custody in raw units. It rejects a shortfall and reports surplus separately. After freeze, a wallet can claim its frozen free balances and its own unconsumed deposits, plus any previously issued unpaid claim. The maker claims its residual, never a second LP position. Paid claims cannot be collected again.

## Private Subtensor development chain

Use the [supervised local node](../../qualification/subtensor-grandpa-finality/NATIVE-CHAIN.md), [dev deployer setup](../recursive-integration/README.md) and [runtime-498 SP1 build](../recursive-integration/README.md) (`forge build --root contracts/tao-proof --contracts upstream/src/v6.1.0-498 --out out-native-326`). Replace `--rpc` with `--chain "$CHAIN"` and supply fresh test owners and a new data directory. The adapter checks the genesis, runtime 498, local node process, precompile, chain ID 42 and zero peers; it accepts no public RPC. Browser escrow writes are Anvil-only; use dev wallets for private-chain approvals, deposits and claims. The public [offline example](../../docs/evidence/native-market/README.md) authenticates the anchor only.

To authenticate an individual publication using a stored GRANDPA checkpoint at or past its block, point `MINED` to the mined journal, `WINDOW` to `DATA/proofs/<statementSha256>`, and `CHECKPOINT` to the directory containing `capture.json` and `export.bin`. Use fresh output paths:

```sh
uv run tools/autopilot/native_finality.py capture "$CHAIN" "$MINED" target/rvnm-call
uv run tools/autopilot/native_finality.py verify "$MINED" target/rvnm-call "$CHECKPOINT" "$WINDOW/expected.bin" target/rvnm-checked --mode submit --proof "$WINDOW/verified/solidity-proof.bin" --consumed-deposits 3 --escrow "$ESCROW" --verifier target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification
```

Change 3 to the expected consumed cursor. For an anchor use `--mode anchor` without proof or cursor. The narrow verifier supports one fixed dev signer and one Frontier transaction per target block. It authenticates the signed call and logs, not an arbitrary chain's storage. Use separate captures and output directories per call.

## Reports and workers

The built-in 45,000 price uses local test keys, not an independent price service. To require externally supplied signatures use `--reporter` three times and `--prices /path/to/round.json` from genesis. Atomically replace the file with `{"round":1,"observed":<unix seconds>,"prices":[45000,45001],"signatures":["0x…","0x…"]}`. Each successful trade consumes a new round. Missing, stale, repeated, future or divergent reports block purchases, not exits. See the [signature and wire format](../../spec/autopilot/native-v1/README.md). The pools open at the same price, set in Move by `PRICE_*` in `native_market.move` and `seed` in the liquidity profile. After pulling a change to it, rebuild both packages and start a new data directory. Existing ledgers keep the price they opened with.

The optional local miner/validator handoff uses `native_jobs.py`: export the immutable four-frame directory with `export --jobs DIR --input WINDOW --deadline UNIX`, assign a temporary lease with `lease --jobs DIR --job ID --worker ADDRESS --until UNIX`, then `execute --jobs DIR --job ID --binary BINARY` with a disposable worker test key on stdin. `validate --jobs DIR --job ID --result RESULT --binary BINARY` independently replays and grants at most one local weight. This is a local rehearsal, not public subnet rewards. The full node also retains `RVNWIT01` [execution records](../../crates/ranvier-node/NATIVE_LEDGER.md); this profile uses its own serial gateway, not the generic v3 sparse proof or a TAO withdrawal.

[Supply-only lending](../../move-profiles/native-lending/README.md) runs in an isolated Aave Move fixture, with no borrowing, interest product or swap-market migration. No public-chain funds, external liquidity or cross-chain bridge are involved.
