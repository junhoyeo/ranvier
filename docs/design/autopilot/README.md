<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ranvier Autopilot · product and engineering plan

**Target:** a treasury owner can delegate a strategy, go offline, verify exactly what happened, take control back and redeem the assets. Even a compromised agent cannot select a payout address. Market, bridge, liquidity, issuer and liquidation risk remain.

**Working implementation:** [public demo](https://ranvier-network.vercel.app/app/) · [local wallet and engine](../../../tools/autopilot/README.md) · [replay and proof evidence](../../evidence/autopilot-swap/README.md). The scoped swap runs in Move with separate test-token Anvil reserves or private Subtensor settlement. The optional proof verifier checks both archived transactions, code and state at private GRANDPA checkpoints 512 and 1024.

**Release plan:** proposed architecture against [6dbf04cd](https://github.com/junhoyeo/ranvier/tree/6dbf04cd9ccd24323e9a05065ce22cdde88af166). Dependency order, no deadline. No deployment or funding is implied. Use the existing `docs/ranvier-demo.html` as the visual reference when available locally. The plan is self-contained without that untracked file.

- [Transactions, signatures and policy math](TRANSACTIONS.md) — what a wallet signs, which chain executes each action and what an auditor can verify.
- [Applications, infrastructure and network](DEPLOYMENT.md) — what ships, data ownership, network incentives and launch sequence.
- [Acceptance and release evidence](ACCEPTANCE.md) — how to decide each piece works, including recovery.

## The product to build

The first customer is a treasury operator who wants **a policy that works with any agent**. Provide three presets: accumulate a target asset, keep an allocation in a band, and earn lending yield with a defined liquidity reserve. Show the expected route, downside bounds, fee ceiling and exact permissions before signing. A user can run now, schedule, bring an external agent through the SDK, pause locally, revoke in Move, replace a grant, close positions and withdraw. No preset silently adds borrowing or new destinations.

**Example.** Give a bot up to 1,000 tUSDC, 100 per swap, a 50 bps all-in price limit on one tUSDC → tBTC pool, no external sends and a 24-hour term. It buys once, records actual fills, and leaves 900 of budget. Submit a signed request for 500 through the same executor. The UI must show the VM's specific abort, unchanged vault holdings and budget, and any gas separately. Revoke and repeat the previously valid trade with a fresh transaction: now the grant itself fails. Verify both outcomes in the settled batch and exercise the owner's exit. This is the first **end-to-end acceptance story**, not a cut to the final scope.

The product metrics are (1) percentage of intended rebalances completed within the mandate, (2) net value versus holding the starting basket and versus the stated benchmark, including fees, interest, gas, execution cost and external flows, (3) time to exit, (4) proportion of executed actions independently verifiable and finalized, and (5) real cost per finalized action. Report price source, sampling interval, unpriced exposures and drawdowns. Never treat a valid proof as evidence of profitable trading.

## Decision record

**Principles:** the agent proposes, Move enforces; only an owner signature can create, expand or resume a delegation or select a payout; the same execution determines state and evidence; every asset must have an independently recoverable claim; network incentives never grant custody.

**Drivers, in order:** enforceable user control and redemption, verifiable execution under failures, and composable automation with competitive costs.

| Alternative | What it buys | Cost / decision |
|---|---|---|
| **Ranvier Move rollup + subnet for execution and proof work** | Atomic strategy calls within one VM, controlled asset authority, proofs settled on Subtensor, measurable network service | Chosen. Requires operating markets, liquidity, price infrastructure, a bridge and recovery. Build them explicitly. |
| Wallet smart account trading directly on existing chains | Existing liquidity, simpler asset onboarding, faster path to existing markets | Strong option for a separate product. Cross-chain actions are asynchronous. Ranvier cannot prove foreign VM effects with its Move guest alone. |
| Direct Ethereum-wallet authentication for each Move transaction | One account model, no application-level permit parser | Useful for interactive transactions. Requires new admission, forced transactions and proof profile; repeated approvals undermine unattended execution. Prefer a scoped permit with ordinary transport. |

**Why this choice:** reuse the existing serial Move guest and recursive settlement work. Host the FlowX-derived CLMM and Aave-derived markets **inside Ranvier**, with explicit deployment IDs. Do not present these as routing to live Sui or Ethereum liquidity. Native network integrations, if added, need separate adapters and independently verified asynchronous settlement. The subnet earns rewards for deterministic work. It does not intermediate user capital.

**Consequences and follow-ups:** ship a reproducible lab, then an authenticated settlement network and independently redeemable markets. The assets and withdrawal design determine the live product. Named test tokens cannot become backed assets through a UI rename. Revisit direct wallet authentication and parallel sequencing only against measured needs. Keep the recovery path and verifier independently distributable.

## Release by recoverable position type

An **instance** binds one immutable execution specification, asset registry, adapter set, risk/clock policy, guest and verifier keys, accounting layout, exit resolver and terminal rules. Scope applies to **all reachable state**, including direct calls and protocol accounts, not only to the buttons shown to an agent. Reject unapproved publication, calls, assets, upgrade paths and state transitions in the profile itself. The guest must enforce these restrictions. Never expand a funded instance in place.

| Profile and operations | Persistent state and pricing | Proof and settlement commitments → terminal algorithm | Additional evidence for release |
|---|---|---|---|
| **SWAP_FREE** · exact-input, pinned single pool, two fully backed fungible assets | Only free balances for users; quorum reference prices, fee and impact floor. No user LP shares, lending, borrowing or callbacks. | Prove per-asset book, primary stores and recipients. Include segregated pool inventory under a fixed capital provider with an immutable residual claimant. Pay users in kind and return actual remaining pool inventory exactly once. | First capped funded candidate. Prove no reachable user position type; reconcile both sides and maker reserves in an operator-offline freeze. |
| **CLMM_LP** · add open/modify/remove/collect | Free balances + vault-owned position objects. Require ranges, price/tick bounds and independent marks. | Add pool state, ownership, ticks, accrued fees and per-asset allocations at the frozen tick. Redeem in kind, allocating dust explicitly. | Crossed ticks, partial removal and uncollected fees; sum of claims cannot exceed reserves. |
| **LENDING_SUPPLY** · supply and redeem only | Free assets and indexed deposits. Require fresh reserve and utilization data. | Add reserve cash, indexed share supply and any external loan-book rights; pro-rata in-kind redemption of available reserves. | Begin with borrowing globally disabled and fully liquid reserves. No interest claim without a verified source of yield. An active borrower book needs the next profile's recovery rules even for depositors. |
| **LENDING_BORROW** · collateral, borrow, repay, liquidity-provider supply, withdraw, liquidation | Indexed collateral and debt, quorum prices with fallback, actual liquidation capital and loss reserve. | Add authenticated reserve indexes, debts, collateral and claims. Freeze indexes, net claims and apply an audited loss waterfall; no par double-counting. | Price gaps, insolvency, failed liquidation, no-price branch and unavailable liquidity. Reconcile both lenders and borrowers. |
| **COMPOSED** · atomic LP ↔ swap ↔ lending strategies | Explicit union of selected assets and position types in **one** instance; common valuation time, holdings and aggregate exposure. | A single proven allocation partitions every underlying unit and nets cross-protocol liabilities before claims. | Requires all selected profiles plus composition, abort and terminal netting tests. No claim of atomic calls across different instances. |

SWAP_FREE still needs liquidity. Seed a dedicated, bounded CLMM position with the maker's own irrevocably committed inventory. No third-party LP capital or additional minting paths after seed. Give that position no separate escape or share claim; the inventoried pool stores pay the predetermined provider only after all obligations are reconciled. If this cannot be enforced in the port, require CLMM_LP recovery before a funded swap. [Today's append-only listing policy](../../../move-packages/ranvier-clmm/README.md#L32) cannot delist existing exposure. Install an independent deny-new-exposure switch that preserves safe reductions and claims. Upgrades require a new audited instance, public notice and delay, owner opt-in and continued redemption of old claims.

## Work breakdown and integration order

Paths below are relative to the repository. **New** marks a proposed path. The first PR on each line should establish a testable interface or fixture before wiring a service to it. Each row can span several reviewable PRs.

| ID · owner | Requires | Deliverable and code boundary | Merge / promotion evidence |
|---|---|---|---|
| 00 · release | — | Pin the base, Move bytecode, toolchains and reference runs. Preserve the local HTML, art, typography, bilingual interactions and font licenses as a versioned design fixture. Inventory addresses and capabilities; document deployment identities. Automate link, line-range and upstream revision checks for the evidence inventory. Recover CI or run equivalent pinned jobs with archived logs. | Reproduce typed vectors, signed CLMM export + native ledger, and existing v3 controls on clean machines. No new feature claims. |
| 01 · protocol | 00 | Publish **new** `spec/autopilot/v1/` (typed JSON, BCS, error/event registry, units, state machines, versioned API and fixtures). Separate EIP-712 authority from transaction transport. Decide the strategy profile, asset list, exit model and authenticated clock before freezing signing bytes. | One wallet display fixture and one byte-exact grant, revoke, fill, abort and exit vector across TypeScript/Rust/Move; wrong-domain negatives. |
| 02 · custody | 01 | **New** `move-packages/strategy-vault/`: factory, private signer custody, owner control, typed mandates, replay protection, emergency pause and exit. Keep `move/sources/payment_vault.move:54,195,318` for payments. | Two vaults, two owners, delegated actions, pause/replace/revoke races, no signer escape. Owner can exit without the delegate. |
| 03 · markets | 01, 02 | **New** `move-packages/strategy-vault/sources/{risk,clmm_adapter}.move`. Pin pool/asset registry and integrate `move-packages/ranvier-clmm/sources/{pool,router}.move`. Add **new** `strategy_vault_smoke.rs` beside `clmm_rollback.rs:907` and extend the native acceptance harness. | Real signed test trade, three policy denials, revoked attempt and owner sweep; compare output bytes, reserves, position and budget, including rollback after a late failure. |
| 04 · product | 01; integrates 03 | **New** `apps/web/`, `sdk/ts/`, `crates/ranvier-node/src/autopilot/` and `apps/agent/`. Replace demo JS authority with API data, wallet permit, live simulations, signed transactions, recurring strategy intents, index and independent receipt verifier. | Operate from a fresh wallet with no server owner key. A scheduled action runs after browser close. Recovery CLI submits with a second transport. |
| 05 · runtime | 00; parallel with 01–04 | Implement [runtime R0–R8](../runtime-v3/PLAN.md#15-implementation-sequence-and-review-slices) as specified: shared serial executor, durable proof jobs, observer, workers, signing journal, settlement, finality, withdrawals, restart. Preserve the existing TAO baseline. | Ordinary API → real proof → private accepted head → authenticated payout with no operator-edited intermediate files. Preserve the baseline 906/1041-byte public encodings. |
| 06 · settlement | 01, 05; design starts at 01 | Separately version the **strategy profile**. Add authenticated time, protected module identities, asset liability/withdrawal and emergency commitments; update guest, codec, aggregate, verifier, Move modules, L1 admission and deployment manifests together. Integrate 02–04. | Genuine proof covers the actual signed grant, successful trade, kept abort and revoke. Third-party verification binds transaction, result and finality. No reuse of historical proof bytes. |
| 07 · asset operations | 01, 06 | Build per-asset adapters, escrow/reconciliation, deposit and refund indexing, owner exits, forced relay and terminal resolver. Start with same-L1 test escrow and separately minted fixtures; qualify real issuers independently. | Deposit, trade, unwind and redeem into the correct external accounts. Rebuild claims after all Ranvier services stop. No liability duplicated across deposit, position or outbox. |
| 08 · strategies | 03; 06–07 before release | Add liquidity provision, lending/borrow, atomic rebalance, oracle quorum, valuation, keeper/liquidator services, terminal netting and risk-reducing exits. Use actual reserves, not the coordinator mock. | Price shock + partial liquidation, liquidity shortage and bad-debt drills, combined transaction rollback, proof + withdrawal for each enabled market. |
| 09 · network | 01; 05–06 for real jobs | Move the reference subnet to signed, attributable replay and proof jobs. Independent operators on localnet then testnet; challenge/score, weight and artifact lifecycle. | Valid proof accepted from a replacement worker; malformed/late output does not advance state; weight inclusion and reveal reconciled. |
| 10 · reliability | 04–07, 09; 08 only for position profiles | Add independent read replicas/archives, observer failover, operator UI, economic metering and public-runtime compatibility. Measure parallel execution as an optimization. | Public no-value rehearsal, throughput and cost curves including shared pools, key rotation, clean-machine bootstrap, audited offline exits. |
| 11 · release | 10 for the named profile | Run independent audits, governance drill, operator onboarding and capped funded canary. Expand per asset and strategy, with explicit funding decision per release. | Signed release dossier, balanced backing, independent recovery and zero unresolved critical/high findings. Disable any unsupported asset or strategy. |

**Dependency order:** start the signed-grant/market work and TAO runtime work together. Start valuation, custody economics, data availability, time and exit design immediately; a new commitment format changes the proof profile and every verifier. Merge product and settlement at 06. Run worker competition on reproducible test jobs before giving it production load. Each added position type must qualify with its own terminal accounting. Milestones 08–11 run per profile, not as a single all-market release.

**First integration PRs:** (a) port the design fixture and commit the signed vectors/units in 00–01, (b) two separate owners' vaults with no market access in 02, (c) vault-owned native swap/regression in 03, (d) shared `prepare_v3` extraction in 05. The web team can run against recorded bytes from (a) and (c) with a persistent “fixture” indicator while the worker team reproduces (d). No deployment should accept fixture mode through a runtime switch.

## What to organize before coding in parallel

| Decision · accountable owner | Recommended default | Evidence required to switch on |
|---|---|---|
| Markets and capital · treasury lead | Lab tUSDC/tBTC; separate backing, liquidity and loss reserves; first live pair is an approved redeemable pair, not assumed USDC/BTC | Named issuer/escrow, redemption test, liquidity commitments, price reporters, capped market and withdrawal capacity |
| Signing and recovery · protocol lead | EOA permit, distinct agent, sponsor and settlement keys; per-vault recovery recipient | Wallet-render and cross-language fixtures, authority inventory, alternate relay and actual owner recovery |
| Sequencing, clock, data · runtime lead | One writer, independently verified L1 time commitments, public replay data, portable exit tools | Timed proof and data capacity, reorg and downtime rehearsal with independent observers |
| Network economics · subnet lead | Correct proofs and independent replay first; charge bounded, transparent fees | Cost per action covers the chosen service policy; audited budget and live version/registration cost check |
| Rollout · release lead | Fresh immutable instance per incompatible change, governed pause, opt-in migration | Two independent reviews, external audit and signed go/no-go record per market |

## Pre-mortem

1. **The UI reports protection but the wallet signed looser terms.** A decimals mismatch, stale clock or a relayer-controlled field changes meaning. Freeze activation; compare signed bytes against canonical vectors, prove each rejected mutation and show current authority and authenticated time in the receipt.
2. **The trade completes locally but cannot settle.** Proof work or publication exceeds an anchor or block budget. Model actual CLMM tick paths, price updates and Aave witness costs. Backpressure before admission, reserve forced capacity and rebase superseded work without reusing old proofs. Exercise the withdrawal path under load.
3. **The prover disappears while collateral is locked.** A free-balance exit cannot account for LP fees, debt or frozen tokens. Require disjoint frozen claims, replayable archives, independent reconstruction and a funded loss waterfall per market. Keep any unresolvable market out of the live registry.

The full product is done when an independent party can run the [acceptance contract](ACCEPTANCE.md) on a fresh environment, verify live strategy receipts and recover the correct assets without Ranvier's cooperation.

## Review changes · 2026-12-17

Separated the funded profiles by recoverable position, added the seed maker’s single residual right and restricted guardian powers. Added cross-profile replay and interrupted migration gates, and made verification of source pins part of milestone 00.
