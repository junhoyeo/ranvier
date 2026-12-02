# Bittensor payment rails: Gamma, x402, and Ranvier

An agent that pays for a Bittensor service today chooses among three rails. Gamma is
a credit that a subnet can accept, minted by burning alpha and spent from a deposit.
x402 with TAO or subnet alpha is a direct on-chain transfer that the seller verifies
before it issues a key. x402 with USDC on Base is a dollar payment that settles on
another chain. Each rail moves value. None of them gives an agent a programmable
balance that is transferable, priced below a cent, and auditable by a third party.
This document compares the three on the terms that decide agent payments and
describes the Ranvier design that targets the gap.

## At a glance

| Property | Gamma | x402 with TAO or alpha | x402 with USDC on Base | Ranvier (design) |
| --- | --- | --- | --- | --- |
| Settlement chain | Subtensor | Subtensor | Base mainnet | Subtensor, execution off chain |
| Unit of account | USD credit, minted by burning alpha | TAO or alpha | USDC | TAO held in a Move vault |
| Smallest payment | 0.1 gamma, about $0.10 | $1.00 purchase | $1.00 purchase | batch cost, target below one cent |
| Rate per key | one pending spend per subnet per block | one transfer per purchase | one authorization per payment | batch throughput, no per-key block lock |
| Transferable | no | no, the transfer is final | yes, but off chain | yes, a capability is a Move resource |
| Redeemable for TAO | no | no | yes | yes, through escrow |
| Operator paid on chain | no, the spend destroys the credit | yes, the transfer pays the coldkey | yes, on Base | yes, escrow releases TAO |
| Reaches several subnets | no, one deposit per netuid and hotkey | no, per purchase | yes, unrelated to subnets | yes, one vault can pay several subnets |
| Buyer wait | one block, about 12 seconds | 12 to 30 seconds to finality | seconds on Base | target sub-second confirmation |

## Gamma

Gamma is a protocol-level credit denominated in US dollars. A coldkey mints gamma for
one subnet by burning alpha it bought with TAO or took from stake, and one gamma is
minted for each dollar of burned alpha at the lower of the gamma price and the spot
price. The credit sits in a deposit keyed by subnet and hotkey. The hotkey signs
service requests and spends the deposit, so the hotkey works as an API key
([Gamma guide](https://www.bittensor.com/docs/guides/gamma)).

The mechanics are well specified, and four limits shape what an agent can do with them.

- **Subnet locked.** A deposit belongs to one `(netuid, hotkey)` pair, and a coldkey
  can hold at most 64 deposits on a subnet. Gamma cannot be transferred to another
  coldkey or converted back into alpha or TAO. Dissolving or pruning the subnet
  destroys every balance on it, and holders receive nothing.
- **One pending spend at a time.** A hotkey can have one spend pending per subnet,
  and a second spend is refused until the first lands in a block
  ([spend-gamma](https://www.bittensor.com/docs/tx/spend-gamma)). Subtensor blocks
  arrive roughly every 12 seconds, so a single API key cannot authorize more than one
  payment per block. An operator that needs more throughput opens more hotkeys, which
  multiplies deposit slots without lifting the ceiling on any one key.
- **A floor and a cap.** A spend is at least 0.1 gamma unless it empties the deposit,
  and a daily spend cap refills at its own rate per 7200 blocks. The floor rules out
  per-token and per-request pricing in fractions of a cent, and the cap rules out a
  burst of spending from a single key.
- **The operator is not paid on chain.** A spend destroys the credit. The value of
  the burned alpha accrues to the alpha holders of the subnet, and the service learns
  what it earned by reading the `gamma-spent` counter at a finalized block and
  crediting its own ledger
  ([Subnet services](https://www.bittensor.com/docs/guides/services)). The chain
  records that a payment happened. The operator still carries a receivable that only
  its own books describe.

## x402 with TAO or alpha

x402 is an open standard for HTTP payments. A paid endpoint answers an unpaid request
with HTTP 402 and a list of accepted assets, and the client retries with a payment
proof ([x402.org](https://www.x402.org)). Blockmachine runs the Bittensor variant of
this flow and documents it in full
([blockmachine x402 guide](https://blockmachine.io/llms.txt)).

The flow has four steps. The client asks for a quote and receives the payable assets,
the exact amount in RAO, the payee coldkey, and a sign-in-with-x challenge. It signs
the challenge once to bind the API key to its wallet. It submits a balance transfer
for TAO or a stake transfer for alpha from its own node connection. It then redeems
the API key with the transaction hash and block number. Purchases run from $1.00 to
$50,000, and a quote expires after 600 seconds.

Three properties matter for agents.

- **Finality gates the key.** The server verifies the payment against the finalized
  chain, and finality lags block inclusion by roughly 12 to 30 seconds on Bittensor.
  A redeem sent immediately after the transfer commonly returns `422 TX_NOT_INCLUDED`,
  which the vendor documents as the normal case. The payment proof is reused, but the
  sign-in nonce is consumed on every attempt, so each retry needs a fresh quote and a
  new signature.
- **The unit of purchase is a prepaid balance.** The smallest purchase is $1.00, and
  the redeem credits request units on a vendor account. An agent that needs one call
  worth a fraction of a cent still moves a dollar and holds the remainder as vendor
  credit.
- **The operator is paid, on Bittensor.** The transfer reaches the merchant coldkey on
  Subtensor, which is the strength of this rail. What it does not do is make payment
  continuous, and it does not remove the block-level latency between request and key.

## x402 with USDC on Base

The same protocol runs with a dollar stablecoin. The client signs an EIP-3009
`transferWithAuthorization`, a Coinbase-hosted facilitator verifies and settles it on
Base mainnet, and the payer needs no gas. Pricing is deterministic because the USDC
amount is derived from the cent amount of the purchase, so a price move cannot change
what the buyer pays.

Settlement on Base takes the payment out of Bittensor. The subnet earns USDC on a
chain that has no relation to TAO, alpha, or emission, and the chain that hosts the
service sees none of the revenue. That is a defensible commercial choice for a subnet
that wants dollar customers. It leaves the Bittensor payment graph where it was: a
service can collect dollars without any TAO-denominated demand reaching the subnet
that runs it.

## What the revenue data shows

Metagraphed publishes the method and the measured figures for external revenue per
subnet ([revenue coverage](https://metagraph.sh/docs/revenue-coverage)). On
2026-08-08 the on-chain TAO channel on Chutes (SN64) carried $1,036.50 against
$9,776.06 of total daily revenue, which is 10.6 percent. The worked example for
2026-08-10 reads $11,668 per day against 458 TAO of daily emission, an 8.01 to 1
subsidy multiple. The remaining roughly 90 percent is card and pay-as-you-go billing,
off chain and unverifiable by construction.

Targon (SN4) shows the harder case. The same survey finds no readable revenue figure,
and the Targon statistics endpoint exposes miner payout, which is emission leaving the
subnet rather than revenue entering it. Card payments never appear on chain.

Read together, the numbers say that demand for these services is real and that almost
none of it is priced on Bittensor. Gamma was built to bring that demand on chain, and
its spend still destroys the credit instead of paying the operator. A rail that leaves
the buyer with an illiquid prepaid balance and the operator with a counter to
reconcile has moved the payment record without closing the loop.

## The Ranvier design

Ranvier targets the same demand from the other side. Custody is programmable, execution
runs off chain, and settlement returns to Subtensor with a proof that any third party
can replay.

**Custody.** A depositor holds TAO in a Move `Vault` resource and issues a
`SpendCapability` to an agent. The capability carries a recipient allowlist, a
cumulative budget shared across payments, an expiration timestamp, a per-capability
nonce, and a revocation flag. The module checks every control before it moves funds
and performs the transfer inside the module boundary, so a prompt-injected recipient
or amount aborts the transaction instead of draining the vault. The agent never holds
a signer with unrestricted access.

**Execution.** Payments execute in batches on a Move VM worker rather than as one
extrinsic each. A payment does not wait for a block, and the limit of one pending spend
per block that Gamma imposes on an API key has no equivalent. The execution design runs
batches optimistically through Block-STM, re-executes only conflicting transactions,
and has validators replay every batch against the archived snapshot. A miner that
returns a wrong receipt scores zero, so the speed of the fast path does not weaken the
verification. The target is sub-second confirmation from a validator, against roughly
12 seconds per block on Subtensor.

**Settlement.** Value enters and leaves through an escrow contract on the Subtensor
EVM, which is chain ID 964 on mainnet and accepts standard `eth` JSON-RPC calls at
`lite.chain.opentensor.ai` ([EVM guide](https://www.bittensor.com/docs/guides/evm)).
Settlement keeps TAO on Bittensor, so the rail does not migrate to another chain the
way the Base USDC route does, and the escrow is ordinary Solidity that any team can
audit and extend. Execution checkpoints commit through Subtensor native commitments. A
USDC route can be attached at the edge for buyers that prefer it, without moving the
system of record off Bittensor.

**Granularity.** A payment costs a batch entry and a receipt, and many payments settle
in one Layer 1 transaction. At the $0.10 floor of Gamma or the $1.00 floor of the
Blockmachine flow, a high-frequency agent pays a minimum far above the value of a
single call. Batched settlement divides the Layer 1 cost across the batch, which puts
the per-payment cost below one cent.

**Composition.** A capability is a Move resource, so an owner can hand it to another
agent, split a budget across two agents, and set a different allowlist for each. A
vault is not keyed to one `(netuid, hotkey)` slot, so a single vault can pay services
on several subnets without opening a deposit for each. The operator receives a
replayable receipt and checkpoint in place of a counter to reconcile.

## Status and scope

The comparison above describes the Ranvier design. The repository implements the
following today.

- The payment vault and its policy controls are written in `move/`. The package has
  not been compiled with the Aptos CLI in the integration container, and that gate is
  tracked in [issue #1](https://github.com/junhoyeo/ranvier/issues/1).
- A reference executor implements the same payment model in Rust and Python, and the
  Python suite passes 122 tests on the current `main`.
- The Rust worker and the Python coordinator agree on receipt commitments over the
  live JSON-RPC transport.
- The aptos-core Block-STM backend is pinned but not yet invoked, the Subtensor
  integration runs against a client interface and a mock, and the EVM escrow contract
  is not written. Issue #1 lists each gate.

This document does not claim that the escrow, the live subnet, or the parallel
execution backend are shipping today. It claims that the design removes the limits
that Gamma and x402 leave in place, and that the remaining work is
implementation rather than a missing mechanism.

## Sources

- Opentensor, [Gamma guide](https://www.bittensor.com/docs/guides/gamma)
- Opentensor, [spend-gamma](https://www.bittensor.com/docs/tx/spend-gamma)
- Opentensor, [Subnet services](https://www.bittensor.com/docs/guides/services)
- Opentensor, [EVM guide](https://www.bittensor.com/docs/guides/evm)
- Blockmachine, [x402 payment guide](https://blockmachine.io/llms.txt)
- x402, [protocol home](https://www.x402.org)
- Metagraphed, [revenue coverage and method](https://metagraph.sh/docs/revenue-coverage)
- Ranvier, [issue #1](https://github.com/junhoyeo/ranvier/issues/1)
