# Paying for Bittensor services: Gamma, x402, and Ranvier

These mechanisms solve different problems. Gamma lets a service recognize a prepaid spend on Subtensor. Blockmachine uses x402 to sell request units for TAO, subnet alpha, or USDC. Ranvier proposes a ledger on which an agent can make a payment under a spending policy. Only the first two are described here as live payment options; a Ranvier execution receipt is not an asset withdrawal or an L1 settlement confirmation.

## What changes hands?

| Route | What the buyer obtains | What the service receives | What must happen before use |
| --- | --- | --- | --- |
| Gamma | Service credit on one subnet, held in a deposit keyed by hotkey | A record of gamma spent at the service. The spend burns the credit; it does not transfer TAO or alpha to the operator. | The service recognizes the on-chain spend and credits the customer according to its prices. |
| Blockmachine x402 with TAO or alpha | Prepaid request units | A native balance or stake transfer on Subtensor | The vendor verifies the finalized transfer and redeems the quote. |
| Blockmachine x402 with USDC | Prepaid request units | USDC on Base | The client signs a payment authorization; the facilitator handles settlement. |
| Ranvier (proposed) | Authority to spend from a vault subject to a grant | A receipt of Move execution; real-asset redemption would additionally require a funded and enforceable escrow | Execution, validator replay, proof acceptance, and L1 finality are separate events. |

## Funding a balance is not pricing an API call

The [Gamma guide](https://www.bittensor.com/docs/guides/gamma) describes a dollar-valued credit minted by burning subnet alpha. A deposit is associated with a subnet and a hotkey. The coldkey can move credit between its deposits on that subnet; gamma is not redeemable for TAO. The hotkey can have one spend pending per subnet. A [spend](https://www.bittensor.com/docs/tx/spend-gamma) is at least 0.1 gamma unless it empties the deposit. A **daily spending cap is optional**: where the coldkey sets one, the allowance refills at the cap per 7,200 blocks, up to the cap. A service can recognize a spend and meter many requests against it. The on-chain minimum and pending-spend restriction are not a minimum price or interval for each request.

[x402](https://www.x402.org) is an HTTP payment protocol. Limits and accepted assets below belong to [Blockmachine’s implementation](https://blockmachine.io/llms.txt), not to x402 in general. Blockmachine quotes **$1 to $50,000 per purchase of request units**, with a 600-second quote lifetime. For TAO or alpha, the buyer makes the quoted transfer to the merchant coldkey; redemption waits for finalized inclusion. The vendor describes a typical 12–30-second lag after inclusion; this is not a network guarantee. For USDC, the buyer signs an authorization and the transfer settles **on Base**, not off chain. Neither route promises to redeem unused vendor request units for TAO. A customer can use a single top-up for requests costing much less than $1.

## What the revenue data can tell us

[Metagraphed’s revenue coverage notes](https://metagraph.sh/docs/revenue-coverage) compare Chutes’ on-chain TAO receipts of $1,036.50 on August 8, 2026, with $9,776.06 in reported total daily revenue. The on-chain share was 10.6%. The rest of that total is not independently established by a Subtensor transfer history. This is one subnet on one day: it illustrates why an observer should distinguish payments from subnet emissions and operator-reported revenue. It does not establish network-wide market share or demand for Ranvier.

## Where Ranvier differs

A Move vault can enforce an allowed recipient, remaining budget, expiry, nonce and revocation when a transaction moves funds. The owner issues authority to a particular agent; the existence of a Move resource does **not** imply a transferable or splittable grant. A payment allowed by the policy can still be contrary to the user's intent. The potential advantage is a record of individual policy-checked payments that a third party can verify, rather than a cheaper top-up by definition.

At [`f51dc7d`](https://github.com/junhoyeo/ranvier/tree/f51dc7d6ef827ef62571b7af519fa4cb5c6f9755), the Rust node runs a reference executor in process. Its benchmark measures that reference model. [PR #28](https://github.com/junhoyeo/ranvier/pull/28) separately ran signed Move payments through the pinned Aptos VM and compared serial and Block-STM output. (Since this comparison was written, the node gained an opt-in native Aptos backend; see [native execution](../crates/ranvier-node/NATIVE_EXECUTION.md). The conclusion of this paragraph is unchanged as of `63def1e`.) Neither result demonstrates native TAO or alpha custody on Ranvier, a production payment rate, or a live settlement contract. [Issue #22](https://github.com/junhoyeo/ranvier/issues/22) tracks node integration; [issue #4](https://github.com/junhoyeo/ranvier/issues/4) tracks Testnet evidence.

A Subtensor commitment can publish a digest. It cannot, by itself, establish that the Move transition was valid or entitle a recipient to withdraw collateral. To compare Ranvier with the live options above, measure the cost per successful economic payment, including verification, available batch data, and L1 inclusion, at a stated batch occupancy. Sub-cent cost and sub-second final settlement are not measured properties of this implementation.
