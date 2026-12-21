# Native Market · private order commitment

This example authenticates a precommitment to **ten signed Move transaction hashes**, in order, at block 2549 of a local Subtensor spec-498 development chain. GRANDPA checkpoint 2560 covers the signed Ethereum call and its exact `Anchored` event. It does not attest the later execution proof, a new settlement head or a paid withdrawal.

From the repository root with the pinned build caches:

```sh
forge build --offline --root contracts/tao-proof
cargo build --locked --offline --manifest-path qualification/subtensor-frontier-receipt/Cargo.toml --bin subtensor-frontier-receipt-qualification --target-dir target/autopilot-frontier
uv run --offline tools/autopilot/native_finality.py example
```

The verifier reconstructs the EIP-155 transaction, checks the fixed private signer, target, calldata, runtime, transaction inclusion and logs, and recomputes the order commitment from [the candidate statement](statement.bin). [The capture](anchor.json) uses the checked-in spec-498 runtime for two shared trie nodes. [The export](export.bin) retains the header chain, target body and final justification. It omits other block bodies and wallet signing material.

| Observation | Value |
| --- | --- |
| Escrow | `0x85b108660f47cadfab9e0503104c08c1c96e0da9` |
| Order transaction | `0x4074433d1eb7675b2b4d36b345c6e0f178df8be40bbe0eba373b4d5bda575cfa` |
| Order SHA-256 | `18660a0906533ea3ea62a7e59b21c48441b527e4f2d9b3beef2f4e9262b57352` |
| RVNM statement | 1,282 bytes, SHA-256 `da2cd9516198845b9e083d6df040e9acd52d8af91fba89f3c177d28318dd0cb0` |
| Move versions | 2 → 12 (candidate) |
| Anchor gas | 118,042 |

The Move run imported three development deposits (maker: 1,000,000 tUSDC and 12.5 tBTC; owners: 2,000 and 2,125 tUSDC). Those transfers were included at 2531, 2533 and 2535. Both owners signed separate 1,000 tUSDC budgets with 100 per trade and 150 per UTC day. A 500 tUSDC order was rejected. At a fixture price of 80,000 and 50 bp tolerance, the first scheduled 100 tUSDC purchase returned 124,893 tBTC base units, the next owner's 100 returned 124,805. The first owner revoked, then signed a burn for 1,900 tUSDC and 124,893 tBTC base units. These are execution observations; the order digest alone cannot establish the amounts.

[Run the market and check settlement](../../../tools/autopilot/NATIVE_MARKET.md). The older single-swap [RVAE proof and settlement](../autopilot-swap/README.md) concern another market and another transaction.
