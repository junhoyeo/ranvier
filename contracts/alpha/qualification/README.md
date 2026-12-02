# Local StakingV2 qualification (not a vault)

Use only fabricated local stake. This test has no proof, settlement state, user wallet, public endpoint or deployment command for a public network. The fixture contract lives under `test/`. The Solidity library has no external entry point. The driver partitions an amount it actually pulled; it cannot invent an exit balance. The fixed payout AccountId32 (`0x…beef`) already holds shares in the selected pool and need not be an EVM caller.

## Reproduce

Requires ARM64 Docker, Foundry (`forge` 1.5.1, Solidity 0.8.30, Paris), `uv`, and the published Wasm. The local Docker socket and a read-only file mount must be available. From the repository root, with the two report paths **not already present**:

```sh
gh release download v498 -R RaoFoundation/subtensor -p subtensor.wasm --dir /tmp/ranvier-release-498
docker pull --platform linux/arm64 ghcr.io/raofoundation/subtensor-localnet@sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422
forge test --offline --root contracts/alpha
uv run --script contracts/alpha/qualification/native.py /tmp/ranvier-release-498/subtensor.wasm /tmp/ranvier-unit.json
uv run --script contracts/alpha/qualification/native.py /tmp/ranvier-release-498/subtensor.wasm /tmp/ranvier-shifted.json --shifted
```

The driver uses the image's non-fast `node-subtensor` binary (`4.0.0-dev-24df82f1698`) and `SUBTENSOR_LOCALNET_RUNTIME_WASM` to build a fresh **development** raw chain spec. It hashes `:code` in the generated genesis and queries it again from the node. No production chain snapshot, faucet or `eth_call` state override is used. `--pull=never --network none`, no published ports, no inherited wallet mounts, read-only root and local tmpfs (512 MiB). The public Frontier **development** account Alith signs only after the container, genesis, spec, peer count, code and chain ID checks. Manual sealing finalizes one synthetic block per transaction; this does not test public consensus finality. EVM gas/nonce and block metadata are excluded from rollback equality.

| Identity | Pin |
|---|---|
| Release source | [`24df82f16984c684f0380344c27c3715995cb1dd`](https://github.com/RaoFoundation/subtensor/tree/24df82f16984c684f0380344c27c3715995cb1dd) |
| Release Wasm SHA-256 | `7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e` |
| Runtime `:code` Blake2b-256 | `40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d` |
| Local EVM chain ID / runtime spec | 42 / 498 |

Same `:code` as the independently recorded [release / finalized Testnet read](../../../docs/evidence/alpha-settlement-runtime-2026-12-03.json); the state, chain ID, genesis, accounts and consensus are **not** Testnet. Hash equality does not establish an independent source-to-Wasm build. A full node compile was not needed.

## Asset fixture and checks

In the pinned [genesis code](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/pallets/subtensor/src/macros/genesis.rs), netuid 1 has a real share pool under the all-zero genesis hotkey. The synthetic genesis enables its subtoken and partitions its original billion shares among three accounts (500M depositor, 200M recipient, 300M other). The adapter does **not** accept zero as a payout recipient. At unit share price the runtime's ordinary transfer floor of 100,000 **TAO rao at spot valuation** is 100,000 raw alpha in this fixture. Do not hardcode this as a raw alpha floor on any subnet.

[`transferStake`](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/staking.rs#L283-L308) takes a native beneficiary, not H160. Its source is the mapped caller (the fixture), never an arbitrary owner or allowance. The adapter passes equal netuids and zero value. It checks the entire pre-existing book is covered by the selected native position and refuses any rolled coldkey lock or nonzero subnet miner collateral on the vault. See [`getColdkeyLock`](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/staking.rs#L569-L614), [`getColdkeyCollateral`](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/staking.rs#L1756-L1773) and [same-subnet transfer/floor](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/pallets/subtensor/src/staking/stake_utils.rs#L1520-L1596). Incoming lock rejection alone does not demonstrate absence of existing encumbrances. A sufficient quote does not guarantee an exit.

**Unit-ratio result:** 100,000 and 100,001 were individually pulled then paid out exactly. The original two claims were spent and replay failed. A third, exact 199,999 pull was partitioned into 100,000 and 99,999; the former paid and the latter failed at the native floor with its full 99,999 backing/book intact and its spent bit false. The explicit outer revert selector was reached **after** a successful real native pull/payout and the EVM accounting writes. Both signed revert receipts preserved all observed native share rows, owner/vault/beneficiary/other quotes, pool, allowance, vault lock/collateral and EVM claim/book state.

**Nonintegral-ratio result:** With 1,000,000,004 alpha backing 1,000,000,000 shares (a changed genesis value, not an observed emission), a signed attempt to pull 100,000 reverted `UnexpectedPositionChange`; its allowance and all observed positions remained unchanged. Pulling one quarter of the pool value (250,000,001) *did* work. From that position two partial payouts of 100,000 and 100,001 succeeded to the same pre-existing native recipient, including a separate forced rollback before the first payment. The remaining 249,800,000 stayed booked and unspent. The same amount can work in one direction and fail in the other. The ability to redeem an arbitrary claim is **not demonstrated**, and the adapter must not round it down to manufacture success.

[Unit-ratio receipts and state](evidence/unit-ratio.json) (14 transactions) and [shifted receipts and state](evidence/shifted.json) (9) include EVM transaction hashes, gas used, sealed Substrate and EVM block hashes, phases that reverted and before/after snapshots. `simulated_revert` identifies the revert stage in `eth_call` replay against the unchanged transaction parent; the signed transaction is separately checked by receipt and state. No receipts came from public RPC. The EVM genesis block hash alone does **not** distinguish these different native development states. Use the Substrate genesis hash in each report.

Real runtime success in these shapes is **not** an admission result. The shifted fixture exercises the runtime's share arithmetic, not the emission scheduler. Coverage/lock getters do not establish unconditional transferability. No higher-level proof, runtime gate inside the vault, recovery, actual epoch while a claim is outstanding, forced processing, positive burn, locked-stake transfer, or changing floor price was qualified here. **No public funding, even when this suite passes.**
