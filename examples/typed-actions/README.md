# Offline typed-action vector

Research fixture only. The private key is public and must never hold funds. From this directory run `npm ci` and `npm test` (Node 22.18+). `golden.json` includes the deterministic signature, BCS action and raw transaction. `test.ts --write` regenerates it; compare any change with the independent Rust check before accepting it.

For the independent EIP-712 and pinned Aptos digest cross-check, from the repository root:

```sh
cd tools/aa-context-probe
cargo run --offline --bin vector -- ../../examples/typed-actions/golden.json
```

The separate Move and full VM probes are experimental and use synthetic local governance state. See `docs/design/ETHEREUM-TYPED-ACTIONS.md` for security limitations.

`node --experimental-strip-types test.ts --chain184` checks `golden-chain184.json`, the same Supply message for the framework-hosted authenticator `0x1::eip712_account` on chain 184 with TAO gas metadata (9 decimals). Add `--write` to regenerate it. The pinned VM accepts this vector on the profile genesis (`crates/ranvier-aptos-executor/tests/chain184_wallet.rs`).

`node --experimental-strip-types transfer.ts` checks `golden-chain184-transfer.json`, a typed TaoCoin `Transfer` for the same identity. The same test file rebuilds its account, digests and signature with an independent Rust implementation.

`vector` takes the authenticator module address as an optional second argument (default `0xcafe`, the prototype). It derives the domain salt and the account from that address and fails if the salt in the vector differs, so a vector cannot pass under the wrong identity. For the chain-184 identity:

```sh
cargo run --offline --bin vector -- ../../examples/typed-actions/golden-chain184.json 0x1
cargo run --offline --bin vector -- ../../examples/typed-actions/golden-chain184-transfer.json 0x1
```
