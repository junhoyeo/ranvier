# Offline typed-action vector

Research fixture only. The private key used by the existing vector generators is public and must never hold funds. From this directory run `npm ci` (Node 22.18+).

## Preview a wallet request without signing

Use `npm run --silent preview -- transfer` or `npm run --silent preview -- supply` to print the `eth_signTypedData_v4` request for the corresponding checked-in chain-184 fixture. The first parameter identifies the fixture wallet; the second is the JSON string a wallet would decode. It includes the domain, ordered types, primary type and message. The EVM signing-domain chain ID is 1; the signed destination chain ID is 184. The command checks the EIP-712 digest against the stored vector. Run `npm run test:preview` to verify the serialized requests offline. Neither command contacts a provider, opens a wallet, signs, or submits anything.

The preview accepts only those two fixtures. It is not a general transaction builder, a MetaMask rendering test, or evidence of registration or admission on the current v3 candidate. The fixtures use the separate experimental genesis and its instance ID.

## Reproduce the original vectors

Run `npm test` for the original Supply vector. `golden.json` includes the deterministic signature, BCS action and raw transaction. `test.ts --write` regenerates it; compare any change with the independent Rust check before accepting it.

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
