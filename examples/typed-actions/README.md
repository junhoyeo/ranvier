# Offline typed-action vector

Research fixture only. The private key used by the existing vector generators is public and must never hold funds. From this directory run `npm ci` (Node 22.18+).

## Derive the experimental Move address

Address mapping uses the 20 public EOA bytes and a fixed authentication function, not a signature or a connected wallet. Select the profile explicitly:

```sh
python3 derive_address.py --profile chain184 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
```

The command reports the authenticator, lowercase EOA bytes, abstract public key and full 32-byte Move address. Letter case does not change the mapping; this tool does not validate an EIP-55 display checksum. The CLI decodes display hex first. In Python, `derive_from_bytes(profile, eoa)` takes exactly 20 raw bytes and rejects a string or its 40/42-byte ASCII representation. `chain184` uses `0x1::eip712_account::authenticate`; `prototype` uses `0xcafe::eip712_account::authenticate`. The same EOA maps to different accounts under those identities. This does not show that a function is registered, a wallet is controlled, or an account is funded or usable on any network. Do not send assets to these addresses.

To compare both Python results with the committed ethers vectors and Aptos's actual `derive_account_address_view`, run `python3 check_address_views.py --aptos /path/to/aptos` with CLI 7.11.1. The check creates a temporary local simulation session and runs four read-only views: the ethers fixture and the leading-zero byte vector `00..13` for each profile. The Move framework takes the already-encoded abstract public key; it does not validate Ranvier’s EOA text format. It does not compile or publish a module, sign a transaction or connect to a node.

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
