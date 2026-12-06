# Chain-184 Ethereum wallet experiment genesis

Local, unbacked, unaudited. Not an accepted head and not usable with any
existing chain-184 guest, fixture or proof.

`genesis.bcs` is the `RVAPAR01` parent (version 0) printed by
`examples/ethereum_wallet_genesis.rs` from the release bundle of
`move-profiles/taocoin-ethereum-wallet-experiment`.

| | |
|---|---|
| file SHA3-256 | `74ad27004067bb5c97fecdd4375355eb2a6be1a30c3ef9c6b3ab703a3490919a` |
| state root | `30b8a7132b0fe5a7fbf7c433db9fd67440eeec170ec5aa154d12f3d6f10600f1` |
| framework digest | `f58ce46b70fdf2c3eb043a7d051c8ee7900174ddafa8d46cc76cb3b031a6fa59` |
| release bundle SHA3-256 | `5fbb3185b8863cf7ce69c4f4dbb0a227ba1ed1540c0435e07d97528b15b23c7d` |

Two materializations into separate directories produced the same bundle and
the same genesis bytes. `tests/chain184_wallet.rs` checks the file hash and
root before using it. Changing `eip712_account.move` changes all four values;
regenerate with the commands in the profile README.

## `node-flow/`

Inputs and expected results for `crates/ranvier-node/tests/native_wallet.rs`,
written by `tests/chain184_wallet.rs` (`write_node_flow_fixture`, ignored) and
checked against a fresh computation on every run of that test file. Public
test keys only.

| file | content |
|---|---|
| `funding.bcs` | final value of each key written by three local system deposits (wallet account 1 TAO, Ed25519 sender and sponsor 0.5 TAO each); genesis plus these rows is the version-3 parent |
| `a.bcs`, `a.out.bcs` | `RVWBAT01` batch of one sponsored Ed25519 transfer and one wallet transfer signed by ethers, and its VM outputs |
| `b.bcs`, `b.out.bcs` | the wallet's next transfer on the head after A |
| `stolen.bcs` | a transfer out of the wallet account signed by another key |
| `flow.json` | ledger anchor and the heads at genesis, after A and after B |
