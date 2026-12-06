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
