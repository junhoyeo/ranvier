# Autopilot Move execution guest

This SP1 guest proves one successful signed strategy-vault CLMM swap by
replaying it through the pinned Aptos Move VM. It is not the policy-only guest:
the public receipt is derived from a full canonical parent snapshot, exact
singleton batch, signed transaction, and VM output.

## Stdin

The host writes exactly three `sp1_zkvm::io::read_vec` frames in this order:

1. canonical native `parent.bcs` (at most 4 MiB)
2. canonical native `batch.bcs` (at most 1 MiB)
3. canonical `signed-transaction.bcs` (at most 1 MiB)

The guest reconstructs the expected batch from the decoded parent and this
transaction, so the batch must be the exact one-transaction batch with the
pinned executor build identity. The transaction must be an Ed25519-valid
`0x5a17::vault::execute_swap` call with eight canonical BCS arguments. The VM
must produce exactly one successful output and one V2
`0x5a17::vault::ExecutionReceipt` event matching the transaction.

## Public ABI: 282 bytes

All integers are unsigned, big endian. Ranges are half-open byte offsets.

| Range | Value |
| --- | --- |
| `0..4` | ASCII `RVAE` |
| `4` | ABI version `1` |
| `5` | native chain ID (`u8`) |
| `6..14` | parent version (`u64`) |
| `14..46` | pre-state root (`[u8; 32]`) |
| `46..78` | post-state root (`[u8; 32]`) |
| `78..110` | SHA-256 of `signed-transaction.bcs` |
| `110..142` | SHA-256 of canonical VM outputs BCS |
| `142..174` | vault Aptos address |
| `174..206` | agent Aptos address |
| `206..226` | raw EVM owner address |
| `226..234` | execution time from the pre-state Aptos clock (`u64`, seconds) |
| `234..242` | grant epoch (`u64`) |
| `242..250` | action nonce before the swap (`u64`) |
| `250..258` | input tUSDC base units (`u64`) |
| `258..266` | output tBTC base units (`u64`) |
| `266..274` | minimum output (`u64`) |
| `274..282` | cumulative spent input after the swap (`u64`) |

The transaction itself and Move code enforce deadline, active grant, agent,
recipient, cap, budget, allowlisted route, and slippage. They are therefore
proven by the successful VM transition rather than duplicated as an untrusted
host receipt.

## Build

From the repository root, follow [the runtime setup](../../tools/autopilot/README.md)
with `--execution`. The build reconstructs the hash-checked
[shared overlays](../general-move-v3/prepare_overlays.py) and uses RV64
cross-compilation flags. The default Cargo cache must contain the four
pinned registry archives; `--registry-cache` can specify a different directory.

```sh
python3 tools/autopilot/build.py --aptos /path/to/aptos --upstream /path/to/aptos-core --sp1-rustc /path/to/rv64/bin/rustc --execution
```

Installed under `target/autopilot-execution/`: the host `autopilot-execution`
and guest `ranvier-autopilot-execution`. Use `--vkey ELF` to derive the program
key. A fresh profile disables Aptos feature 36 during genesis. Existing snapshots
with delayed fields enabled cannot be converted into execution-proof inputs.

## Security boundary

The guest recomputes and commits the supplied parent root, but a raw complete
snapshot is not an accepted-chain proof on its own. The caller must bind its
pre-root to an authenticated predecessor/settlement head before treating the
receipt as a final ledger transition. This local lab profile is not a claim of
live Aptos chain finality.
