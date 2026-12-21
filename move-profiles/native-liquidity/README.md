# Local range liquidity

This profile publishes an independent instance of the repository CLMM to an
in-process Aptos VM. Its only market is tUSDC (6 decimals) / tBTC (8 decimals),
3,000 millionths in fees and 60 ticks per step. A separate maker seeds the
initial range at 45,000 tUSDC per tBTC. The assets and keys are local test
fixtures, with no connection to an external network.

From the repository root, use Python 3.11+, Aptos CLI 7.11.1, and the pinned
Aptos checkout used by the executor. Omit `--offline` for the first dependency
fetch. Use `--aptos PATH` or `--upstream PATH` to supply non-default locations.

```sh
python3 tools/native-liquidity/build.py --offline
```

From `crates/ranvier-aptos-executor` (for its Cargo configuration):

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --locked --offline --example liquidity
```

Back at the repository root:

```sh
python3 tools/native-liquidity/test_fixture.py -v
```

The build copies CLMM to a temporary directory, adds the read-only functions
in `views/`, and writes publish artifacts to `target/native-liquidity-packages`.
Compile with the script: the checked-in CLMM intentionally lacks those local
helpers. Pending amounts use the same fee checkpoint and removal rounding as
collect and burn. Swap fees sum per-step rounding, with output and final price
checked against the actual swap inside the signed transaction.

The runner accepts `liquidity DATA_DIR PACKAGES_DIR` and one JSON object on
stdin. Start with `{"op":"genesis"}`. Read `state` with an optional `evmOwner`;
the public view exposes aggregated ranges only. Each local test identity starts
with 100,000 tUSDC and 2 tBTC. Initial reads simulate funding without advancing
the ledger. The first successful action persists that funding and the action
together. All writes require the owner and a monotonic `timestamp` in seconds.

| Operation | Additional fields in raw units |
| --- | --- |
| `add` | `lower`, `upper`, `liquidity`, `maxX`, `maxY`; for an increase use `positionId` and omit both ticks |
| `remove` | `positionId`, `liquidity`, `minX`, `minY`; principal becomes owed |
| `collect` | `positionId`; sends all owed principal and fees to the owner |
| `swap` | `amount` in tUSDC units, `minY` in tBTC units |

Ticks must be multiples of 60 within ±443580. Positions are limited to 16 per
owner and 128 total, including the maker. Zero-liquidity positions retain their
IDs for reuse. Per-position liquidity is capped at 60 trillion. The API host
authenticates the EVM wallet and serializes updates to the private, single-file
`ledger.bcs`. The file includes the seed for local Move signers; keep it private.
