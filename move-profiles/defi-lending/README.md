<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Local lending coordinator (TaoCoin fee path)

A small, self-contained lending lifecycle for local and private testing. It
sits in front of the Aave V3 Move port in `move-vendor/aave`: the port carries
the pool math, this package carries the parts a settlement layer needs around
it — a per-account coordinator, an oracle policy that rejects stale prices, a
fee paid in the gas coin, and a receipt chain an observer can replay.

The reference implementation and its executable tests live in
`crates/ranvier-core/src/lending.rs` and
`crates/ranvier-core/tests/lending_lifecycle.rs`. This package mirrors those
rules. Both implementations execute shared lifecycle scenarios against independent
Python SHA-256 receipt vectors.

## Modules

| Module | Role |
| --- | --- |
| `oracle_guard` | One pinned policy per market: `MAX_AGE_SECS = 60`, `MAX_DECIMALS = 6`. Rejects zero, future-dated, stale, and over-precise observations before any balance moves. |
| `coordinator` | Phase machine (`OPEN → SUPPLIED → BORROWED → CLOSED/LIQUIDATED`), exclusive deadline against chain time, 75% max LTV, 80% liquidation threshold, 5% liquidation bonus, one SHA-256 chained receipt per applied entry. |
| `lending` | Entry points `supply`, `borrow`, `repay`, `withdraw`, `liquidate`, `close`. Each takes a signer plus `fee_amount: u64`, withdraws at least `ENTRY_FEE` from that signer, and deposits the whole fee to the protocol account. |

On the chain-184 profile the client passes `0x1::tao_coin::TaoCoin` as
`CoinType`, so the same coin the framework burns for gas pays each entry. On a
plain upstream checkout the tests instantiate a local test coin instead; the
package deliberately does not name `tao_coin` at the source level, so it parses
against the pinned upstream framework.

## Build and test

Validated locally with Aptos CLI **7.11.1**: 13 Move tests pass and the
package compiles. Use the pinned CLI version; older 5.x binaries do not support
the pinned framework.

```sh
python3 tools/generate_lending_receipt_vectors.py --check
aptos move test --package-dir move-profiles/defi-lending --skip-fetch-latest-git-deps
aptos move compile --package-dir move-profiles/defi-lending --skip-fetch-latest-git-deps
cargo test -p ranvier-core --test lending_lifecycle
```

The Move tests cover full lifecycle, stale prices, LTV, fee minimum, deadline,
healthy-position liquidation rejection, a 40% price drop, close with debt and
the six-decimal policy boundary. Rust also covers arithmetic/fee/sequence
overflow atomicity. Eight shared receipt vectors cover the full lifecycle and
partial liquidation; see [the canonical format](../../docs/design/DEFI-INTEGRATION.md).

## What this is not

- Not the Aave pool. There is no reserve, aToken, debt token, interest accrual,
  or liquidity index here; the coordinator tracks its own collateral and debt.
- Not production risk control. The oracle is an admin-written local fixture with
  no signatures, no TWAP, no confidence bounds, and no governance.
- Not admitted by any guest. Publishing changes the execution profile, and the
  existing settlement guests must not accept these modules without a new
  qualification.
