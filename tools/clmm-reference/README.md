# CLMM independent integer reference

This is a development oracle, not an audit or a proof of Move equivalence. It was
written from the CLMM README, tick-math interface and Uniswap v3 whitepaper,
without reading the Move pool, position or swap implementation. Its arithmetic
uses Python integers only. Tick prices are the integer square root of the exact
rational power, independently of the Q128 factor implementation.

Run from this directory:

```
python3 -m unittest -v
python3 generate.py --seeds 1 --steps 4 --output small.json
python3 generate.py --seeds 1,2,3 --steps 18 --output vectors.json
```

The generator is deterministic for the Python random implementation. `small.json`
is a small integration fixture; `vectors.json` contains seeded longer sequences.

## Contract

Top-level `version`, `seeds`, and `cases` are followed by fresh-pool cases.
Each case has `id`, `fee_rate` in millionths, `spacing`, `initial_tick`,
`accounts`, and ordered `operations`. X is the larger metadata address; price
is Q64.64 sqrt(raw Y/X). Tick values and small integers are JSON numbers;
integers outside the JavaScript safe range are decimal strings. Consumers must
parse both as exact integers. A case with an abort contains its setup prefix and
ends at that abort; successful operations have an expected snapshot each.

- `mint` and `burn`: position_id, owner, lower, upper, amount (liquidity delta).
- `collect`: position_id, owner, lower, upper, cap_x, cap_y.
- `swap`: down (X in/Y out if true), exact_in, amount, limit (sqrt price).

`expected` has status `success` or `abort`. An abort has a symbolic model
`reason` and an unchanged snapshot; the labels are not Move numeric abort codes.
Success returns amount_x/y for position operations or amount_in/out and fee
for swaps. Every swap also has `steps`: price_start, price_end, target,
boundary_tick, liquidity, remaining_before, amount_in (excluding fee), amount_out and fee for
each attempted step. An abort's steps describe the discarded attempt, not
committed state. The remaining fields are the post-operation state: price, tick,
active_liquidity, fee_growth_x/y, reserves [x,y], positions and initialized_ticks.
Each position gives position_id, owner, bounds, liquidity, owed [x,y], and last inside fee
growth [x,y]. Each initialized tick gives tick, gross, signed net, and outside
fee growth [x,y]. Growth and outside subtraction wrap modulo 2^128. Pool
reserves include owed but not yet collected principal and fees.

## Scope and assumptions

Swap steps stop at each bitmap word edge, including uninitialized edges.
Input and mint deltas round up, output and burn deltas round down. The v3 swap
step charges fee up on input; exact-in consumes the residual as fee when a step
does not reach its target. No protocol fee is charged. A limit reached before
filling causes rollback of the entire model operation.

The model does not implement u64 or u128 arithmetic failures, checked-shift
failures, or per-tick gross-liquidity caps. It does not execute wallet balances,
asset approval or transfers, ownership transfers, slippage checks, or oracle
operations. It does not validate address ordering or object identity. It does
not replay fee-growth wrapping from production-reachable state. Generated inputs
avoid integer-width failure cases. The deliberately oversized burn is within
u64; its mapping to a specific Move abort must be established independently.

Collect updates fee accounting only when position liquidity is nonzero; after a
final burn, collect leaves the fee-growth checkpoint unchanged. Confirm abort
mapping before treating fixtures as parity results. Zero-gross boundary records
are retained only as an internal model representation; they are omitted from
initialized ticks.
Targeted case names identify gap traversal, boundary/dust reversal, price bounds,
position reuse and near-bound swaps. The `target-fee-wrap-synthetic` case has an
`initial_state_override` with fee growth near 2^128; it is a constructed model
state, not a pool reachable through the documented creation interface. A Move
replay must explicitly inject equivalent state or skip this case; it is not
ordinary operation parity. Other cases start from normal fresh pools. The targeted corpus has one successful
and one aborted gap case; one exact-boundary and dust-reversal case; four
MIN/MAX limit rejections (both directions and both exact modes); one full-burn,
collect, same-owner double-position and reinitialization case; two near-bound
price-moving cases; and one synthetic fee-wrap crossing case. These targeted
cases run regardless of the random seed list.
Independent tests cover round-trip prices, rounding, crossing, rollback, fee
wrap and collect caps. Generated vectors alone cannot establish correctness.
