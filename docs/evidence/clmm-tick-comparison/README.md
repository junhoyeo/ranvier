# Tick math black-box comparison

Compared the pre-replacement FlowX module at commit `3390155` with the independently implemented module at `c8d30d3` by calling both Move APIs under Aptos CLI 7.11.1. These data document compatibility, not correctness or permission to reuse the old source. The clean-room exact mathematical semantics are intentionally different.

## Forward sweep

All 887,273 ticks from -443636 through 443636 were checked in 89 test shards, all passing. 145,505 prices differ. Every new price exceeds the old price by 1 to 11 Q64.64 units. Differing ticks span -429959 to 443636. Difference counts by units: 1: 84356; 2: 24091; 3: 16117; 4: 9851; 5: 6030; 6: 3172; 7: 1292; 8: 432; 9: 134; 10: 28; 11: 2.

`forward.log.gz` lists every difference as three `[debug]` numbers: tick index (tick + 443636), old price, new price. It also contains all shard results.

## Inverse sweeps

`inverse-dense.log.gz` covers 100,000 uniformly spaced prices in the common domain across 100 passing shards: no differences. `inverse-near.log.gz` covers three prices immediately below, at, and above the old price at every 1000th tick beginning at -443635 (2,661 samples). It reports 212 differences; in each, the old tick is exactly one greater than the new tick. Each difference is shown as price followed by old and new signed-I32 bit patterns. The log also contains a timeout for a separate unsharded dense test that ran in the same invocation; the sharded dense run passed separately.

The old inverse accepts its maximum price; the new inverse excludes its maximum endpoint. This deliberate domain difference is not included in the common-domain sweep. The new maximum tick price exceeds the old maximum by 6 units.
