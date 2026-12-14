# CLMM tick math interface

Module: `flowx_clmm::tick_math`. Ticks use `flowx_clmm::i32::I32`, a signed 32-bit value. Prices are unsigned `u128` Q64.64 square-root prices.

| Public function | Parameters | Result and contract |
| --- | --- | --- |
| `min_tick` | none | `I32`: -443636. |
| `max_tick` | none | `I32`: 443636. |
| `tick_bound` | none | `u32`: 443636. |
| `min_sqrt_price` | none | `u128`: 4295048016, inclusive lower price bound. |
| `max_sqrt_price` | none | `u128`: 79226673515401279992447579061, upper price bound. |
| `get_sqrt_price_at_tick` | `tick: I32` | `u128`: exactly `floor(sqrt(1.0001^tick) * 2^64)`. Accepts both endpoint ticks. Aborts with code 1 outside the tick bounds. |
| `get_tick_at_sqrt_price` | `sqrt_price: u128` | `I32`: greatest tick whose represented square-root price is at most the input (round toward negative infinity). Accepts prices in `[min_sqrt_price(), max_sqrt_price())`. Aborts with code 2 outside this range. |
| `is_valid_index` | `index: I32`, `tick_spacing: u32` | `bool`: index is within inclusive tick bounds and divisible by spacing. Zero spacing is invalid and currently results in an arithmetic abort. |

For a zero tick, the represented square-root price is exactly one in Q64.64. Within the valid domain, represented prices increase with ticks. An inverse lookup at an exactly represented tick returns that tick, except the maximum tick whose price is excluded from the inverse domain.

## Verify the generated tests

Run `python3 scripts/generate_clmm_tick_constants.py --check` from the repository
root. The host calculation checks every forward tick against directed decimal
intervals and checks strict ordering between adjacent prices. It then regenerates
`tick_cleanroom_tests.move` from the test template and compares the complete file
byte-for-byte. Use `--emit-move` to print the generated module without writing
into the checkout; `--vectors` retains the original forward-call listing.

The Move corpus has 930 forward samples and 24 sampled inverse ticks. Each
inverse case checks its tick price and the price just below the next tick. The
maximum price has a separate rejection test. Regenerating the corpus is not
running it: the Move test command in CI is separate, and the sampled inverse
cases do not establish an exhaustive Move inverse result.

## Current callers

- `sqrt_price_math` uses `min_sqrt_price` and `max_sqrt_price` to check resulting prices.
- The test-only `test_utils` uses `min_tick` and `max_tick` to derive spacing-aligned bounds.
- The test-only `boundary_tests` uses `get_sqrt_price_at_tick`, `min_sqrt_price`, and `max_sqrt_price`.
- [`pool.move`](../../move-packages/ranvier-clmm/sources/pool.move) maps the initial price to a tick and uses the forward and inverse functions during liquidity changes and swaps.
