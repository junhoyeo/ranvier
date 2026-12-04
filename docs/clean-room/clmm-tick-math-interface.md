# CLMM tick math interface

Module: `flowx_clmm::tick_math`. Ticks use `flowx_clmm::i32::I32`, a signed 32-bit value. Prices are unsigned `u128` Q64.64 square-root prices.

| Public function | Parameters | Result and contract |
| --- | --- | --- |
| `min_tick` | none | `I32`: -443636. |
| `max_tick` | none | `I32`: 443636. |
| `tick_bound` | none | `u32`: 443636. |
| `min_sqrt_price` | none | `u128`: 4295048016, inclusive lower price bound. |
| `max_sqrt_price` | none | `u128`: 79226673515401279992447579055, inclusive upper price bound. |
| `get_sqrt_price_at_tick` | `tick: I32` | `u128` square-root price, rounded down in Q64.64. Accepts both endpoint ticks. Aborts with code 1 outside the tick bounds. Exact fixed-point outputs must match the existing interface, including intermediate rounding. |
| `get_tick_at_sqrt_price` | `sqrt_price: u128` | `I32`: greatest tick whose represented square-root price is at most the input (round toward negative infinity). Accepts both endpoint prices. Aborts with code 2 outside the price bounds. |
| `is_valid_index` | `index: I32`, `tick_spacing: u32` | `bool`: index is within inclusive tick bounds and divisible by spacing. Zero spacing is invalid and currently results in an arithmetic abort. |

For a zero tick, the represented square-root price is exactly one in Q64.64. Within the valid domain, represented prices increase with ticks. An inverse lookup at an exactly represented tick returns that tick.

## Current callers

- `sqrt_price_math` uses `min_sqrt_price` and `max_sqrt_price` to check resulting prices.
- The test-only `test_utils` uses `min_tick` and `max_tick` to derive spacing-aligned bounds.
- The test-only `boundary_tests` uses `get_sqrt_price_at_tick`, `min_sqrt_price`, and `max_sqrt_price`.
- The pool and other planned modules have not yet been ported; their eventual calls are not specified here.
