<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Local DeFi fixtures

This package is for local and private testing only. tUSDC and tBTC are
unbacked test assets, not stablecoins, bitcoin, claims, or assets approved for
any real-value use. Publishing initializes both named fungible assets under
`0xd3f1`. The publisher holds their mint references; `assets::mint` only accepts
the package account signer. Never publish this package on a public chain.

`assets::usdc()` and `assets::btc()` return metadata objects. Their decimal
places are 6 and 8, respectively. Amounts passed to `mint` are base units.

`price::Price` is a shared value type: `value / 10^decimals`, with a Unix
seconds update timestamp. Source modules can return this type; Move does not
provide a dynamic trait interface here, so consumers must explicitly select
and trust a source. `price::is_stale` rejects future timestamps as well as
values older than the caller's maximum age; the boundary is inclusive.
`local_oracle::read_fresh` enforces this rule. Unknown assets abort. The
package account can set arbitrary prices, and updates use chain time. This is
an insecure local mock, not a signed feed, a TWAP, or a lending risk control.
A real lending integration must explicitly choose and qualify a source,
staleness limits, scaling, confidence bounds, and failure behavior.

Adding modules and data changes the execution profile; this package is not
admitted by the existing payment-only settlement guest. Its witness and proof
costs have not been measured, and a new guest qualification is required.
