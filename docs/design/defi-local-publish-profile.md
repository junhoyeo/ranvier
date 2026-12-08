<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Local DeFi package publish profile

> **Status: measurement record plus a proposal.** The fixture generator (`tools/generate_publish_size_fixture.py`) and the `publish_size_profile` example are on main (PR #194, merged 2026-12-05). The "Instance policy proposal" section is a proposal and is not implemented. Last verified against commit `63def1e` (2026-12-06). The CLMM and lending package sizes quoted below are as of PR #194 and were not re-measured against the packages now on main.

**In short.** This note asks whether a DeFi-sized Move package can be published under the existing transaction limits. A synthetic 40-module package did not fit in one transaction: the 121,680-byte publish was discarded against the 65,536-byte limit. Publishing it in five chunked transactions through the upstream `large_packages` staging module succeeded for 130,600 gas in total. The proposal is to keep the limits and use chunking. The package is synthetic, so real AMM or lending packages still need their own measurement.

**Needed but not in this repository:** a checkout of `aptos-core` at the pinned revision (the `$APTOS_CORE` variable below) for `large_packages.move`, and Aptos CLI 7.11.1. The `/tmp/...` paths are example output locations; any fresh directory works.

This is a local executor experiment, not a deployment recommendation for a
funded or public chain. No execution, gas, or settlement policy was changed.
The fixture contains synthetic functions, not AMM or lending code. Gas for an
actual package must be measured independently.

## Results

A package compiled with Aptos CLI 7.11.1 has 40 modules, 103,230 bytes of
module bytecode and 18,136 bytes of package metadata. On in-memory test
genesis, a signed one-shot `code::publish_package_txn` was 121,680 bytes and
was discarded with `EXCEEDED_MAX_TRANSACTION_SIZE`, gas used 0. This result
is not a successful publish or a measurement of publish execution gas.

The pinned gas schedule sets the ordinary transaction size limit to 65,536
bytes, and a separate governance limit to 1,048,576 bytes ([pinned source](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-gas-schedule/src/gas_schedule/transaction.rs#L71-L80)).
The governance limit does not authorize treating ordinary transactions as
governance transactions.

The pinned [large_packages module](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-experimental/sources/large_packages.move#L45-L94)
stages chunks and publishes them on the last call. The pinned
[object_code_deployment](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-framework/sources/object_code_deployment.move#L84-L101)
accepts a whole package; the staging module is what enables chunking. For this
experiment the pinned staging source was compiled at `0xcafe` and published
there by its local account. Its publication used 3,013 gas. This is a local
experiment, not evidence that the module is preinstalled in every profile.

The synthetic package then published to `0xa11ce` in five transactions:

| Transaction | Signed bytes | Gas used | Status |
| --- | ---: | ---: | --- |
| 1 | 39,057 | 19,851 | Success |
| 2 | 20,918 | 13,781 | Success |
| 3 | 20,918 | 13,786 | Success |
| 4 | 20,919 | 16,908 | Success |
| 5 (publish) | 20,936 | 66,274 | Success |

Total: 130,600 gas, excluding the one-time staging-module publication. Every
transaction was individually below the 2,000,000 transaction maximum; the
largest used 3.3137% of that maximum. Total is not one block's gas consumption:
the probe executes each transaction separately. The maximum is not a promise
that arbitrary real packages fit, and code verification, staging storage and
final cleanup depend on the actual modules and state.

The reported 40-module lending package at 164,972 bytecode bytes cannot fit
in one ordinary 65,536-byte transaction even before metadata and framing. It
needs chunked or otherwise split deployment; its final publish gas and number
of transactions are unmeasured. The current partial CLMM math build has 14
modules and 16,509 bytecode bytes. It is not the complete CLMM, so neither its
final transaction size nor its deployment gas is established. Chunk sizes
must account for metadata, framing, and individual module sizes.

## Instance policy proposal

Keep the existing limits for the first local deployment and use chunking.
Treat the staging module address, code identity, authorization, and lifecycle
as explicit instance configuration. If real package measurements later show a
need to change transaction size, maximum transaction gas, or block gas, propose
and review a versioned deployment profile with those limits bound to its
execution and fee-policy identity. Do not silently change an existing instance
or rely on an environment toggle. Staged data persists between transactions;
operators must handle failed publication and authorized cleanup. New modules,
state rows and events also require settlement-guest admission and proof-cost
qualification; this experiment measures neither.

## Reproduce

Use the repository's pinned aptos-core source checkout and the 7.11.1 CLI. The
staging module is compiled from the pinned source without changing its source;
only its named address is set to the local staging account. Keep upstream
license notices with that source when redistributing it.

```sh
python3 tools/generate_publish_size_fixture.py /tmp/ranvier-profile-package
python3 tools/generate_publish_size_fixture.py /tmp/ranvier-profile-staging --staging-source "$APTOS_CORE/aptos-move/framework/aptos-experimental/sources/large_packages.move"
aptos move compile --package-dir /tmp/ranvier-profile-package --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir /tmp/ranvier-profile-staging --skip-fetch-latest-git-deps --save-metadata
cd crates/ranvier-aptos-executor
cargo run --locked --example publish_size_profile -- /tmp/ranvier-profile-package/build/PublishProfile /tmp/ranvier-profile-staging/build/Staging
```

Use fresh output paths. The probe's fixed eight-module groups are sized for the
synthetic fixture only; it is not a general-purpose package publisher.
