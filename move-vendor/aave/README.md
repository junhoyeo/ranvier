# Aave local port (incomplete)

This is a local testing experiment, not a production lending deployment.

The 39 upstream source files and 64 upstream test files from `aave-config`,
`aave-math`, `aave-acl`, `aave-oracle`, `aave-pool`, and `aave-mock-underlyings`
are copied without changes from `aave/aptos-aave-v3` commit
`919362ba93c6291b25a31282b25d3def6e6357b9`, under the accompanying Apache-2.0
LICENSE. Upstream has no NOTICE file at that revision. Its root package metadata
claims MIT despite the Apache-2.0 LICENSE; legal review must resolve this before
any production use. Unlicensed feed packages are not included.

## Adaptations

- Package manifests use Ranvier's pinned Aptos framework revision
  `e33e3c1b9e8c4780b488df66fed58ee990de8b16` instead of `mainnet`.
- The pool manifest uses sibling package paths. The oracle manifest replaces
  its feed dependency with the independently implemented `local-feeds` package.
- Addresses in these commands are local test assignments, not deployment addresses.
- The local feed's publisher account controls prices. It accepts timestamps
  from that account and has no reporter authentication, governance, or price
  validity guarantees. It is only a test fixture, not a production oracle.
  Aave's own custom-price path bypasses feed age checks.
- `aave-pool/tests/local_lifecycle_tests.move` adapts the upstream liquidation
  test to add a partial repay, collateral withdrawal, and authorized feed update.
  Four first-party tests call the liquidation validator just below, at, and above
  a health factor of 1 and at the collateral grace deadline. They supply the health
  factor directly; they do not exercise price updates or the close-factor cap.
- The pool still uses the upstream APT fee path. It has not been adapted to
  the TaoCoin local-test profile and is not yet suitable for deployment there.

## Check the vendor diff (no build)

The [manifest patch](MANIFEST-ADAPTATIONS.diff) records all six `Move.toml`
changes. Paths in the patch use the local package names: upstream `aave-core`
is the local `aave-pool`, and the other five packages come from its named
subdirectories. Address tables are unchanged. All six framework revisions
changed from `mainnet` to the pinned commit. The pool uses sibling paths for
four dependencies and one dev-dependency, and the oracle points to the local
feed. The extra lifecycle test and the separate `local-feeds` package are
first-party additions, not upstream test results.

From the repository root, compare a committed Ranvier revision with a local
Git repository containing the pinned upstream commit, trees and six manifest
blobs. A bare repository works. The checker does not fetch or compile:

```sh
python3 tools/check_aave_vendor.py --upstream /path/to/aptos-aave-v3
```

The check compares file modes, types and blob IDs for the selected sources,
upstream tests and LICENSE. It rejects missing or unexpected paths and checks
the patch against the actual manifest bytes. `--candidate REV` selects a
commit instead of `HEAD`; uncommitted edits are not read. To review a proposed
manifest update, use `--emit-manifest-diff` with the same inputs. Regenerating
a patch is not approval for the change. CI fetches the
pinned public Git metadata and six manifests before its offline Aave step. It
neither imports nor executes the excluded upstream feed packages. A match does
not establish licensing clearance, Move compilation, price validity or a
signed coordinator lifecycle.

## Verify

With Aptos CLI 7.11.1 and the pinned framework fetched:

```sh
aptos move test --package-dir move-vendor/aave/aave-config --skip-fetch-latest-git-deps --named-addresses aave_config=0x42
aptos move test --package-dir move-vendor/aave/aave-math --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_math=0x43
aptos move test --package-dir move-vendor/aave/aave-acl --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_acl=0x44
aptos move test --package-dir move-vendor/aave/local-feeds --skip-fetch-latest-git-deps --named-addresses data_feeds=0x46,platform=0x47
aptos move test --package-dir move-vendor/aave/aave-oracle --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_math=0x43,aave_acl=0x44,aave_oracle=0x45,data_feeds=0x46,platform=0x47
aptos move test --package-dir move-vendor/aave/aave-pool --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_math=0x43,aave_acl=0x44,aave_oracle=0x45,data_feeds=0x46,platform=0x47,aave_pool=0x48,aave_mock_underlyings=0x49
```

## Compiled bytecode (local test addresses)

CLI 7.11.1 production compiles produced the following package-local bytecode,
excluding framework dependencies and test modules: config 5 modules / 32,010
bytes; math 2 / 4,764; ACL 1 / 4,691; oracle 1 / 9,335; local feeds 2 /
1,070; pool 29 / 113,102. Total: 40 modules / 164,972 bytes. These counts do
not include the mock-underlyings test package or package metadata.

The Move lifecycle test uses the upstream mock assets and Aptos test framework.
## Local publish measurement

Using the pinned staging module and `publish_size_profile --aave` with Aptos
CLI 7.11.1 and in-memory Aptos test genesis, the six packages published in
this order: config, math, ACL, local feeds, oracle, pool. Each transaction was
executed separately with the default local executor, 2,000,000 maximum gas,
and a gas unit price of 100. The staging module itself was published first at
`0xcafe` for 3,013 gas. It is not assumed to exist in other profiles.

| Package | Chunk gas, in order | Total |
| --- | --- | ---: |
| Config | 7,814; 13,182; 21,983 | 42,979 |
| Math | 2,922; 4,911 | 7,833 |
| ACL | 3,231; 6,080 | 9,311 |
| Local feeds | 1,857; 3,651 | 5,508 |
| Oracle | 5,050; 12,834 | 17,884 |
| Pool | 13,346; 12,052; 12,059; 4,380; 15,257; 15,343; 17,813; 117,354 | 207,604 |

All 19 chunks succeeded. They consumed 291,119 gas total, excluding the
one-time staging-module publish; the maximum was 117,354 gas, or 5.8677% of
the 2,000,000 per-transaction limit. These transactions were not measured in a
single block. The pool metadata was 100,850 bytes, so the probe splits metadata
and module payloads into chunks of at most 30,000 bytes each. This measures
local Aptos test genesis, not the TaoCoin profile or proof cost.

Reproduce after compiling the pinned `large_packages` source at `0xcafe`
into `target/aave-profile-staging/build/Staging` with `--save-metadata` and
compiling each package with the named addresses above and `--save-metadata`:

```sh
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/target" cargo run --locked \
  --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example publish_size_profile -- --aave "$PWD"
```

A signed local coordinator lifecycle remains unmeasured.
The existing settlement guest does not admit these modules; proof cost and
lending effect validation remain unqualified.
