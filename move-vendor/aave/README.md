# Aave local port (incomplete)

This is a local testing experiment, not a production lending deployment.

The upstream source and test files in `aave-config`, `aave-math`, `aave-acl`,
`aave-oracle`, `aave-pool`, and `aave-mock-underlyings` are copied without
changes from `aave/aptos-aave-v3` commit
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
- The pool still uses the upstream APT fee path. It has not been adapted to
  the TaoCoin local-test profile and is not yet suitable for deployment there.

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
Native publication, a signed local lifecycle, and publish gas remain unmeasured.
The existing settlement guest does not admit these modules; proof cost and
lending effect validation remain unqualified.
