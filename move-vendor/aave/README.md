# Aave local port (incomplete)

This is a local testing experiment, not a production lending deployment.

The `aave-config`, `aave-math`, and `aave-acl` source and test files are copied
without changes from `aave/aptos-aave-v3` commit
`919362ba93c6291b25a31282b25d3def6e6357b9`, under the accompanying Apache-2.0
LICENSE. Upstream has no NOTICE file at that revision. Its root package metadata
claims MIT despite the Apache-2.0 LICENSE; legal review must resolve this before
any production use. Unlicensed feed packages are not included.

## Adaptations

The only changes to these three upstream package manifests are their framework
revision: `mainnet` is replaced with Ranvier's pinned Aptos framework revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Addresses below are local test
assignments, not deployment addresses. No protocol source or tests are changed.

## Verify

With Aptos CLI 7.11.1 and the pinned framework fetched:

```sh
aptos move test --package-dir move-vendor/aave/aave-config --skip-fetch-latest-git-deps --named-addresses aave_config=0x42
aptos move test --package-dir move-vendor/aave/aave-math --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_math=0x43
aptos move test --package-dir move-vendor/aave/aave-acl --skip-fetch-latest-git-deps --named-addresses aave_config=0x42,aave_acl=0x44
```

The pool, oracle, asset integration, publish measurement and lifecycle are not
included yet. The existing settlement guest does not admit these modules; proof
cost and lending effect validation remain unqualified.
