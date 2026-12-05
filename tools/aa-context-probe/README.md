# Local-only AA probes

Research fixtures only. The context probe accepts arbitrary signatures and must never be deployed. The authenticator has not been audited or qualified. Tests use a synthetic framework signer in an in-memory upstream Aptos genesis and do not execute chain-184.

Build both Move packages using the Aptos CLI version compatible with the pinned framework:

```sh
aptos move compile --package-dir tools/aa-context-probe/move --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir move-profiles/ethereum-typed-actions --skip-fetch-latest-git-deps --save-metadata
```

Then from this directory run:

```sh
cargo run --offline --bin aa-context-probe -- move/build/AAContextProbe
cargo run --offline --bin vector -- ../../examples/typed-actions/golden.json
cargo run --offline --bin auth -- ../../move-profiles/ethereum-typed-actions/build/EthereumTypedActionsProbe ../../examples/typed-actions/golden.json
```

The auth probe reads related negative fixtures from `../../examples/typed-actions` relative to this directory. Self FeePayer is unsupported: the correctly signed fixture fails the account-authentication gas limit. The AA context cannot distinguish every authenticator envelope; settlement guest admission remains future work.
