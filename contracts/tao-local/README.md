# Private spec-498 native TAO fixtures

**Test-only. Never deploy or fund any contract in this package.** There is no
`src/` directory: every Solidity file lives under `test/`, and several of the
fixtures lock whatever is sent to them permanently because they have no
release method. Nothing here verifies or accepts a proof.

The package measures how native TAO behaves at the Subtensor EVM boundary on an
isolated, manually sealed private chain running runtime spec 498: wei-to-rao
precision, ordered deposit prefixes, forwarding to a receiving vault, transfers
to a raw `AccountId32`, and rollback of a native transfer together with
contract bookkeeping.

## Contents

| Fixture (`test/`) | Driver (`qualification/`) | Note |
| --- | --- | --- |
| `TaoFixture.sol` | `run.py` | [`docs/tao-local-498.md`](../../docs/tao-local-498.md) |
| `OrderedTaoInbox.sol`, `OrderedTaoInbox.t.sol` | `ordered.py` | [`ORDERED-INBOX.md`](ORDERED-INBOX.md) |
| `ForwardedTaoInbox.sol` | `forwarded.py`, `loop_deposits.py`, `loop_live.py`, `loop_readback.py` | [`FORWARDED-INBOX.md`](FORWARDED-INBOX.md), [`LOOP-DEPOSITS.md`](LOOP-DEPOSITS.md) |
| `NativeAccountPayoutFixture.sol`, `NativeAccountRollbackFixture.sol` | `native_account.py` | [`NATIVE-ACCOUNT-TRANSPORT.md`](NATIVE-ACCOUNT-TRANSPORT.md) |
| `NativeRollbackObservation.sol` | `observe_native_rollback.py` | [`NATIVE-SUBCALL-ROLLBACK.md`](NATIVE-SUBCALL-ROLLBACK.md) |
| `AbstractTaoClaims.sol`, `AbstractTaoClaims.t.sol` | `live_claim_reject.py` | [`ABSTRACT-CLAIMS.md`](ABSTRACT-CLAIMS.md) |
| `TaoInclusion.sol`, `TaoInclusion.t.sol` | none | Pure Merkle inclusion with fixed vectors; no separate note |

Recorded outputs of the drivers are the `tao-*-498.json` files under
[`docs/evidence/`](../../docs/evidence).

## Run

Foundry suite (solc 0.8.30, Paris), as given in `ORDERED-INBOX.md`:

```sh
forge fmt --check --root contracts/tao-local
forge test --offline --root contracts/tao-local
```

The Forge tests mock the precompiles. They cover `OrderedTaoInbox`,
`AbstractTaoClaims` and `TaoInclusion` only.

The runtime drivers are `uv run --script` programs that start a
network-isolated local Subtensor container. Each note gives the exact command
for its driver, for example from `docs/tao-local-498.md`:

```sh
forge build --offline --root contracts/tao-local
uv run --script contracts/tao-local/qualification/run.py /path/to/subtensor.wasm /tmp/new-tao-report.json
```

They need Docker, the pinned release Wasm and a locally cached image; read the
note before running one.

## Status

Added in PRs #106, #115, #117, #126, #133, #140 and #145. The later
[`contracts/tao-proof`](../tao-proof/README.md) package reuses these patterns
(its redemption note cites the #140 claim checks and the #145 transfer
pattern) with its own contracts. This package is not imported by it.
