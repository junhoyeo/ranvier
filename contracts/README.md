# Solidity packages

Five independent Foundry packages. Each has its own `foundry.toml`; there is no
shared root profile, no `lib/` directory, no git submodule and no `forge-std`
dependency. Tests declare the cheatcode interface they need inline.

**None of these is a deployed or deployable custody system.** Every package
documents itself as local, value-free or test-only. No Foundry step runs in
`.github/workflows/verify.yml`; the commands below are the ones the package
documents give for local runs.

| Package | What it contains | What it verifies | Status | Docs |
| --- | --- | --- | --- | --- |
| [`rollup`](rollup/README.md) | `BatchAnnouncements` | Nothing. Publishes exact batch bytes and a claimed transition to an EVM log; anyone can publish conflicting claims. | Earliest package (PR #34). Its README says validity-proof acceptance is unavailable. No other directory references it apart from the settlement design. | `rollup/README.md` |
| [`rollup-v2`](rollup-v2/README.md) | `DraftV2` library | Nothing. Value-free V2 byte encoding, checked against shared vectors. | Draft qualification slice (PR #61). | [`docs/design/qualification-v2.md`](../docs/design/qualification-v2.md) |
| [`alpha`](alpha/README.md) | `AlphaStake` library | Nothing. Internal helpers that pull, release and burn staked alpha through the Subtensor StakingV2 precompile with exact balance-delta checks. | Local qualification only (PRs #36, #59, #63). | [`docs/alpha-custody.md`](../docs/alpha-custody.md), [`alpha/qualification/README.md`](alpha/qualification/README.md) |
| [`tao-local`](tao-local/README.md) | Test-only fixtures. There is no `src/` directory. | Nothing. Native TAO intake, AccountId32 transport, rollback observation, Merkle inclusion and an abstract claim model, exercised on a private spec-498 chain. | Disposable experiments (PRs #106, #115, #117, #126, #133, #140, #145). | Six notes in the package, [`docs/tao-local-498.md`](../docs/tao-local-498.md) |
| [`tao-proof`](tao-proof/README.md) | Statement codec, settlement wiring, native publication inbox, settlement and redemption, vendored SP1 verifiers | SP1 Groth16 proofs over the canonical TAO statement bytes, through a pinned verifier. | Most recent settlement work (PRs #123, #144, #185, #206, #209). Locally tested, unqualified. | `tao-proof/README.md`, [`docs/design/tao-proof-binding.md`](../docs/design/tao-proof-binding.md) |

## Running the tests

Commands as given in each package's documentation. `--offline` assumes the
pinned `solc` is already installed.

| Package | solc / EVM | Command | Source of the command |
| --- | --- | --- | --- |
| `rollup` | 0.8.28 / Paris | `cd contracts/rollup && forge fmt --check && forge test -vv` | `rollup/README.md` |
| `rollup-v2` | 0.8.30 / Paris | `forge test --offline --root contracts/rollup-v2` | `docs/design/qualification-v2.md` |
| `alpha` | 0.8.30 / Paris | `forge test --offline --root contracts/alpha` | `alpha/qualification/README.md` |
| `tao-local` | 0.8.30 / Paris | `forge fmt --check --root contracts/tao-local` and `forge test --offline --root contracts/tao-local` | `tao-local/ORDERED-INBOX.md` |
| `tao-proof` | 0.8.30 / Paris, `via_ir`, optimizer 200 runs | `cd contracts/tao-proof && forge fmt --check && forge test --offline` | `tao-proof/README.md` |

`alpha/qualification/README.md` and `qualification/sp1-groth16/README.md` name
Foundry `1.5.1` as the version used for their recorded runs.

The Foundry tests in `alpha` and `tao-local` do not execute Subtensor
precompiles. `docs/alpha-custody.md` says the standalone `alpha` suite runs
only early adapter argument checks, and `tao-local/ORDERED-INBOX.md` says its
Forge tests mock the precompiles. The runtime behavior is exercised by the
Python drivers under each package's `qualification/` directory against an
isolated local Subtensor node; those drivers need Docker and are described in
the package notes.

## Which SP1 verifier is pinned, and where

All verifier pinning is in `tao-proof`. The other four packages contain no
proof verifier.

| What | Value | Where it is recorded or enforced |
| --- | --- | --- |
| Vendored verifier sources | Upstream `sp1-contracts` commit `d3629729c3216eb51bd4859d027a8eb729399fa4`: `v6.0.0` and `v6.1.0`, byte-identical copies | `tao-proof/upstream/src/`, digests in [`tao-proof/upstream/README.md`](tao-proof/upstream/README.md) |
| Chain-adapted source | `v6.1.0-498`: the v6.1.0 wrapper unchanged, and `Groth16Verifier.sol` with `PRECOMPILE_ADD` changed from `0x06` to `0x09` | `tao-proof/upstream/src/v6.1.0-498/` |
| Source digest check | SHA-256 of each vendored file, and the one-byte difference of the 498 port | `tao-proof/test/UpstreamPins.t.sol` |
| Runtime codehash pinned by the contract | `VERIFIER_CODEHASH_498 = 0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc` (the v6.1 498 port under this package's compiler pipeline) | `tao-proof/src/NativePublicationSettlement.sol` |
| Runtime codehash check | Both the stock v6.1 wrapper and the 498 port, under the committed pipeline | `tao-proof/test/VersionControl.t.sol` |
| Proof-system tag required by the publication settlement | `sha256("ranvier/proof-system/sp1-groth16/v6.1.0" ‖ 0x00)` | `tao-proof/src/NativePublicationSettlement.sol`, vector `tao-proof/test/vectors/proof-system-v61.hex` |
| Proof-system tag constant in the statement library | `ranvier/proof-system/sp1-groth16/v6.0.0` | `tao-proof/src/TaoProofStatement.sol` |
| Version relationship | `sp1-sdk` / `sp1-verifier` crate 6.10.0 correspond to circuit version v6.1.0 | [`tao-proof/SP1-VERSION-CONTROL.md`](tao-proof/SP1-VERSION-CONTROL.md) |

Both a v6.0.0 tag and a v6.1.0 tag are present in the sources, as the last two
rows show. `SP1-VERSION-CONTROL.md` explains the history and states that a
codehash pin binds code identity only: it is not an audit, a target-chain
qualification or a proof acceptance. The runtime codehash depends on the
compiler pipeline in `foundry.toml`, so changing `via_ir`, the optimizer or
`solc` changes the pin.

`tao-proof/test/vectors/payment-1d71844.proof` and `.public` are the local
Groth16 proof described in
[`docs/evidence/payment-groth16-1d71844.md`](../docs/evidence/payment-groth16-1d71844.md),
which calls them synthetic test evidence.

A separate standard-EVM and spec-498 verifier control lives outside this
directory in
[`qualification/sp1-groth16`](../qualification/sp1-groth16/README.md).
