# Alpha stake position helpers

**Not a vault. Do not fund or deploy.** `src/AlphaStake.sol` is a Solidity
library with three internal functions and no external entry point:

- `pullExact` pulls an exact same-subnet staked-alpha position change from the
  caller,
- `releaseExact` releases contract-owned stake to a native `AccountId32`,
- `burnExact` burns contract-owned stake.

Each calls the Subtensor StakingV2 precompile and checks the resulting position
change. The library has no deposit or withdrawal entry point, no accounting, no
administrator, no settlement and no proof verification. The custody boundary
and the precompile semantics it relies on are described in
[`docs/alpha-custody.md`](../../docs/alpha-custody.md).

## Layout

| Path | Contents |
| --- | --- |
| `src/AlphaStake.sol` | The library and the precompile interfaces it uses. |
| `test/AlphaStake.t.sol` | Foundry tests through a harness that exposes the internal functions. |
| `test/LocalPositionFixture.sol` | Fixture contract used by the runtime qualification driver. Lives under `test/` on purpose. |
| [`qualification/`](qualification/README.md) | `native.py` driver against an isolated local spec-498 node, with recorded `evidence/`. |
| `qualification/upgrade/` | `rehearse.py` and `UnfundedRights.sol`: a local 497 to 498 runtime upgrade rehearsal described in [`docs/design/runtime-compatibility.md`](../../docs/design/runtime-compatibility.md). |

## Run

Solidity 0.8.30, Paris. From the repository root:

```sh
forge test --offline --root contracts/alpha
```

`docs/alpha-custody.md` states that this standalone suite runs only early
adapter argument checks and does not exercise the precompiles. The runtime
behavior is exercised by `qualification/native.py`; its commands, pinned
runtime identity and prerequisites (Docker, `uv`, the release Wasm) are in
[`qualification/README.md`](qualification/README.md).

## Status

Local qualification only, from PRs #36, #59 and #63. No other package in
`contracts/` imports this library.
