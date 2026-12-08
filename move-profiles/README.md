# Move framework profiles and local packages

Two different kinds of thing live here:

- **Framework overlays.** Patch files applied to the Aptos Move framework at
  the pinned revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16` to produce a
  local genesis with `TaoCoin` as the gas coin, plus experiments layered on it.
  These directories contain patches and recorded identities, not a Move
  package. A script under [`tools/`](../tools/README.md) materializes the
  patched framework into a new directory.
- **Local Move packages.** Ordinary packages with a `Move.toml` or loose
  `sources/`, used as fixtures or prototypes.

**Every profile here is local and unfunded.** No balance in any of them is
redeemable TAO or Alpha, and none is a public deployment. Each README states
its own limits.

The payment vault itself is in [`move/`](../move/README.md). The CLMM package
is in `move-packages/ranvier-clmm` and the vendored Aave port in
`move-vendor/aave`.

## Framework overlays

| Directory | Layered on | What it changes | Materialized by | Status and references |
| --- | --- | --- | --- | --- |
| [`taocoin-local-test`](taocoin-local-test/README.md) | Pinned upstream framework | Renames the gas coin to `0x1::tao_coin::TaoCoin` for a new local TEST genesis. Holds `local-test.patch`, `checksums.json`, `genesis.json`, `coin-references.json`, `GENESIS.md`. | `tools/materialize_taocoin_framework.py` | Baseline for every overlay below (PRs #104, #105). The root README and [`docs/taocoin-execution-identity.md`](../docs/taocoin-execution-identity.md) describe it as the chain-79 test profile. |
| [`taocoin-zero-candidate`](taocoin-zero-candidate/README.md) | `taocoin-local-test` | `genesis.patch`: zero-supply genesis boot experiment (chain ID 80). | `tools/materialize_zero_taocoin_framework.py` | Inert boot experiment (PR #124). |
| [`taocoin-fee-candidate`](taocoin-fee-candidate/README.md) | `taocoin-zero-candidate` | `holding.patch`: the net positive epilogue fee is transferred to a holding account instead of burned. | No tool applies it. Its README gives a manual `git apply` procedure. | Experiment (PR #129); README says it is intentionally not wired into a release. |
| [`taocoin-immutable-candidate`](taocoin-immutable-candidate/README.md) | `taocoin-zero-candidate` | `reserved-signers.patch`, `publication.patch`: drops reserved-address signer capabilities and rejects reserved publishers. | `tools/materialize_immutable_taocoin_framework.py` | Experiment (PR #130). |
| [`taocoin-private-deposit-probe`](taocoin-private-deposit-probe/README.md) | `taocoin-zero-candidate` | `issuer.patch`: installs a mint capability for a private `0x1::tao_deposit` system call (chain 81). | Zero materializer, then a manual `git apply` given in its README. | Value-free dispatch test input (PR #134). |
| [`taocoin-combined-experiment`](taocoin-combined-experiment/README.md) | `taocoin-local-test` | `combined.patch`: deposit, withdrawal with a genesis-installed burn capability, and fee holding together (chain ID 83). `LOCAL-OBSERVATIONS.md` records one local run. | `tools/materialize_combined_taocoin_experiment.py` | Local experiment (PR #137). The chain-83 guests under `proofs/` and several `fixtures/` directories derive from it. |

No directory here is named for chain 184, which the chain-184 guests under
`proofs/` and `docs/STATUS.md` refer to. Where that genesis is defined is not
determined from this directory.

## Local Move packages

| Directory | Contents | Status and references |
| --- | --- | --- |
| [`tao-withdraw-prototype`](tao-withdraw-prototype/README.md) | `sources/` for a withdrawal burn prototype and `request-v1.json`. No `Move.toml`; `tools/prepare_tao_withdraw_tests.py` builds a private test fixture around it. | Prototype (PR #128). Its README says it is not installed in any candidate genesis; the same module is embedded in `combined.patch`. |
| [`tao-withdraw-prototype-v2`](tao-withdraw-prototype-v2/README.md) | Derivative that rejects an undeliverable beneficiary before the burn. Tested with the same tool through `--module`. | Prototype (PR #150). v1 is kept unchanged so earlier fixtures stay reproducible. |
| [`defi-local`](defi-local/README.md) | Package `RanvierDefiLocal` at `0xd3f1`: unbacked test assets (tUSDC, tBTC) and an oracle interface. | Local fixtures (PR #194); tested and compiled in `.github/workflows/verify.yml`. |
| [`clmm-rollback-fixture`](clmm-rollback-fixture/README.md) | Package `CLMMRollbackFixture` at `0xf17`: exercises rollback of a failed output transfer in the CLMM. | Local fixture (PRs #193, #199); see [`docs/evidence/clmm-execution-profile`](../docs/evidence/clmm-execution-profile/README.md). |
| [`ethereum-typed-actions`](ethereum-typed-actions/README.md) | Package `EthereumTypedActionsProbe` at `0xcafe`: typed Ethereum action authentication prototype. | Research prototype (PR #198); tested in `verify.yml` together with `tools/aa-context-probe`. See [`docs/design/ETHEREUM-TYPED-ACTIONS.md`](../docs/design/ETHEREUM-TYPED-ACTIONS.md). |

## Building

Overlays are not built in place. Each README gives the materializer command
and the checks that follow it; the argument lists are summarized in
[`tools/README.md`](../tools/README.md). The materializers need a local
`aptos-core` Git checkout containing the pinned revision and write only to a
new output directory.

The three packages with a `Move.toml` are compiled and tested with the Aptos
CLI; the commands are in their READMEs and in `.github/workflows/verify.yml`.
