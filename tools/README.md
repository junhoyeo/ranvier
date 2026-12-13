# Tools

Scripts and small harnesses used by the tests, benchmarks and local
qualifications. None of them submits a transaction to a public network, opens a
wallet, or produces a proof.

Every invocation below is copied from the script's own argument parser or from
the document named in the "Documented in" column. Run them from the repository
root unless a row says otherwise. Paths such as `$FIXTURES` are placeholders
whose preparation is described in the linked document.

Scripts import each other by module name (`native_http_acceptance`,
`materialize_taocoin_framework`, `render_tao_payment`), so they must stay in
this directory.

## Fixtures and parity

| Script | Purpose | Arguments | Example | Documented in |
| --- | --- | --- | --- | --- |
| `generate_parity_fixture.py` | Checks the committed `fixtures/parity_batch.json` and `fixtures/parity_gas_contention.json` against every Python reference execution mode and replays them through the Rust node CLI. `--write` replaces the expected results. Imports the `ranvier` Python package, so its dependencies must be installed. | `--node PATH` (default `target/debug/ranvier-node`), `--write` | `python3 tools/generate_parity_fixture.py --node "${CARGO_TARGET_DIR:-target}/debug/ranvier-node"` | `Makefile` target `parity`; `.github/workflows/verify.yml` |
| `generate_publish_size_fixture.py` | Writes a synthetic 40-module Move package for the local publish probe, or with `--staging-source` a relocated staging package built from the pinned `large_packages.move`. The output directory must not exist. | `directory`, `--staging-source PATH` | `python3 tools/generate_publish_size_fixture.py /tmp/ranvier-profile-package` | [`docs/design/defi-local-publish-profile.md`](../docs/design/defi-local-publish-profile.md) |
| `generate_witness_size_sources.py` | Prepare the Move `read_probe` fixture for witness-size comparisons; generates source, not a measurement. | `destination`, `publisher`, `--staging-source PATH` | `python3 tools/generate_witness_size_sources.py "$NEW_DIR" "$PUBLISHER" --staging-source "$STAGING_SOURCE"` | [Witness-size protocol and offline checks](witness-calibration/README.md) |
| `amm-fixtures/generate_sources.py` | Prepare the source tree for the 24-transaction or minimal AMM lab export. | `{amm24,minimal}`, new directory, publisher, `--staging-source PATH` | `python3 tools/amm-fixtures/generate_sources.py amm24 "$NEW_DIR" "$PUBLISHER" --staging-source "$STAGING_SOURCE"` | [Source, compiler and exporter runbook](amm-fixtures/README.md); [independent 24-transaction check](amm-independent-observation/README.md) |
| `prepare_matched_ledger_fixture.py` | Builds a one-window ledger fixture from an existing signed 32-payment export. | `--node`, `--ledger`, `--input-dir`, `--workload {distinct,shared}`, `--chain-id`, `--parent-version`, `--parent-root`, `--output` (all required) | See the benchmark document; the command needs an anchor established there. | [`docs/benchmarks/durable-native-ledger/README.md`](../docs/benchmarks/durable-native-ledger/README.md) |

## TaoCoin framework materializers

These read an `aptos-core` Git checkout at the pinned revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` (the commit object, not the working
tree) and write a patched framework into a **new** output directory. They
produce local test profiles only.

| Script | Purpose | Arguments | Example | Documented in |
| --- | --- | --- | --- | --- |
| `materialize_taocoin_framework.py` | Baseline local TEST framework with `AptosCoin` renamed to `TaoCoin`; verifies source and bundle checksums against `move-profiles/taocoin-local-test/checksums.json`. `--compile` builds the release bundle with the pinned compiler through Cargo. | `--upstream`, `--out`, `--compile` | `python3 tools/materialize_taocoin_framework.py --upstream /path/to/aptos-core --out /tmp/ranvier-taocoin-test --compile` | [`move-profiles/taocoin-local-test`](../move-profiles/taocoin-local-test/README.md) |
| `materialize_zero_taocoin_framework.py` | Baseline plus `taocoin-zero-candidate/genesis.patch`. | `--upstream`, `--out` | `python3 tools/materialize_zero_taocoin_framework.py --upstream /path/to/aptos-core --out /path/to/new-source-dir` | [`taocoin-zero-candidate`](../move-profiles/taocoin-zero-candidate/README.md), [`taocoin-private-deposit-probe`](../move-profiles/taocoin-private-deposit-probe/README.md) |
| `materialize_immutable_taocoin_framework.py` | Baseline plus the zero-genesis patch and the two `taocoin-immutable-candidate` patches. | `--upstream`, `--out` | Same arguments as the zero materializer. | [`taocoin-immutable-candidate`](../move-profiles/taocoin-immutable-candidate/README.md) |
| `materialize_combined_taocoin_experiment.py` | Baseline plus `taocoin-combined-experiment/combined.patch`. | `--upstream`, `--out` | `python3 tools/materialize_combined_taocoin_experiment.py --upstream /path/to/aptos-core --out /path/to/new-source` | [`taocoin-combined-experiment`](../move-profiles/taocoin-combined-experiment/README.md) |
| `prepare_tao_withdraw_tests.py` | Prepares a private Move unit-test fixture for the withdrawal prototype. Its test mint is not backing. | `--upstream`, `--out`, `--module PATH` (default: the v1 prototype source) | `python3 tools/prepare_tao_withdraw_tests.py --upstream /path/to/aptos-core --out /path/to/new-private-fixture` | [`tao-withdraw-prototype`](../move-profiles/tao-withdraw-prototype/README.md), [`tao-withdraw-prototype-v2`](../move-profiles/tao-withdraw-prototype-v2/README.md) |

## Acceptance and benchmarks

These start local processes on loopback and need binaries built with the
`aptos-backend` feature. Build commands are in the linked documents.

| Script | Purpose | Arguments | Example | Documented in |
| --- | --- | --- | --- | --- |
| `native_http_acceptance.py` | Runs the coordinator, miner and validator processes against the `vault_smoke` A/B payment export. Also provides helpers imported by other scripts. | `binary`, `fixtures` | `python3 tools/native_http_acceptance.py target/debug/ranvier-native-http "$FIXTURES"` | [`crates/ranvier-node/NATIVE_HTTP.md`](../crates/ranvier-node/NATIVE_HTTP.md); `.github/workflows/verify.yml` |
| `taocoin_http_acceptance.py` | Runs a `--split` sponsored TaoCoin export through the authenticated loopback roles and compares it with `fixtures/tao-sponsored/evidence-renamed-genesis.json`. | `native_http_binary`, `export_directory` | `python3 tools/taocoin_http_acceptance.py /path/to/ranvier-native-http /path/to/EXPORT` | [`fixtures/tao-sponsored`](../fixtures/tao-sponsored/README.md) |
| `benchmark_aptos_node.py` | Times the native node on two equal-size signed vault workloads and prints a JSON report. | `--node`, `--fixtures` (required); `--size` (32), `--workers` (4), `--warmup` (1), `--rounds` (6) | `python3 tools/benchmark_aptos_node.py --node target/release/ranvier-node --fixtures "$FIXTURES" --size 32 --workers 4 --warmup 2 --rounds 10 > aptos-benchmark.json` | [`docs/benchmarks/aptos-node.md`](../docs/benchmarks/aptos-node.md) |
| `benchmark_native_ledger.py` | Compares local serial SQLite commits with the signed native HTTP roles on the same inputs. | `--variant NAME BIN_DIR` (required, repeatable), `--fixtures` (required), `--windows` (`a b`), `--workers` (2), `--rounds` (6) | `python3 tools/benchmark_native_ledger.py --variant current target/release --fixtures "$AB_FIXTURES" --rounds 6` | [`docs/benchmarks/durable-native-ledger/README.md`](../docs/benchmarks/durable-native-ledger/README.md) |

## Display and dependency checks

| Script | Purpose | Arguments | Example | Documented in |
| --- | --- | --- | --- | --- |
| `render_tao_payment.py` | Formats a local `tao_sponsored` `readback.json` as text. No wallet, RPC or signature checks; it displays fixture observations. | `readback` | `python3 tools/render_tao_payment.py EXPORT_DIRECTORY/readback.json` | Script docstring |
| `test_render_tao_payment.py` | Offline `unittest` cases for the renderer, using synthetic inputs. No documented invocation; it imports `render_tao_payment` by module name, so run it from `tools/`. | none | `python3 -m unittest test_render_tao_payment` (from `tools/`) | none |
| `check_sp1_guest_dependency.sh` | Type-checks one dependency (`getrandom@0.2.17`) of the locked execution adapter for the SP1 target. It does not build a guest or run anything. Uses `RUSTC` or the `succinct` rustup toolchain, and Cargo 1.90.0 offline. | optional target (default `riscv64im-succinct-zkvm-elf`) | `./tools/check_sp1_guest_dependency.sh "$target"` | [`docs/evidence/sp1-guest-dependency.md`](../docs/evidence/sp1-guest-dependency.md) |

## Subdirectories

Each has its own README with commands.

| Directory | Purpose | Status |
| --- | --- | --- |
| [`v3-transition`](v3-transition/README.md) | Generates independent vectors for the proposed V3 public-values codec. | Encoding checks only; not a verifier, transition, proof, or admission. |
| [`aa-context-probe`](aa-context-probe/README.md) | Rust and Move research fixtures for account-abstraction context and the typed Ethereum action authenticator. Its README says the context probe accepts arbitrary signatures and must never be deployed. | Local research (PR #198); built and run in `.github/workflows/verify.yml`. |
| [`clmm-reference`](clmm-reference/README.md) | Independent Python integer model of the concentrated-liquidity pool, with a deterministic vector generator and unit tests. | Development oracle (PRs #193, #201); checked in `verify.yml`. |
| [`clmm-fuzz`](clmm-fuzz/README.md) | `emit_move.py` turns the reference vectors into test-only Move replay modules for `move-packages/ranvier-clmm`. | Development harness (PR #193); checked in `verify.yml`. |

## Related

`scripts/generate_clmm_tick_constants.py` at the repository root generates the
CLMM tick-math constants and is documented in
[`CLEAN-ROOM.md`](../CLEAN-ROOM.md). It is outside this directory.
