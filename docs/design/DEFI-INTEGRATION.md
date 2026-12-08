# DeFi integration branch

Branch `feat/defi-integration` integrates the functional DeFi, wallet, and
publication drafts onto current `main` and fills the three gaps that had no
draft: the lending coordinator, wallet-authorized DeFi actions, and the AMM
check beside them.

Current base: `origin/main` at `ccafd009` (2026-12-08). The branch was first
assembled on `56b524a2`; the second merge brought in the 251 commits that
landed on `main` afterwards, including the exit recipient, witness capture,
shared batch, exit balance, v3 forced queue, and archive PRs.

This document records what came from which pull request, what was deliberately
left out, and what still cannot be verified on a sandbox host.

## 1. Merged drafts

Merged as merge commits, first onto `origin/main` at `56b524a2` and then onto
`ccafd009`:

| PR | Branch | What it adds | Status on `main` (2026-12-08) |
| --- | --- | --- | --- |
| #222 | `feat/exit-recipient` | Per-signer exit recipient registration, chain-184 v3 draft host, `move/sources/exit_recipient.move` | Open; carried here |
| #223 | `feat/general-user-output` | Source-only general user output checks, TAO supply accounting, `wire/general_user_output.rs` | Closed; carried here |
| #227 | `feat/aptos-exit-semantics` | Draft `AptosJMT` exit recipient contracts | Merged |
| #274 | `feat/aptos-exit-balance` | Draft authenticated TaoCoin exit balance resolver | Merged |
| #272 | `feat/v3-atomic-vault` | Draft private v3 atomic settlement and escape accounting | Open; carried here |
| #205 | `feat/publication-withdrawal-v2` | Unified publication withdrawal plan, issuance effects, `chain184_unified` | Closed; carried here |
| #246 | `feat/ethereum-wallet-native-admission` | Wallet-signed TaoCoin transfers on chain 184 through native admission (`wire::chain184_wallet`) | Merged |
| #214 | `test/native-defi-publish-http` | CLMM publication/call coverage over the durable ledger and HTTP roles | Merged |
| #208 | `research/defi-settlement-guest` | DeFi settlement guest investigation and evidence | Closed; documentation archived on `main` |
| #216 | `feat/general-witness-capture` | Native transaction state witness capture | Merged |

What stays unique to this branch after the `ccafd009` merge:

- The lending package and model, the Keccak-256 and EIP-712 modules, their
  tests and reference tooling (section 3).
- Drafts from the branches that are still open (#222, #272) and from the
  branches that were closed without merging (#205, #223).
- The evidence archives those drafts carried: `contracts/tao-proof/qualification`
  (native and private 498 settlement runs), `tools/defi-settlement-scratch`
  (AA, Aave and CLMM guest diagnostics), `proofs/*` draft harnesses, and the
  `fixtures/chain184-*` inputs.

The second merge resolved four conflicts:

- `crates/ranvier-aptos-executor/Cargo.toml`: both dev dependencies stay,
  `aptos-jellyfish-merkle` from `main` and `aptos-resource-viewer` from the
  branch.
- `crates/ranvier-aptos-executor/src/wire/general_user_output.rs`: the branch
  version stays, which turns the TAO supply checks into the public
  `check_tao_supply` API over `chain184_sparse_alpha`. The
  `tao_supply_diagnostics` test module that `main` added held the same helpers
  and tests that this branch already runs against the real API.
- `docs/audit/DEFI-AUDIT-SCOPE.md` and
  `docs/design/SETTLEMENT-GUEST-GENERALIZATION.md`: `main`'s archive framing
  and SPDX headers.
- `docs/chain184-strict-zero-genesis.md`: `main`'s historical framing and
  digest table combined with the branch's `draft_genesis_module_audit`
  section.

## 2. Skipped drafts

Skipped by the brief: `archive/*`, `diagnostics/*`, `research/*` (except #208's
settlement study, which is documentation the branch needs), and **#277**
(`experiment/native-prologue-epilogue`), which #292 flagged as changing the
canonical payment guest default.

Skipped for a concrete reason on this branch:

| PR | Reason |
| --- | --- |
| #224 `feat/publish-evidence-commit`, and the stack that depends on it (#235, #236, #257, #261) | Its `[patch."https://github.com/aptos-labs/aptos-core"]` section points `aptos-vm` at `../../.chain184-guest/aptos-vm`, which does not exist in the repository. Merging it would replace a patch that resolves with one that cannot, breaking the executor for every crate in the workspace. Needs the guest patch tree to land first. |
| #281, #276, #275, #267, #265, #255, #253, #249, #241, #238, #229, #228, #226, #220, #219, #217, #205-adjacent experiments | Left open: overlapping experiment line that supersedes or is superseded by the drafts above; merging them together would put two incompatible `wire.rs` layouts in one tree. Each remains available for its own branch. Most of these, including #229, #267, #226, #219 and #220, have since reached `main` through their own PRs. |
| #285, #280, #287, #288 | v3 guest diagnostics; no lending, wallet, or AMM code. |
| #294, #232, #233 | Documentation-only PRs; #294 is a non-draft docs change to `main` and is better merged upstream on its own. It has since been merged. |

## 3. Implemented gaps

### 3.1 Lending coordinator with a TaoCoin fee path (#190, after #195)

- `move-profiles/defi-lending/` is a new local package:
  - `oracle_guard.move` pins `MAX_AGE_SECS = 60` and `MAX_DECIMALS = 6` and
    aborts on zero, future-dated, stale, or over-precise prices.
  - `coordinator.move` is the signed lifecycle: one coordinator per account,
    exclusive deadline against chain time, 75% max LTV, 80% liquidation
    threshold, 5% bonus, SHA3-256 chained receipt per applied entry. The risk
    math (`health`, `max_ltv`, withdrawal coverage, liquidation seizure) runs
    through `mul_div`, which computes `floor(a * b / c)` over a `u256` product
    because a 10^18 collateral at a 10^18 price overflows `u128` before the
    threshold and `HEALTH_SCALE` are applied. A liquidation converts the repaid
    debt into collateral units at the observation price,
    `seized = applied * (BPS + bonus) * 10^decimals / (price * BPS)`, and caps
    the repayment at what the remaining collateral covers, so a liquidator can
    never take more collateral than the position holds.
  - `lending.move` exposes `supply`, `borrow`, `repay`, `withdraw`,
    `liquidate`, and `close`; each takes `Coin<CoinType>`, requires the flat
    `ENTRY_FEE`, deposits it to the protocol account, then applies the action.
    On chain 184 the client passes `0x1::tao_coin::TaoCoin`, so the entry fee is
    paid in the same coin the framework burns for gas.
- `crates/ranvier-core/src/lending.rs` is the executable reference model of the
  same rules, including atomic entries (an aborted entry charges no fee and
  records no receipt), the 256-bit `mul_div` the Move side mirrors with a native
  `u256`, and receipt-chain verification.
- `crates/ranvier-core/tests/lending_lifecycle.rs` holds 14 integration tests:
  full lifecycle, receipt chain, tampering, stale/future/zero price, LTV,
  withdrawal coverage, liquidation gating and seizure conversion, the 10^18
  scale-invariance and liquidation-cap cases, `mul_div` exactness, deadline, and
  close rules.

### 3.2 Wallet-authorized DeFi actions (#191 / #291, after #246)

- `crates/ranvier-core/src/keccak256.rs` is a dependency-free Keccak-256 with
  published vectors (`""`, `"abc"`, 1000 bytes) and rate-boundary checks.
- `crates/ranvier-core/src/eip712.rs` is the typed-action schema that extends
  the transfer-only wallet to Aave `Supply`, `Borrow`, `Repay`, `Withdraw`,
  `Liquidate`, and CLMM `AmmSwap`. Domain salt commits the instance and the
  authenticator module; the signed `aptosDigest` binds the Aptos envelope;
  display strings are signed and cross-checked against exact decimals.
- `crates/ranvier-core/tests/eip712_vectors.rs` holds six cross-implementation
  tests against `tools/eip712_reference.py`, an independent Python
  implementation: domain salt, separator, all six type hashes, all six digests,
  plus negative controls (domain change, type-hash change, field mutation).
- `tools/eip712_reference.py` is the independent reference, runnable with
  `python3 tools/eip712_reference.py`.

Signature recovery (low-S, `v` in 27 or 28, EOA match) stays where it already
is: the native authenticator and admission in `wire::chain184_wallet` from #246.
This adapter decides what the wallet shows and what the digest commits to, not
who signed it.

### 3.3 CLMM AMM beside lending and wallet (#189)

- `move-packages/ranvier-clmm` is unchanged and still builds its Python
  reference: `cd tools/clmm-reference && python3 -m pytest` returns 14 passed.
- Aave and CLMM share the same oracle discipline: `defi_local::price::is_stale`
  and `local_oracle::read_fresh` (existing), mirrored by `oracle_guard` in the
  lending package, so a stale feed aborts a swap and a supply in the same way.
- The `AmmSwap` typed action uses the same domain, digest binding, and display
  checks as the Aave actions, so one wallet surface covers both.

## 4. Verification on this host

Run on 2026-12-08 against the merge commit that brings `main` to `ccafd009`,
and re-run the same day after the overflow-safe health factor and the
collateral-denominated liquidation seizure.
The workspace gates ran on Rust 1.90.0, which is the `rust-version` the
manifests declare. The executor gate ran on stable Rust 1.100.1 because its
lockfile pins `sp1-lib 6.10.0` / `sp1-zkvm 6.10.0`, which require 1.91.1 or
later; that pin is inherited from `main`. The host has no system C toolchain,
so builds used the `zig cc` driver wrappers and `zig ar` for the C build
scripts.

| Command | Result |
| --- | --- |
| `cargo check --workspace --all-targets` | passes, one pre-existing warning (`unused import: Sha256` in `crates/ranvier-core/tests/tao_statement_wire.rs`) |
| `cargo test --workspace` | 24 suites, 287 passed, 0 failed, 1 ignored |
| `cargo test -p ranvier-core --test lending_lifecycle` | 14 passed |
| `cargo test -p ranvier-core --test eip712_vectors` | 6 passed |
| `cd crates/ranvier-aptos-executor && cargo check --lib` | passes, one warning from the local `keccak` and `tiny-keccak` patch crates (dead code) |
| `cd python && python3 -m pytest` | 195 passed, 12 skipped (`bittensor` not installed) |
| `cd tools/clmm-reference && python3 -m pytest` | 14 passed |
| `python3 tools/eip712_reference.py` | prints the pinned vectors |
| `python3 tools/check_move_structure.py move-profiles/defi-lending move-packages/ranvier-clmm move-profiles/defi-local move` | 35 files, 0 problems |

Not verifiable here, and not claimed:

- **Move compilation.** No `aptos` CLI or Move compiler on the host, and the
  materialized Ranvier framework is not present. `move-profiles/defi-lending`
  and its tests are reviewed by reading only; `move-packages/ranvier-clmm` Move
  tests (`aptos move test`) were not run. What did run is
  `python3 tools/check_move_structure.py move-profiles/defi-lending
  move-packages/ranvier-clmm move-profiles/defi-local move` returning 35 files
  and 0 problems (balanced delimiters, no merge markers, module/script
  declaration, no duplicate functions). It is not a parser or a type checker.
- **Executor unit tests.** `crates/ranvier-aptos-executor` is excluded from the
  workspace. `cargo check --lib` on it passes, so every merged conflict in
  `wire.rs`, `chain184_batch.rs`, and `Cargo.toml` type-checks against the
  pinned `aptos-core`. `cargo test --lib` was not re-run in this pass; on the
  previous pass it could not link, because the `aptos-cached-packages` build
  script exceeds the host's 512 MiB maximum file size (`ld.lld: error: ...
  File too large`). The host still enforces that cap (`ulimit -f` is 524288
  KiB). CI runs the standalone executor suite with `CARGO_PROFILE_TEST_DEBUG=0`
  and `--tests`, which keeps the test binaries under the cap. The lending
  lifecycle test runs over the reference model in `ranvier-core`, not inside
  the VM.
- **SP1 zkVM guest and Groth16 proving.** `proofs/minimal-amm-groth16-local`
  needs the SP1 toolchain and a prover; nothing in this branch was proven or
  published, and no proof artifacts were regenerated.
- **EVM contracts.** `contracts/aptos-jmt` and `contracts/v3-settlement` need
  Foundry (`forge`), which is not installed; the Solidity tests were not run.
- **Testnet.** No publish, no transaction, no funded key. The HTTP acceptance
  path from #214 was not exercised end to end here; the workflow runs it.
- **Hosted CI.** The `Verify Ranvier` workflow does not start on this account
  right now. Both jobs fail within three seconds with no runner assigned, and
  every recent run on every branch, including documentation-only branches,
  fails the same way. The results above are local.

## 5. Still open for a follow-up

1. `#224` and its stack need the `.chain184-guest` patch tree; then #235, #236,
   #257, and #261 can be replayed on top of this branch.
2. Move toolchain in CI for `move-profiles/defi-lending`. The current workflow
   already compiles and tests `move`, `move-profiles/defi-local`,
   `move-profiles/ethereum-typed-actions`, the local Aave packages and
   `move-packages/ranvier-clmm`, but not the lending package.
3. Wire `eip712::Action` into `wire::chain184_wallet`'s admission so a signed
   DeFi action reaches a Move entrypoint, once the guest profile admits one.
4. Move from the coordinator mock to the Aave port's `supply_logic` /
   `borrow_logic` / `liquidation_logic` with a real reserve and interest model.
