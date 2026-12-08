# DeFi integration branch

Branch `feat/defi-integration` integrates the functional DeFi, wallet, and
publication drafts onto current `main` and fills the three gaps that had no
draft: the lending coordinator, wallet-authorized DeFi actions, and the AMM
check beside them.

This document records what came from which pull request, what was deliberately
left out, and what still cannot be verified on a sandbox host.

## 1. Merged drafts

Merged as merge commits onto `origin/main` (`56b524a2` at branch time):

| PR | Branch | What it adds | Note |
| --- | --- | --- | --- |
| #222 | `feat/exit-recipient` | Per-signer exit recipient registration, chain-184 v3 draft host, `move/sources/exit_recipient.move` | Brought its base `fix/audited-genesis-pin` (#210) with it. `Cargo.toml` conflict resolved by keeping the newer dependency set plus `ranvier-v3-vm-genesis`, without duplicating `aptos-vm-types`/`aptos-vm-environment`. |
| #223 | `feat/general-user-output` | Source-only general user output checks, TAO supply accounting, `wire/general_user_output.rs` | add/add conflict: took the PR's newer module, kept `main`'s `timestamp` reservation so the inventory is a superset. |
| #227 | `feat/aptos-exit-semantics` | Draft `AptosJMT` exit recipient contracts | Clean. |
| #274 | `feat/aptos-exit-balance` | Draft authenticated TaoCoin exit balance resolver | Clean. |
| #272 | `feat/v3-atomic-vault` | Draft private v3 atomic settlement and escape accounting | Clean. |
| #205 | `feat/publication-withdrawal-v2` | Unified publication withdrawal plan, issuance effects, `chain184_unified` | Conflicts in `Cargo.toml`, `wire.rs`, `chain184_batch.rs` resolved by keeping both the `main` per-output check and the PR's `reject_tao_authority_writes` (defence in depth), and keeping the PR's two new modules without duplicating `general_user_output`. |
| #246 | `feat/ethereum-wallet-native-admission` | Wallet-signed TaoCoin transfers on chain 184 through native admission (`wire::chain184_wallet`) | Conflicts in `Cargo.lock` (kept both `sha3` and `tiny-keccak`) and `wire.rs` (kept `general_user_output` and the new `chain184_wallet` module, still `#[cfg(not(target_os = "zkvm"))]`). Default profile and the four Ed25519 admission paths are unchanged, as #291 required. |
| #214 | `test/native-defi-publish-http` | CLMM publication/call coverage over the durable ledger and HTTP roles | Clean. |
| #208 | `research/defi-settlement-guest` | DeFi settlement guest investigation and evidence | Clean. |
| #216 | `feat/general-witness-capture` | Native transaction state witness capture | Clean. |

## 2. Skipped drafts

Skipped by the brief: `archive/*`, `diagnostics/*`, `research/*` (except #208's
settlement study, which is documentation the branch needs), and **#277**
(`experiment/native-prologue-epilogue`), which #292 flagged as changing the
canonical payment guest default.

Skipped for a concrete reason on this branch:

| PR | Reason |
| --- | --- |
| #224 `feat/publish-evidence-commit`, and the stack that depends on it (#235, #236, #257, #261) | Its `[patch."https://github.com/aptos-labs/aptos-core"]` section points `aptos-vm` at `../../.chain184-guest/aptos-vm`, which does not exist in the repository. Merging it would replace a patch that resolves with one that cannot, breaking the executor for every crate in the workspace. Needs the guest patch tree to land first. |
| #281, #276, #275, #267, #265, #255, #253, #249, #241, #238, #229, #228, #226, #220, #219, #217, #205-adjacent experiments | Left open: overlapping experiment line that supersedes or is superseded by the drafts above; merging them together would put two incompatible `wire.rs` layouts in one tree. Each remains available for its own branch. |
| #285, #280, #287, #288 | v3 guest diagnostics; no lending, wallet, or AMM code. |
| #294, #232, #233 | Documentation-only PRs; #294 is a non-draft docs change to `main` and is better merged upstream on its own. |

## 3. Implemented gaps

### 3.1 Lending coordinator with a TaoCoin fee path (#190, after #195)

- `move-profiles/defi-lending/` — new local package:
  - `oracle_guard.move` pins `MAX_AGE_SECS = 60` and `MAX_DECIMALS = 6` and
    aborts on zero, future-dated, stale, or over-precise prices.
  - `coordinator.move` is the signed lifecycle: one coordinator per account,
    exclusive deadline against chain time, 75% max LTV, 80% liquidation
    threshold, 5% bonus, SHA3-256 chained receipt per applied entry.
  - `lending.move` exposes `supply`, `borrow`, `repay`, `withdraw`,
    `liquidate`, and `close`; each takes `Coin<CoinType>`, requires the flat
    `ENTRY_FEE`, deposits it to the protocol account, then applies the action.
    On chain 184 the client passes `0x1::tao_coin::TaoCoin`, so the entry fee is
    paid in the same coin the framework burns for gas.
- `crates/ranvier-core/src/lending.rs` — the executable reference model of the
  same rules, including atomic entries (an aborted entry charges no fee and
  records no receipt) and receipt-chain verification.
- `crates/ranvier-core/tests/lending_lifecycle.rs` — 11 integration tests:
  full lifecycle, receipt chain, tampering, stale/future/zero price, LTV,
  withdrawal coverage, liquidation gating, deadline, and close rules.

### 3.2 Wallet-authorized DeFi actions (#191 / #291, after #246)

- `crates/ranvier-core/src/keccak256.rs` — dependency-free Keccak-256 with
  published vectors (`""`, `"abc"`, 1000 bytes) and rate-boundary checks.
- `crates/ranvier-core/src/eip712.rs` — the typed-action schema that extends
  the transfer-only wallet to Aave `Supply`, `Borrow`, `Repay`, `Withdraw`,
  `Liquidate`, and CLMM `AmmSwap`. Domain salt commits the instance and the
  authenticator module; the signed `aptosDigest` binds the Aptos envelope;
  display strings are signed and cross-checked against exact decimals.
- `crates/ranvier-core/tests/eip712_vectors.rs` — six cross-implementation
  tests against `tools/eip712_reference.py`, an independent Python
  implementation: domain salt, separator, all six type hashes, all six digests,
  plus negative controls (domain change, type-hash change, field mutation).
- `tools/eip712_reference.py` — the independent reference, runnable with
  `python3 tools/eip712_reference.py`.

Signature recovery (low-S, `v ∈ {27,28}`, EOA match) stays where it already is:
the native authenticator and admission in `wire::chain184_wallet` from #246.
This adapter decides what the wallet shows and what the digest commits to, not
who signed it.

### 3.3 CLMM AMM beside lending and wallet (#189)

- `move-packages/ranvier-clmm` is unchanged and still builds its Python
  reference: `cd tools/clmm-reference && python3 -m pytest` → 14 passed.
- Aave and CLMM share the same oracle discipline: `defi_local::price::is_stale`
  and `local_oracle::read_fresh` (existing), mirrored by `oracle_guard` in the
  lending package, so a stale feed aborts a swap and a supply in the same way.
- The `AmmSwap` typed action uses the same domain, digest binding, and display
  checks as the Aave actions, so one wallet surface covers both.

## 4. Verification on this host

| Command | Result |
| --- | --- |
| `cargo check --workspace --all-targets` | passes |
| `cargo test -p ranvier-core --lib` | 94 passed |
| `cargo test -p ranvier-core --test lending_lifecycle` | 11 passed |
| `cargo test -p ranvier-core --test eip712_vectors` | 6 passed |
| `cd crates/ranvier-aptos-executor && cargo check --lib` | passes (1 warning) |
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
  move-packages/ranvier-clmm move-profiles/defi-local move` → 35 files, 0
  problems (balanced delimiters, no merge markers, module/script declaration,
  no duplicate functions). It is not a parser or a type checker.
- **Executor unit tests.** `crates/ranvier-aptos-executor` is excluded from the
  workspace. `cargo check --lib` on it passes on this host, so every merged
  conflict in `wire.rs`, `chain184_batch.rs`, and `Cargo.toml` type-checks
  against the pinned `aptos-core`. `cargo test --lib` cannot link here: the
  `aptos-cached-packages` build script exceeds the host's 512 MiB hard file
  limit (`ld.lld: error: ... File too large`). The lending lifecycle test
  therefore runs over the reference model in `ranvier-core`, not inside the VM.
- **SP1 zkVM guest and Groth16 proving.** `proofs/minimal-amm-groth16-local`
  needs SP1 toolchain and a prover; nothing in this branch was proven or
  published, and no proof artifacts were regenerated.
- **EVM contracts.** `contracts/aptos-jmt` needs Foundry (`forge`), which is not
  installed; the Solidity tests from #227/#274/#272 were not run.
- **Testnet.** No publish, no transaction, no funded key. `#214`'s HTTP
  acceptance path was not exercised end to end.

## 5. Still open for a follow-up

1. `#224` and its stack need the `.chain184-guest` patch tree; then #235, #236,
   #257, and #261 can be replayed on top of this branch.
2. Move toolchain in CI for `move-profiles/defi-lending` and
   `move-packages/ranvier-clmm`.
3. Wire `eip712::Action` into `wire::chain184_wallet`'s admission so a signed
   DeFi action reaches a Move entrypoint, once the guest profile admits one.
4. Move from the coordinator mock to the Aave port's `supply_logic` /
   `borrow_logic` / `liquidation_logic` with a real reserve and interest model.
