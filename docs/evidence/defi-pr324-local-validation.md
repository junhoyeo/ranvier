<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# PR #324 local validation

Validated on an Apple Silicon Mac on 2026-12-08, after integrating main
`f7cbf0b1` and correcting the lending/receipt regressions. Toolchains:
Rust 1.97.1, Aptos CLI 7.11.1, SP1 6.10.0 RV64, Foundry 1.5.1.

## Fixes exercised

- Lending compiles under the pinned Move toolchain; fee entry arguments are
  signer-owned `u64` amounts, with a minimum 1,000-unit fee.
- Rust errors preflight arithmetic, cumulative fees and sequence overflow
  before mutation. Supply and dust-price liquidation regressions now preserve
  the entire coordinator state.
- Rust and Move share SHA-256 receipts, zero32 predecessor, fixed-width LE
  encoding, oracle update time and resulting phase. Eight Python-generated
  vectors are checked against actual lifecycle operations in both languages.
- Both oracle defaults allow at most six decimals.
- Restored the epoch-event and immediate-keyless-prestate output guard tests.
- CI now checks receipt vectors and compiles/tests the lending package.

## Completed checks

| Check | Result |
| --- | --- |
| Rust workspace, locked/offline | 292 passed, 0 failed, 1 ignored |
| Lending lifecycle, within workspace | 19 passed |
| EIP-712 cross-implementation vectors | 6 passed |
| Aptos lending tests and compile | 13 passed; compile succeeded |
| CLMM Move tests and compile | 393 passed; compile succeeded |
| Local DeFi / typed-action Move tests and compile | 5 / 4 passed; both compile |
| Independent receipt generator `--check` | Eight vectors match |
| Standalone Aptos executor, `--lib --tests -- --test-threads=1` | 135 passed, 0 failed, 8 ignored |
| Python suite | 195 passed, 12 skipped because `bittensor` is absent |
| `contracts/tao-proof`, offline Forge | 53 passed, 3 skipped |
| `contracts/v3-settlement`, offline Forge | 27 passed |
| Ed25519 RV64 build and interpreter | Fresh ELF; valid input matches Python SHA3 output; signature/raw/scalar mutations reject |
| SHA3 Move-native RV64 build and interpreter | Ten boundary vectors match retained independent expectations; wrong expected digest rejects |
| Deployed real Groth16 wrapper on loopback Anvil | Tracked payment proof accepted; altered public bytes and proof both revert `ProofInvalid()` |

Executor tests run serially as in CI. Parallel execution can make the existing
process-global cache-miss diagnostics interfere. Ignored/fixture-dependent
checks are not claimed as executed. Three Forge cases require external AMM or
issuance artifacts and were skipped. The payment Forge and Anvil tests use a
genuine historical proof, not a mock verifier.

## Scope and remaining validation

The full batch draft cannot build from this checkout: its manifest points at
missing `.chain184-guest/aptos-block-executor` and related local patch sources.
The component manifests and precompile overlays unchanged from merged #325
retain that PR's separate RV64 matrix evidence; this report does not relabel
those historical runs as a full-VM build on #324.

Anvil is a local EVM regression, not a new Subtensor settlement or finality
proof. The frozen payment ELF and proof do not prove lending execution or the
future general v3 guest. Fresh proof generation is reported separately when
completed; the validation table above only claims verification of the retained
proof. No new lending or generic-v3 Groth16 proof is claimed.

The production target is one serial, transaction-kind-agnostic Move VM guest
plus a lightweight recursive aggregator (#326). Authenticated v3 boundary
accounting, DA/forced ranges, publication provenance and exits remain separate
qualification requirements. The completed private v2 #205 settlement and
40,000-rao payout are historical evidence, not a v3 deployment qualification.

Hosted Actions are blocked by account billing. These are local results.
Raw logs and attempt receipts remain machine-local under
`ranvier-worktrees/defi-pr324-evidence`; private proof inputs are not committed.
