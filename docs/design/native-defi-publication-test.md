# Native DeFi publication acceptance

The native HTTP and durable ledger payment acceptance fixtures start after the
payment module has been published. They do not show whether an ordinary account
can publish a DeFi package and call it through these interfaces.

The generic native batch decoder checks the parent, chain, execution profile,
and canonical signed transaction encoding; it does not itself restrict payloads
to the fixture payment entry. The VM and profile checks remain authoritative.
The fixture-only payment projection uses a separate allowlist and is not the
generic ledger admission path.

Acceptance must exercise actual signed package publication and a subsequent
application call, validate transaction statuses and resulting state, and compare
the durable ledger and HTTP receipts to independent native execution. Local test
execution does not establish public deployment, settlement, or proof support.

## Local acceptance

First build the four CLMM artifacts as described in the [CLMM execution profile](../evidence/clmm-execution-profile/README.md#reproduction). The staging helper and test accounts are local fixtures, not production deployment tooling. The publisher is provisioned directly into the synthetic parent at the fixed compiled address with a deterministic non-genesis key; the swap caller has a distinct, key-derived address. This does not test on-chain account creation. With a fresh, nonexistent export directory, run the same example with `RANVIER_CLMM_EXPORT` set and the four build-directory arguments shown there. The export starts before the first publication and contains the signed transactions, the independently executed output for each transaction, and every expected head. The exporter rejects any failed transaction and checks that the swap changes the observed pool state and balances.

```sh
RANVIER_CLMM_EXPORT=/absolute/path/to/new-export \
  cargo run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml --example clmm_rollback -- \
  move-profiles/defi-local/build/RanvierDefiLocal \
  move-packages/ranvier-clmm/build/RanvierCLMM \
  move-profiles/clmm-rollback-fixture/build/CLMMRollbackFixture \
  <staging-build-directory>
cargo +1.90.0 build --locked -p ranvier-node --features aptos-backend --bins
python3 tools/native_defi_acceptance.py target/debug/ranvier-native-http /absolute/path/to/new-export
```

The acceptance script submits each step to a fresh durable ledger and separately to three HTTP roles, compares complete output BCS and expected heads, then compares the full final ledger snapshots with the native execution baseline. It requires both the staged CLMM publication and swap steps. A failed acceptance is not evidence that publication is supported.
