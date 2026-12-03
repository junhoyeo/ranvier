# Ranvier TaoCoin framework · local TEST only

This release replaces the default gas coin for a **new local genesis**. It is not an upgrade of an AptosCoin ledger. It has no bridged funds, faucet service, public deployment, or signing endpoint. Do not use the deterministic fixture accounts on a funded network.

## Build

Use Python 3, Git, and the native executor’s documented Rust 1.90.0 toolchain and build dependencies. Supply an Aptos Git checkout containing `e33e3c1b9e8c4780b488df66fed58ee990de8b16`; the materializer reads the commit object, not working files or HEAD. Use a **new** output path. Reuse your existing `CARGO_TARGET_DIR` when available.

```sh
python3 tools/materialize_taocoin_framework.py --upstream /path/to/aptos-core \
  --out /tmp/ranvier-taocoin-test --compile
```

The command verifies two SHA3-256 checksums against `checksums.json`: the sorted, path-relative source manifest (includes `LICENSE`), then `ranvier-test.mrb` (BCS `aptos_framework::ReleaseBundle`). Failure is not a qualified build. No machine-specific source directories are serialized in the bundle. The pinned compiler builds all six upstream `Head` packages in dependency order. As upstream, only `aptos-experimental` uses the latest experimental language. Omit `--compile` for sources only. Dependent local Move packages can use `RanvierFramework = { local = "/tmp/ranvier-taocoin-test/aptos-move/framework/aptos-framework" }`. The source snapshot contains the package manifests and `sources`, not the upstream test suites or documentation.

## What is changed

- `local-test.patch` names all five Aptos-derived packages `RanvierStdlib`, `RanvierFramework`, `RanvierToken`, `RanvierTokenObjects`, and `RanvierExperimental`. `MoveStdlib` keeps its upstream name. The patch changes the coin metadata to **Tao Coin / TAO / 9 decimals**, and replaces the unlimited core-resource faucet grant in the test-genesis entry point. The publisher at `0xa11ce` starts at zero. The local sponsor at `0x3c52b58f3afaeec111bfa14981a0ab8fbee70751534f14f37d6f9b9d673943de` receives `1_000_000_000` raw units (one test TAO). Validator allocations still come from the pinned genesis host. Temporary framework mint authority is removed by genesis after validator initialization; core resources gets no `MintCapStore` or delegation rights. Stake and transaction-fee modules retain the capabilities needed by this **unbacked test policy**.
- The materializer renames the **exact identifiers** `aptos_coin` and `AptosCoin` only in `coin-references.json` and rejects changes to that inventory. This includes the runtime type-name literal in `coin.move`; it does not rename `initialize_aptos_coin`, ABI resource names such as `AptosCoinCapabilities`, Move native registries, or the upstream `aptos_framework` alias. Both address aliases resolve to the same address. There is **no** deployed `0x1::aptos_coin` compatibility module.
- The primary FA at `0xa` is the paired representation of `0x1::tao_coin::TaoCoin`, not another default currency. `coin::create_pairing<TaoCoin>` recognizes the full type name and creates the sticky metadata object. Ordinary coin types retain their own named metadata objects. Alpha is not a framework gas type.

## Package names versus on-chain identifiers

New Move sources can use `ranvier_std` and `ranvier_framework` (both `0x1`), `ranvier_fungible_asset` (`0xa`), `ranvier_token` (`0x3`), `ranvier_token_objects` (`0x4`), and `ranvier_experimental` (`0x7`) when depending on the respective packages. They are compile-time aliases, not extra accounts or modules. The `aptos-*` directory names match the pinned release builder’s package paths. They are not the names in the published package registry.

The pinned host’s [`publish_framework`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/vm-genesis/src/lib.rs#L1156) iterates over the release packages and reads each address from compiled modules. It does not require any of the five old package names. Host **module and function IDs** are different: the same file binds `GOVERNANCE_MODULE_NAME` to `aptos_governance` and calls `genesis::initialize_core_resources_and_aptos_coin` by its literal name. We preserve these entry points, and public module IDs like `0x1::aptos_account` and `0x4::aptos_token`, to keep existing payloads and link dependencies valid. Fields such as `storage_fee_refund_octas` and internal `aptos_*` source aliases also remain; renaming them is unnecessary for a package rename. Native registrations and upstream license/source references are unchanged.

## Fee and compatibility audit

| Path in the pinned framework | Local TEST behavior |
| --- | --- |
| `transaction_validation.move`, including the sponsored prologue and epilogue | The balance check uses the **gas payer**, not necessarily the sender. Coin path: `is_balance_at_least<TaoCoin>`. FA path: `aptos_account::is_fungible_balance_at_least`, at the payer’s primary store for `0xa`. |
| `transaction_fee.move`, `aptos_account.move`, `coin.move` | A positive net fee burns TaoCoin via its coin capability or paired FA burn reference. A net refund mints TaoCoin via the framework refund capability and deposits to the payer. No Alpha is debited. |
| Storage fee statement and VM gas schedule | `total_charge_gas_units × gas_unit_price − storage_fee_refund_octas` is the signed net charge in **raw rao**. The storage charge is already included. The upstream `octas` field names are serialization/ABI vocabulary; the raw integers are not rescaled. Gas units are not currency. |
| Staking, governance, vesting, account transfer, experimental packages | Default coin type references follow TaoCoin. Raw stake thresholds, share scales, gas prices, and host fixture amounts are not multiplied by 10. Upstream whole-APT illustrations and unit-test comments are not Ranvier economic parameters. |
| Rust host and external tooling | The pinned VM and Block-STM are unchanged. The host still calls the original `genesis::initialize_core_resources_and_aptos_coin` ABI. Upstream Rust `AptosCoinType`/`CoinInfoResource` helpers, wallets, and indexers that assume APT or eight decimals do **not** identify TaoCoin; use the actual type tag or the paired metadata and verify chain state. |

Fee burn does not create revenue, custody collateral, or an L1 claim. An excess refund is a test mint, not a funded refund. A future funded policy needs separate reserves, fee accounting and supply rules; it cannot inherit test minting, staking rewards, or a burn-plus-credit scheme. Passing these build checks does not activate such a policy or qualify a public chain. Genesis and signed transaction replay are separate verification steps.
