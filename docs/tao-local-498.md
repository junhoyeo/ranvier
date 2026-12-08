# Subtensor 498: native TAO precision and local custody

**Local runtime result, not a funded bridge.** This fixture measures how much value reaches Solidity, how many native rao actually move, and whether a fixed-recipient FIFO can return exactly its original principal. It has no proof verifier, L2 mint authority, settlement role, recovery role or public intake. Do not deploy or fund it.

**In short.** This note answers: when EVM value is sent to a contract on Subtensor runtime 498, how much native TAO actually moves, and can a fixed-recipient FIFO hand back exactly the principal it received? On a private development chain, Solidity saw the full wei amount while the native account gained only whole rao, so the fixture rejects any deposit that is not a multiple of 10^9 wei. Two deposits (100000 and 100001 rao) were queued and returned exactly, in order, and a deliberate outer revert rolled native balances and contract state back together. This is a local measurement of exact principal transport only; nothing here mints, proves or redeems an L2 balance.

*Last verified against commit `63def1e`: the reproduce commands, the Wasm SHA-256 and the digest-pinned image match `contracts/tao-local/qualification/run.py`, and `forge build --offline --root contracts/tao-local` produces the artifact the script reads. The Docker run itself was not repeated.*

## What crossed the runtime boundary

On a fresh private development chain, `200000000000001` EVM wei reached the payable probe as `msg.value == 200000000000001`, while the native account gained **200000 rao**, the same native amount as for `200000000000000` wei. The signed outer transaction VALUE was **not truncated before Solidity saw it**. The probe lives at a different address from the fixture holding the book. Its assets never covered the book.

At entry, the fixture rejects zero and `msg.value % 10**9 != 0` *before* converting to raw rao. It checks the quotient fits `uint64`. `1` wei and `100000000000001` wei reverted without changing vault, recipient, queue or book. There is no rounding, dust carry, or balance-difference-based beneficiary selection. A plain transfer is not a queued deposit.

| Operation | Native vault (rao) | Pending book (rao) | Native recipient (rao) |
|---|---:|---:|---:|
| Start | 0 | 0 | 0 |
| Enqueue 100000 | 100000 | 100000 | 0 |
| Enqueue 100001 | 200001 | 200001 | 0 |
| Return entry 0 | 100001 | 100001 | 100000 |
| Return entry 1 | 0 | 0 | 200001 |

The two inputs remain in the array. The cursor advances rather than deleting entries. Before the first return, entry 1 was refused; after both returns, its replay was refused. A signed outer revert after the first payment and cursor advance rolled both native accounts, the cursor and the book back together; the parent-state call replay reached `AfterExactReturn()`. Only the two observed deposits were paid, to the fixed disposable recipient. This checks exact principal transport, including depleting the book, not the creation or extinguishment of an L2 entitlement. Native balance reads use [`getFreeBalance(bytes32)`](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/balance.rs) on the actual runtime-mapped `AccountId32` at each manually sealed head. Do not substitute Solidity `address.balance` for native free balance: [Frontier `account_basic`](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/frame/evm/src/lib.rs#L1175-L1192) queries reducible balance with `Preservation::Preserve`, not total free balance. Free balance in turn does not prove spendability under every lock or recipient state. Both sides are measured on payout; any short transfer reverts. The driver pays L1 execution charges separately. The report keeps its nonprincipal native balance change separate from the Ethereum receipt gas fields; neither belongs to the deposit book.

## Separate TAO and Alpha books

* **New test genesis only:** 1 raw `0x1::tao_coin::TaoCoin` = 1 rao; nine decimals. Test balances have no L1 redemption rights. Under the pinned test epilogue, signed net payer cost in raw units is `total_charge_gas_units * gas_unit_price - storage_refund_raw`. A positive net charge extinguishes test TaoCoin. A negative net charge uses the test refund mint path. Storage charge is already in total charge; do not add it again. Neither outcome books revenue, creates an L1 claim, or changes Alpha. This L1 fixture does not test Move execution.
* **Reserved design, not implemented:** A future funded instance must authenticate a single deposit consumption, a single corresponding representation, and an actual burn before paying a single immutable withdrawal. Its proof must bind the chain, instance, asset, amount, queue index, recipient and consumed state. Distinguish pending deposits, outstanding represented supply (including fee and reserve accounts), and burned-but-unpaid withdrawals. Each rao belongs to at most one of these liabilities; vault surplus is not mint authority. Prove that their sum stays covered by native custody and reconcile transitions against the L1 FIFO. The local return function must **not** exist on a funded instance.
* **Funded fees:** distinct policy and genesis/settlement instance. Debit earned TAO once and credit the specified protocol fee account *within* represented supply. Keep refundable storage in a previously funded TAO reserve. Never both burn and credit, mint an unfunded refund or reward, or use an Alpha debit for gas. The test burn cannot simply acquire a second beneficiary. Alpha remains a distinct service asset with separate custody, supply, and any service payment. No operator or DAO can assert an exit or extract the reserve.

**Funding remains blocked:** no authenticated full guest transition proving native deposits, L2 balances, net fees, burns and one-time exits for this instance; no proof-backed public verifier integration, force-processing or recovery qualification here. The local return is deliberately independent of settlement proofs. Never treat a native transfer receipt or executed test transaction as a redemption proof.

## Reproduce locally

Use the pinned `subtensor.wasm` release asset (SHA-256 `7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e`) and the ARM64 localnet Docker image pinned by digest in `run.py`. With both already available locally, run from the repository root:

```sh
forge build --offline --root contracts/tao-local
uv run --script contracts/tao-local/qualification/run.py /path/to/subtensor.wasm /tmp/new-tao-report.json
```

**Needed but not in this repository:** the `subtensor.wasm` release asset, the localnet Docker image (the script uses `--pull=never`, so it must already be present), a running local Docker daemon, Foundry with solc 0.8.30 available offline, and `uv` (it installs the script's one pinned dependency, `eth-account==0.13.7`). The script takes exactly two positional arguments, `WASM REPORT`. It reads `contracts/tao-local/out/TaoFixture.sol/TaoFixture.json`, so run `forge build` first with the default output directory, and it stops with `use a new report path` if the report file already exists.

The script accepts no endpoint or wallet. It uses a local Docker socket, `--pull=never`, `--network none`, no exposed ports, temporary storage, the unmodified development raw genesis with the release Wasm, and the public development fixture key. Before signing it checks the fresh genesis head, chain ID 42, zero peers, spec 498 and release `:code` hash. Only WASM and a generated chain spec are mounted read-only. Manual sealing is not public consensus. Runtime hash equality does not establish an independent source-to-Wasm build. Full local [transaction hashes, native snapshots and receipts](evidence/tao-local-498.json).
