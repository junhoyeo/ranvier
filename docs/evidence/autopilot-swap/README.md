# Signed strategy swap replay

One private Move-ledger trade initiated in Chrome through the paired app with a disposable signing wallet. This is a different transaction from the website's archived policy proof. The wallet granted a budget of 1,000 tUSDC with a 100 tUSDC cap and a 50 bps price limit. The agent's first signed swap exchanged **100 tUSDC for 0.00124937 tBTC** (minimum 0.00124375) and advanced the action nonce from 0 to 1.

From the repository root after [building the runtime](../../../tools/autopilot/README.md#move-execution-receipts-and-token-reserves):

```sh
python3 tools/autopilot/replay.py --native-only
python3 tools/autopilot/replay.py
python3 tools/autopilot/replay.py --verify-proof
```

The first command independently reconstructs the exact singleton batch from `parent.bcs` and `signed-transaction.bcs`, re-executes it, compares `output.bcs` and reconstructs the expected [282-byte statement](../../../proofs/autopilot-execution/README.md#public-abi-282-bytes). The second also executes the SP1 guest over the three input frames and requires byte-for-byte agreement. No keys, API, gas or funding are needed. The third command also verifies the [SP1 SDK proof](sp1-execution.bin), checks the [public receipt](verified-execution.json) and verifies its 356-byte seal with the stock Solidity verifier on a disposable Anvil. Build the Foundry verifier as shown below first. No proof generation is required.

| Observed value | Identifier |
| --- | --- |
| Signed transaction SHA-256 | `6dda56580698b3e0b6ca70d685aaca7265259140dac416c806becbf146e82cbc` |
| Native output SHA-256 | `274cd0ac213cb808fa15f3ad2e941f73ac2d68ce7b91e88174686a6946389e26` |
| Public statement SHA-256 | `224b14818d6eaaceb391262cf347e6747449795c644c16d892df0c01dc50afff` |
| Guest ELF SHA-256 | `2981164a4b90a56aa3d74ed9ad89463cc2affbd1f64bffa71d685f9bdbc920f9` |
| SP1 program key | `0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8` |

The CPU run took 12,016 seconds including setup. The supervisor recorded exit code 0 and unchanged inputs. The Anvil ledger applied transaction `0x7af54cb108df797415c279dce3d0879e8c16a9afa9d0a5cfa1011ca7f67a748f`. The isolated Subtensor verifier accepted the signed execution proof in block 781, and its separate test market applied the same fill in block 786. Both ledgers reported 19,900 tUSDC, 0.06124937 tBTC and action nonce 1. The [execution chain record](private-execution.json) authenticates both calls at GRANDPA checkpoint **1024** (`0x336a5132abe2fd5cb6ff3f08cbdb46bdb71ae5db6ce2da6e8d7408d9feb8d75f`). The [parent and target witnesses](execution-finality/) also establish the contract code and balance changes. The market maker finished with 100 tUSDC and 0.29875063 tBTC.

The [Forge test](../../../contracts/tao-proof/test/AutopilotExecutionProof.t.sol) exercises the actual execution proof against a funded test-token reserve and a separate chain-42 registry. It checks rejection of wrong public values, altered seal, missing maker funding and replay. The owner and maker withdraw the exact post-trade balances, draining both test tokens. This reserve exercise is a contract test, separate from the private chain ledger.

## Wallet deposit, scheduled order and withdrawal

[Open the recorded trade](https://ranvier-network.vercel.app/app/#funded) or download its [execution proof](funded-execution.json) and [public lifecycle report](funded-lifecycle.json). These are a **different** signed Move transaction and an isolated Anvil ledger. The browser test used disposable test wallets and real token approvals. One wallet signed a 100 tUSDC mandate, deposited 20,000 tUSDC and 0.06 tBTC, and saw a 500 tUSDC request abort with `E_TRADE_CAP` and no budget consumption. The agent made one 100 tUSDC purchase after logout. The second wallet never funded a reserve or spent its budget.

| Action | Chain / block | Result |
| --- | --- | --- |
| Maker and owner deposits | Anvil 8 and 21 | 20,000 tUSDC and 0.36 tBTC, including 0.30 tBTC maker liquidity |
| Agent execution | Move `0xaf645b3e…d096e` | 124,937 tBTC units for 100 tUSDC, above the minimum 124,375 |
| Automated settlement | Anvil 23 | `0xef48adb22f101a9799968c89221082e93b7d209490e5799adcfedf9de0890589` |
| Owner withdrawal | Anvil 25 | 19,900 tUSDC and 0.06124937 tBTC |
| Maker withdrawal | Anvil 26 | 100 tUSDC and 0.29875063 tBTC; both reserve balances zero |

The supervisor recorded 11,845 seconds, exit code 0 and unchanged inputs. The SDK, Solidity and browser verified the 282-byte RVAE statement and 356-byte seal. Chrome checked the settlement through the wallet, recovered the owner's balances and rejected duplicate claims. The [lifecycle checker](../../../tools/autopilot/funded_lifecycle.py) matched the deposit and withdrawal calls, token transfers, claim amounts and both supplies. Run `python3 tools/autopilot/verify.py docs/evidence/autopilot-swap/funded-execution.json --kind execution` to independently check the Move proof. Only the original Anvil history can confirm the local settlement and payouts; they are not part of the SP1 statement.

This trial used the earlier reserve contract. The original wallet grant, denial and trade were independently replayed, but the initial Move test mints had not been retained (`journal.testFundingReplayed: false`). The two Anvil deposits were verified separately. The trial predates independent grant registration on Anvil; the following replay checks that newer path.

### Replay with a registered grant

[Mandated replay](mandated-replay.json) and [the two-sided lifecycle](mandated-lifecycle.json) cover a separate, disposable Anvil deployment. The test registered the original consumed EIP-712 grant for the first archived swap (`0x6dda5658…2cbc`). Anvil's local test controls acted as the fixture owner for token funding and withdrawal. This does not claim a new wallet signature. The two funding calls were in blocks 8 and 13, settlement in 15, and owner and maker exits in 17 and 18. The two balances add to the initial fixed supply: 20,000 tUSDC and 0.36 tBTC. Neither token remained in the reserve.

The browser re-read the registration, settlement and deployed code at block 15 after both exits and an Anvil restart. Both worker modes also restored a deliberately interrupted receipt in disposable copies of the execution journal without moving the chain past block 18. To check the Move proof without that chain, use [Verify a saved swap](https://ranvier-network.vercel.app/app/#verify) or run `python3 tools/autopilot/verify.py docs/evidence/autopilot-swap/mandated-replay.json --kind execution`. Only the Move statement and seal are independently verifiable from that file. The local transaction references are observations, not public inclusion proofs. The [operator instructions](../../../tools/autopilot/README.md#verify-a-downloaded-receipt) describe how to reproduce the checks on your own ledger.

The supplied snapshot includes the lab clock, local market and published code. It does not establish a finalized chain predecessor. The fixture has no real-world funds or claims.

## Verify the private policy settlement offline

A separate test trade (`0x319e…8c33`) has a [real Groth16 policy proof](private-finality/verified-swap.json) and [two authenticated events](private-policy.json) on one isolated Subtensor history. The signed call to `record` was included in block 32. The `settlePolicy` call in block 290 applied that commitment for 100 tUSDC and 124,937 tBTC base units. Both were covered by the private GRANDPA justification at block **512** (`0xbc8c8f6f204941c9c5a802bfc2e356f834de68f22303f1cf29a8651a3b7ba1fa`). The earlier direct registration in block 14 on a different registry is RPC evidence only.

From the repository root, with the pre-fetched dependencies, Foundry and `uv`:

```sh
forge build --offline --root contracts/tao-proof src/AutopilotNativeReceipts.sol src/AutopilotNativeMarket.sol upstream/src/v6.1.0/SP1VerifierGroth16.sol
cargo build --locked --offline --manifest-path qualification/subtensor-frontier-receipt/Cargo.toml --bin subtensor-frontier-receipt-qualification --target-dir target/autopilot-frontier
cargo build --locked --offline --manifest-path qualification/subtensor-trie-proof/Cargo.toml --bin read_proof --target-dir target/autopilot-frontier
uv run --offline tools/autopilot/verify_archive.py --kind execution
uv run --offline tools/autopilot/verify_archive.py --kind policy
```

For each run the verifier independently checks the Groth16 seal on a disposable loopback Anvil, reconstructs the exact call data and checks both signed transactions, Frontier receipts and logs against the appropriate [execution](execution-finality/export.bin) or [policy](private-finality/export.bin) export. The compact captures replace repeated copies of one trie node with `@spec-498`. Verification restores that exact [runtime](../../../qualification/subtensor-grandpa-finality/fixtures/subtensor.wasm) after checking its SHA-256. No running Subtensor node, submission credentials or external RPC are needed.

This is a single development authority on chain 42. The [verifier's limits](../../../qualification/subtensor-frontier-receipt/README.md) apply. The verifier uses the authenticated parent and target roots to read the registry commitment and the market's packed balances, counters, risk terms, settlement flag and pinned root. It checks EVM runtime code against freshly compiled templates, including the constructor-bound verifier, board, market type, operator, vault, owner and agent. These checks do not establish Move parent ancestry, public-chain consensus or redemption.

To check either example without a local build, open the [signed execution](https://ranvier-network.vercel.app/app/#execution) or [policy receipt](https://ranvier-network.vercel.app/app/#proof) and select **Verify proof and settlement**. The browser verifies the two transactions and storage proofs against the code hashes in the pinned archive. Use the CLI above to additionally reproduce those hashes from source.
