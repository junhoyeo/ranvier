# Signed strategy swap replay

One private Move-ledger trade initiated in Chrome through the paired app with a disposable signing wallet. This is a different transaction from the website's archived policy proof. The wallet granted a budget of 1,000 tUSDC with a 100 tUSDC cap and a 50 bps price limit. The agent's first signed swap exchanged **100 tUSDC for 0.00124937 tBTC** (minimum 0.00124375) and advanced the action nonce from 0 to 1.

From the repository root after [building the runtime](../../../tools/autopilot/README.md#move-execution-receipts-and-token-reserves):

```sh
python3 tools/autopilot/replay.py --native-only
python3 tools/autopilot/replay.py
```

The first command independently reconstructs the exact singleton batch from `parent.bcs` and `signed-transaction.bcs`, re-executes it, compares `output.bcs` and reconstructs the expected [282-byte statement](../../../proofs/autopilot-execution/README.md#public-abi-282-bytes). The second also executes the SP1 guest over the three input frames and requires byte-for-byte agreement. No keys, API, gas or funding are needed. Neither command generates or verifies a Groth16 proof.

| Observed value | Identifier |
| --- | --- |
| Signed transaction SHA-256 | `6dda56580698b3e0b6ca70d685aaca7265259140dac416c806becbf146e82cbc` |
| Native output SHA-256 | `274cd0ac213cb808fa15f3ad2e941f73ac2d68ce7b91e88174686a6946389e26` |
| Public statement SHA-256 | `224b14818d6eaaceb391262cf347e6747449795c644c16d892df0c01dc50afff` |
| Guest ELF SHA-256 | `2981164a4b90a56aa3d74ed9ad89463cc2affbd1f64bffa71d685f9bdbc920f9` |
| SP1 program key | `0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8` |

The supplied snapshot includes the lab clock, local market and published code. It does not establish a finalized chain predecessor. The fixture has no real-world funds or claims.
