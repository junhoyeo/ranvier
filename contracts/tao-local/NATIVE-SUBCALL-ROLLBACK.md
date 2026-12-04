# AccountId32 transfer rollback on a private spec-498 runtime

This test distinguishes a revert **after** native balance movement from a rejection before the precompile runs. The older constructor-only test could not make this distinction from its RPC revert data. No existing vault, claim, or proof is used.

The signed outer transaction invokes a self-only EVM subcall. The subcall marks two synthetic nullifiers and a cumulative paid amount, calls `0x800.transferKeepAlive` with a raw `AccountId32`, reads both native free balances, and reverts with those values in a custom error. The outer contract catches that error. It requires its exact selector and arguments, the original native balances, cleared nullifiers and a zero paid amount. Only then can it emit `Restored` and commit. The runner independently checks the receipt, event emitter, raw accounts and native balance and bookkeeping getters; a direct call to the internal transfer route is rejected. The fixed private observer has no successful release method.

| Native balances (rao) | Source | Recipient |
|---|---:|---:|
| Before | 300,000 | 0 |
| Inside the reverted subcall, after transfer | 200,000 | 100,000 |
| After the outer receipt | 300,000 | 0 |

The [recorded observation](../../docs/evidence/tao-native-subcall-rollback-498.json) also pins the chain genesis, runtime and observer bytecode hashes and the three receipts. These are disposable, private-runtime assets. This verifies nested rollback of **this call path** on spec 498, not end-to-end claim processing, proof verification, runtime upgrades, finality, or redemption. The existing 40,000-rao request was not paid.

## Reproduce

From the repository root, with the same pinned local Docker image and Wasm used by the TAO qualification harness:

```sh
forge build --offline --root contracts/tao-local
uv run --offline --script contracts/tao-local/qualification/observe_native_rollback.py \
  "$SPEC498_WASM" "$NEW_REPORT"
```

The harness refuses a mismatched Wasm or nonempty report path, starts a new no-network node without exposed ports or an operator wallet, and stops only that node afterward.
