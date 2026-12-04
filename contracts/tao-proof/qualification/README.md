# Private 498 publication fixture (development only)

This diagnostic uses a separate fixture contract. It locks only local development principal and has no proof acceptance, mint, payout, or withdrawal method. Its publication ID domain differs from #165. Never deploy it to a public chain. A chain ID check is not network isolation.

## Preflight and capture

The machine must have **more than 13 GiB physical free** before any build or container start. Do not delete caches to reach the threshold. With adequate space, from `contracts/tao-proof`, compile the exact fixture with `forge build --offline --extra-output storageLayout`. Run `uv run --offline --script qualification/test_publication_capture.py` for the local ABI and storage-key checks. Launch:

```
uv run --offline --script qualification/loop_live.py /Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/native/subtensor.wasm /absolute/new/report.json
```

Before container creation the driver checks disk, local Unix Docker socket, cached image digest, Wasm SHA256, and compiled fixture source hash and storage layout. Before signing it checks fresh genesis, chain 42, runtime 498, runtime code hash, zero peers, container image ID, network mode `none`, and no port bindings. It uses only the public development signer. The sandbox uses manual sealing and `--pull=never`. The success path leaves only its own container alive for independent proof review. Stop it after coordinating with the verifier owner. On failure it also retains its own container for evidence recovery. The owner must explicitly stop it after review.

The report and `.proof-0.json`/`.proof-1.json` hold raw same-block proof responses. Submit each capture and its independently selected header state root to the pinned trie verifier; collection is not verification. Neither capture nor proof verification establishes GRANDPA finality or valid zk execution. Do not claim a successful run or deployed code hash until actually checked.
