# Native HTTP execution on loopback

`ranvier-native-http` runs three independent local roles using the `aptos-backend` build. It does not connect to Bittensor, a public validator set, or a settlement contract. The existing reference HTTP service uses a different protocol.

| Process | Trust and state |
|---|---|
| Coordinator | Accepts the configured submitter’s signed `(key, expected head, ordered batch.bcs)`. Opens the initialized SQLite ledger and supplies an immutable full parent snapshot. Requires signed results from both configured peers. It keeps the same authenticated local snapshot while awaiting the peers, then prepares the local transition without rereading SQLite, compares the native output BCS, batch and output digests and final state root, and commits through the ledger’s head compare-and-swap. No remote write set is accepted. |
| Miner | Accepts work signed by the configured coordinator and addressed to its own key. Executes the ordered signed transactions with native Block-STM. Has no ledger path. |
| Validator | Accepts the same authenticated snapshot and batch independently. Runs the pinned native VM with one worker. Never receives the miner’s result. Has no ledger path. |

The coordinator signature authenticates the immutable *bytes* used by both workers. The VM checks the snapshot against the root and version carried by the signed batch; the worker also checks the input identity against the coordinator's signed head and chain. This trusts the configured coordinator as the source of the head. It is not a consensus certificate or a light-client proof. Every transaction still needs its own Aptos authenticator. The CLI cannot sign a payment or provide an arbitrary remote signing service.

## Local acceptance test

Build the native binaries and generate the real signed A/B vault fixtures with the standalone `vault_smoke` example; see [native execution](NATIVE_EXECUTION.md) for the compiler and Move artifact prerequisites. The exported directory must include `parent.bcs`, `anchor.json`, `genesis-head.json`, `a.bcs`, `b.bcs`, the post-batch heads and complete baseline output BCS.

```sh
cargo +1.90.0 build --locked -p ranvier-node --features aptos-backend --bins
python3 tools/native_http_acceptance.py target/debug/ranvier-native-http "$FIXTURES"
```

The test creates its own keys and temporary SQLite database. It starts all three binaries in separate OS processes, pays batch A, stops them, restarts and pays batch B at the next parent. It checks both receipts against the independently exported native outputs, retries A after the head moved, and checks unavailability and competing requests. No user wallet is read. This is a correctness gate, not a throughput benchmark.

## Manual operation

Use `ranvier-native-http keygen NEW_KEY_FILE` four times: once for each role and once for the authorized submitter. Each invocation creates a fresh 32-byte Ed25519 seed file (mode 0600 on Unix) and prints only the public key. Each process receives its own key file, never a directory of signing keys. In a JSON config supply `anchor` from the trusted genesis configuration, `workers` (at least two), `client_key`, and `coordinator`, `miner`, `validator` objects, each with a loopback socket `address` and a 64-hex `public_key`. All four keys must differ. Pin these keys out of band. Use a separate OS account and directory permissions if local process isolation is required.

```sh
ranvier-native-ledger init ledger.db anchor.json parent.bcs
ranvier-native-http serve coordinator config.json coordinator.key ledger.db
ranvier-native-http serve miner config.json miner.key
ranvier-native-http serve validator config.json validator.key
ranvier-native-http submit config.json client.key payment-a genesis-head.json a.bcs
```

The server accepts only `POST /v1/native`. The body is binary BCS. The signature is Ed25519 over a versioned role-specific domain, deployment digest (trust anchor and Aptos build), pinned receiver identity and SHA-256 of the exact body. Responses bind the original request digest and use separate miner, validator and committed-result signature domains. The local process client verifies the signature before decoding the result. A request timestamp limits transport freshness; the durable request identity excludes that timestamp, so client retries can use a fresh signature without creating another window.

One admitted request per role bounds native execution and full-snapshot memory. Concurrent callers may get `503` and retry. Request keys are at most 128 bytes; signed-batch bytes at most 4 MiB; the complete work or response message at most 64 MiB. Reads have a 10-second body deadline and client exchanges have a 90-second deadline. A client timeout is not a rollback: repeat exactly the same key, parent and batch. When a previously committed request matches, the coordinator returns its original receipt from SQLite without requiring live peers. Current v1 sends the complete snapshot each time and is not suitable for a state larger than its message cap. Transport is plaintext loopback only; it is not designed for a public network.
