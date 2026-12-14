# Native HTTP execution on loopback

`ranvier-native-http` runs three independent local roles using the `aptos-backend` build. It does not connect to Bittensor, a public validator set, or a settlement contract. The existing reference HTTP service uses a different protocol.

**In short.** This guide answers: can three separately keyed local processes (coordinator, miner, validator) agree on the result of a signed Aptos batch and commit it durably, and how do you run that yourself? The coordinator hands the same parent snapshot and batch to a Block-STM miner and a single-threaded validator, requires both signed results to equal its own local execution byte for byte, and only then commits to SQLite. It is a loopback-only correctness demo: no TLS, no peer discovery, no chain, no settlement.

*Last verified against commit `63def1e`: subcommands, argument order, config fields, limits and status codes match [`src/bin/native_http.rs`](src/bin/native_http.rs); the acceptance-tool arguments match `tools/native_http_acceptance.py`. Nothing was built or run for this check.*

**Needed but not in this repository:** the A/B fixtures are generated, not committed. Producing them needs Rust 1.97.1 (the CI pin; earlier runs used 1.90.0), Aptos CLI 7.11.1 and network access for the pinned `aptos-core` git dependencies (or a warm cargo cache).

| Process | Trust and state |
|---|---|
| Coordinator | Accepts the configured submitter’s signed `(key, expected head, ordered batch.bcs)`. Opens the initialized SQLite ledger and supplies an immutable full parent snapshot. Requires signed results from both configured peers. It keeps the same authenticated local snapshot while awaiting the peers, then prepares the local transition without rereading SQLite, compares the native output BCS, batch and output digests and final state root, and commits through the ledger’s head compare-and-swap. No remote write set is accepted. |
| Miner | Accepts work signed by the configured coordinator and addressed to its own key. Executes the ordered signed transactions with native Block-STM. Has no ledger path. |
| Validator | Accepts the same authenticated snapshot and batch independently. Runs the pinned native VM with one worker. Never receives the miner’s result. Has no ledger path. |

The service keys and payment keys serve different purposes. A worker verifies the coordinator signature over the work, which includes the exact full snapshot bytes, expected head and ordered batch. Before running transactions, each peer checks the expected epoch against its configured anchor and binds the signed head's version and root to the native input on the configured chain. On the wallet profile it checks the batch header first, then the existing wallet admission verifies the snapshot against that header. The head's sequence is a coordinator counter, not the VM version. A peer that agrees on these inputs has not determined which head is current in SQLite. Aptos authenticators authorize the individual transactions, not the choice of the coordinator's head. The CLI cannot sign a payment or provide an arbitrary remote signing service.

**What survives restart:** the coordinator reopens the same SQLite ledger under the original trust anchor. For each new batch it reads the **current** complete native state in one consistent read, recomputes the stored head's root, and sends the immutable image in each worker request. The miner and validator need neither a database copy nor a previous session to execute batch B. A missing or inconsistent current state stops new commitments. The database can still return the original receipt for a matching committed key, expected parent and exact batch, even after the head moves. It does not retain a public replay proof or serve arbitrary historical parent snapshots. The two worker signatures are verified during execution; the persisted receipt is the native result, not an archive of those signatures. A fresh coordinator signature authenticates the response to a historical retry.

**Single-host trust:** workers trust the configured coordinator to choose the current head; they independently verify its data and execute it, not its freshness or consensus finality. Loopback keeps the plaintext socket off the public network; it does not hide traffic or files from a local administrator. A local process with access to a private key can impersonate that role. Running all roles as one macOS user separates processes, not filesystem privileges. Use separate OS accounts and restrictive key/ledger permissions for role isolation. There is no TLS, discovery, public validator quorum, settlement, or mainnet support here.

## Local acceptance test

Build the native binaries and generate the real signed A/B vault fixtures with the standalone `vault_smoke` example; see [native execution](NATIVE_EXECUTION.md) for the compiler and Move artifact prerequisites. The acceptance tool reads these exported files: `parent.bcs`, `anchor.json`, `genesis-head.json`, `a.bcs`, `b.bcs`, `b-alt.bcs`, the post-batch heads `a-head.json` and `b-head.json`, the baseline outputs `a.out.bcs` and `b.out.bcs`, and `final.bcs`. It expects `ranvier-native-ledger` in the same directory as the `ranvier-native-http` binary you pass.

```sh
cargo +1.97.1 build --locked -p ranvier-node --features aptos-backend --bins
python3 tools/native_http_acceptance.py target/debug/ranvier-native-http "$FIXTURES"
```

The test creates its own keys and temporary SQLite database. It starts all three binaries in separate OS processes, pays batch A, stops them, restarts and pays batch B at the next parent. It checks both receipts against the independently exported native outputs, retries A after the head moved, and checks unavailability and competing requests. No user wallet is read. This is a correctness gate, not a throughput benchmark.

## Persistent local demo: first start

Use a release build that has passed the native gates, a non-mainnet test genesis, and local test-asset transactions only. Run from the checkout used to build the release. Set `FIXTURES` to the absolute path of the verified `vault_smoke` A/B export. Obtain the expected `anchor.json` (domain, epoch, chain ID, genesis version and root) from a trusted local source; do not accept an anchor from a submitter. The example below assumes you verified and pinned the export's `anchor.json` separately.

```sh
set -eu
umask 077
cargo +1.97.1 build --release --locked -p ranvier-node --features aptos-backend --bins
BIN="$PWD/target/release"  # use the actual release path if CARGO_TARGET_DIR is set
DEMO="$HOME/.local/share/ranvier/native-demo"
: "${FIXTURES:?set the absolute path to the verified A/B export}"
# First start only. Refuse to overwrite any existing demo files or identities.
mkdir -p "$(dirname "$DEMO")"
mkdir -m 700 "$DEMO"
mkdir -m 700 "$DEMO/keys"
cp "$FIXTURES/anchor.json" "$DEMO/anchor.json"
for role in coordinator miner validator client; do
  "$BIN/ranvier-native-http" keygen "$DEMO/keys/$role.key" > "$DEMO/keys/$role.pub"
done
python3 - "$DEMO" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
key = lambda role: (root / 'keys' / f'{role}.pub').read_text().strip()
cfg = {'anchor': json.loads((root / 'anchor.json').read_text()), 'workers': 2,
       'client_key': key('client')}
for role, port in [('coordinator', 18771), ('miner', 18772), ('validator', 18773)]:
    cfg[role] = {'address': f'127.0.0.1:{port}', 'public_key': key(role)}
with (root / 'config.json').open('x') as f:
    json.dump(cfg, f)
PY
"$BIN/ranvier-native-ledger" init "$DEMO/ledger.db" "$DEMO/anchor.json" "$FIXTURES/parent.bcs"
```

The three example ports must be free and the host must have at least two logical CPUs. Each `keygen` creates one new 32-byte Ed25519 seed (`0600` on Unix) and prints only its public key. The four pinned public keys must differ. Keep the configuration, original anchor, keys and SQLite database private. Only the coordinator or its offline administrator should have filesystem access to the ledger. Do not forward these ports through a proxy or expose them on a LAN.

## Start or restart services

Start each of these commands in its **own terminal**, setting `BIN` and `DEMO` to the same absolute paths in each. The server prints `listening 127.0.0.1:PORT` only after binding. They may start in any order, but all three must be available for a new commitment.

```sh
"$BIN/ranvier-native-http" serve miner "$DEMO/config.json" "$DEMO/keys/miner.key"
"$BIN/ranvier-native-http" serve validator "$DEMO/config.json" "$DEMO/keys/validator.key"
"$BIN/ranvier-native-http" serve coordinator "$DEMO/config.json" "$DEMO/keys/coordinator.key" "$DEMO/ledger.db"
```

From a fourth terminal, submit the fixture payments using the **client** key. On a fresh initialized ledger the following is one valid order. To demonstrate recovery, stop the three foreground services after A and start the same commands again before B. Do **not** repeat `keygen` or `init`, remove WAL files, or substitute a new genesis on restart.

```sh
"$BIN/ranvier-native-http" submit "$DEMO/config.json" "$DEMO/keys/client.key" payment-a "$FIXTURES/genesis-head.json" "$FIXTURES/a.bcs"
"$BIN/ranvier-native-http" submit "$DEMO/config.json" "$DEMO/keys/client.key" payment-b "$FIXTURES/a-head.json" "$FIXTURES/b.bcs"
"$BIN/ranvier-native-ledger" head "$DEMO/ledger.db" "$DEMO/anchor.json"
# Historical retry: the original A inputs, not the new head.
"$BIN/ranvier-native-http" submit "$DEMO/config.json" "$DEMO/keys/client.key" payment-a "$FIXTURES/genesis-head.json" "$FIXTURES/a.bcs"
```

Compare the head with the independently exported `b-head.json`. Reusing a key with different bytes or a different parent, or submitting an identical committed batch under another key, is a conflict. Errors do not authorize replacing a missing database. No service is installed in launchd by these instructions.

Command synopsis, as printed by the binary:

```text
ranvier-native-http keygen FILE
ranvier-native-http serve coordinator CONFIG KEY DB [--timings]
ranvier-native-http serve miner|validator CONFIG KEY
ranvier-native-http submit CONFIG CLIENT_KEY REQUEST_KEY HEAD.json BATCH.bcs
```

`keygen` refuses to overwrite an existing file. `--timings` is accepted only by the coordinator and writes one JSON timing record per commit to stderr. `config.json` has exactly the fields written by the first-start script above: `anchor`, `workers`, `client_key`, and one `{address, public_key}` object each for `coordinator`, `miner` and `validator`. Every address must be loopback, and `workers` must be between 2 and the host's logical CPU count.

| HTTP status | Meaning |
|---|---|
| 200 | Signed result in the body. |
| 401 | Signature header missing or invalid. |
| 408 | Request body not received within 10 seconds. |
| 409 | The submitted parent is not the coordinator's current head. |
| 413 | Body or response over the 64 MiB message cap. |
| 422 | Any other rejected request, including an expired timestamp or a result mismatch. |
| 503 | Role busy, a peer unavailable or rejecting, or the parent snapshot unavailable. Retry the same request. |

The server accepts only `POST /v1/native`. The body is binary BCS. The signature is Ed25519 over a versioned role-specific domain, deployment digest (trust anchor and Aptos build), pinned receiver identity and SHA-256 of the exact body. Responses bind the original request digest and use separate miner, validator and committed-result signature domains. The local process client verifies the signature before decoding the result. A request timestamp limits transport freshness (a request more than 90 seconds from the receiver's clock is rejected); the durable request identity excludes that timestamp, so client retries can use a fresh signature without creating another window.

Each role admits one request at a time. The wire cap limits the transmitted image, not the size of an existing database or the memory needed to reconstruct its local snapshot. Concurrent callers may get `503` and retry. Request keys are at most 128 bytes; signed-batch bytes at most 4 MiB; the complete work or response message at most 64 MiB. Reads have a 10-second body deadline and client exchanges have a 90-second deadline. A client timeout is not a rollback: repeat exactly the same key, parent and batch. When a previously committed request matches, the coordinator returns its original receipt from SQLite without requiring live peers. Current v1 sends the complete snapshot each time and is not suitable for a state larger than its message cap. Transport is plaintext loopback only; it is not designed for a public network.

## Chain-184 Ethereum wallet profile (local experiment)

The profile a set of roles serves is chosen by `anchor.domain` in the shared configuration, the same field that already separates a legacy ledger from a test-TaoCoin one. There is no flag and no environment variable.

| `anchor.domain` | Batch tag | Execution |
|---|---|---|
| `ranvier/test-taocoin/v1/<execution spec id>` | `RVRBAT01` | unchanged |
| `ranvier/chain184-ethereum-wallet-experiment/v1/<instance, 64 hex>` | `RVWBAT01` | `wire::chain184_wallet` admission for that instance |
| anything else outside the reserved namespaces | `RVABAT01` | unchanged |

With a wallet domain the coordinator, miner and validator all call `native_ledger::execute_for_anchor`, which runs the wallet admission (`SingleSender { Abstract(DerivableV1) }` at `0x1::eip712_account::authenticate`, or the sponsored Ed25519 `aptos_account::transfer`) instead of the open native path. The ledger stores the profile's framework digest as its build identity, checks at `init` that the image is that framework on chain 184 with the instance named in the domain, and refuses to open under another domain. The comparison and commit code is the existing code: the coordinator requires equal `Evidence` from miner and validator, compares it with its own transition, and commits through the head compare-and-swap. A discarded transaction (for example a wallet signature from another key) fails the whole batch on this profile, so nothing is committed; the other profiles keep recording discards as before.

`crates/ranvier-node/tests/native_wallet.rs` runs this with the committed files in `crates/ranvier-aptos-executor/fixtures/chain184-ethereum-wallet/`: a transfer signed by an Ethereum key (signature produced by ethers) is submitted to a coordinator process, executed by a miner process with two Block-STM workers and a validator process with one, and committed to SQLite; the receipt's output bytes and head equal the values computed by direct admission in the executor's own test. The offline `ranvier-node execute --backend` command does not have a value for this profile.
