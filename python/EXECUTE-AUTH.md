# Execute request authentication (v1)

`GET /health` is public. `POST /v1/execute` always requires authentication. Configure `SignedHttpServer(..., authorized_callers={public_key_hex: scheme})` on the miner. An empty mapping authorizes nobody. The caller supplies `SignedHttpClient(..., caller=signer, expected_hotkey=miner_public_key_hex, expected_scheme=miner_scheme)`. Both key bindings come from trusted configuration, not from `/health`. This manual allowlist does not verify a metagraph registration, stake, or validator permit.

## Reference HTTP body

The Python client encodes the request once. It rejects a body over 8 MiB
(8,388,608 bytes) before signing or sending it. Equality is allowed. The
server enforces the same existing request limit on `Content-Length`, then
authenticates the **received bytes before decoding** the execute request.
An authenticated JSON object can use whitespace, different key order or
valid escapes; duplicate decoded member names and other values outside the
reference JSON profile are rejected. This order does not change nonce
consumption or the signature preimage.

The client also limits response reads to 8 MiB and requires a reference
JSON object. This does not impose a new server output limit, a cap on
preparing an in-memory request, or a frame policy on the stdio worker.

## Signing bytes

Sign the concatenation of the ASCII string `ranvier/v1/execute-request`, one NUL byte, and the Ranvier canonical JSON encoding of this object (no newline):

| Field | Value |
| --- | --- |
| `method`, `path` | `POST` and `/v1/execute`, exactly; no query string |
| `body_sha256` | Lowercase hex SHA-256 of the exact HTTP entity bytes, before JSON decoding |
| `sender`, `receiver` | Caller and miner raw 32-byte public keys, lowercase hex |
| `sender_scheme`, `receiver_scheme` | Configured `ed25519` or `sr25519` for each identity |
| `timestamp` | Integer Unix time in seconds |
| `nonce` | 16 random bytes encoded as 32 lowercase hex characters |

Send exactly one of each `X-Ranvier-Request-` header: `Sender`, `Receiver`, `Timestamp` (decimal), `Nonce`, and `Signature` (64 bytes, lowercase hex). Schemes come from the key configuration. The receiver recomputes the body digest. Neither the signature nor any header bytes are part of the JSON. Responses keep the separate receipt attestation domain and the client checks the expected miner identity and manifest. Use TLS for non-loopback deployments; request signatures do not encrypt the body.

## Admission and retries

The server accepts timestamps from 60 seconds before through 5 seconds after its UTC time, inclusive. Within that window each receiver/caller/nonce tuple is accepted only once. A SQLite transaction in `<miner archive>/execute-nonces.sqlite3` commits the nonce before manifest parsing and execution. Reuse the same archive when restarting the server. All processes serving the same miner identity must share the same local replay database. Do not delete, roll back, or restore it to an older snapshot while signed requests can still be fresh. Separate hosts must not independently serve the same identity with separate nonce databases.

Durable pruning retains nonces through their last possible valid second and never moves the accepted time backward. If a server clock jumps ahead, requests may be rejected until UTC catches up. Losing a response is not proof of execution failure: a transport retry needs a new nonce and signature; request authentication is not a receipt-level idempotency guarantee.

| HTTP | JSON `error` | Meaning |
| --- | --- | --- |
| 401 | `missing_request_auth`, `invalid_request_auth` | Missing, repeated, or malformed authentication headers |
| 401 | `invalid_signature` | Signature does not verify for this body and signed context |
| 401 | `request_expired`, `request_in_future` | Timestamp outside the validity window |
| 403 | `unauthorized_caller`, `wrong_receiver` | Caller not configured, or request addressed to another miner |
| 409 | `request_replayed` | Nonce already consumed |
| 503 | `replay_store_unavailable` | Server could not record the nonce; no execution |
