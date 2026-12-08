<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Native macOS loopback chain (draft)

This is an experimental alternative to `LIVE-CHAIN.md`, not an equivalent
isolation boundary or verified deployment. It needs a separately obtained macOS
node binary compatible with the pinned runtime and genesis. Before `init`, review
the binary's provenance and SHA-256. One accepted provenance is a documented
clean-tree build from pinned source: record source and dependency git commits,
Cargo.lock, toolchain, build command, environment and final binary SHA-256. A
hash alone does not establish provenance, and the runtime hash does not
authenticate the node binary. Do not run `init` or start the node until the
code, binary, sandbox profile, and chain slot are reviewed. No public endpoints,
real keys, or real funds.

**Weaker, explicitly accepted boundary:** the inbound-only sandbox profile denied
outbound connections to reachable non-loopback TCP and Unix socket servers in
preflight. It does not enforce loopback-only inbound: a sandboxed test server
bound a non-loopback address and served a host HTTP request. The runner relies on
node configuration and TCP/UDP socket checks for inbound control, not sandbox
enforcement. The checks occur at startup and before evidence commands, not continuously.
Any observed forbidden socket or unexpected inspection failure discards the run
and requests supervisor termination; only a missing RPC listener is retried at
startup. This is not equivalent to `--network none`; a transient listener between
checks is not ruled out. Child-process sockets are not checked. Real-node behavior
is untested. Do not start
until binary, runner, profile and slot are independently reviewed. Other local
processes can access unsafe RPC
directly, submit transactions, or modify files. **The operator must ensure
trusted-local exclusive writer control for the entire run.** This is not
suitable for mutually untrusted local users or processes. An RPC allowlist on
this CLI is not an RPC firewall.

For an independently reviewed binary, pinned binary hash and fixture Wasm:

```sh
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py init /absolute/new-run-dir /absolute/node-subtensor BINARY_SHA256 /absolute/subtensor.wasm
# Start this foreground command in a persistent, supervised shell:
caffeinate -i uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py serve /absolute/new-run-dir
# In a separate shell:
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py status /absolute/new-run-dir
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py rpc /absolute/new-run-dir chain_getFinalizedHead '[]'
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py proof /absolute/new-run-dir 0xBLOCK 0xKEY /absolute/proof.json
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py capture /absolute/new-run-dir /absolute/capture-dir --minimum BLOCK_NUMBER --key 0xKEY
uv run --offline --script qualification/subtensor-grandpa-finality/native_chain.py stop /absolute/new-run-dir
```

The run directory must not exist for `init`. Run `serve` in the foreground of a
persistent supervised shell under `caffeinate -i`. Its one-shot marker forbids
restart, including after failure. The node runs under `sandbox-exec` with a
randomly chosen loopback RPC port, no bootnodes,
reserved-only peers, a fresh `//One` authority keystore, disabled offchain
workers and archive state. The RPC server uses one explicit experimental IPv4
endpoint with unsafe methods. The default RPC flags also opened an IPv6 loopback
listener in the first discarded pilot; the checker now accepts both IPv4 and
IPv6 loopback. Verify actual listeners again on the next isolated pilot.
Startup and each status, RPC, proof or capture command check the pinned genesis,
runtime and chain, peer count, binary/spec hashes, process identity, directory
identities, TCP listeners, and bound UDP sockets. These checks accept IPv4
`127.0.0.0/8` and IPv6 `::1` only. Stop checks process identity without requiring RPC.
Random port selection is not a port reservation across launch;
startup fails unless the expected process owns its loopback listener. PID and
`ps` start time checks are not protection against a malicious same-user process.
The recorded arguments and sandbox profile are launch records, not independent
proof of the live process's arguments or sandbox. `proc_pidpath` and hashing the
file at that path do not independently authenticate mapped executable pages.
The binary hash is operator-supplied and requires a separate provenance review.
Socket inspection is a point-in-time check, not proof of egress isolation. Status
checks RPC identity only and does not verify GRANDPA finality. Capture and verify
actual signed finality before relying on the chain. The previous profile failed
the reachable non-loopback positive-control test.
The data and keystore directories are identified by device/inode, not content
hashes; database content changes by design. Never copy or overwrite them during
an active run. Protect and monitor the directory, process, storage capacity and
machine sleep. Unlike the container, native storage is persistent. `stop` checks
the recorded process before sending SIGTERM and waits for it to exit; if identity
checks fail, investigate manually. It does not delete data. Restarting a node is
not continuation evidence:
the entire qualification must retain the same live process and chain history.

For an in-process integration, `checked_node(directory, validated_meta=meta)`
uses a copy of the caller's already validated manifest instead of reopening
`native-chain.json`. The caller must validate that manifest's origin and contents;
this API does not authenticate it. The same live identity, listener and discard
checks still apply. Without that argument, the CLI reads the manifest as usual.

The RPC and proof commands are read-only; transaction submission needs a separate
reviewed development-key helper. `capture` reuses the existing export format.
All captures are raw, `verified: false`, and require independent verification
as described in `LIVE-CHAIN.md`. A successful start, matching hash, or capture
does not prove settlement, a payout, isolation parity with Docker, or the
integrity of an untrusted local machine. No transaction helper is provided.
