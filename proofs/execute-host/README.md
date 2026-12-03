# Execute a local SP1 guest without proving

This standalone host uses the upstream `sp1-core-executor-runner` and `sp1-core-executor` at **6.10.0**. It reads a trusted local ELF and an ordered list of raw stdin records, runs the executor, and writes the guest’s exact public bytes to a **new** file only on successful exit. On Apple Silicon the upstream runner selects the portable interpreter. There is no prover, wallet, RPC or remote execution service here. Use trusted local test artifacts; this CLI is not an untrusted-code service.

From the repository root:

```sh
cargo build --locked --manifest-path proofs/execute-host/Cargo.toml
# Build the matching RV64 guest using docs/evidence/sp1-guest-dependency.md.
# The default Cargo location below assumes CARGO_TARGET_DIR is unset.
HOST=proofs/execute-host/target/debug/ranvier-guest-execute
RESULTS=$(mktemp -d)
"$HOST" "$GUEST_ELF" "$RESULTS/public.bin" "$PACKAGE/build/Ranvier/bytecode_scripts/agent_pay.mv"
```

`with_input` supplies each file as one input record (no additional serialization). For the static verification guest in this branch, successful execution means that guest decoded and verified the supplied Move bytecode. It does **not** authenticate a sender, resolve the vault against a state root, charge gas, execute a Move transaction, or generate a proof. That guest currently commits no public bytes; never use that empty output as a transition statement. The reported instruction clock is from upstream SP1, not Move gas or proving latency.

## Local qualification (Apple Silicon)

On the bytecode-verifier ELF built in [#58](https://github.com/junhoyeo/ranvier/pull/58) `4004764`, SHA-256 `e25e1d8109d61516f845f000265c4d3fc351efbcad779b73431cc232adad3a26`, the 311-byte `agent_pay.mv` (SHA-256 `2bac49774f9e6dfdfc00aeb84dcd467f11a1445ccc22be78688f9a10b82e2a5f`) ran twice. Both runs exited 0 at `global_clk=161586` with empty public bytes. The upstream guest reported its insecure-RNG warning; this experiment does not qualify entropy for any cryptographic operation. An empty script record exited 1 with `BAD_MAGIC` and no output file was created. Reproduce the negative control with the same ELF and a **new** output path:

```sh
: > "$RESULTS/empty.mv"
if "$HOST" "$GUEST_ELF" "$RESULTS/rejected.public" "$RESULTS/empty.mv"; then
  echo 'unexpected successful verification of empty bytecode' >&2; exit 1
fi
test ! -e "$RESULTS/rejected.public"
```
