<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# SP1 proving-gas diagnostic host

This standalone host executes a trusted local SP1 guest without generating a proof or contacting a proving service. It uses the SP1 6.10.0 mock client with `calculate_gas(true)` and prints the SDK's normalized `report.gas()` as `pgu`. It also prints the guest exit, public values in hex, and the SDK instruction count. For `global_clk`, separately run `proofs/execute-host` with the same ELF and input records. Compare its exit and public bytes with this host and independently expected bytes. The SDK instruction count is not labeled as `global_clk`.

```sh
CARGO_NET_OFFLINE=true cargo build --locked --manifest-path proofs/proving-gas-host/Cargo.toml
proofs/proving-gas-host/target/debug/ranvier-proving-gas-host GUEST.elf INPUT [INPUT ...]
```

The outer `--locked` does not propagate to SP1 6.10's nested runner build. `CARGO_NET_OFFLINE=true` blocks Cargo network access but is not a complete network sandbox; run the build and host in a network-isolated environment when required. Record the nested helper binary and its build provenance as well as the host and dependency identities. Whether the helper is embedded or used depends on the executor target; the Apple Silicon portable executor did not use it in the recorded run. If building with `SP1_CORE_RUNNER_OVERRIDE_BINARY`, record the override binary's path, hash and provenance; it is a separate trusted executable, not covered by the outer lockfile.

After the existing success line, the host prints each nonzero `ExecutionReport::syscall_counts` entry as `syscall=NAME count=N`, sorted by the SP1 6.10 debug name. The gas estimator derives its reported precompile event counts from trace-row counts; these are not proof costs, and omitted or zero entries do not by themselves establish that a particular operation did not execute. Check guest code and the SP1 report path when interpreting SHA-256 or Keccak counts. The host does not generate a proof.

Each input file becomes one ordered raw input record. Supply the exact record format expected by the guest. The host requires at least one record and exits nonzero for missing PGU, nonzero guest exit, or execution failure. It prints a success record only after checking exit and PGU. It does not validate the meaning of public values: compare them with independently expected bytes before using a measurement. Retain ELF, input, output, dependency, toolchain and host identities. The host reads entire files and hex-encodes public values; use only trusted, size-bounded artifacts in an isolated environment.

Normalized PGU and execution clocks are diagnostic estimates, not Move gas, a proof, proof time, a fee, or monetary prover cost. The guest may print an insecure RNG warning; this host does not qualify cryptographic entropy or guest security. Native operations, state authentication, admission rules and supported workloads depend on the actual guest. A local build and execution at frozen revision `79fd39e` is documented in [the PGU evidence](../../docs/evidence/proving-work-pgu-7545431.md); it does not qualify other builds or guests.

The mock SDK execution follows the local `batch-gas-study` host from `tao-proof-settlement-dec3/batch-settlement-evidence/batch-profile-study-79cb786/gas-host`; the lockfile is copied from that host with only the root package name changed. `proofs/execute-host` is a separate runner pinned to 6.10.0.
