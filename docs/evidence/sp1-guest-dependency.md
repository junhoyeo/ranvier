# SP1 guest dependency check: no Move proof

At Ranvier `ceaac20a9f346ac976878023488fe47f12efc34f`, the installed SP1 compiler could not type-check the dependencies of the native Aptos execution adapter for `riscv32im-succinct-zkvm-elf`. No Ranvier guest ELF, guest execution trace, program verification key, committed public bytes, or proof was produced. There is no proof time or size to report. A successful verification of an upstream SP1 proof would not change this result.

## Two independent failures

The [settlement design](../design/native-alpha-settlement.md) suggests circuit `v6.1.0` at `d83ed91f96701209613720708f36ffce0e98ed33`. [That build](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/build/src/lib.rs) targets `riscv64im-succinct-zkvm-elf`; [its CLI](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/cli/src/lib.rs) selects `succinct-1.96.0-64bit-v3`. That toolchain is **not installed here**. Running `./tools/check_sp1_guest_dependency.sh riscv64im-succinct-zkvm-elf` with the installed compiler fails at target discovery. The RV32 results below concern the installed 5.2.2 toolchain, not a qualification or disqualification of the suggested RV64 circuit. No new toolchain was installed.

The local `cargo-prove` reports [`bb91c6f`](https://github.com/succinctlabs/sp1/commit/bb91c6f64f8b0b8acd59558541fce8336e967881). Its installed `succinct` compiler reports `rustc 1.88.0-dev`, commit **unknown**, LLVM 20.1.5, host `aarch64-apple-darwin`. SHA-256 of that `rustc` executable: `e453a84bef597c107fb9f4062117824c5444c4db43464e2f1fe7d209978737fc`. The Aptos pin is `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. The standalone adapter lockfile SHA-256 is `d9595ecb4e4aacd0611bbb604742d32bc1096140ab50c8f45c99a88778da1559`.

1. **Compiler version.** From `crates/ranvier-aptos-executor`, the command below exited 101 *before compiling the adapter*. It requires Rust 1.90; the locked `enum-ordinalize` and `enum-ordinalize-derive` 4.4.2 require 1.89. Do not bypass the MSRV or treat this as a failure inside the VM. On a new compiler this command can start building the full dependency graph; run the small probe in step 2 first on a resource-limited host.

   ```sh
   RUSTC="$(rustup which --toolchain succinct rustc)" \
     cargo +1.90.0 check --offline --locked --target riscv32im-succinct-zkvm-elf --lib
   ```

2. **Unsupported target in the pinned crypto graph.** From the repository root, with the Rust toolchains installed and the standalone Cargo graph cached, run:

   ```sh
   CARGO_TARGET_DIR="$(mktemp -d)" ./tools/check_sp1_guest_dependency.sh
   ```

   The script selects only `getrandom` 0.2.17 in the real adapter's lockfile and exits with Cargo's status. The target feature set was `std`. Rust compiled its configuration for `target_os="zkvm"` and hit `compile_error!("target is not supported, ...")` at `getrandom-0.2.17/src/lib.rs:351` (exit 101). The normal dependency path includes `ranvier-aptos-executor → aptos-crypto → bls12_381 0.8.0 → rand_core 0.6.4 → getrandom 0.2.17`. This is a **cross-compilation failure**, not an observed request for entropy during execution of a signed payment. Passing this small check on another toolchain would not establish compatibility of the full VM or equivalence of its authentication, natives, writes, or gas.

## Signed local reference inputs (native VM only)

The [vault fixture exporter](../../crates/ranvier-aptos-executor/examples/vault_smoke.rs) creates synthetic accounts and signs the actual `agent_pay` bytecode on in-memory genesis. We replayed its existing BCS files using cached native `ranvier-node` and `ranvier-native-ledger` from `7f0811f` (the adapter source and lockfile are unchanged at `ceaac20`). Node SHA-256: `be0c1774af341234442343ff5d88127b0cca1d9dc59f90f5328cf728b60268ce`; ledger SHA-256: `7a851639fcc426476974f6c8250d4b2e836be82ec4b7150486ce6d3584fc62df`. These are not fresh builds at `ceaac20`.

Set `F` to a local `vault_smoke --export` directory and `NODE` / `LEDGER` to the native executables. The single signed payment is `b-alt.bcs`; it needs the snapshot **after** batch A. Materialize it in a new temporary SQLite database (chain ID 4 for the measured fixture):

```sh
D=$(mktemp -d)
"$LEDGER" init "$D/oracle.db" "$F/anchor.json" "$F/parent.bcs"
"$LEDGER" submit "$D/oracle.db" "$F/anchor.json" "$F/genesis-head.json" a "$F/a.bcs" sequential_only 1
"$LEDGER" snapshot "$D/oracle.db" "$F/anchor.json" "$D/after-a.bcs"
"$NODE" execute --backend aptos --mode sequential_only --workers 1 --state "$D/after-a.bcs" --input "$F/b-alt.bcs"
"$NODE" execute --backend aptos --mode both_comparison --workers 2 --state "$D/after-a.bcs" --input "$F/b-alt.bcs"
```

The two modes returned identical full output BCS and final root for each row. `both_comparison` also checks native serial vs. Block-STM outputs. The digest is SHA3-256 of the output BCS. These results are **not** a native-to-guest comparison.

| Parent / signed batch | Statuses in order | Output bytes | Output digest |
| --- | --- | ---: | --- |
| after A / `b-alt.bcs` | success | 2,898 | `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b` |
| `parent.bcs` / `mixed.bcs` | success, success, `move_abort:205` | 7,354 | `a381d501b0a039768c4b02cd7d4aa80692003e21981bf3bc865ca4696388383f` |
| `final.bcs` / `discard.bcs` | `discard:SEQUENCE_NUMBER_TOO_OLD` twice | 41 | `7d817179cd51c8bbf07a374a9e41d5145dd457f65b7b46cd8d4385c080af56c3` |

For the single payment, the 669-byte batch digest was `1446372db0ecb4fe299ed4f3a902faf4f904cafb8720aafe1609040b23f2aba5`. The parent version was 9 and the native root changed from `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a` to `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73`. Both discarded transactions left their parent root unchanged. The native byte counts and digests above are for this export, not proof public inputs.

Next gate: qualify a guest toolchain at the required Rust version and a compatible, reviewed guest dependency graph. Do not substitute a host verdict, dummy signature check, or caller-supplied root. Before proving, execute the real signed fixtures in the guest and compare canonical status, complete outputs, and computed roots with native execution.
