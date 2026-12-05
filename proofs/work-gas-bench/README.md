<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Work-module production-shaped gas diagnostic

**Unverified research guest.** No build, execution, native/guest parity, PGU,
proof, fee, safe bound or deployment readiness is established by this source.
It runs no transaction, authorization or settlement. The selected fixture root
is not an accepted chain head and does not authenticate the locally compiled
modules. Never use this guest or its key for settlement.

The guest dispatches the existing pinned-source `0xbec1::work` entry functions
`arithmetic`, `vector_grow` and `sha3_chain`, and checks their expected values
inside Move. It constructs the same production meter composition as pinned
`make_prod_gas_meter`: `MemoryTrackedGasMeter<StandardGasMeter<StandardGasAlgebra>>`.
The caller supplies an explicit **diagnostic** external gas budget; no signed
transaction or account balance is fabricated. The production-shaped VM config uses gas feature version, gas parameters,
features and timed features derived from existing root-verified local witnesses.
The extracted production config also consults local `OnceCell` settings whose
defaults apply here; not every VM configuration knob is authenticated by those
witnesses. The environment registers the real
pinned `0x1::hash` native in the original non-incremental builder scope.
At gas feature version 43, direct native charges reach the standard meter's
`charge_native_execution` and its gas algebra, rather than the test meter's
no-op. Actual guest linkage and execution remain untested.

The port is deliberately incomplete: event/write I/O pricing and post-execution
storage settlement are absent, not zero-cost stubs. This direct call omits
intrinsic and transaction-byte charges, signature/authentication, prologue,
epilogue, fees, writes/events pricing, storage refunds and account debit. The
provided workloads expect no effects; successful runs require empty return
values and account effects. Config verification, module installation, receipt
encoding and host/guest setup execute outside the Move meter. Their guest clocks
are included in executor clocks. This result is neither actual transaction gas
nor a fee and cannot alone establish cycles per paid gas unit.

The 12 compiled modules are reused from
[`../hash-native-bench/fixtures`](../hash-native-bench/README.md), with its
artifact hashes, Aptos CLI 7.11.1 and pinned-source provenance. They are local
builds, not state witnesses. `work` references Ed25519 via another entry point;
this guest does not register a fake Ed25519 native. Missing dependencies or
unregistered native calls must fail. The upstream hash factory registers both
SHA2-256 and SHA3-256; the selected hash workload calls SHA3-256 only. `sha3_chain`
hashes the chosen input length once and then the 32-byte digest on subsequent
iterations. N=0 executes no hash call. No matched per-operation control or
independent dynamic trace exists here.

## Wire protocol and receipt

The host supplies exactly one BCS record `(u8 mode, u64 count, u64 budget,
u64 seed, u64 expected_number, vector<u8> input, vector<u8> expected_bytes)`.
Mode 0 calls arithmetic, 1 calls vector_grow and 2 calls sha3_chain. Numeric
modes require empty input and expected vectors; SHA3 requires seed and
expected_number to be zero. Other values in these unused fields are rejected. Budget must be
1..=2,000,000 external gas, count at most 1,000,000, each vector at most 4096
bytes, and an outer record cap of 8250 bytes. With the declared fields and
vector limits, the maximum canonical record is 8229 bytes; the outer guard has
21 bytes of slack. These are diagnostic safeguards, not protocol or resource bounds. The host must impose the record limit before the
guest's `read_vec` allocation. The guest checks total bytes before BCS decode.

The guest returns BCS `(b"RVWORK01", root: [u8;32], original_record: bytes,
status: string, feature_version: u64, scale: u64, before, after_load,
after_body)`. Each snapshot is `(balance_internal, execution_internal,
io_internal, storage_fee)` of four u64. The first three fields are internal gas;
storage_fee is a fee quantity, not internal gas. Snapshots bracket the metered
loader and body, including failed load or execution. An out-of-gas result
reports charged or clamped meter work, not necessarily the full work attempted.
Failed executions skip effect materialization. On failure `status` retains the
stage and VM error; a successful receipt after an expected Move abort is
**not** a successful Move call. Setup or effects-check failures panic/return
error without a receipt. The receipt retains the caller-supplied expected
value; it does not authenticate that value. `read_receipt.py` is a trusted-local
inspection utility, not a canonical BCS validator; it prints raw points and
deltas after checking exact expected status, root and input. The meter's external balance rounds down and execution/I/O getters
round up. Do not add rounded component totals and equate them with a separately
rounded balance change or deduct refunds twice. Preserve gross internal units
and the scaling factor; report any conversion and zero-denominator handling.

## Preparation

Use an isolated checkout and populated offline cache. First review the existing
preparation commands. They write ignored sources into sibling directories. The
new preparation separately extracts the exact pinned `hash.rs`, Aptos license,
and the same documented `prod_configs.rs` partition as
`transaction-prologue/prepare.py`; it compares existing files before reusing
them and prints hashes. The hash source is unchanged Apache-2.0; the config
partition excludes node-only randomness configuration and rewrites only its
imports, exactly as the existing guest partition. Preparation was run in a
detached `5225e53` snapshot for offline lock resolution; a fresh checkout still
requires it before building.

```sh
python3 proofs/legacy-production-meter/prepare.py /path/to/aptos-core
python3 proofs/work-gas-bench/prepare.py /path/to/aptos-core
```

The committed lockfile was resolved offline from the prepared sources at
Ranvier revision `5225e53`; review it and the extracted sources before any
`--locked` build. The original full Aptos graph had
RV64 blockers, and the existing ports establish neither this guest's dependency
closure nor full VM equivalence. Use the pinned compiler and runner from
[`../hash-native-bench`](../hash-native-bench/README.md) and its documented
flags, but use a new isolated target and output directory:

```sh
export RUSTC="$SP1_RUSTC" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR=/absolute/path/to/isolated-rv64-target
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
nice -n 10 cargo +1.97.1 build --offline --locked --release --manifest-path proofs/work-gas-bench/Cargo.toml --target riscv64im-succinct-zkvm-elf
D=$(mktemp -d)
python3 proofs/work-gas-bench/make_input.py "$D/input" sha3 1 500000 --size 136
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-work-gas-bench"
"$RUNNER" "$ELF" "$D/receipt" "$D/input"
python3 proofs/work-gas-bench/read_receipt.py "$D/receipt" \
  --expected-input "$D/input" \
  --expected-root proofs/move-core-session/fixture/payment-loader/parent-root.bin \
  --status success
```

The example's 500,000 budget is a diagnostic input, not a fee quote or
transaction maximum. The generator independently computes expected results;
use `--wrong-expected` for an abort control. For negative controls pass the exact independently determined expected failure
status with `--status`; match the input and root as well and inspect the full
status. Guest
exit alone is not enough because the guest returns a receipt for Move failures.
For every positive measurement require an explicit `success` status and match
the returned input and independently selected root. Compare count zero and
multiple counts, including failed/OOG cases, and retain status and raw counters. Run
network-denied with actual-process resource monitoring, fresh outputs and host
input limits. Independently compare matching direct calls with the full native
Aptos VM and inspect bytecode/dynamic traces. Do not interpret guest clocks or
estimated PGU as verified proof cost; compare the same scope, input, feature
configuration and fixed-overhead assumptions before computing any ratio.
