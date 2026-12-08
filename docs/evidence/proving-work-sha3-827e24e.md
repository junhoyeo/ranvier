<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Move SHA3 native: local RV64 and PGU diagnostic

**Diagnostic execution only; not a settlement proof, proving-cost bound, fee
schedule, or production gas-parity result.** A locally compiled Move module
calls the pinned `0x1::hash::sha3_256` native in a VM. The guest registers the
actual pinned native callback and derives its `SafeNativeBuilder` config from
root-verified fixture witnesses; the fixture root does not authenticate the
locally installed modules or an accepted chain state. The compiler and module
provenance are documented in [the workload compilation](proving-work-move-compile-51a7af4.md)
and [the diagnostic README](../../proofs/hash-native-bench/README.md).

The fixture gas feature version is 43: `SafeNativeContext` evaluates native
gas expressions and uses direct gas charging, but the Move test-utils
`GasStatus::charge_native_execution` is a no-op. Consequently these results do
not measure native gas consumed or establish native/guest fee parity. The
diagnostic limits are 100 iterations, 4,096 bytes per vector and 8,204 bytes
per encoded record; they are not protocol limits. The guest checks the record
length before BCS decoding, but the host must bound input before `read_vec`
allocates. No missing-native-registration control or independent dynamic
instruction trace was run.

## Build and inputs

Ranvier revision `827e24e9b2569ae0120519ba0aea30cf36805f51` was built in a
frozen detached worktree with the locked graph, pinned Aptos source revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`, offline prepared native-interface
and gas-schedule ports and the unmodified pinned upstream hash callback.
The native debug build and RV64 release build exited 0. The guest ELF SHA-256 is
`96ff9c2f7209b164c03b6c100b6de0c1c2708974dff8135a02a8ad1c80acc986`;
Cargo.lock SHA-256 is
`06dc57ba996697cf3f8451ef0e8a0cc41a7971c50744ef0c547ad3d3f735c7e3`.
The native diagnostic binary SHA-256 is
`1b773669760d6dea530d276356793974dbc84afc592ecc063a65df9532c696d8`.
Builds used Cargo 1.97.1, jobs 2, incremental off, nice 10 and networking
denied by sandbox. The guest used the SP1 RV64 compiler and flags described
in the README. Input records were generated independently with Python
`hashlib.sha3_256`. The host supplied exactly one raw record, and the guest
checked the expected result and empty account effects before returning the
record. Artifacts, preparation/build logs, inputs, outputs, native control and
operator-recorded manifests are retained under
`/Users/junhoyeo/ranvier-worktrees/proving-cost-hash-evidence-827e24e/`.
The isolated guest target was removed after copying the ELF.

## Results

Each row is one RV64 execution and a separate SP1 6.10 mock-client execution
with `calculate_gas(true)`, on Apple M1 Max/macOS 26.2 with network denied.
All four guest executions and PGU estimates exited 0, returned the expected
record byte-for-byte and emitted `WARNING: Using insecure random number
generator.` SDK instruction counts matched the separately reported RV64
`global_clk` for these runs. PGU is the normalized SDK execution estimate, not
proof time or monetary cost.

| Iterations N | Initial input bytes | RV64 global clocks | PGU |
| ---: | ---: | ---: | ---: |
| 0 | 136 | 9,840,190 | 8,770,354 |
| 1 | 136 | 9,938,310 | 8,857,291 |
| 10 | 136 | 10,072,269 | 8,972,257 |
| 100 | 136 | 11,411,859 | 10,121,934 |

At N=0 the expected vector is the 136-byte original input and the encoded
record is 284 bytes; at N>0 the expected vector is a 32-byte digest and the
record is 179 bytes. The first hash processes 136 bytes, but later iterations hash
only the previous 32-byte digest. Thus these rows do not represent repeated
136-byte hashes, and N=0 is not a size-matched no-call control. They include
module/config setup, authentication, loading, verification, argument and
result handling, and the loop. No pure per-hash or per-byte cost follows.

A separate native run with N=1 and 136-byte input and a native N=0 run both
returned matching records. A wrong-digest control produced native Move
`ABORTED` with substatus 1 and no output; in the guest the same Move abort
caused the diagnostic to exit 1 with no public-output file. This control
checks the result assertion, not production abort/fee/rollback semantics.
The measurements do not establish an exhaustive instruction/native/storage
model, worst-case proving resources, fee coverage or deployment readiness.
