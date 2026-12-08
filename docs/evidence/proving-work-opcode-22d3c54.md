<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Core Move repetition diagnostic: local RV64 execution

This is a restricted diagnostic, not a settlement proof, prover-cost model,
PGU measurement or instruction price. The guest repeats the same small Move
script in fresh sessions. Each repetition includes loader, verifier, VM setup,
execution and result checks. Success materializes and checks effects; the
abort path returns before effect checks. The zero case does not execute Move. It does
not exercise transaction admission, authenticated state, user natives or
publication. The warning below prevents treating this as a production-sound
randomness configuration. See [the harness](../../proofs/move-core-session/OPCODE-BENCH.md).

## Frozen build and method

- Ranvier commit: `22d3c540991f1dc6cb05958f7ec48163d4693d0a`, detached clean snapshot.
- Pinned Aptos revision: `e33e3c1b9e8c4780b488df66fed58ee990de8b16`.
- `proofs/move-core-session/Cargo.lock` SHA-256:
  `7c51bd8d72b4295b905092b8afbc597846bd6fbfeb3d35f7ae91e30c0e81059d`.
- `fixture/check.mv` SHA-256:
  `c3cffe638406e562745234bc0949ba98d56ef46a1878baea606cf9487f6d3545`.
- Guest ELF SHA-256:
  `fcfda976329c891fb33f7c48ec5c99bda6d8e0bddaa7349e6782837ad22dabc9`.
- RV64 `rustc 1.96.0-dev`, LLVM 22.1.2, binary SHA-256
  `5e5a4a4007baba753d22592a48271074f51a486c93f28a25eddbf794ed64880e`;
  Cargo `1.97.1 (c980f4866 2026-06-30)`. Compiler binary hash alone does
  not identify all compiler libraries or establish a reproducible toolchain.
- SP1 6.10 execution host binary SHA-256:
  `f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.
  This is an existing host binary; its reproducible source build is not
  established here.
- Apple M1 Max, macOS 26.2 (25C56); local network-disabled `sandbox-exec`.
- Build: `cargo +1.97.1 build --manifest-path proofs/move-core-session/Cargo.toml
  --release --locked --offline --target riscv64im-succinct-zkvm-elf --bin
  opcode-bench`, using the RV64 compiler and flags in the harness documentation,
  `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`, `nice -n 10`, and an isolated
  target directory. The build exited 0. Each execution used one raw input
  record and a new output path. Raw logs, input/output bytes, copied ELF and
  build log are retained at
  `/Users/junhoyeo/ranvier-worktrees/proving-cost-evidence-22d3c54/`. The
  compiler and runner binaries are outside that bundle; their hashes, command,
  sandbox and build settings are operator-recorded rather than independently
  reconstructible from the retained bundle alone.

## Local execution results

Inputs are mode byte followed by little-endian repetition count. Each row is
one run; elapsed milliseconds are runner-reported wall time, not proof time.
Successful public output was byte-for-byte equal to the input in each case.

| Mode | Repetitions | Input hex | Guest exit | RV64 global clocks | Wall ms |
| --- | ---: | --- | ---: | ---: | ---: |
| success | 0 | `0000000000` | 0 | 4,785 | 5 |
| success | 1 | `0001000000` | 0 | 230,658 | 26 |
| success | 10 | `000a000000` | 0 | 1,744,131 | 162 |
| expected Move abort 42 | 1 | `0101000000` | 0 | 235,969 | 26 |

The three valid nonzero-repetition runs emitted `WARNING: Using insecure random number generator.`
The guest caught and checked the expected Move abort; exit 0 does not imply a
kept transaction, fee, or rollback. An unsupported mode (`0200000000`),
short record (`00000000`), and repetition count 1,001 (`00e9030000`) each
exited 1, reported the expected diagnostic panic, and created no public-output
file. The 1,000-repetition cap is only a diagnostic safeguard, not a protocol
limit. The host is responsible for enforcing one record and bounding record
size before the guest reads it.

These sparse observations do not isolate individual bytecodes, establish a
worst-case bound, prove a linear relationship, measure PGU, or show any fee
coverage. They must not be extrapolated to other contracts or guest versions.
