# SP1 guests, host drivers and diagnostics

Index of every directory under `proofs/`. **Nothing here is a qualified
production prover, a registered verification key, or an accepted settlement
path.** Each directory's own README states its limits; this file only says what
each one is, how it is built, and where it is referenced. Read the directory
README before running anything.

All SP1 dependencies in these manifests are pinned to `=6.10.0` (`sp1-zkvm` for
guests; `sp1-sdk`, `sp1-prover`, `sp1-core-executor` for host drivers). The
pinned Aptos revision is `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. There is
no Cargo workspace across `proofs/`: every package has its own manifest and
lockfile and is excluded from the root workspace.

## How status was determined

Status comes from each README, the package manifest, path dependencies between
packages, `git log` for the directory, pull requests that touched it, and
references from `docs/`, `crates/` and `qualification/`. Every commit under
`proofs/` on `main` is dated 2026-12-03 through 2026-12-06, so age alone does
not separate current from historical work. Where no other directory depends on
or references a package, the row says so; **whether such a package is still
used is not determined from the repository.**

| Status | Meaning in this table |
| --- | --- |
| settlement candidate | Builds the public statement that `contracts/tao-proof` checks. Still unqualified; see the row. |
| measurement | Exists to measure cycles or proof size. Its output is not a statement. |
| component | Library (often with a small qualification binary) that other guests use as a path dependency. |
| diagnostic | Standalone experiment. Commits no settlement statement; several commit nothing. |
| host tool | Runs on the host and executes, proves or verifies a guest ELF. |
| host-only diagnostic | Native program with no SP1 dependency and no RV64 execution. |

## Build patterns

No single command builds these. The directory README is authoritative; the
recurring patterns are:

- **Pinned SP1 compiler.** Guests target `riscv64im-succinct-zkvm-elf` with the
  compiler archive, `RUSTC` and `RUSTFLAGS` recorded in
  [`docs/evidence/sp1-guest-dependency.md`](../docs/evidence/sp1-guest-dependency.md).
  READMEs use host Cargo 1.97.1 for guests and 1.98.0 for the SP1 SDK host
  drivers; the native Aptos adapter examples they call use 1.90.0.
- **SP1 precompile overlays.** A guest that links the Aptos crypto crates selects
  `patches/keccak`, `patches/tiny-keccak` and `patches/ed25519-dalek` in its own
  `[patch.crates-io]` table; the coverage list and the crates that stay on the
  software path are in
  [`docs/design/SP1-PRECOMPILE-COVERAGE.md`](../docs/design/SP1-PRECOMPILE-COVERAGE.md).
- **`prepare.py` / `prepare.sh` first.** Several component crates materialize
  pinned Aptos sources from a local `aptos-core` Git checkout before Cargo can
  resolve them. The scripts read Git objects at the pinned revision and refuse
  to overwrite changed output.
- **Staged graph.** `system-deposit`, `sparse-system-deposit`,
  `tao-nonce-enumeration` and `native-exchange-inventory` have no `Cargo.toml`
  in the repository. Their `prepare.py` or `stage.py` writes a buildable tree
  into a new directory.
- **Generated overlays.** `chain184-settlement-draft` and
  `chain184-batch-draft` patch Aptos crates to `../../.chain184-guest/…`, a
  git-ignored directory produced by
  `chain184-settlement-draft/prepare_overlays.py`. They also use the in-repo
  [`patches/`](../patches/README.md).
- **Machine-local manifests.** `chain184-derived-no-public`,
  `chain184-payment-qualification`, `chain184-sparse-qualification` and
  `chain83-rv64-no-output` commit a `Cargo.toml` whose path dependencies are
  absolute paths on the author's machine. Their READMEs say they are not
  portable graphs. They cannot be built from a clean clone as committed.

## Chain-184 settlement and batch guests

| Directory | Package | What it does | Status | Build | References |
| --- | --- | --- | --- | --- | --- |
| [`chain184-settlement-draft`](chain184-settlement-draft/README.md) | `ranvier-chain184-settlement-draft` | Publication-v2 payment guest restricted to the fixed two-transaction v7 payment window over a sparse witness. Derives the statement fields listed in its README and commits them. Also holds parity guests (`src/bin`, `ed25519-parity`, `tiny-keccak-parity`), the overlay reconstruction (`overlays`, `reproducible-overlays`, `repro-move-vm-metrics`) and an unwired `lineage` plan. | settlement candidate, unqualified. See the note below. | `build_guest.sh APTOS_CHECKOUT REGISTRY_CACHE SP1_RUSTC` (stages the committed revision, runs `prepare_overlays.py`, then `build_guest_inner.sh`) | PRs #188, #203, #204, #212; [`docs/STATUS.md`](../docs/STATUS.md); [`payment-core-proof-1d71844.md`](../docs/evidence/payment-core-proof-1d71844.md); [`payment-groth16-1d71844.md`](../docs/evidence/payment-groth16-1d71844.md); [`VERIFY-ONCE.md`](../docs/design/VERIFY-ONCE.md) |
| [`chain184-batch-draft`](chain184-batch-draft/README.md) | `ranvier-chain184-batch-draft` | N-transaction batch guest for the batched settlement design. Reads one sparse witness, one signed vector and a pins input; commits batch public values. The pins input is a caller-supplied measurement convenience. | measurement; README says not proof eligible | Needs the `.chain184-guest` overlays from the settlement draft; command in its README | PRs #187, #212; [`BATCHED-SETTLEMENT.md`](../docs/design/BATCHED-SETTLEMENT.md); [`qualification/chain184-batch`](../qualification/chain184-batch/README.md); [`docs/STATUS.md`](../docs/STATUS.md) |
| [`chain184-payment-qualification`](chain184-payment-qualification/README.md) | `ranvier-chain184-payment-qualification` | Positive-output local qualification. Reads the chain184 v7 parent and the signed vector, executes the native adapter, and commits a separate `signed-payment-execution/v1` qualification commitment. | diagnostic (local qualification); machine-local manifest | Not buildable from a clean clone as committed | PRs #183, #203; measured by `core-only-probe` (`stream-size`) |
| [`chain184-sparse-qualification`](chain184-sparse-qualification/README.md) | `ranvier-chain184-sparse-qualification` | Sparse-witness candidate using the distinct `signed-payment-execution/v2` domain; omits the all-module digest of v1. | diagnostic; README says source-only, unbuilt and unrun; machine-local manifest | Not buildable from a clean clone as committed | PR #203; its build notes are cited by `chain184-settlement-draft` |
| [`chain184-derived-no-public`](chain184-derived-no-public/README.md) | `ranvier-chain184-derived-no-public` | Runs the chain184 native adapter on the signed v7 fixture, compares outputs and a native-derived fact vector, then always panics. Commits no public values. | diagnostic; machine-local manifest. No other directory references it. | Not buildable from a clean clone as committed | PR #176 |

**Note on `chain184-settlement-draft`.** Its README opens with "source only …
Unbuilt and untested". Later sections of the same README, `docs/STATUS.md` and
the two `payment-*-1d71844.md` evidence files record local executions and a
local Groth16 proof of an ELF built from this directory at commit `1d71844`.
Both statements are in the repository; this index does not reconcile them. The
recorded proof used a synthetic publication and predecessor and is not an L1
acceptance.

## Chain-83 deposit and signed-window diagnostics

| Directory | Package | What it does | Status | Build | References |
| --- | --- | --- | --- | --- | --- |
| [`system-deposit`](system-deposit/README.md) | staged (`ranvier-system-deposit-qualification`) | Runs the fixed `0x1::tao_deposit::consume` system transition in the pinned MoveVM on the complete parent snapshot and a deposit witness; commits a 328-byte diagnostic result. | diagnostic | `prepare.py` into a new stage, then Cargo; `verify.py` compares runs | PR #166; [`fixtures/chain83-deposit-witness`](../fixtures/chain83-deposit-witness/README.md) |
| [`sparse-system-deposit`](sparse-system-deposit/README.md) | staged | Same deposit transition over per-step sparse openings instead of the full snapshot; commits the same 328-byte diagnostic format. | diagnostic. No other directory references it. | `prepare.py` into a new stage, then Cargo | PR #171; [`chain83-sparse-deposit.md`](../docs/evidence/chain83-sparse-deposit.md) |
| [`chain83-rv64-no-output`](chain83-rv64-no-output/README.md) | `ranvier-chain83-no-output` | Runs the chain83 native projection on four records, compares complete output and poststate, then panics. Uses a fixed delayed-field ID start, which its README calls unsound as a policy. | diagnostic; machine-local manifest. No other directory references it. | Not buildable from a clean clone as committed | PR #168 |
| [`tao-nonce-enumeration`](tao-nonce-enumeration/README.md) | staged (`nonce-native-diagnostic`) | Runs two fixed signed chain83 transactions natively under each of the 999 legal sequential delayed-field ID prefixes and compares outputs. | host-only diagnostic. No other directory references it. | `stage.py`, native Cargo build, `run-prefixes.py`, `verify-results.py` | PR #154 |

## Signed-transaction guest graph

| Directory | Package | What it does | Status | Build | References |
| --- | --- | --- | --- | --- | --- |
| [`signed-transition-check`](signed-transition-check/README.md) | `ranvier-sp1-transition-spike` | Compile-only guest that calls `wire::execute_serial_fixture_payment`. No public output. The subdirectories hold the dependency partitions and the preparer that make the full Aptos adapter graph build for RV64. | diagnostic. `guest-graph/prepare.py` is the baseline that `chain184-settlement-draft/prepare_overlays.py` runs. | See the table below | PRs #66, #122, #131, #132, #141, #143, #146, #156, #163, #169, #175; [`sp1-guest-dependency.md`](../docs/evidence/sp1-guest-dependency.md); [`ranvier-aptos-executor`](../crates/ranvier-aptos-executor/README.md) |
| [`rayon-current-thread-check`](rayon-current-thread-check/README.md) | `ranvier-sp1-rayon-current-thread-check` | Scheduler probe: one Rayon worker on the current thread, no spawned workers. | diagnostic. No other directory references it. | Pinned SP1 compiler; run with `execute-host` | PR #131 |
| [`move-bytecode-verifier`](move-bytecode-verifier/README.md) | `ranvier-sp1-move-verifier-spike` | Deserializes a Move script and calls the pinned `verify_script`. No transaction, state or public output. | diagnostic (link spike). No other directory depends on it. | Command in its README | PR #58; [`sp1-guest-dependency.md`](../docs/evidence/sp1-guest-dependency.md) |
| [`native-exchange-inventory`](native-exchange-inventory/README.md) | `native-exchange-inventory` (`Cargo.template.toml`) | Runs the original Aptos VM and sequential block executor with observations inserted at source sites, for two signed batches. | host-only diagnostic. No other directory references it. | `stage.py`, native `cargo +1.90.0 test`, `qualify.py` | PRs #103, #202; [`native-delayed-field-exchange`](../docs/evidence/native-delayed-field-exchange/README.md) |

Subdirectories of `signed-transition-check`:

| Subdirectory | Contents |
| --- | --- |
| `diagnostic` | `prepare.sh` and a patch that removes OS entropy APIs from `rand` 0.7.3 / `rand_core` 0.5.1 on the guest target. |
| [`host-partition`](signed-transition-check/host-partition/README.md) | Target-only partitions of `aptos-crypto` and transport dependencies; also `resolve-workspace-inheritance.py`. |
| [`framework-partition`](signed-transition-check/framework-partition/README.md) | Experimental zkVM-only framework host-compilation split; not a guest or proof. |
| [`layout-invariant`](signed-transition-check/layout-invariant/README.md) | Diagnostic zkVM layout equality guard with local controls; not a full transaction replay. |
| [`full-proof-check`](signed-transition-check/full-proof-check/README.md) | Diagnostic full state-proof checking overlay; does not authenticate the root. |
| [`jwt-rs256`](signed-transition-check/jwt-rs256/README.md) | Fail-closed RS256-only JWT diagnostic; not a qualified keyless verifier. |
| [`dkg-partition`](signed-transition-check/dkg-partition/README.md) | Restricted DKG partition for a diagnostic guest that only accepts signed user transactions. |
| [`ring-rv64`](signed-transition-check/ring-rv64/README.md) | `ring` 0.16.20 patch and guest for RSA PKCS#1 v1.5 verification in the RV64 interpreter. |
| [`storage-families`](signed-transition-check/storage-families/README.md) | Replaces random family identifiers in layered maps and sparse Merkle trees for the guest. |
| [`guest-graph`](signed-transition-check/guest-graph/README.md) | `manifest.toml`, `prepare.py` and `expected-trees.json`: assembles the measured overlay graph from pinned inputs and checks tree digests. |
| [`single-start`](signed-transition-check/single-start/README.md) | Extension of the prepared graph that hardcodes the first legal delayed-ID prefix; no public output. |
| [`namespace-erasure`](signed-transition-check/namespace-erasure/README.md) | Local differential that runs signed chain-184 Move transactions without a sequential delayed-field namespace and compares outputs and post-state with a native replay. Panics and commits no public bytes. |

## Component crates for the payment path

These are libraries with native tests and, in most cases, a small RV64
qualification binary. They depend on each other by relative path.
`transaction-prologue` is the largest consumer.

| Directory | Package | What it does | Used by | Build | References |
| --- | --- | --- | --- | --- | --- |
| [`authenticated-module-read`](authenticated-module-read/README.md) | `ranvier-authenticated-module-read` | Verifies sparse Merkle inclusion of a module, resource, table row or the sender `Account` against a caller-supplied root. Also `STATE_READS.md`, `ACCOUNT.md`. | Most other component crates | Pinned SP1 compiler | PRs #68, #71, #73, #75, #79, #81, #84 |
| [`authenticated-module-catalog`](authenticated-module-catalog/README.md) | `ranvier-authenticated-module-catalog` | Verifies an ordered catalog of module witnesses. Inclusion only; it does not prove completeness. | `move-core-session`, `transaction-prologue` | Pinned SP1 compiler | PR #80 |
| [`signed-account-precheck`](signed-account-precheck/README.md) | `ranvier-signed-account-precheck` | Verifies a signed legacy script against the sender account's stored authentication key and sequence. Extra binaries cover context, APT fee, sponsored and TAO batch cases (`CONTEXT.md`, `APT_FEE.md`, `SPONSORED.md`, `TAO_BATCH.md`). | Several component crates; `ranvier-aptos-executor` examples and tests | Pinned SP1 compiler | PRs #72, #76, #81, #83, #89, #121, #125 |
| [`ed25519-precheck`](ed25519-precheck/README.md) | `ranvier-ed25519-precheck` | Strict Ed25519 check over opaque bytes in the `APTOS::RawTransaction` signing domain. Does not decode the transaction. | Referenced by `cpu-core-host` | Pinned SP1 compiler; `check.py` | PR #69 |
| [`authenticated-signer-gas`](authenticated-signer-gas/README.md) | `ranvier-authenticated-signer-gas` | Evaluates the gas charge of `0x1::signer::borrow_address` from authenticated on-chain configuration. `LEGACY-GAS.md` covers preliminary gas checks. | Native-port crates, `legacy-production-meter`, `transaction-prologue` | `bash prepare.sh /path/to/aptos-core`, then Cargo | PRs #73, #83, #88 |
| [`legacy-production-meter`](legacy-production-meter/README.md) | `ranvier-legacy-production-meter` | Constructs the pinned production gas meter as it exists before validation. | `aggregator-v1-native`, `transaction-prologue` | `prepare.py`, then Cargo | PR #88 |
| [`signer-native-factory`](signer-native-factory/README.md) | `ranvier-signer-native-factory` | Builds the pinned `SafeNativeBuilder` from authenticated state and resolves the real `signer::borrow_address` native. Does not invoke it. | The four native ports, `legacy-production-meter`, `transaction-prologue` | `prepare.py`, then Cargo | PRs #77, #89 |
| [`object-native`](object-native/README.md) | `ranvier-object-native` | Original Aptos `0x1::object` natives and session extension. | `transaction-prologue` | `prepare.py`, then Cargo | PR #82 |
| [`table-native`](table-native/README.md) | `ranvier-table-native` | Original Aptos table natives and session-hash derivation for sequence-number scripts. | `aggregator-v1-native`, `transaction-prologue` | `prepare.py`, then Cargo | PR #86 |
| [`type-info-native`](type-info-native/README.md) | `ranvier-type-info-native` | Original Aptos `type_info` natives and the transaction-context extension. | `transaction-prologue` | `prepare.py`, then Cargo | PR #91 |
| [`pinned-state-row`](pinned-state-row/README.md) | `ranvier-pinned-state-row` | Reads an authenticated persisted table row, returning the full `StateValue` with metadata. | `aggregator-v1-native`, `transaction-prologue` | `prepare.py`, then Cargo | PR #97 |
| [`aggregator-v1-native`](aggregator-v1-native/README.md) | `ranvier-aggregator-v1-native` | Original `0x1::aggregator` V1 natives over one witnessed supply row. Delayed-field resolver calls fail. | `transaction-prologue` | `prepare.py`, then Cargo | PRs #98, #99 |
| [`move-core-session`](move-core-session/README.md) | `ranvier-sp1-move-core-session` | Core Move session executing an embedded test script. Extra binaries link modules and the signed payment (`MODULE-LINK.md`, `AUTHENTICATED-LINK.md`, `SIGNED-PAYMENT-LINK.md`, `PAYMENT-SUPPLY.md`). | Most component crates; `ranvier-aptos-executor` examples | Pinned SP1 compiler | PRs #64, #67, #70, #74, #79, #83, #84, #89, #93–#96, #101, #102 |
| [`transaction-prologue`](transaction-prologue/README.md) | `ranvier-signed-transaction-prologue` | Runs the real `transaction_validation::unified_prologue_v2` bytecode for one fixture. Extra binaries and notes cover payload entry, the payment body, coin conversion, V1 payment and abort cleanup. | `aggregator-v1-native/qualification`; `ranvier-aptos-executor` examples | `prepare.py`, then Cargo | PRs #89, #90, #93, #95, #96, #101; [`ranvier-aptos-executor`](../crates/ranvier-aptos-executor/README.md) |

The chain-184 guests above call `ranvier-aptos-executor` directly and do not
depend on these component crates by path. **Whether the component crates are
still on the intended settlement path, or are retained as earlier
qualification steps, is not determined from the repository.**

## Host drivers and proof-system experiments

| Directory | Package | What it does | Status | Build | References |
| --- | --- | --- | --- | --- | --- |
| [`execute-host`](execute-host/README.md) | `ranvier-guest-execute` | Runs a trusted local ELF in the SP1 6.10.0 executor without proving and writes its public bytes. | host tool; used by several diagnostic READMEs | `cargo build --locked --manifest-path proofs/execute-host/Cargo.toml` | PR #65 |
| [`cpu-core-host`](cpu-core-host/README.md) | `ranvier-cpu-core-precheck` | CPU core proof of a trusted ELF through `sp1-sdk`, with a flipped-byte negative control. `verify-core` verifies a saved core proof offline. | host tool | Commands in its README (Cargo 1.98.0) | PRs #85, #120; [`payment-core-proof-1d71844.md`](../docs/evidence/payment-core-proof-1d71844.md) |
| [`core-only-probe`](core-only-probe/README.md) | `sp1-core-only-experiment` | Host driver for SP1 `prove_core` with the production core verifier parameters, plus a checked-addition guest. Binaries `shard-sweep`, `stream-core`, `stream-size`; see `STREAMING.md`. | host tool / measurement | Commands in its README (Cargo 1.98.0) | PRs #142, #153, #164, #179, #184; [`SP1-VERSION-CONTROL.md`](../contracts/tao-proof/SP1-VERSION-CONTROL.md) |
| [`subnet-prover`](../python/ranvier/subnet/README.md#run-it-for-real) | `ranvier-subnet-prover` | The subnet miner's prover for one NVIDIA GPU. Stays running, proves one market batch per input line with the task's number in the proof, and prints the 356 bytes for the contract. | host tool; compile-checked, not yet run on a GPU | `cargo build --release --locked` on Linux x86_64 | [`python/ranvier/subnet`](../python/ranvier/subnet/README.md) |
| [`keccak-qualification`](keccak-qualification/README.md) | `sp1-keccak-qualification` | Compares crates.io `tiny-keccak` 2.0.2 with the published SP1 patch on a small guest; results in `RESULTS.md`. | diagnostic. No other directory references it. | Commands in its README | PR #170 |

`keccak-qualification` measured the published `sp1-patches/tiny-keccak` fork.
The local copy in [`patches/tiny-keccak`](../patches/README.md) that the
chain-184 guests use is a different source tree added later in #188.

## Names that appear in docs but not here

`docs/design/native-alpha-settlement.md` names a planned
`proofs/move-transition`. No such directory exists.
