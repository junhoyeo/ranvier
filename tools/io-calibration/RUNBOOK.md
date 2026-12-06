<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# I/O pair runbook — unverified draft

Do not run until source is reviewed and the operator coordinates resources.
Freeze the reviewed commit in a detached worktree. Use one Cargo process per
target, `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`, and `nice -n 10`. No proof,
supervisor, or product feature switch is involved. Keep logs, failed outputs,
toolchain versions, binary hashes and the frozen revision. This draft has not
been compiled, so commands and feasibility are not yet validated.

1. Run the ignored `io_fixture_publisher_address` Rust test in package
   `ranvier-aptos-executor` to print the deterministic local account address.
   Generate a package with `python3 tools/io-calibration/generate.py NEW_DIR
   PUBLISHER`, then use `aptos move compile --package-dir NEW_DIR
   --save-metadata`. Record Aptos CLI version and package hashes. The expected
   build input directory is `NEW_DIR/build/IOCalibration`.
2. Run ignored test `prepare_io_fixture` with `RANVIER_IO_BUILD` pointing to
   that build directory, `RANVIER_IO_PREPARE_OUTPUT` pointing to a new directory,
   and `RANVIER_IO_N` set to the selected exploratory value. This is an operator
   input, not a production cap. It records failed seed output before rejecting
   it. On success it writes `low` and `high` setup directories with identical
   parent bytes, equal-length signed vectors and 10N seeded cells. If setup
   fails, retain its directory and logs. Choose the next value from observed
   failures and successes rather than asserting an unmeasured maximum.
3. Run ignored test `full_and_sparse_io` separately for each case, with
   `RANVIER_IO_FIXTURE` set to its setup directory, `RANVIER_IO_OUTPUT` to a new
   capture directory, and `RANVIER_IO_PUBLISHER` to the printed address. The
   output includes native output bytes, roots, witness and typed fee facts; it
   records the cold output even if the transaction is not successful. A
   successful marker requires successful execution, exact resource values,
   full/sparse parity and sparse closure. The fee event fields are external
   gas units, not internal units; internal units are currently unavailable.
4. For each successful case run `tools/proving_calibration.py prepare` with
   family `io`, the case's witness, signed, outputs, roots, features, gas-v2,
   parent-root, parent-version and chain-id from the captured facts, count 1,
   block-gas 100000000, both option pins set to 1, and the two builtin hashes
   from `io_calibration_diagnostic.rs`. Supply each case's `parent.bcs` as
   `--native-parent`; use separate new output directories. Record independently
   the exact manifest SHA-256, input hashes, patched generic ELF hash and its
   provenance before execution.
5. Run `proofs/proving-gas-host` and `proofs/execute-host` separately on the
   **same** patched ELF with ordered inputs `profile.bcs`, `witness.bcs`,
   `transactions.bcs`. Save stdout/stderr separately and the execute-host
   public byte file. Neither invocation generates a proof. Run the generic
   `proving_calibration.py compare` for each execute-host public file with the
   independently recorded manifest SHA-256. Also compare the proving-gas host
   `public_hex` to those same expected bytes.
6. Use `check_pair.py --help` to pass the two setup, capture, prepared, public,
   proving-gas log and execute-host log paths. It checks identical parent bytes,
   equal signed lengths, N/10N counts, expected public values from both hosts,
   and prints the descriptive residual. The separate manifest comparisons are
   mandatory: the pair checker alone does not bind preparation to captures or
   prove provenance. Retain all failures and do not report a residual from a
   failed or incomplete pair.

Both cases use the same prestate and transaction shape, but the count and signed
bytes, outputs and post-roots differ. Loop work, execution gas, witness size,
resource writes, and potentially serialized output size co-vary with I/O. The
residual assumes the stated coefficients; it does not isolate causation.
