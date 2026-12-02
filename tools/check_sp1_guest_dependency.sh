#!/bin/sh
# Only type-check a dependency of the locked execution adapter. This does not
# build a prover, execute a transaction, or report a successful guest build.
set -eu
cd "$(dirname "$0")/../crates/ranvier-aptos-executor"
RUSTC=$(rustup which --toolchain succinct rustc)
export RUSTC
TARGET=${1:-riscv32im-succinct-zkvm-elf}
PACKAGE=getrandom@0.2.17

cargo prove --version
"$RUSTC" -vV
cargo +1.90.0 tree --offline --locked --target "$TARGET" --edges normal \
  --invert "$PACKAGE" --depth 0 --format '{p} features={f}'
cargo +1.90.0 check --offline --locked --target "$TARGET" -p "$PACKAGE"
