#!/bin/sh
# Build the payment guest with stable Rust source paths in panic metadata.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 /path/to/sp1-toolchain/bin/rustc" >&2
    exit 2
fi
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd -P)
CARGO_HOME=$(CDPATH= cd -- "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
RUSTC=$1
SYSROOT=$("$RUSTC" --print sysroot)
export RUSTC CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_DEBUG=0
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc
export CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib
export AR_riscv64im_succinct_zkvm_elf=$AR RANLIB_riscv64im_succinct_zkvm_elf=$RANLIB
unset RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037' \
    "--remap-path-prefix=$ROOT=/ranvier" "--remap-path-prefix=$CARGO_HOME=/cargo" \
    "--remap-path-prefix=$SYSROOT=/toolchain" -C passes=lower-atomic \
    -C link-arg=--image-base=2013265920 -C panic=abort \
    --cfg 'getrandom_backend="custom"' \
    -C llvm-args=-misched-prera-direction=bottomup \
    -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable)
# Remove the trailing separator: an empty rustc argument is not a flag.
CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS%?}
export CARGO_ENCODED_RUSTFLAGS
python3 "$HERE/check_graph.py"
cd "$HERE"
exec cargo build --release --offline --locked --target riscv64im-succinct-zkvm-elf --bin ranvier-v3-execution-diagnostic
