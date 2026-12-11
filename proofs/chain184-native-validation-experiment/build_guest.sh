#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build only the experimental batch guest in its private source and target tree.
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 RESEARCH_STAGE SP1_RUSTC [--baseline]" >&2; exit 2
fi
STAGE=$(CDPATH= cd -- "$1" && pwd -P)
VM="$STAGE/.native-validation/aptos-vm"
if [ -e "$STAGE/.git" ] || [ ! -f "$VM/src/native_validation.rs" ]; then
    echo "expected native validation research stage from prepare.py: $STAGE" >&2; exit 1
fi
TARGET="$STAGE/target"
if [ "$#" -eq 3 ]; then
    [ "$3" = --baseline ] || { echo "unknown build option: $3" >&2; exit 2; }
    VM="$STAGE/.chain184-guest/aptos-vm"
    TARGET="$STAGE/target-baseline"
fi
RUSTC=$(CDPATH= cd -- "$(dirname -- "$2")" && pwd -P)/$(basename -- "$2")
CARGO_HOME=$(CDPATH= cd -- "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
SYSROOT=$("$RUSTC" --print sysroot)
export RUSTC CARGO_HOME CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_DEBUG=0
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc
export CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib
export AR_riscv64im_succinct_zkvm_elf=$AR RANLIB_riscv64im_succinct_zkvm_elf=$RANLIB
unset RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037' \
    "--remap-path-prefix=$STAGE=/ranvier" "--remap-path-prefix=$CARGO_HOME=/cargo" \
    "--remap-path-prefix=$SYSROOT=/toolchain" -C passes=lower-atomic \
    -C link-arg=--image-base=2013265920 -C panic=abort \
    --cfg 'getrandom_backend="custom"' \
    -C llvm-args=-misched-prera-direction=bottomup \
    -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable)
CARGO_ENCODED_RUSTFLAGS=${CARGO_ENCODED_RUSTFLAGS%?}
export CARGO_ENCODED_RUSTFLAGS
cd "$STAGE/proofs/chain184-batch-draft"
exec cargo +1.97.1 build --release --offline --locked --target-dir "$TARGET" \
    --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-vm.path=\"$VM\"" \
    --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-block-executor.path=\"$STAGE/.native-validation/aptos-block-executor\"" \
    --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-vm-environment.path=\"$STAGE/patches/aptos-vm-environment-boundary\"" \
    --target riscv64im-succinct-zkvm-elf
