#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the chain184 batch-draft guest ELF (local only).

Uses the retained RV64 guest toolchain and the shared guest target directory,
offline, one job, no network. No disk preflight, no prover, no key handling.
Writes the ELF path and build seconds to stdout as JSON.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

GUEST = Path(__file__).resolve().parents[2] / "proofs" / "chain184-batch-draft"
TOOLCHAIN = "1.97.1"
RUSTC = "/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/toolchain/bin/rustc"
TARGET_DIR = "/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target"

ENV = {
    "RUSTUP_TOOLCHAIN": TOOLCHAIN,
    "RUSTC": RUSTC,
    "CARGO_TARGET_DIR": TARGET_DIR,
    "CARGO_NET_OFFLINE": "true",
    "CARGO_BUILD_JOBS": "1",
    "CARGO_INCREMENTAL": "0",
    "CARGO_PROFILE_RELEASE_DEBUG": "0",
    "RUSTFLAGS": (
        "-C passes=lower-atomic -C link-arg=--image-base=2013265920 "
        '-C panic=abort --cfg getrandom_backend="custom" '
        "-C llvm-args=-misched-prera-direction=bottomup "
        "-C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable"
    ),
    "CC_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-gcc",
    "CFLAGS_riscv64im_succinct_zkvm_elf": "-march=rv64im -mabi=lp64",
    "AR": "riscv64-unknown-elf-ar",
    "RANLIB": "riscv64-unknown-elf-ranlib",
    "AR_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-ar",
    "RANLIB_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-ranlib",
}


def main():
    env = os.environ.copy()
    env.update(ENV)
    cargo = f"/Users/junhoyeo/.rustup/toolchains/{TOOLCHAIN}-aarch64-apple-darwin/bin/cargo"
    started = time.monotonic()
    result = subprocess.run(
        ["nice", "-n", "10", cargo, "build", "--release", "--offline", "--target", "riscv64im-succinct-zkvm-elf"],
        cwd=GUEST,
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - started
    elf = Path(TARGET_DIR) / "riscv64im-succinct-zkvm-elf" / "release" / "ranvier-chain184-batch-draft"
    print(
        json.dumps(
            {
                "exit": result.returncode,
                "elapsed_s": round(elapsed, 1),
                "elf": str(elf),
                "elf_exists": elf.exists(),
                "stderr_tail": result.stderr[-2000:] if result.returncode != 0 else "",
            },
            indent=2,
        )
    )
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
