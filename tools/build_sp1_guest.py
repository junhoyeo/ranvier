#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a locked SP1 6.10.0 RV64 guest with explicit local toolchain paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64im-succinct-zkvm-elf"


def source_inventory():
    """Include newly written sources, which `git diff HEAD` cannot represent."""
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT,
    ).split(b"\0")
    rows = {}
    for name in sorted(set(names)):
        if not name:
            continue
        path = ROOT / os.fsdecode(name)
        if path.is_file():
            with path.open("rb") as stream:
                rows[os.fsdecode(name)] = hashlib.file_digest(stream, "sha256").hexdigest()
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--rustc", required=True, type=Path)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--package", help="Build one dependency package while preparing the graph")
    parser.add_argument("--lib", action="store_true", help="Build the selected package's library only")
    args = parser.parse_args()
    manifest = args.manifest.resolve()
    rustc = args.rustc.resolve()
    target_dir = args.target_dir.resolve()
    receipt = args.receipt.resolve()
    if receipt.exists():
        parser.error("receipt must be a new file")
    target_dir.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(target_dir).free < 8 * 1024**3:
        parser.error("at least 8 GiB free space is required before starting")
    compiler = subprocess.check_output([str(rustc), "--version", "--verbose"], text=True)
    target_cfg = subprocess.check_output([str(rustc), "--target", TARGET, "--print", "cfg"], text=True)
    if 'target_arch="riscv64"' not in target_cfg or 'target_os="zkvm"' not in target_cfg:
        parser.error("compiler does not support the SP1 RV64 target")
    flags = [
        f"--remap-path-prefix={ROOT}=/ranvier",
        "-C", "passes=lower-atomic",
        "-C", "link-arg=--image-base=2013265920",
        "-C", "panic=abort",
        "--cfg", 'getrandom_backend="custom"',
        "-C", "llvm-args=-misched-prera-direction=bottomup",
        "-C", "llvm-args=-misched-postra-direction=bottomup",
        "--cfg", "tokio_unstable",
    ]
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env.update(
        RUSTC=str(rustc), CARGO_TARGET_DIR=str(target_dir),
        CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
        CARGO_BUILD_JOBS="2", CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_DEBUG="0",
        CARGO_NET_OFFLINE="true",
        CC_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-gcc",
        CFLAGS_riscv64im_succinct_zkvm_elf="-march=rv64im -mabi=lp64",
        AR_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-ar",
        RANLIB_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-ranlib",
    )
    command = ["cargo", "+1.97.1", "build", "--release", "--offline", "--locked",
               "--target", TARGET, "--manifest-path", str(manifest)]
    if args.package:
        command += ["--package", args.package]
    if args.lib:
        command += ["--lib"]
    # A profile can be replaced while an earlier build is running, or copied
    # with an older mtime. Cargo's timestamp cache can then reuse a guest that
    # embeds stale include_bytes! data. Recompile the selected package while
    # retaining its expensive dependency artifacts.
    package = args.package or tomllib.loads(manifest.read_text())["package"]["name"]
    clean_command = ["cargo", "+1.97.1", "clean", "--release", "--offline", "--locked",
                     "--target", TARGET, "--manifest-path", str(manifest),
                     "--package", package]
    inputs = source_inventory()
    started = time.monotonic()
    subprocess.run(clean_command, cwd=ROOT, env=env, check=True)
    result = subprocess.run(command, cwd=ROOT, env=env)
    data = {
        "command": command, "clean_command": clean_command, "flags": flags, "compiler": compiler,
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "lock_sha256": hashlib.sha256(manifest.with_name("Cargo.lock").read_bytes()).hexdigest(),
        "returncode": result.returncode, "elapsed_seconds": time.monotonic() - started,
        "source_files_sha256": inputs,
        "source_files_unchanged": source_inventory() == inputs,
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_diff_sha256": hashlib.sha256(subprocess.check_output(
            ["git", "diff", "HEAD", "--binary"], cwd=ROOT,
        )).hexdigest(),
    }
    receipt.parent.mkdir(parents=True, exist_ok=True)
    with receipt.open("x") as file:
        json.dump(data, file, indent=2)
        file.write("\n")
    raise SystemExit(result.returncode if result.returncode else (0 if data["source_files_unchanged"] else 1))


if __name__ == "__main__":
    main()
