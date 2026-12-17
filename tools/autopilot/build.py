#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the isolated local Autopilot profile. Never publishes to a network."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
EXECUTOR = ROOT / "crates/ranvier-aptos-executor"
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
DEFAULT_ARTIFACTS = ROOT / "target/autopilot-packages"
TARGET = "riscv64im-succinct-zkvm-elf"


def build(aptos: str, upstream: Path, output: Path, offline: bool, *, native_market=False):
    if "7.11.1" not in subprocess.check_output([aptos, "--version"], text=True):
        raise SystemExit("Set --aptos to the pinned Aptos CLI 7.11.1.")
    revision = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip()
    if revision != PIN:
        raise SystemExit(f"Expected Aptos at {PIN}; found {revision}")
    source = upstream / "aptos-move/framework/aptos-experimental/sources/large_packages.move"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        helper = Path(staging) / "staging"
        subprocess.run(
            [
                sys.executable,
                ROOT / "tools/generate_publish_size_fixture.py",
                helper,
                "--staging-source",
                source,
            ],
            check=True,
        )
        packages = {
            "staging": helper,
            "assets": ROOT / "move-profiles/defi-local",
            "clmm": ROOT / "move-packages/ranvier-clmm",
            "strategy": ROOT / "move-packages/strategy-vault",
        }
        if native_market:
            packages = {
                "staging": helper,
                "clmm": ROOT / "move-packages/ranvier-clmm",
                "native": ROOT / "move-packages/native-market",
            }
        for name, package in packages.items():
            subprocess.run(
                [
                    aptos,
                    "move",
                    "compile",
                    "--save-metadata",
                    "--package-dir",
                    package,
                    *(["--skip-fetch-latest-git-deps"] if offline else []),
                ],
                check=True,
            )
            module = tomllib.loads((package / "Move.toml").read_text())["package"]["name"]
            compiled = package / "build" / module
            fresh = Path(staging) / ("compiled-" + name)
            fresh.mkdir()
            shutil.copy2(compiled / "package-metadata.bcs", fresh)
            shutil.copytree(compiled / "bytecode_modules", fresh / "bytecode_modules")
            dest = output / name
            if dest.exists():
                dest.rename(Path(staging) / ("previous-" + name))
            fresh.rename(dest)


def prepare_overlays(upstream: Path, cache: Path | None):
    """Reuse the repository's hash-checked Move VM overlays across Cargo cache versions."""
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        if not (ROOT / ".chain184-guest").exists():
            caches = [cache] if cache else sorted((Path.home() / ".cargo/registry/cache").glob("index.*"))
            for name in ("rand-0.7.3", "rand_core-0.5.1", "ring-0.16.20", "jsonwebtoken-8.3.0"):
                archive = name + ".crate"
                source = next((folder / archive for folder in caches if (folder / archive).is_file()), None)
                if not source:
                    raise SystemExit(f"Missing {archive}; set --registry-cache to a populated Cargo cache")
                shutil.copyfile(source, staging / archive)
        subprocess.run(
            [sys.executable, ROOT / "proofs/general-move-v3/prepare_overlays.py", upstream, staging],
            cwd=ROOT,
            check=True,
        )


def build_prover(compiler: Path, offline: bool, execution=False):
    """Use an isolated compiler, never replace the user's rustup configuration."""
    cargo = ["cargo", "+1.97.1", "build", "--release", "--locked"]
    if offline:
        cargo.append("--offline")
    env = {
        **os.environ,
        "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_RELEASE_DEBUG": "0",
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "3"),
    }
    name = "autopilot-execution" if execution else "autopilot-policy"
    guest = ROOT / "proofs" / name
    if execution:
        env.update(
            CC_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-gcc",
            CFLAGS_riscv64im_succinct_zkvm_elf="-march=rv64im -mabi=lp64",
            AR_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-ar",
            RANLIB_riscv64im_succinct_zkvm_elf="riscv64-unknown-elf-ranlib",
        )
    host = ROOT / "proofs/settlement-aggregator-host"
    flags = [
        f"--remap-path-prefix={ROOT}=/ranvier",
        "-C",
        "passes=lower-atomic",
        "-C",
        "link-arg=--image-base=2013265920",
        "-C",
        "panic=abort",
        "--cfg",
        'getrandom_backend="custom"',
        "-C",
        "llvm-args=-misched-prera-direction=bottomup",
        "-C",
        "llvm-args=-misched-postra-direction=bottomup",
    ]
    subprocess.run(
        [*cargo, "--target", TARGET, "--target-dir", guest / "target"],
        cwd=guest,
        check=True,
        env={
            **env,
            "RUSTC": str(compiler.resolve(strict=True)),
            "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags),
        },
    )
    subprocess.run([*cargo, "--bin", name, "--target-dir", host / "target"], cwd=host, check=True, env=env)
    subprocess.run(
        [
            "forge",
            "build",
            "--root",
            ROOT / "contracts/tao-proof",
            *(["--offline"] if offline else []),
            "src/AutopilotReceipts.sol",
            "src/AutopilotMarket.sol",
            "src/AutopilotExecution.sol",
            "src/AutopilotMandatedExecution.sol",
            "src/AutopilotReserve.sol",
            "src/AutopilotTestToken.sol",
            "upstream/src/v6.1.0/SP1VerifierGroth16.sol",
        ],
        cwd=ROOT,
        check=True,
    )
    directory = ROOT / "target" / name
    directory.mkdir(parents=True, exist_ok=True)
    for src in [
        guest / "target" / TARGET / "release" / ("ranvier-" + name),
        host / "target/release" / name,
    ]:
        tmp = directory / (src.name + ".tmp")
        shutil.copy2(src, tmp)
        tmp.replace(directory / src.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", default=os.environ.get("APTOS_CLI", "aptos"))
    parser.add_argument("--upstream", type=Path, default=os.environ.get("APTOS_CORE"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--native-market", action="store_true", help="Build the shared-market VM profile")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--move-only", action="store_true")
    parser.add_argument(
        "--sp1-rustc", type=Path, help="Also build the RV64 policy proof worker and Anvil verifier"
    )
    parser.add_argument("--execution", action="store_true", help="Also build the full Move execution prover")
    parser.add_argument(
        "--registry-cache", type=Path, help="Cargo archive directory for the RV64 Move overlays"
    )
    args = parser.parse_args()
    if args.execution and not args.sp1_rustc:
        parser.error("--execution requires --sp1-rustc")
    if args.native_market and args.sp1_rustc:
        parser.error("Build the separate RVNM guest with build_native_prover.py")
    if not args.output:
        args.output = ROOT / "target/native-market-packages" if args.native_market else DEFAULT_ARTIFACTS
    upstream = args.upstream or next(
        (Path.home() / ".cargo/git/checkouts").glob("aptos-core-*/e33e3c1"), None
    )
    if not upstream:
        raise SystemExit("Pass --upstream with the pinned aptos-core checkout.")
    build(args.aptos, upstream.resolve(), args.output.resolve(), args.offline, native_market=args.native_market)
    if not args.move_only:
        env = {**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0"}
        subprocess.run(
            [
                "cargo",
                "+1.97.1",
                "build",
                "--locked",
                "--example",
                "autopilot",
                *(["--offline"] if args.offline else []),
            ],
            cwd=EXECUTOR,
            env=env,
            check=True,
        )
    if args.sp1_rustc:
        build_prover(args.sp1_rustc, args.offline)
        if args.execution:
            prepare_overlays(upstream.resolve(), args.registry_cache)
            build_prover(args.sp1_rustc, args.offline, execution=True)


if __name__ == "__main__":
    main()
