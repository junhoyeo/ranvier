#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Materialize the self-contained #326 TaoCoin v3 integration sources.

The recipe reads only the pinned Aptos commit and tracked files below
``move-profiles/taocoin-v3-integration``.  It intentionally does not import
historical worktree tools or use their paths at runtime.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "move-profiles" / "taocoin-v3-integration"
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
FRAMEWORK = Path("aptos-move/framework")
PACKAGES = (
    "move-stdlib",
    "aptos-stdlib",
    "aptos-framework",
    "aptos-token",
    "aptos-token-objects",
    "aptos-experimental",
)
COIN_IDS = re.compile(r"\b(aptos_coin|AptosCoin)\b")
RENAMES = {"aptos_coin": "tao_coin", "AptosCoin": "TaoCoin"}
FORBIDDEN_INSTANCE = bytes.fromhex(
    "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
)

# The host is extracted from the same immutable Aptos source revision.  These
# hashes are SHA-256 because ``git show`` is the source-provenance boundary.
HOST_FILES = {
    "aptos-move/vm-genesis/src/lib.rs": "d61d67a762c53c38d2ef3685b04a22162551862d7961fefd90d338b035ba2d95",
    "aptos-move/vm-genesis/src/genesis_context.rs": "bbb43b43e2f133bd2a23543e795a54cab1e8e22e0af84438ee231808dee175c3",
    "LICENSE": "a827c2644dc4463e252b890fcf8f1516a18b9a336fa3da3555a9dd8801af6b86",
}
HOST_PATCHED_LIB_SHA256 = "7bfaa9e7a3fb4b82882c9d14af32dc5e42baab99b1fde22aae6981873faf6568"
DEFAULT_HOST_OUT = (
    ROOT / "crates/ranvier-aptos-executor/build/v3-integration-vm-genesis"
)


def sha3(path: Path) -> str:
    return hashlib.sha3_256(path.read_bytes()).hexdigest()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tracked_recipe_manifest() -> dict[str, str]:
    return {
        path.relative_to(PROFILE).as_posix(): sha3(path)
        for path in sorted(PROFILE.rglob("*"))
        if path.is_file()
    }


BASELINE_PROVENANCE = PROFILE / "provenance"
BASELINE_PATCH_SHA3 = "3833bd77420a08f30ba3d5e8a653c32b434cda2291b62e92e8cc85233ef5fda7"
BASELINE_INVENTORY_SHA3 = "1b4c34f86bdbe1abe3d9eb46712b7129d147413b885b6eb253a282ae29827977"


def load_baseline_inventory() -> list[str]:
    path = BASELINE_PROVENANCE / "coin-references.json"
    if sha3(path) != BASELINE_INVENTORY_SHA3:
        raise ValueError("unexpected TaoCoin baseline reference inventory digest")
    return json.loads(path.read_text())


def source_manifest(out: Path) -> dict[str, str]:
    roots = (
        out / "LICENSE",
        out / FRAMEWORK,
        out / "exit-recipient",
    )
    files: list[Path] = []
    for root in roots:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(path for path in root.rglob("*") if path.is_file())
    return {
        path.relative_to(out).as_posix(): sha3(path)
        for path in sorted(files)
    }


def command_output(args: list[str], *, cwd: Path | None = None) -> bytes:
    return subprocess.check_output(args, cwd=cwd)


def verify_upstream(upstream: Path) -> str:
    commit = command_output(
        ["git", "-C", str(upstream), "rev-parse", f"{PIN}^{{commit}}"]
    ).decode().strip()
    if commit != PIN:
        raise ValueError(f"pinned commit mismatch: expected {PIN}, got {commit}")
    return commit


def apply_patch(framework: Path, patch: str, *, unidiff_zero: bool = False) -> None:
    args = ["git", "apply", "--no-index"]
    if unidiff_zero:
        args.insert(2, "--unidiff-zero")
    args.append(str(PROFILE / "patches" / patch))
    subprocess.run(args, cwd=framework, check=True)


def extract_baseline(upstream: Path, out: Path) -> None:
    paths = ["LICENSE"]
    paths.extend(
        str(FRAMEWORK / package / item)
        for package in PACKAGES
        for item in ("sources", "Move.toml")
    )
    archive = command_output(["git", "-C", str(upstream), "archive", PIN, *paths])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.isfile():
                destination = out / member.name
                destination.parent.mkdir(parents=True, exist_ok=True)
                extracted = tar.extractfile(member)
                if extracted is None:
                    raise ValueError(f"archive member has no content: {member.name}")
                destination.write_bytes(extracted.read())


def apply_taocoin_baseline(framework: Path) -> None:
    # The baseline patch and its exact native-coin reference inventory are
    # copied under this profile.  Materialization therefore never reaches into
    # another profile or worktree at execution time.
    local_patch = BASELINE_PROVENANCE / "taocoin-base.patch"
    if sha3(local_patch) != BASELINE_PATCH_SHA3:
        raise ValueError("unexpected TaoCoin baseline patch digest")
    subprocess.run(["git", "apply", "--no-index", str(local_patch)], cwd=framework, check=True)
    expected_refs = load_baseline_inventory()
    source_files = sorted(framework.glob("*/sources/**/*.move"))
    found_refs = [
        path.relative_to(framework).as_posix()
        for path in source_files
        if COIN_IDS.search(path.read_text())
    ]
    if found_refs != expected_refs:
        raise ValueError(
            "unexpected native coin reference inventory: "
            f"expected {expected_refs}, got {found_refs}"
        )
    patched = {
        line[6:]
        for line in local_patch.read_text().splitlines()
        if line.startswith("+++ b/")
    }
    for relative in sorted(set(expected_refs) | patched):
        path = framework / relative
        text = path.read_text()
        if relative in expected_refs:
            text = COIN_IDS.sub(lambda match: RENAMES[match[0]], text)
        marker = "#" if path.suffix == ".toml" else "//"
        path.write_text(
            f"{marker} Modified for Ranvier local TEST from Apache-2.0 aptos-core {PIN}.\n{text}"
        )
        if path.name.startswith("aptos_coin."):
            path.rename(path.with_name(path.name.replace("aptos_coin.", "tao_coin.", 1)))


def reject_forbidden_instance(out: Path) -> None:
    matches = [
        path.relative_to(out).as_posix()
        for path in sorted(out.rglob("*"))
        if path.is_file() and FORBIDDEN_INSTANCE in path.read_bytes()
    ]
    if matches:
        raise ValueError(f"fixed historical instance survived materialization: {matches}")


def materialize(upstream: Path, out: Path) -> None:
    upstream = upstream.resolve()
    out = out.resolve()
    if out.exists():
        raise FileExistsError(f"refusing to replace existing output: {out}")
    verify_upstream(upstream)
    out.mkdir(parents=True)
    extract_baseline(upstream, out)
    framework = out / FRAMEWORK
    apply_taocoin_baseline(framework)

    # Keep this order synchronized with the profile README and provenance.
    for patch in (
        "base-combined.patch",
        "publisher.patch",
        "escrow.patch",
        "secondary.patch",
        "governance-hardening.patch",
    ):
        apply_patch(framework, patch)
    apply_patch(framework, "zero-bootstrap.patch", unidiff_zero=True)

    shutil.copy2(
        PROFILE / "sources/tao_deposit.move",
        framework / "aptos-framework/sources/tao_deposit.move",
    )
    shutil.copy2(
        PROFILE / "sources/tao_withdraw.move",
        framework / "aptos-framework/sources/tao_withdraw.move",
    )
    test_authenticator = (
        framework
        / "aptos-experimental/sources/test_derivable_account_abstraction_ed25519_hex.move"
    )
    if not test_authenticator.is_file():
        raise FileNotFoundError(f"missing upstream test authenticator: {test_authenticator}")
    test_authenticator.unlink()

    exit_package = out / "exit-recipient"
    shutil.copytree(PROFILE / "exit-recipient", exit_package)
    reject_forbidden_instance(out)
    if any("fixture_alpha" in path.read_text(errors="ignore") for path in out.rglob("*.move")):
        raise ValueError("fixture Alpha source unexpectedly present in integration profile")

    manifest = source_manifest(out)
    (out / "source-sha3.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    provenance = {
        "format": 1,
        "purpose": "ranvier-v3-instance-independent-integration",
        "aptos_revision": PIN,
        "upstream_commit": PIN,
        "patch_order": [
            "provenance/taocoin-base.patch",
            "patches/base-combined.patch",
            "patches/publisher.patch",
            "patches/escrow.patch",
            "patches/secondary.patch",
            "patches/governance-hardening.patch",
            "patches/zero-bootstrap.patch",
            "sources/tao_deposit.move",
            "sources/tao_withdraw.move",
            "exit-recipient",
            "host/no-derivable-authenticators.patch",
        ],
        "removed_upstream_source": "aptos-experimental/sources/test_derivable_account_abstraction_ed25519_hex.move",
        "recipe_sha3_256": tracked_recipe_manifest(),
        "base_taocoin_provenance_sha3_256": {
            name: sha3(BASELINE_PROVENANCE / name)
            for name in ("taocoin-base.patch", "coin-references.json")
        },
        "final_source_sha3_256": manifest,
    }
    (out / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n"
    )
    print(f"materialized v3 integration sources: {out}")
    print(f"source SHA3 manifest: {out / 'source-sha3.json'}")


def prepare_host(upstream: Path, host_out: Path) -> None:
    upstream = upstream.resolve()
    host_out = host_out.resolve()
    if host_out.exists():
        raise FileExistsError(f"refusing to replace existing generated host: {host_out}")
    verify_upstream(upstream)
    with tempfile.TemporaryDirectory(prefix="ranvier-v3-integration-host-") as temporary:
        temporary_root = Path(temporary)
        source_hashes: dict[str, str] = {}
        for name, expected in HOST_FILES.items():
            data = command_output(["git", "-C", str(upstream), "show", f"{PIN}:{name}"])
            actual = sha256(data)
            if actual != expected:
                raise ValueError(f"upstream host source digest mismatch for {name}: {actual}")
            source_hashes[name] = actual
            destination = temporary_root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        subprocess.run(
            [
                "git",
                "apply",
                "--no-index",
                str(PROFILE / "host/no-derivable-authenticators.patch"),
            ],
            cwd=temporary_root,
            check=True,
        )
        lib = temporary_root / "aptos-move/vm-genesis/src/lib.rs"
        patched_hash = sha256(lib.read_bytes())
        if patched_hash != HOST_PATCHED_LIB_SHA256:
            raise ValueError(
                "patched v3 integration genesis host digest mismatch: "
                f"expected {HOST_PATCHED_LIB_SHA256}, got {patched_hash}"
            )
        attribute = "#![forbid(unsafe_code)]\n"
        source = lib.read_text()
        if source.count(attribute) != 1:
            raise ValueError("unexpected upstream v3 integration host crate attribute")
        lib.write_text(source.replace(attribute, "", 1))
        generated = temporary_root / "generated"
        generated.mkdir()
        shutil.copytree(lib.parent, generated / "src")
        shutil.copy2(temporary_root / "LICENSE", generated / "LICENSE")
        host_out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(generated, host_out)

    host_manifest = {
        "format": 1,
        "aptos_revision": PIN,
        "upstream_sha256": source_hashes,
        "patched_lib_sha256": HOST_PATCHED_LIB_SHA256,
        "patch_sha3_256": sha3(PROFILE / "host/no-derivable-authenticators.patch"),
    }
    (host_out / "provenance.json").write_text(
        json.dumps(host_manifest, indent=2, sort_keys=True) + "\n"
    )
    print(f"prepared v3 integration genesis host: {host_out}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--prepare-host",
        action="store_true",
        help="also generate the no-derivable-authenticator genesis host",
    )
    parser.add_argument(
        "--host-out",
        type=Path,
        default=DEFAULT_HOST_OUT,
        help="fresh output directory for --prepare-host",
    )
    args = parser.parse_args()
    materialize(args.upstream, args.out)
    if args.prepare_host:
        prepare_host(args.upstream, args.host_out)


if __name__ == "__main__":
    main()
