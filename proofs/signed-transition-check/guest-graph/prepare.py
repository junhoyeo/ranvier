#!/usr/bin/env python3
"""Assemble the measured SP1 guest overlay graph on a new, relocatable stage.

The graph is the one measured for the signed-transaction diagnostic guest
(called `ranvier-sp1-transition-spike`): it links on the pinned SP1 toolchain
and executes the branded corpus to a fail-closed "unsupported time" halt with
zero public bytes. Every layer is reconstructed from immutable inputs only:
the pinned Aptos git revision, hash-checked registry archives, the pinned
Ranvier adapter revision, and hash-pinned patch files vendored beside this
script from recorded branch tips. The preparer refuses wrong revisions, wrong
archive digests, a patch that does not apply, or an existing output directory.
It never edits the Cargo home, the pinned checkouts, or this repository.
All Aptos inputs -- the overlay crates and the workspace root manifest the
inheritance resolver reads -- are staged from the git tree at the pinned
revision, never from the checkout's working tree, so uncommitted edits or
untracked files in the checkout cannot reach the stage.

The stage uses relative paths only and can be moved. The guest crate is
<stage>/guest; each overlay is a sibling directory. Live instrumentation
(DIAG eprintln timers) and the move-vm-runtime timer overlay from later
experiments are deliberately NOT part of this baseline.

Usage:
    prepare.py <aptos-core checkout> <registry archive dir> <ranvier repo> <new stage dir> [--verify]

The registry archive directory must contain rand-0.7.3.crate, rand_core-0.5.1.crate,
ring-0.16.20.crate and jsonwebtoken-8.3.0.crate (the standard Cargo registry cache).
The aptos-core checkout must be at the pinned revision. The ranvier repo must
contain the adapter revision (any local ref that resolves to it; the working
tree is not used).
"""
import atexit
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

APTOS_REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
RANVIER_ADAPTER_REV = "334fcf49f0b3ff0da02819908cfed9bdc5eab214"

# SHA-256 of the workspace root manifest at APTOS_REV. The staged manifest is
# digest-checked so inheritance always resolves against the pinned tree.
APTOS_ROOT_MANIFEST_SHA256 = "1fc2c2658c9007e77bda301505353c455c2f43e707b1b3c2d2817197ce8b809e"

ARCHIVE_SHA256 = {
    "rand-0.7.3.crate": "6a6b1679d49b24bbfe0c803429aa1874472f50d9b363131f0e89fc356b544d03",
    "rand_core-0.5.1.crate": "90bde5296fc891b0cef12a6d03ddccc162ce7b2aff54160af9338f8d40df6d19",
    "ring-0.16.20.crate": "3053cf52e236a3ed746dfc745aa9cacf1b791d846bdaf412f60a8d7d6e17c8fc",
    "jsonwebtoken-8.3.0.crate": "6971da4d9c3aa03c3d8f3ff0f4155b534aad021292003895a469716b2a230378",
}

# Vendored layers (SHA-256 pinned; provenance in manifest.toml).
VENDOR_SHA256 = {
    "layers/aptos-transport-zkvm-split.patch": "052ef17e1991c750eb745ba7a8a43dd4103f436de533c28d4b1f855855141705",
    "layers/framework-host-split.patch": "461d0c3609403beb5d8f927b5abbe2d94df6eb946ff1aecc4c81d5306cc2c013",
    "layers/layout.patch": "da7437190c41d642b101c9182a86fe9c26991d4b7a1a88735680f2e70ec35b0b",
    "layers/full-proof-check.patch": "1adebac882a13f4dd77e516d59fc36e85cdab3680240d73cd75489c3b59ec5c8",
    "layers/family.patch": "b27ba9a7fbb784601dfee24ed7d22527315685037a6de127b1c31c3dab0ba19c",
    "layers/rs256.patch": "9d09190f7520a1848e7f0234d92959970dbf2493b6147649a8bb59deba569492",
    "layers/guest-guards.patch": "fb572568f133e6d8b5e7ae17602a9f65384360e1ab04bbad6a792e2dd0588cbc",
}

OVERLAY_CRATES = {
    "aptos-crypto": "crates/aptos-crypto",
    "aptos-storage-interface": "storage/storage-interface",
    "aptos-logger": "crates/aptos-logger",
    "aptos-runtimes": "crates/aptos-runtimes",
    "aptos-dkg": "crates/aptos-dkg",
    "aptos-framework": "aptos-move/framework",
    "aptos-types": "types",
    "move-command-line-common": "third_party/move/move-command-line-common",
}

# Crates staged directly from the pinned git revision (not part of the
# transport overlay), as git-archive paths.
ARCHIVED_CRATES = {
    "aptos-vm": "aptos-move/aptos-vm",
    "aptos-block-executor": "aptos-move/block-executor",
    "aptos-vm-types": "aptos-move/aptos-vm-types",
    "aptos-scratchpad": "storage/scratchpad",
    "aptos-experimental-layered-map": "experimental/storage/layered-map",
}


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def patch_file(patch, cwd, strip=1):
    run(["patch", f"-p{strip}", "--no-backup-if-mismatch", "-i", str(patch)], cwd=cwd)


def patch_git(patch, cwd):
    run(["git", "apply", "--no-index", str(patch)], cwd=cwd)


def git_archive(repo, rev, paths, dest):
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
        archive = Path(tmp.name)
    run(["git", "-C", str(repo), "archive", "--format=tar", f"--output={archive}", rev, *paths])
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as t:
        t.extractall(dest, filter="data")
    archive.unlink()


def resolve_inheritance(manifest_dir, crate_dir):
    run([sys.executable, str(HERE.parent / "host-partition/resolve-workspace-inheritance.py"), str(manifest_dir), str(crate_dir)])


def extract_archive(archive_path, dest):
    data = Path(archive_path).read_bytes()
    name = Path(archive_path).name
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256[name]:
        raise SystemExit(f"unexpected {name} digest")
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=__import__("io").BytesIO(data), mode="r:gz") as t:
        t.extractall(dest, filter="data")


def main():
    if len(sys.argv) not in (5, 6):
        raise SystemExit(__doc__)
    checkout, archives, ranvier, out = (Path(a).resolve() for a in sys.argv[1:5])
    verify = len(sys.argv) == 6 and sys.argv[5] == "--verify"
    if out.exists():
        raise SystemExit(f"stage directory already exists: {out}")

    # 0. Verify pinned inputs.
    actual_rev = run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if actual_rev != APTOS_REV:
        raise SystemExit(f"aptos checkout is {actual_rev}, expected {APTOS_REV}")
    run(["git", "-C", str(checkout), "cat-file", "-e", f"{APTOS_REV}^{{commit}}"])
    adapter_ok = run(["git", "-C", str(ranvier), "rev-parse", "--verify", f"{RANVIER_ADAPTER_REV}^{{commit}}"], capture_output=True, text=True).stdout.strip()
    if not adapter_ok.startswith(RANVIER_ADAPTER_REV):
        raise SystemExit(f"ranvier repo does not contain adapter revision {RANVIER_ADAPTER_REV}")
    for rel, want in VENDOR_SHA256.items():
        got = sha256_file(HERE / rel)
        if got != want:
            raise SystemExit(f"vendored {rel} is {got}, expected {want}")

    # 0b. Stage the workspace root manifest from the pinned git tree; every
    #     inheritance resolution below reads this copy, so the checkout's
    #     working tree (root Cargo.toml included) is never consulted.
    pinned_manifest_dir = Path(tempfile.mkdtemp(prefix="ranvier-pinned-manifest-"))
    atexit.register(shutil.rmtree, pinned_manifest_dir, True)
    git_archive(checkout, APTOS_REV, ["Cargo.toml"], pinned_manifest_dir)
    if sha256_file(pinned_manifest_dir / "Cargo.toml") != APTOS_ROOT_MANIFEST_SHA256:
        raise SystemExit("pinned workspace root manifest digest mismatch")

    # 1. rand/rand_core guest-entropy diagnostic overlay (repo layer, merged).
    #    Also stages the transport probe crate with its symlinked workspace.
    run(["sh", str(HERE.parent / "diagnostic/prepare.sh"), str(archives), str(out)])

    # 2. Transport overlay: stage the pinned crates from the git tree at
    #    APTOS_REV (never the working tree), apply both target-only
    #    partitions, resolve workspace inheritance, redirect the probe's
    #    patch section (mirrors host-partition/prepare.sh from PR #146).
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        git_archive(checkout, APTOS_REV, sorted(OVERLAY_CRATES.values()), staging)
        for crate, src in OVERLAY_CRATES.items():
            shutil.move(str(staging / src), str(out / crate))
    patch_file(HERE.parent / "host-partition/aptos-crypto-zkvm-host-only-split.patch", out)
    patch_file(HERE / "layers/aptos-transport-zkvm-split.patch", out)
    for crate in OVERLAY_CRATES:
        resolve_inheritance(pinned_manifest_dir, out / crate)
    with open(out / "proofs/signed-transition-check/Cargo.toml", "a") as probe_manifest:
        probe_manifest.write("\n[patch.\"https://github.com/aptos-labs/aptos-core\"]\n")
        for crate in OVERLAY_CRATES:
            probe_manifest.write(f"{crate} = {{ path = \"../../{crate}\" }}\n")

    # 3. Merged DKG partition (#143) on the transport output.
    patch_file(HERE.parent / "dkg-partition/dkg-user-only.patch", out / "aptos-dkg")
    patch_file(HERE.parent / "dkg-partition/types-test-only.patch", out / "aptos-types")

    # 4. Framework host-only compilation split (#148) on the transport output.
    patch_file(HERE / "layers/framework-host-split.patch", out)

    # 5. Full state-proof verification in the guest (#155).
    patch_file(HERE / "layers/full-proof-check.patch", out / "aptos-storage-interface")

    # 6. VM crates staged from the pinned revision, then layout guard (#151)
    #    and the measured fail-closed guest guards. Both patches were recorded
    #    against workspace-resolved overlays, so resolution runs first.
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        git_archive(checkout, APTOS_REV, ["Cargo.toml", *ARCHIVED_CRATES.values()], staging)
        for crate, src in ARCHIVED_CRATES.items():
            shutil.move(str(staging / src), str(out / crate))
    for crate in ("aptos-vm", "aptos-block-executor", "aptos-vm-types"):
        resolve_inheritance(pinned_manifest_dir, out / crate)
    patch_file(HERE / "layers/layout.patch", out / "aptos-vm-types")
    patch_file(HERE / "layers/guest-guards.patch", out)

    # 7. Storage family identity overlay (#156). The published layer applies
    #    before workspace resolution and via git apply (mirrors its prepare.py).
    patch_git(HERE / "layers/family.patch", out)
    resolve_inheritance(pinned_manifest_dir, out / "aptos-scratchpad")
    resolve_inheritance(pinned_manifest_dir, out / "aptos-experimental-layered-map")

    # 8. Restricted RS256 JWT verifier (#157).
    with tempfile.TemporaryDirectory() as tmp:
        jwt = Path(tmp) / "jwt"
        extract_archive(archives / "jsonwebtoken-8.3.0.crate", jwt)
        patch_file(HERE / "layers/rs256.patch", jwt / "jsonwebtoken-8.3.0")
        shutil.move(str(jwt / "jsonwebtoken-8.3.0"), str(out / "jsonwebtoken-rs256"))

    # 9. ring 0.16.20 RV64 port (#141, merged).
    with tempfile.TemporaryDirectory() as tmp:
        ring = Path(tmp) / "ring"
        extract_archive(archives / "ring-0.16.20.crate", ring)
        patch_file(HERE.parent / "ring-rv64/ring-rv64.patch", ring / "ring-0.16.20")
        shutil.move(str(ring / "ring-0.16.20"), str(out / "ring-0.16.20"))

    # 10. Ranvier adapter at the pinned revision (clean, uninstrumented).
    adapter = out / "adapter"
    git_archive(ranvier, RANVIER_ADAPTER_REV, ["crates/ranvier-aptos-executor", "crates/ranvier-core"], adapter)
    shutil.move(str(adapter / "crates/ranvier-aptos-executor"), str(adapter / "ranvier-aptos-executor"))
    shutil.move(str(adapter / "crates/ranvier-core"), str(adapter / "ranvier-core"))
    shutil.rmtree(adapter / "crates")
    # Inline the four workspace-inherited keys of ranvier-core so the copied
    # crate stands alone (the same mechanical transform the aptos resolver
    # performs; values from the [workspace.package] table at that revision).
    core_manifest = (adapter / "ranvier-core" / "Cargo.toml").read_text()
    for key, value in (
        ("version", '"0.1.0"'),
        ("edition", '"2021"'),
        ("license", '"MIT"'),
        ("authors", '["Junho Yeo <i@junho.io>"]'),
    ):
        core_manifest = core_manifest.replace(f"{key}.workspace = true", f"{key} = {value}")
    if ".workspace = true" in core_manifest:
        raise SystemExit("unresolved workspace key in ranvier-core manifest")
    (adapter / "ranvier-core" / "Cargo.toml").write_text(core_manifest)

    # 11. The guest crate (no public output; diagnostic only).
    shutil.copytree(HERE / "guest", out / "guest")

    print(f"stage ready: {out}")
    print(f"guest:       {out}/guest (relative paths only)")

    if verify:
        expected = json.loads((HERE / "expected-trees.json").read_text())
        failures = []
        for crate, want in expected.items():
            root = out / crate
            if not root.is_dir():
                failures.append(f"{crate}: missing")
                continue
            got = tree_digest(root)
            if got != want:
                failures.append(f"{crate}: {got} != {want}")
        if failures:
            raise SystemExit("verification failed:\n  " + "\n  ".join(failures))
        print("tree verification: OK (all overlays byte-identical to the recorded baseline)")


def tree_digest(root):
    """SHA-256 over the sorted relative paths and file digests of a tree."""
    entries = []
    for path in sorted(Path(root).rglob("*")):
        if path.is_file() and path.name != ".DS_Store":
            entries.append((str(path.relative_to(root)), sha256_file(path)))
    digest = hashlib.sha256()
    for rel, file_digest in entries:
        digest.update(rel.encode())
        digest.update(file_digest.encode())
    return digest.hexdigest()


HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    main()
