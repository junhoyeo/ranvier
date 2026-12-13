#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create a new, offline-only checkout for the #310 publication diagnostic."""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = Path("qualification/publication-evidence")
OLD_PKG = 'name = "ranvier-general-move-v3"'
NEW_PKG = 'name = "ranvier-publication-evidence-diagnostic"'


def run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True)


def install(stage):
    """Install the diagnostic sources only in the fully prepared disposable checkout."""
    diagnostic = stage / TOOL
    vm = stage / ".v3-guest/aptos-vm"
    shutil.copyfile(diagnostic / "recorder.rs", vm / "src/ranvier_recorder.rs")
    run("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", diagnostic / "aptos-vm.patch", cwd=vm)
    run("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", diagnostic / "move-runtime.patch",
        cwd=stage / "patches/move-vm-runtime")
    executor = stage / "crates/ranvier-aptos-executor/src"
    shutil.copyfile(diagnostic / "runner.rs", executor / "publication_evidence.rs")
    private = executor / "publication_evidence"
    private.mkdir()
    shutil.copyfile(diagnostic / "warm.rs", private / "warm.rs")
    with (executor / "lib.rs").open("a") as stream:
        stream.write('\n#[cfg(feature = "v3-escrow-vm")]\npub mod publication_evidence;\n')
    host = stage / "tools/v3-integration-native/src/bin/publication-replay.rs"
    shutil.copyfile(diagnostic / "native.rs", host)
    # Exercise the same private recorder module in the host test graph, without
    # compiling (or disabling) unrelated upstream aptos-vm unit tests.
    (stage / "tools/v3-integration-native/tests/publication_recorder.rs").write_text(
        '#[allow(dead_code)]\n#[path = "../../../.v3-guest/aptos-vm/src/ranvier_recorder.rs"]\nmod recorder;\n'
    )
    # Use precisely the generic guest dependency versions and patch table,
    # but build a separately named diagnostic ELF, never a child for settlement.
    guest = stage / "proofs/publication-evidence-diagnostic"
    (guest / "src").mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        original = (stage / "proofs/general-move-v3" / name).read_text()
        if original.count(OLD_PKG) != 1:
            raise ValueError(f"unexpected source package entry in {name}")
        (guest / name).write_text(original.replace(OLD_PKG, NEW_PKG))
    shutil.copyfile(diagnostic / "guest.rs", guest / "src/main.rs")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--upstream", type=Path, required=True,
                   help="local Aptos checkout containing the pinned revision")
    p.add_argument("--registry-cache", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True, help="new directory outside any checkout")
    p.add_argument("--revision", default="HEAD", help="trusted local commit containing this diagnostic")
    args = p.parse_args()
    if args.out.exists() or args.out.is_symlink():
        p.error("output already exists; choose a new directory")
    stage = args.out.resolve()
    if not stage.parent.is_dir():
        p.error("output parent does not exist")
    if subprocess.run(["git", "rev-parse", "--git-dir"], cwd=stage.parent,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        p.error("output must be outside a Git checkout")
    revision = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{args.revision}^{{commit}}"],
        cwd=ROOT, text=True).strip()
    archived_script = subprocess.check_output(["git", "show", f"{revision}:{TOOL}/prepare.py"], cwd=ROOT)
    if archived_script != Path(__file__).read_bytes():
        p.error("run the preparer from the selected revision")
    stage.mkdir(mode=0o700, exist_ok=False)
    run("git", "clone", "--local", "--shared", "--no-tags", "--no-checkout", "--", ROOT, stage, cwd=stage.parent)
    run("git", "checkout", "--quiet", "--detach", revision, cwd=stage)
    run("git", "remote", "remove", "origin", cwd=stage)
    run(sys.executable, stage / "proofs/general-move-v3/prepare_overlays.py",
        args.upstream.resolve(strict=True), args.registry_cache.resolve(strict=True), cwd=stage)
    record = stage / "build/publication-evidence"
    record.mkdir(parents=True)
    inventory = stage / "tools/recursive-integration/implementation_pins.py"
    def pins(name):
        path = record / f"{name}.json"
        run(sys.executable, inventory, path, cwd=stage)
        return json.loads(path.read_text())

    base = pins("base")
    profile = json.loads((stage / "proofs/general-move-v3/profile/manifest.json").read_text())["profile"]["spec"]
    keys = {"vm": "vm", "verifier": "verifier", "deserializer": "deserializer", "native": "native_struct"}
    expected = {k: bytes(profile[f"{field}_implementation_hash"]["Value"]).hex() for k, field in keys.items()}
    if base != expected:
        raise ValueError("unmodified source inventory does not match the selected profile")
    install(stage)
    observed = pins("diagnostic")
    expected["vm"] = (stage / TOOL / "diagnostic-vm.sha3").read_bytes().hex()
    if observed != expected or base["vm"] == expected["vm"]:
        raise ValueError("diagnostic source inventory does not match the reviewed instrumentation")
    print(json.dumps({"diagnostic_stage": str(stage), "revision": revision,
                      "implementation_pins": observed, "scope": "local execution only; not a settlement program"}))


if __name__ == "__main__":
    main()
