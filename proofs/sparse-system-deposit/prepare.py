"""Stage the deposit qualification against an existing pinned RV64 guest graph, without editing it."""

import argparse
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
URL = "https://github.com/aptos-labs/aptos-core"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "checkout", type=Path, help="local Aptos source, must contain the immutable pin"
    )
    parser.add_argument(
        "graph",
        type=Path,
        help="prepared full guest Cargo.toml containing target overlays",
    )
    parser.add_argument("out", type=Path, help="new stage directory")
    args = parser.parse_args()
    checkout, graph, out = (p.resolve() for p in (args.checkout, args.graph, args.out))
    patches = tomllib.loads(graph.read_text())["patch"]
    out.mkdir()
    metrics = out / "move-vm-metrics"
    upstream = "third_party/move/move-vm/metrics"
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tmp = Path(tmp)
        archive = tmp / "upstream.tar"
        subprocess.run(
            [
                "git",
                "-C",
                checkout,
                "archive",
                "--format=tar",
                f"--output={archive}",
                PIN,
                "Cargo.toml",
                upstream,
            ],
            check=True,
        )
        with tarfile.open(archive) as t:
            t.extractall(tmp, filter="data")
        (tmp / upstream).rename(metrics)
        subprocess.run(
            ["git", "apply", "--no-index", HERE / "move-vm-metrics.patch"],
            cwd=metrics,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                HERE.parent
                / "signed-transition-check/host-partition/resolve-workspace-inheritance.py",
                tmp,
                metrics,
            ],
            check=True,
        )
    patches[URL]["move-vm-metrics"] = {"path": str(metrics)}
    target = out / "guest"
    shutil.copytree(HERE / "src", target / "src")
    adapter = HERE.parents[1] / "crates/ranvier-aptos-executor"
    lines = [
        "[workspace]",
        "[package]",
        'name = "ranvier-sparse-system-deposit-qualification"',
        'version = "0.1.0"',
        'edition = "2021"',
        "publish = false",
        "[dependencies]",
        'sp1-zkvm = "=6.10.0"',
        f"ranvier-aptos-executor = {{ path = {json.dumps(str(adapter))} }}",
    ]
    for source, entries in patches.items():
        lines.append(f"[patch.{json.dumps(source)}]")
        for package, spec in entries.items():
            if "path" in spec:
                spec["path"] = str((graph.parent / spec["path"]).resolve())
            if not all(isinstance(v, str) for v in spec.values()):
                raise ValueError(f"unsupported overlay declaration: {package}")
            fields = ", ".join(
                f"{key} = {json.dumps(val)}" for key, val in spec.items()
            )
            lines.append(f"{json.dumps(package)} = {{ {fields} }}")
    (target / "Cargo.toml").write_text("\n".join(lines) + "\n")
    shutil.copyfile(graph.with_name("Cargo.lock"), target / "Cargo.lock")


if __name__ == "__main__":
    main()
