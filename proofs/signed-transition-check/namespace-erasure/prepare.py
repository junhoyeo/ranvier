"""Layer the chain-184 diagnostic onto a separately prepared, reviewed single-start graph."""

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
    parser.add_argument("upstream", type=Path)
    parser.add_argument(
        "graph", type=Path, help="Cargo.toml of a prepared #169 guest graph"
    )
    parser.add_argument("out", type=Path, help="must not exist")
    args = parser.parse_args()
    upstream, graph, out = (p.resolve() for p in (args.upstream, args.graph, args.out))
    manifest = tomllib.loads(graph.read_text())
    patches = manifest["patch"]
    if "move-vm-types" in patches[URL]:
        parser.error("graph already overrides move-vm-types; review it separately")
    out.mkdir()
    # Preserve #169's native code, VM clock gates and fail-closed OS partitions.
    block = out / "aptos-block-executor"
    shutil.copytree(graph.parent / patches[URL]["aptos-block-executor"]["path"], block)
    subprocess.run(
        ["git", "apply", "--no-index", HERE / "no-namespace.patch"],
        cwd=block,
        check=True,
    )
    types = out / "move-vm-types"
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tmp = Path(tmp)
        path = "third_party/move/move-vm/types"
        archive = tmp / "upstream.tar"
        subprocess.run(
            [
                "git",
                "-C",
                upstream,
                "archive",
                "--format=tar",
                f"--output={archive}",
                PIN,
                "Cargo.toml",
                path,
            ],
            check=True,
        )
        with tarfile.open(archive) as f:
            f.extractall(tmp, filter="data")
        subprocess.run(
            ["git", "apply", "--no-index", HERE / "opaque-values.patch"],
            cwd=tmp,
            check=True,
        )
        (tmp / path).rename(types)
        subprocess.run(
            [
                sys.executable,
                HERE.parent / "host-partition/resolve-workspace-inheritance.py",
                tmp,
                types,
            ],
            check=True,
        )
    patches[URL]["aptos-block-executor"] = {"path": str(block)}
    patches[URL]["move-vm-types"] = {"path": str(types)}
    project = out / "guest"
    (project / "src").mkdir(parents=True)
    shutil.copyfile(HERE / "main.rs", project / "src/main.rs")
    shutil.copyfile(graph.with_name("Cargo.lock"), project / "Cargo.lock")
    deps = manifest["dependencies"]
    lines = [
        "[workspace]",
        "[package]",
        'name = "ranvier-no-namespace-replay"',
        'version = "0.1.0"',
        'edition = "2021"',
        "publish = false",
        "[dependencies]",
        'sp1-zkvm = "=6.10.0"',
        'serde = { version = "1", features = ["derive"] }',
        'bcs = { git = "https://github.com/aptos-labs/bcs.git", rev = "d31fab9d81748e2594be5cd5cdf845786a30562d" }',
    ]
    for crate in ("ranvier-aptos-executor", "ranvier-core"):
        lines.append(
            f"{crate} = {{ path = {json.dumps(str((graph.parent / deps[crate]['path']).resolve()))} }}"
        )
    for crate in ("aptos-crypto", "aptos-types"):
        lines.append(f'{crate} = {{ git = "{URL}", rev = "{PIN}" }}')
    for source, entries in patches.items():
        lines.append(f"[patch.{json.dumps(source)}]")
        for crate, spec in entries.items():
            if "path" in spec:
                spec["path"] = str((graph.parent / spec["path"]).resolve())
            if not all(isinstance(v, str) for v in spec.values()):
                raise ValueError(f"unsupported patch spec: {crate}")
            fields = ", ".join(f"{k} = {json.dumps(v)}" for k, v in spec.items())
            lines.append(f"{json.dumps(crate)} = {{ {fields} }}")
    (project / "Cargo.toml").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
