"""Stage family-identity overlays and their RV64 control, never editing the upstream checkout."""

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
REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
URL = "https://github.com/aptos-labs/aptos-core"
CRATES = {
    "aptos-experimental-layered-map": "experimental/storage/layered-map",
    "aptos-scratchpad": "storage/scratchpad",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument(
        "graph",
        type=Path,
        help="Cargo.toml of an already prepared diagnostic guest graph",
    )
    parser.add_argument("out", type=Path, help="new writable stage directory")
    args = parser.parse_args()
    checkout, graph, out = (p.resolve() for p in (args.checkout, args.graph, args.out))
    patches = tomllib.loads(graph.read_text())["patch"]
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        staging = Path(tmp)
        archive = staging / "upstream.tar"
        subprocess.run(
            [
                "git",
                "-C",
                checkout,
                "archive",
                "--format=tar",
                f"--output={archive}",
                REV,
                "Cargo.toml",
                *CRATES.values(),
            ],
            check=True,
        )
        with tarfile.open(archive) as t:
            t.extractall(staging, filter="data")
        for package, directory in CRATES.items():
            (staging / directory).rename(out / package)
        subprocess.run(
            ["git", "apply", "--no-index", str(HERE / "family.patch")],
            cwd=out,
            check=True,
        )
        for package in CRATES:
            subprocess.run(
                [
                    sys.executable,
                    HERE.parent / "host-partition/resolve-workspace-inheritance.py",
                    staging,
                    out / package,
                ],
                check=True,
            )

    # Inherit the exact pinned dependency overlays of the chosen graph, not its guest entry point.
    project = out / "control"
    (project / "src").mkdir(parents=True)
    shutil.copyfile(HERE / "control.rs", project / "src/main.rs")
    shutil.copyfile(graph.with_name("Cargo.lock"), project / "Cargo.lock")
    lines = [
        "[workspace]",
        "[package]",
        'name = "ranvier-storage-families-probe"',
        'version = "0.1.0"',
        'edition = "2021"',
        "publish = false",
        "[dependencies]",
        'sp1-zkvm = "=6.10.0"',
        'bcs = { git = "https://github.com/aptos-labs/bcs.git", rev = "d31fab9d81748e2594be5cd5cdf845786a30562d" }',
        'serde = { version = "1", features = ["derive"] }',
    ]
    for package in [*CRATES, "aptos-types", "aptos-crypto"]:
        lines.append(f'{package} = {{ git = "{URL}", rev = "{REV}" }}')
    for package in CRATES:
        patches[URL][package] = {"path": str(out / package)}
    for source, entries in patches.items():
        lines.append(f"[patch.{json.dumps(source)}]")
        for package, spec in entries.items():
            if "path" in spec:
                spec["path"] = str((graph.parent / spec["path"]).resolve())
            # The pinned diagnostic graph uses path/git/rev and optional package renames.
            if not all(isinstance(value, str) for value in spec.values()):
                raise ValueError(f"unsupported overlay: {package}")
            fields = ", ".join(
                f"{key} = {json.dumps(value)}" for key, value in spec.items()
            )
            lines.append(f"{json.dumps(package)} = {{ {fields} }}")
    (project / "Cargo.toml").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
