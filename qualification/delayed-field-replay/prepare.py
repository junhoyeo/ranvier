#!/usr/bin/env python3
"""Create a private overlay from the pinned local git object; never edit the checkout."""
import argparse
import io
import pathlib
import shutil
import subprocess
import tarfile
import tempfile

PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
HERE = pathlib.Path(__file__).resolve().parent
PREFIX = "aptos-move/block-executor/"


def prepare(source: pathlib.Path, destination: pathlib.Path, overlay_kind: str = "guard") -> None:
    if destination.exists():
        raise FileExistsError(f"refusing to replace {destination}")
    # git archive reads the exact object, not the checkout's potentially dirty files.
    archive = subprocess.run(
        ["git", "-C", str(source), "archive", "--format=tar", PIN, PREFIX.rstrip("/")],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        overlay = pathlib.Path(tmp) / "block-executor"
        overlay.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar:
                if member.isdir():
                    continue
                if not member.isfile() or not member.name.startswith(PREFIX):
                    raise ValueError(f"unexpected archive member: {member.name}")
                relative = pathlib.PurePosixPath(member.name[len(PREFIX):])
                if ".." in relative.parts or relative.is_absolute():
                    raise ValueError(f"unsafe path: {member.name}")
                target = overlay.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        shutil.copyfile(HERE / "block-executor.Cargo.toml", overlay / "Cargo.toml")
        subprocess.run(["git", "apply", "--check", str(HERE / f"{overlay_kind}.patch")], cwd=overlay, check=True)
        subprocess.run(["git", "apply", str(HERE / f"{overlay_kind}.patch")], cwd=overlay, check=True)
        overlay.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=pathlib.Path, help="local git repository containing the pinned Aptos commit")
    parser.add_argument("--overlay", choices=("guard", "trace", "reject-group", "reject-write", "reject-event"), default="guard")
    args = parser.parse_args()
    prepare(args.checkout.resolve(), HERE / "prepared" / "block-executor", args.overlay)
