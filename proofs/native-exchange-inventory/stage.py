"""Stage private copies of four crates from the immutable Aptos pin; never edit a cache."""

from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib

PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
URL = "https://github.com/aptos-labs/aptos-core"
CRATES = {
    "aptos-block-executor": "aptos-move/block-executor",
    "move-vm-types": "third_party/move/move-vm/types",
    "move-vm-runtime": "third_party/move/move-vm/runtime",
    "aptos-framework": "aptos-move/framework",
}
PATCHES = {
    "aptos-block-executor.patch": "328324921abdfb88fbbc2eb3b391e4e7fe0c7b83bc5cdb685a5fed29cb4368ec",
    "aptos-framework.patch": "ee651adbe3149c421e5723ca6ca47fc19a36735204eee0e53542df901df8acdb",
    "move-vm-types.patch": "ac3f877140a26850b514179f425fffb051248d54f3afd050e2944cd33d23a8ec",
    "move-vm-runtime.patch": "07f36978894d62cb0a52a46f484fe2f61a97e182d0b964897fae100a86350f6a",
}
HERE = Path(__file__).resolve().parent


def literal(x):
    if isinstance(x, dict):
        return "{" + ", ".join(f"{k} = {literal(v)}" for k, v in x.items()) + "}"
    return json.dumps(x)


def stage(source, dest):
    if any((p / ".git").exists() for p in (dest, *dest.parents)):
        raise ValueError("stage must be outside a git checkout")
    dest.mkdir(parents=True, exist_ok=False)
    source = source.resolve()

    def git(*args):
        return subprocess.check_output(["git", "-C", source, *args])

    root = tomllib.loads(git("show", f"{PIN}:Cargo.toml").decode())["workspace"]
    runner = (
        (HERE / "Cargo.template.toml")
        .read_text()
        .replace("../../crates/", str(HERE.parents[1] / "crates") + "/")
        .replace('path="capture"', "path=" + literal(str(HERE / "capture")))
    )
    runner += (
        '\n[[bin]]\nname="native-exchange-inventory"\npath='
        + literal(str(HERE / "src/main.rs"))
        + '\n\n[patch."'
        + URL
        + '"]\n'
    )
    for name, rel in CRATES.items():
        with tarfile.open(fileobj=io.BytesIO(git("archive", PIN, rel))) as archive:
            archive.extractall(dest, filter="data")
        crate = dest / rel
        manifest = crate / "Cargo.toml"
        text = manifest.read_text()
        orig = tomllib.loads(text)
        deps = set()
        for table in ("dependencies", "build-dependencies", "dev-dependencies"):
            deps.update(
                k
                for k, v in orig.get(table, {}).items()
                if isinstance(v, dict) and v.get("workspace")
            )
        direct = (
            "ranvier-inventory-capture = { path = "
            + literal(str(HERE / "capture"))
            + " }\n"
        )
        if "serde_json" not in orig["dependencies"]:
            direct += 'serde_json = "1"\n'
        text = text.replace("[dependencies]\n", "[dependencies]\n" + direct, 1)
        if name == "aptos-block-executor":
            text = text.replace(
                "[features]\n", "[features]\nomit-resolve-control = []\n", 1
            )
        text += '\n[workspace]\nresolver="2"\n[workspace.package]\n'
        for key, val in root["package"].items():
            text += f"{key} = {literal(val)}\n"
        text += "\n[workspace.dependencies]\n"
        for key in sorted(deps):
            val = root["dependencies"][key]
            if isinstance(val, dict) and "path" in val:
                val = {k: v for k, v in val.items() if k != "path"} | {
                    "git": URL,
                    "rev": PIN,
                }
            text += f"{key} = {literal(val)}\n"
        manifest.write_text(text)
        patch = HERE / "patches" / (name + ".patch")
        if sha256(patch.read_bytes()).hexdigest() != PATCHES[patch.name]:
            raise RuntimeError(f"unreviewed instrumentation: {patch.name}")
        subprocess.run(["git", "apply", str(patch)], cwd=crate, check=True)
        runner += f"{name} = {{ path = {literal(str(crate))} }}\n"
    (dest / "Cargo.toml").write_text(runner)
    shutil.copytree(
        HERE.parents[1] / "crates/ranvier-aptos-executor/.cargo", dest / ".cargo"
    )
    shutil.copyfile(HERE / "Cargo.lock", dest / "Cargo.lock")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aptos_checkout", type=Path)
    parser.add_argument("new_stage", type=Path)
    args = parser.parse_args()
    stage(args.aptos_checkout, args.new_stage.resolve())
