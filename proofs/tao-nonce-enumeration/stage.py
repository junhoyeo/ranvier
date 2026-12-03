#!/usr/bin/env python3
"""Prepare a local-only native diagnostic. Never patch a Cargo checkout."""
import argparse
import io
from pathlib import Path
import shutil
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
URL = "https://github.com/aptos-labs/aptos-core"
REL = "aptos-move/block-executor"
OLD = """    let offset = if sequential { 0 } else { 1000 };
    thread_rng().gen_range(1 + offset, 1000 + offset) * 1_000_000"""
NEW = """    // Local diagnostic overlay only. Never include this build in a guest or node.
    if sequential {
        let n: u32 = std::env::var("RANVIER_TEST_PREFIX").expect("diagnostic prefix required").parse().expect("invalid diagnostic prefix");
        assert!((1..=999).contains(&n), "diagnostic prefix out of range");
        eprintln!("diagnostic sequential prefix: {n}");
        return n * 1_000_000;
    }
    let offset = 1000;
    thread_rng().gen_range(1 + offset, 1000 + offset) * 1_000_000"""

def main():
    p = argparse.ArgumentParser()
    p.add_argument("aptos_checkout", type=Path)
    p.add_argument("new_stage", type=Path)
    args = p.parse_args()
    checkout = args.aptos_checkout.resolve()
    dest = args.new_stage.resolve()
    if any((x / ".git").exists() for x in (dest, *dest.parents)):
        raise ValueError("stage must be outside every git checkout")
    workspace = subprocess.check_output(["git", "-C", str(checkout), "show", f"{PIN}:Cargo.toml"])
    if (checkout / "Cargo.toml").read_bytes() != workspace:
        raise ValueError("checkout workspace manifest differs from pin")
    dest.mkdir(parents=True, exist_ok=False)
    archive = subprocess.check_output(["git", "-C", str(checkout), "archive", PIN, REL])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(dest, filter="data")
    crate = dest / REL
    resolver = REPO / "proofs/signed-transition-check/host-partition/resolve-workspace-inheritance.py"
    subprocess.run(["python3", str(resolver), str(checkout), str(crate)], check=True)
    source = crate / "src/executor_utilities.rs"
    text = source.read_text()
    if text.count(OLD) != 1:
        raise ValueError("pinned allocator changed")
    source.write_text(text.replace(OLD, NEW))
    shutil.copy(HERE / "main.rs", dest / "main.rs")
    shutil.copy(REPO / "crates/ranvier-aptos-executor/Cargo.lock", dest / "Cargo.lock")
    (dest / ".cargo").mkdir()
    shutil.copy(REPO / "crates/ranvier-aptos-executor/.cargo/config.toml", dest / ".cargo/config.toml")
    pin = f'git = "{URL}", rev = "{PIN}"'
    deps = ("aptos-crypto", "aptos-transaction-simulation", "aptos-types", "aptos-vm", "move-core-types")
    dep_lines = "\n".join(f"{name} = {{ {pin} }}" for name in deps)
    manifest = f'''[package]
name = "nonce-native-diagnostic"
version = "0.1.0"
edition = "2021"
[workspace]
[dependencies]
anyhow = "1"
serde = {{ version = "1", features = ["derive"] }}
bcs = {{ git = "https://github.com/aptos-labs/bcs.git", rev = "d31fab9d81748e2594be5cd5cdf845786a30562d" }}
{dep_lines}
ranvier-core = {{ path = "{REPO}/crates/ranvier-core" }}
ranvier-aptos-executor = {{ path = "{REPO}/crates/ranvier-aptos-executor" }}
[[bin]]
name = "nonce-native-diagnostic"
path = "main.rs"
[patch.crates-io]
merlin = {{ git = "https://github.com/aptos-labs/merlin", rev = "3454ccc85e37355c729ba40e6dac6e867ddf59f5" }}
[patch."{URL}"]
aptos-block-executor = {{ path = "{crate}" }}
'''
    (dest / "Cargo.toml").write_text(manifest)
    print(dest)

if __name__ == "__main__":
    main()
