#!/bin/sh
# Prepare a throwaway graph. Never patch the Cargo cache or the native adapter.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <registry archive directory> <new scratch directory>" >&2
    exit 2
fi
archives=$(cd "$1" && pwd)
probe=$(cd "$(dirname "$0")/.." && pwd)
repo=$(cd "$probe/../.." && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
cd "$archives"
shasum -a 256 -c - <<'CHECKSUMS'
6a6b1679d49b24bbfe0c803429aa1874472f50d9b363131f0e89fc356b544d03  rand-0.7.3.crate
90bde5296fc891b0cef12a6d03ddccc162ce7b2aff54160af9338f8d40df6d19  rand_core-0.5.1.crate
CHECKSUMS
tar -xzf rand-0.7.3.crate -C "$out"
tar -xzf rand_core-0.5.1.crate -C "$out"
cd "$out"
patch -p1 < "$probe/diagnostic/rand-no-guest-os-entropy.patch"
# Mirror the relative dependency paths in the historical probe manifest.
mkdir proofs
ln -s "$repo/crates" crates
ln -s "$repo/Cargo.toml" Cargo.toml  # ranvier-core inherits the workspace package metadata.
mkdir -p proofs/signed-transition-check/src
# Keep the measured probe graph independent of current workspace patches.
cp "$probe/diagnostic/Cargo.toml" "$probe/diagnostic/Cargo.lock" proofs/signed-transition-check/
cp "$probe/src/main.rs" proofs/signed-transition-check/src/
cat >> proofs/signed-transition-check/Cargo.toml <<'PATCHES'
rand = { path = "../../rand-0.7.3" }
rand_core = { path = "../../rand_core-0.5.1" }
PATCHES
