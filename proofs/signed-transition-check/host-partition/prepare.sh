#!/bin/sh
# Build a throwaway overlay graph that partitions host-only dependencies
# out of the SP1 guest target for the pinned Aptos crates. Never patch
# the Cargo cache or the native adapter.
#
# usage: prepare.sh <registry archive dir> <new scratch dir> [aptos-core checkout]
#
# The registry archive directory must contain the locked rand-0.7.3 and
# rand_core-0.5.1 crates (see ../README.md). The aptos-core checkout
# defaults to the cached git checkout at the pinned revision; the script
# refuses to run against any other revision.
#
# Two patches are applied, both target-only (cfg not(target_os = "zkvm")):
#   aptos-crypto-zkvm-host-only-split.patch  - benchmark + noise + OsRng
#   aptos-transport-zkvm-split.patch         - tokio/socket transport stack
set -eu
if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 <registry archive dir> <new scratch dir> [aptos-core checkout]" >&2
    exit 2
fi
archives=$(cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
probe=$(cd "$here/.." && pwd)
repo=$(cd "$probe/../.." && pwd)
expected_rev=e33e3c1b9e8c4780b488df66fed58ee990de8b16

if [ "$#" -eq 3 ]; then
    checkout=$3
else
    checkout=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/aptos-core-*/e33e3c1* 2>/dev/null | head -1)
fi
if [ -z "$checkout" ] || [ ! -d "$checkout/crates/aptos-crypto" ]; then
    echo "aptos-core checkout at $expected_rev not found" >&2
    exit 2
fi
actual_rev=$(git -C "$checkout" rev-parse HEAD)
if [ "$actual_rev" != "$expected_rev" ]; then
    echo "checkout is $actual_rev, expected $expected_rev" >&2
    exit 2
fi
# Normalize before any cd: the resolver runs after cd "$out" and must not
# reinterpret a relative checkout path against the scratch directory.
checkout=$(cd "$checkout" && pwd)

# Step 1: the rand/rand_core guest-entropy diagnostic partition (shared).
# (The shared preparer creates the scratch directory itself.)
"$probe/diagnostic/prepare.sh" "$archives" "$2"
out=$(cd "$2" && pwd)

# Step 2: copy the pinned crates, apply the target-only partitions, and
# resolve workspace inheritance so each copy stands alone.
# name:checkout-relative-path
overlay_crates='
aptos-crypto:crates/aptos-crypto
aptos-storage-interface:storage/storage-interface
aptos-logger:crates/aptos-logger
aptos-runtimes:crates/aptos-runtimes
aptos-dkg:crates/aptos-dkg
aptos-framework:aptos-move/framework
aptos-types:types
move-command-line-common:third_party/move/move-command-line-common
'
for spec in $overlay_crates; do
    crate=${spec%%:*}
    src=${spec#*:}
    cp -R "$checkout/$src" "$out/$crate"
done
cd "$out"
patch -p1 < "$here/aptos-crypto-zkvm-host-only-split.patch"
patch -p1 < "$here/aptos-transport-zkvm-split.patch"
for spec in $overlay_crates; do
    crate=${spec%%:*}
    python3 "$here/resolve-workspace-inheritance.py" "$checkout" "$out/$crate"
done

# Step 3: redirect the aptos-core git sources to the overlay.
cat >> "$out/proofs/signed-transition-check/Cargo.toml" <<'PATCHES'

[patch."https://github.com/aptos-labs/aptos-core"]
aptos-crypto = { path = "../../aptos-crypto" }
aptos-storage-interface = { path = "../../aptos-storage-interface" }
aptos-logger = { path = "../../aptos-logger" }
aptos-runtimes = { path = "../../aptos-runtimes" }
aptos-dkg = { path = "../../aptos-dkg" }
aptos-framework = { path = "../../aptos-framework" }
aptos-types = { path = "../../aptos-types" }
move-command-line-common = { path = "../../move-command-line-common" }
PATCHES

echo "overlay ready: $out"
echo "run checks from: $out/proofs/signed-transition-check"
