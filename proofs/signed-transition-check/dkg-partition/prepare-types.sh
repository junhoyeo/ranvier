#!/bin/sh
# Copy and partition only test fixture generators; production auth is retained.
set -eu
if [ "$#" -ne 2 ]; then echo "usage: $0 PREPARED_APTOS_TYPES NEW_ABSOLUTE_OUTPUT" >&2; exit 2; fi
src=$(cd "$1" && pwd)
case "$2" in /*) ;; *) echo "output must be an absolute path" >&2; exit 2;; esac
patch_file=$(cd "$(dirname "$0")" && pwd)/types-test-only.patch
[ ! -e "$2" ] || { echo "output exists" >&2; exit 2; }
cd "$src"
shasum -a 256 -c <<'SUMS'
e84edce0d9f5e898f4fbb9d3a8bb3a7dd3ab191da5b1d3ee9c8545d665dc9943  src/transaction/authenticator.rs
f12c83e58ad0351c5f6e310d2ad6388ed72155f4ea9a31719519e7b3d67b2b6c  src/keyless/mod.rs
SUMS
mkdir "$2"
out=$(cd "$2" && pwd)
cp -R "$src"/. "$out"/
cd "$out"
patch -p1 < "$patch_file"
