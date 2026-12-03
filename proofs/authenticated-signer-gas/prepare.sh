#!/usr/bin/env bash
# Materialize exactly the pinned upstream gas schedule sources next to our standalone manifest.
set -euo pipefail
if [[ $# != 1 ]]; then echo "usage: bash prepare.sh /path/to/aptos-core" >&2; exit 2; fi
port="$(cd "$(dirname "$0")/port/aptos-gas-schedule" && pwd)"
staging=$(mktemp -d "$port/.prepare-XXXXXXXX")
trap 'rm -rf "$staging"' EXIT
pin=e33e3c1b9e8c4780b488df66fed58ee990de8b16
git -C "$1" archive "$pin:aptos-move/aptos-gas-schedule/src" | tar -x -C "$staging"
if [[ -e "$port/src" ]]; then
    diff -qr "$staging" "$port/src"
else
    mv "$staging" "$port/src"
fi
