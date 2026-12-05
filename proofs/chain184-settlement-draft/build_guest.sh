#!/bin/sh
# Build committed sources at one canonical absolute path on this Mac.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 APTOS_CHECKOUT REGISTRY_CACHE SP1_RUSTC" >&2
    exit 2
fi
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd -P)
APTOS=$(CDPATH= cd -- "$1" && pwd -P)
ARCHIVES=$(CDPATH= cd -- "$2" && pwd -P)
RUSTC=$3
# Never silently build stale committed source in place of tracked edits.
git -C "$ROOT" diff --quiet && git -C "$ROOT" diff --cached --quiet || {
    echo "commit tracked changes before building" >&2; exit 1;
}
STAGE=/tmp/ranvier-chain184-guest-build
if ! mkdir "$STAGE"; then
    echo "canonical stage already exists: $STAGE" >&2; exit 1
fi
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
git -C "$ROOT" archive HEAD | tar -xf - -C "$STAGE"
python3 "$STAGE/proofs/chain184-settlement-draft/prepare_overlays.py" \
    "$APTOS" "$ARCHIVES" "$ROOT"
"$STAGE/proofs/chain184-settlement-draft/build_guest_inner.sh" "$RUSTC"
