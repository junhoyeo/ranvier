#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build committed lab sources at the canonical stage path on this Mac.
set -eu
umask 077
if [ "$#" -ne 3 ]; then
    echo "usage: $0 APTOS_CHECKOUT REGISTRY_CACHE SP1_RUSTC" >&2
    exit 2
fi
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd -P)
APTOS=$(CDPATH= cd -- "$1" && pwd -P)
ARCHIVES=$(CDPATH= cd -- "$2" && pwd -P)
RUSTC=$(CDPATH= cd -- "$(dirname -- "$3")" && pwd -P)/$(basename -- "$3")
[ -x "$RUSTC" ] || { echo "SP1 rustc is not executable: $RUSTC" >&2; exit 1; }
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to an existing external directory}"
CARGO_TARGET_DIR=$(CDPATH= cd -- "$CARGO_TARGET_DIR" && pwd -P)
CARGO_HOME=$(CDPATH= cd -- "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
export CARGO_TARGET_DIR CARGO_HOME
# Never silently build stale committed source in place of tracked edits.
git -C "$ROOT" diff --quiet && git -C "$ROOT" diff --cached --quiet || {
    echo "commit tracked changes before building" >&2; exit 1;
}
REV=$(git -C "$ROOT" rev-parse HEAD)
echo "building committed revision $REV"
STAGE=/tmp/ranvier-chain184-guest-build
if ! mkdir "$STAGE"; then
    echo "canonical stage already exists: $STAGE" >&2; exit 1
fi
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 1' HUP INT TERM
STAGE_REAL=$(CDPATH= cd -- "$STAGE" && pwd -P)
case "$CARGO_TARGET_DIR/" in
    "$STAGE_REAL/"*) echo "CARGO_TARGET_DIR must be outside the temporary stage" >&2; exit 1 ;;
esac
git -C "$ROOT" archive --output="$STAGE/source.tar" "$REV"
tar -m -xf "$STAGE/source.tar" -C "$STAGE"
rm "$STAGE/source.tar"
python3 "$STAGE/proofs/chain184-settlement-draft/prepare_overlays.py" \
    "$APTOS" "$ARCHIVES" "$ROOT"
# Force Cargo to reconsider every archived path dependency when switching commits.
find "$STAGE" -type f -exec touch {} +
"$STAGE/proofs/lab-open-user-publish/build_verifier_boundary_inner.sh" "$RUSTC"
