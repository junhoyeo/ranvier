#!/bin/sh
# Apply ONLY to a freshly prepared guest-graph stage. Diagnostic; no public output.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <fresh-guest-graph-stage> <pinned-aptos-checkout>" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
stage=$(CDPATH= cd -- "$1" && pwd)
checkout=$(CDPATH= cd -- "$2" && pwd)
[ "$(git -C "$checkout" rev-parse HEAD)" = e33e3c1b9e8c4780b488df66fed58ee990de8b16 ] || { echo "wrong Aptos revision" >&2; exit 1; }
[ ! -e "$stage/move-vm-metrics" ] || { echo "stage already modified" >&2; exit 1; }
patch --dry-run -p1 -d "$stage" < "$here/diagnostic.patch"
patch --dry-run -p1 -d "$checkout/third_party/move/move-vm/metrics" < "$here/metrics.patch"
cp -R "$checkout/third_party/move/move-vm/metrics" "$stage/move-vm-metrics"
patch -p1 -d "$stage/move-vm-metrics" < "$here/metrics.patch"
python3 "$here/../host-partition/resolve-workspace-inheritance.py" "$checkout" "$stage/move-vm-metrics"
patch -p1 -d "$stage" < "$here/diagnostic.patch"
cp "$here/main.rs" "$stage/guest/src/main.rs"
printf '\nmove-vm-metrics = { path = "../move-vm-metrics" }\n' >> "$stage/guest/Cargo.toml"
echo "Diagnostic only: never register or use this guest as a proof."
