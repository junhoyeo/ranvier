#!/bin/sh
# Apply to an overlay created by host-partition/prepare.sh, after workspace resolution.
set -eu
if [ "$#" -ne 1 ]; then
    echo "usage: $0 <prepared-overlay>" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$1"
patch -p1 < "$here/framework-host-split.patch"
