#!/bin/sh
# Prepare only a local DKG crate overlay from the exact graph6 upstream source.
set -eu
if [ "$#" -ne 2 ]; then
  echo "usage: $0 PREPARED_APTOS_DKG NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi
src=$(cd "$1" && pwd)
case "$2" in /*) ;; *) echo "output must be an absolute path" >&2; exit 2;; esac
patch_file=$(cd "$(dirname "$0")" && pwd)/dkg-user-only.patch
[ ! -e "$2" ] || { echo "output exists" >&2; exit 2; }
cd "$src"
shasum -a 256 -c <<'SUMS'
898afe3a065c635e5b21041be27638ad07aee2c2be47d0237a19093456986251  src/pvss/mod.rs
3470cfc3e9c874339ad2634ff7c3c861faf8e50959cc1b6c2e253cf3cfa46518  src/pvss/chunky/public_parameters.rs
155141c2a85c7f953ea50f1b46cd3f92778da8fd94574dd24cc51e2d7b8ff6c7  src/pvss/chunky/transcript.rs
e5d973a5a4c1f1c7ef8b8e1f83349b511b530164dbfc422dfce53efece37fc53  src/pvss/das/unweighted_protocol.rs
8dce3d331f72445f86111103b9f77f49dbd16480df65c60e26a369ae2d0e2713  src/pvss/das/weighted_protocol.rs
c3c24882173ec614000b423db7d422910e0d3146a7eec740d8c4d0a606fcd652  src/pvss/insecure_field/transcript.rs
49cd1e6172b9425c9f7a34aaf6e7e1cb0b9322b4f57a5ba43c3905d0f725bcd6  src/weighted_vuf/bls/mod.rs
0410187197ff6a14e2bec4e25df4faabf9516028a3ee228eca84f5cb950131f9  src/weighted_vuf/pinkas/mod.rs
SUMS
mkdir "$2"
out=$(cd "$2" && pwd)
cp -R "$src"/. "$out"/
cd "$out"
patch -p1 < "$patch_file"
