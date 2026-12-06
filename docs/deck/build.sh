#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build the Ranvier Track 1 deck as a PDF with headless Google Chrome.
# Usage: ./build.sh <version>   ->   Ranvier_Track1_Deck_draft_v<version>.pdf
set -euo pipefail
cd "$(dirname "$0")"

version="${1:-}"
version="${version#v}"
if ! [[ "$version" =~ ^[0-9]+$ ]] || [ "$version" -lt 1 ]; then
  echo "usage: ./build.sh <version>" >&2
  exit 2
fi
src="deck.html"
out="Ranvier_Track1_Deck_draft_v${version}.pdf"

chrome=""
for candidate in \
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  "/Applications/Chromium.app/Contents/MacOS/Chromium" \
  "$(command -v google-chrome || true)" \
  "$(command -v chromium || true)"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    chrome="$candidate"
    break
  fi
done
if [ -z "$chrome" ]; then
  echo "error: Google Chrome or Chromium not found" >&2
  exit 1
fi

profile="$(mktemp -d)"
trap 'rm -rf "$profile"' EXIT

rm -f "$out"
status=0
"$chrome" --headless=new --disable-gpu --no-first-run --no-default-browser-check \
  --user-data-dir="$profile" --no-pdf-header-footer \
  --run-all-compositor-stages-before-draw --virtual-time-budget=15000 \
  --print-to-pdf="$PWD/$out" "file://$PWD/$src" >"$profile/chrome.log" 2>&1 || status=$?
if [ ! -s "$out" ] || { command -v pdfinfo >/dev/null 2>&1 && ! pdfinfo "$out" >/dev/null 2>&1; }; then
  echo "error: Chrome did not write a readable $out" >&2
  tail -n 20 "$profile/chrome.log" >&2
  exit 1
fi
if [ "$status" -ne 0 ]; then
  echo "warning: Chrome exited with status $status after writing $out; pdfinfo reads it, so it was kept" >&2
fi
if command -v pdfinfo >/dev/null 2>&1; then
  pdfinfo "$out" | grep -E '^(Pages|Page size):'
fi
echo "built $out"
