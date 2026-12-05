#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify that the SP1 legacy-feature build failed for the intended reason."""
import pathlib
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: check_legacy.py BUILD_LOG EXIT_CODE")
log = pathlib.Path(sys.argv[1]).read_text()
if int(sys.argv[2]) == 0:
    raise SystemExit("legacy-feature build unexpectedly succeeded")
message = "SP1 strict verification does not support legacy_compatibility"
if message not in log:
    raise SystemExit("build failed without the expected legacy_compatibility diagnostic")
print("legacy-feature build rejected with the expected diagnostic")
