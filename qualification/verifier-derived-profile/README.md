<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Derived local verifier profile (diagnostic)

The driver derives both configurations directly from Aptos functions using
canonical features and gas schedule bytes supplied on its command line. Record
and authenticate the source parent, root/version, features/gas bytes and all
hashes separately; this program does not authenticate those bytes or prove the
running VM used the resulting configurations. This is not production
qualification. It invokes the complete module verifier and distinguishes
bounds/deserialization errors, verification errors and outer panics; upstream
internally converts its own panics into invariant errors which must fail any
comparison. The helper records SHA-256 of the BCS-serialized verifier and
deserializer configs, not just Debug strings, and exits nonzero for panics or
invariant errors. This local derived identity is not an authenticated live VM
identity. Freeze the exact inventory, expected outcomes, config bytes and BCS
config hashes before comparison. Run `run.py INVENTORY OUTPUT --binary BIN
--lock LOCK --harness-source ARCHIVE --verifier-source ARCHIVE
--build-evidence ARCHIVE --non-verifier-lock GRAPH` once per build, then
`compare.py INVENTORY BASELINE/receipt.json PATCHED/receipt.json`. A complete
inventory is required; the comparator fails closed on missing/repeated rows,
panic, unexpected status, changed bytes, or differing results. Artifact hashes
and build logs must still be independently audited to bind source to binary.
