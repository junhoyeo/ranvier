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
comparison. Run the same frozen inputs against independently built baseline
and patched binaries and compare complete records, not acceptance alone.
