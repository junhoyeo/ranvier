# Zero-reserve v3 escrow genesis diagnostic

This is a local VM input, not an approved execution profile, funded genesis,
proof, production selector, or assertion of on-chain custody. It layers only
`zero-bootstrap.patch` after the exact draft storage-escrow overlay. The
bootstrap calls the friend-only initializer after fee holding store creation,
with reserved principal and earned fees both zero. It does not wire the new
VM epilogue. Historical genesis recipes and pins are unchanged.

The diagnostic builder checks actual decoded escrow values, the holding account
and primary store balance/metadata, all three TAO supply views, feature bits
36/50/67/68 off and 91 on, the entire feature and gas digests, and complete
snapshot slot-plus-byte metadata deposits equal zero. It checks the refund
fixture module is absent. The recipe creates no test actors or funding; actual
actor absence and keys must be independently verified by the fixture owner.
Initial unqualified local measurement is not an audited root. V2 storage pricing,
refund behavior, positive user gas price, supported authentication, serial
execution and correct authenticated native selector remain future admission
requirements; this example does not prove them.

From a frozen checkout, materialize with
`python3 tools/materialize_v3_escrow_diagnostic.py --upstream /path/to/pinned-aptos-core --out /fresh/source`.
Prepare v3 host with `python3 tools/prepare_chain184_v3_host.py --upstream
/path/to/pinned-aptos-core`. Build `chain184_v3_framework_build` and
`chain184_v3_escrow_diagnostic` with the project lockfile and v3-genesis feature.
Compile the bundle and run the diagnostic into two new output paths; compare
parents byte-for-byte. Pin and revalidate only after recording actual bytes.
