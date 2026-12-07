# Secondary-holder v3 escrow genesis diagnostic

This is a local VM input, not an approved execution profile, funded genesis,
proof, production selector or custody claim. It layers a genesis-only handoff
on exact escrow framework source `7ef83096ded9df15802d47ad09e93d18aac9b19a`.
Genesis obtains `(Burn, Freeze, Mint)`, creates the conversion map and TAO
pairing, and hands the FreezeCapability to the friend-only escrow initializer.
It does not wire the new VM epilogue. Historical genesis recipes and pins are
unchanged.

The candidate checks actual escrow fields, named secondary holder object and
FungibleStore, zero balance/frozen flag, Untransferable marker, metadata 0xa,
distinct derived primary address, and empty paired `transfer_ref_opt`. It rejects a ConcurrentFungibleBalance member in the holder group and checks
zero complete-snapshot slot and byte deposit metadata, three TAO supply views,
flags 36/50/67/68 off and 28/65/91 on, and emits full feature and gas digests.
The named-object source makes the constructor nondeletable; this is not by
itself a complete state/capability or VM audit. No proof is made that no other
FreezeCapability or TransferRef exists anywhere. The refund fixture is absent;
no test actors or funding are provisioned by this recipe.

Storage-pricing V2, positive user gas price, exact signer allowlist, serial VM
execution and authenticated native selector remain admission requirements, not
claims of this genesis diagnostic. Their separate verification remains required.
The final source manifest covers framework sources and Move manifests only;
release evidence must separately hash the exit-recipient package, generated host,
compiler, bundle and parent. The old primary-holder hashes do not apply. Future
#276 changes require new artifacts and identity.

From a frozen checkout, run `python3 tools/materialize_v3_escrow_diagnostic.py
--upstream /path/to/pinned-aptos-core --out /fresh/source` and
`python3 tools/prepare_chain184_v3_host.py --upstream /path/to/pinned-aptos-core`.
Build `chain184_v3_framework_build` and `chain184_v3_escrow_diagnostic` with
the project lockfile and `v3-genesis` feature. Compile the bundle and run the
diagnostic from two separately materialized sources; compare bundle and parent
bytes. Pin only actual measurements, never predictions.
