<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Prospective accelerated SHA-256 candidate (unverified)

Measure the [A guest](../README.md) first. This is a separate diagnostic guest,
not the current Ranvier commitment implementation and not a production change.
A local build and execution of frozen `ff17c5a` is documented in
[the B evidence](../../../docs/evidence/da-hash-guest-b-ff17c5a.md).
Different guest ELFs introduce different fixed
overheads, so neither raw clock differences nor baseline subtraction alone
establish an isolated operation cost or proof cost.

The direct dependency is SP1's RustCrypto sha2 0.10.9 patch, without a
handwritten adapter or a workspace-wide patch. SP1 v6.10.0's
[patch manifest](https://github.com/succinctlabs/sp1/blob/v6.10.0/patch-testing/Cargo.toml)
names tag `patch-sha2-0.10.9-sp1-6.10.0`. The
[SP1 lockfile](https://github.com/succinctlabs/sp1/blob/v6.10.0/patch-testing/Cargo.lock)
and [tag reference](https://api.github.com/repos/sp1-patches/RustCrypto-hashes/git/ref/tags/patch-sha2-0.10.9-sp1-6.10.0)
both identify commit `e48b656ebc806117554bb33c2f8687e4637e37ff`. Its package
license is MIT OR Apache-2.0. Source selects the SHA-256 extend and compress
syscalls for the succinct zkVM target. The source files retrieved at that commit
have SHA-256 checksums:

* `sha2/Cargo.toml`: `5a6b707de6f6e175812f244c272d269add2ea5f45537fe031cc5d613d841beeb`
* `sha2/src/sha256/succinct.rs`: `7340f2e9e151441ee5c3620ade86c175863a58fd41202c465879a5bc182882c9`

The lockfile is resolved offline with Cargo 1.97.1 after fetching that exact
public revision. The Git revision and registry checksums are recorded in the
lockfile. SP1's patch manifest establishes the version association, not this
guest's correctness, linkage, or proof behavior.

Input consists of exactly two records: a single byte `02`, then the raw message
(0..=1,048,576 bytes). The trusted host must check record count and sizes before
supplying input; `read_vec` allocates before guest checks. The 46-byte receipt
matches A's format: `RVDAH001`, mode, little-endian u32 length, pointer modulo
8, 32-byte SHA-256. Require alignment byte zero for nonempty messages. For an
empty vector the pointer does not describe meaningful allocation alignment.
Verify output independently and require the expected SHA syscall events before
making any acceleration claim. Empty input hashes once; it is not a no-hash
control. No input here is asserted to be canonical DA encoding.

For a later build, use A's pinned compiler, flags, isolated target directory,
and `--offline --locked`, substituting this crate's manifest path. Capture raw
outputs, timings and syscall counts; compare identical bytes and alignment,
including empty and boundary-length cases. Never use this ELF for settlement.
