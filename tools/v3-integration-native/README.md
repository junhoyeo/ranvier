<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# v3 integration native tools

Host binaries for the #283–#296 v3 integration: `genesis` and `audit-genesis`
build and check the instance-independent local genesis, `forced-cases` and
`smoke-inputs` write test inputs.

## audit-genesis

```sh
audit-genesis PARENT_BCS PROFILE_BCS BUNDLE_BCS
```

Reads the zero-genesis parent, the profile and the release bundle
(`genesis` writes `parent.bcs` and `bundle.bcs`). The profile bytes must hash to the committed
`proofs/general-move-v3/profile/profile-sha3.bin` (compiled in with
`include_bytes!`); this pins the current candidate only. Besides the escrow,
supply, feature and publisher checks it:

- requires the escrow holder to equal `create_object_address(0x1, b"ranvier v3 fee escrow secondary")`;
- requires the complete set of `(publisher, package name)` entries and their
  metadata (including upgrade policy) to match the bundle and the installed
  `0x1::code::PackageRegistry` resources. Publishers are read from module
  bytecode, not inferred from the package names;
- requires installed `0x1::transaction_fee` and `0x1::transaction_validation`
  bytecode to equal the bundle's. This last byte comparison is limited to the
  two named modules; the standalone module diagnostic checks the rest;
- decodes resources, resource-group members, table keys and values, and nested
  `Any` values under the module layouts in the supplied state. It rejects
  unclaimed or conflicting table handles and requires the derivable-AA
  registry at `0x1` to be empty.

This is a local state readback, not a proof that no capability is reachable.
Run `cargo test --locked --offline --bin audit-genesis` from this directory.

## Package policies for this candidate

For the pinned `cbc24b90…` local genesis, `genesis` checks the package names
and requires **compatible** policy (1) for the six framework packages and
**immutable** policy (2) for `RanvierV3ExitRecipient`. A change in either
direction is a different candidate, even if the module bytecode is unchanged.
`audit-genesis` reports the publisher, name and numeric policy for each
package under `package_policies` after matching its metadata to genesis state.

The installed registry entries for profile `d924ba56…` are:

| Publisher | Packages | Policy |
| --- | --- | --- |
| `0x1` | `MoveStdlib`, `RanvierStdlib`, `RanvierFramework` | 1 |
| `0x3` | `RanvierToken` | 1 |
| `0x4` | `RanvierTokenObjects` | 1 |
| `0x7` | `RanvierExperimental` | 1 |
| `0xa11ce` | `RanvierV3ExitRecipient` | 2 |

An upgrade policy is not an upgrade authority. These checks do not establish
that anyone holds a signer, approve compatible upgrades in production, or
replace proof and key qualification for changed genesis metadata.

## Compile check

The crate needs two gitignored inputs:

- `crates/ranvier-aptos-executor/build/v3-integration-vm-genesis`, the genesis
  host that `genesis.rs` includes. `tools/materialize_v3_integration.py`
  generates it.
- `.v3-guest/aptos-vm`, the patched VM named in `[patch]`.
  `proofs/general-move-v3/prepare_overlays.py` generates it.

`check_build.py` creates whichever input is missing and verifies any that
already exist. It never replaces an existing input. Then it runs
`cargo check --locked --offline --bins` on this crate. Run it from any
directory:

```sh
python3 tools/v3-integration-native/check_build.py \
  --upstream "$HOME/.move/https___github_com_aptos-labs_aptos-core_git_e33e3c1b9e8c4780b488df66fed58ee990de8b16" \
  --registry-cache "$HOME/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f"
```

- `--upstream` is an aptos-core checkout with `HEAD` at
  `e33e3c1b9e8c4780b488df66fed58ee990de8b16`.
- `--registry-cache` must hold `rand-0.7.3`, `rand_core-0.5.1`, `ring-0.16.20`
  and `jsonwebtoken-8.3.0` `.crate` archives. `cargo fetch --locked` on this
  manifest downloads them.
- The overlay preparer reads Ranvier commit `334fcf49` from git. A shallow
  clone must fetch that commit first, or pass `--ranvier-repo` with a
  repository that has it.

The Cargo registry and the aptos-core git checkouts named in `Cargo.lock` must
already be present, because the build runs offline.
