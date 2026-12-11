<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# v3 integration native tools

Host binaries for the #283–#296 v3 integration: `genesis` and `audit-genesis`
build and check the instance-independent local genesis, `forced-cases` and
`smoke-inputs` write test inputs.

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
