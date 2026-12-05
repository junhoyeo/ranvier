# Reconstruct the #188 metadata overlays

These layers reproduce the two checked-in #188 snapshot trees, not the full
chain184 guest. They are based on Aptos commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` and the verified #163 diagnostic
`aptos-vm` overlay. The latter already contains the #163 layers. The additional
aptos-vm patch includes the two preexisting single-start VM changes as well as
the #188 metadata memo, the target-specific helper dependency and a README
whitespace change. The types patch contains the preexisting delayed-field
guards and #188 resolver method. The Aptos root `LICENSE` is copied from the
pinned git tree into each output, matching the snapshots.

After constructing a #163 stage with `--verify`, run:

```sh
python3 proofs/chain184-settlement-draft/reproducible-overlays/prepare.py \
  <aptos-checkout> <stage>/aptos-vm \
  proofs/signed-transition-check/host-partition/resolve-workspace-inheritance.py \
  <new-output-dir>
```

The output has `aptos-vm` and `move-vm-types` directories. The helper path
in `aptos-vm/Cargo.toml` remains `../../crates/ranvier-module-metadata-cache`,
exactly as in the original snapshot. The caller must place the output in a
layout where that resolves to the intended helper, or adjust the path as a
separate verified transformation. No Cargo guest manifest or lockfile is
modified here. Existing snapshots remain unchanged.

The tool checks HEAD, archives the pinned root manifest, LICENSE and Move types
from git rather than the checkout's working tree, checks the root manifest,
resolves workspace inheritance with the #163 resolver, and verifies both
input trees, both patches and both output trees. The output must not exist;
no output directory is created until checks pass. Tree digests use #163's
SHA-256 over sorted relative path names followed by each file's SHA-256 hex,
excluding `.DS_Store`.

| Tree | SHA-256 |
| --- | --- |
| #163 aptos-vm input | `ae026ea1056ee0f61d5d7f792eff183915193825c4a043300d3108b623fa96f1` |
| resolved pinned move-vm-types input | `78c6fb972f7ef96a8389c006f66fae993514f0a7995ab7e78048115291282250` |
| #188 aptos-vm output | `e290dc4bdd9f38219b19088ab873201ba9425016ff1f771378c4903eb7aaef88` |
| #188 move-vm-types output | `7b2613d3045dce23d1e73872b5fd490ee3937366d0e0de7121d7eb681fe9150c` |

The exact output tree equality does not establish proof eligibility or guest
behavior. The full guest still requires the other #197 overlays, reviewed
integration, native and RV64 builds and differential qualification.
