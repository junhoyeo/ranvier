<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# v3 storage-refund fixture

Diagnostic Move module for `tools/v3-integration-native/tests/v3_storage_refund_native.rs`.
It is local test data, not a profile, authority or proof. The test actors use public
deterministic seeds (`[0x51; 32]` publisher, `0x52` creator, `0x53` creation sponsor,
`0x54` deletion sponsor). Never use them with real funds.

Committed bytes, pinned in the test by SHA3-256:

| File | SHA3-256 |
| --- | --- |
| `sources/refund_slot.move` | `022c972b7347a1a3912b6e0c6abe95ed9bda50e46827ce0fb9fa01904310b9c4` |
| `refund_slot.mv` | `e82bd33af605d1828e800e80b6bf12d6ffaa3577104503c77703112270169db7` |
| `package-metadata.bcs` | `6bb542cd40e36c4f0611ff67ce9d32a6a97f69be2e96496d3ce1c94ae6dddf10` |

The module address is baked into the bytecode: it is the publisher address
`0xdea29ee6dde5bd63d7cde47a4a313be6a1fac68f009b60fae4370c5e20e9ba1c`.

## Rebuild

From a materialized source tree that has `aptos-move/framework/move-stdlib`
next to a copy of this directory (the same layout as `tools/v3-integration-native/fixture`),
with Aptos CLI 7.11.1:

```sh
aptos move build-publish-payload \
  --named-addresses ranvier=0xdea29ee6dde5bd63d7cde47a4a313be6a1fac68f009b60fae4370c5e20e9ba1c \
  --sender-account 0xdea29ee6dde5bd63d7cde47a4a313be6a1fac68f009b60fae4370c5e20e9ba1c \
  --json-output-file payload.json --assume-yes --skip-fetch-latest-git-deps
```

`payload.json` args[0] is `package-metadata.bcs`; args[1][0] is `refund_slot.mv`.
Compare their SHA3-256 against the table. The test also fails if the installed
module differs from `refund_slot.mv`.
