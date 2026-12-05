# Three local chain 184 snapshots: selected authority observations

This compares the attributed diagnostic outputs for the historical candidate,
current v3 (`68c1c76`) and prepared test setup. It is not a proof of security,
ancestry or later state. See each profile's separate evidence report for input
hashes, output paths, scan scope and limitations.

| Selected decoded type | Historical | v3 | Test setup |
| --- | ---: | ---: | ---: |
| `0x1::tao_coin::Delegations` | 0 | 0 | 0 |
| `0x1::tao_coin::MintCapStore` | 0 | 0 | 0 |
| `0x1::stake::AptosCoinCapabilities` | 0 | 0 | 0 |
| `0x1::managed_coin::Capabilities<0x1::tao_coin::TaoCoin>` | 0 | 0 | 0 |

Counts are exact matches of annotated struct values in the respective static
traversal output, including decoded resource-group members, typed table rows,
and standard Any payloads. They are not bytecode reachability proofs and do
not cover arbitrary application-serialized byte strings or prove viewer/VM
parity. No future state, signer or upgrade transition is constrained by these
counts; none establishes that a value cannot be created later.

No explicit resource path at `0xa550c18` appeared in any of the three scans,
so no explicit `0x1::account::Account` resource or authentication key was
decoded at that address. Its effective authentication behavior is **unknown**:
absence of a stored account does not rule out default account behavior, account
creation, native signer paths or authentication through another mechanism.
Do not treat this observation as proof the address cannot sign.

The profiles also contain other authorities: for example, each directly
decoded a `MintCapability<TaoCoin>` inside `tao_deposit::Mint` and a paired FA
MintRef at `0xa`. The test setup has an additional distinct Alpha FA MintRef
and test publisher authority. See the profile reports for those findings and
their limitations.
