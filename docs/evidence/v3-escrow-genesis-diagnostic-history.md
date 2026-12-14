<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical v3 escrow genesis diagnostics

The primary-holder recipe in #280 (`8a6d2b953e1a731296a69957d82d403a9974ef1c`)
and the secondary-holder recipe in #285 (`144082c3bfaf3f5c8205a61cfaf4fbf2d71df20c`)
are separate chain-184, version-zero experiments. Both recorded zero reserve,
earned fees, holding balance, and principal. Each had two separately
materialized builds and genesis runs on one host and toolchain. Within each
recipe the two bundle files and the two parent snapshots match byte-for-byte;
the primary and secondary artifacts do not match each other.

| Historical profile | Reported state root | Bundle SHA3-256 | Parent SHA3-256 |
| --- | --- | --- | --- |
| Primary holder (#280) | `e7109e1d13b1c71774d591e286f73c1488f5d33cbf960eabcdd26fccf24315da` | `c5fbeb681891633b560682b5910d73f8d7fee18981b4d2e411643501e481f97f` | `7c172a9c17e7915047ff3dcb8ca32eab316da74ba3b7bb56fb9ecde102dcbbe7` |
| Secondary holder (#285) | `e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae` | `5b38f9fbf9e0f9ef58d33b19f1d1d41f9dd1b76e60f611c2f99be1d79a3a1131` | `15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c` |

The older recipe bootstrapped a primary holder. The later historical recipe
used a named secondary holder, recorded it frozen and untransferable, and
found the derived primary absent and the paired transfer-reference option
empty. Those are scoped observations at the recorded historical snapshot,
not evidence of global write authority or conservation after execution.

Manifest SHA-256: #280 `b6a2654baba85d7a5498504d38ac99c7163f8047cc2a689bd207a9a16e7c1315`;
#285 `0065ec7df000f53890451194a13ffe3c75196b3e8ec5164ae51c383a285ef71b`. The retained bundles, parent snapshots,
and fee/validation module files matched their recorded digests. No raw state,
test-actor material, binary, or workstation path is included here.

## Current secondary-holder candidate (#316)

Neither historical snapshot is an input to the current integration genesis. The
current [source recipe](../../move-profiles/taocoin-v3-integration/README.md)
produces root `cbc24b90…74e9`, parent SHA3-256 `0e668f8b…8d95`, and bundle
SHA3-256 `8ff30160…b6eb`. The committed profile SHA3-256 is `d924ba56…82f8`.
Its secondary-holder patch contains the installed logic; the four additional
holder tests on the final #276 branch run in the [isolated Move suite](../../tools/v3-integration-move-tests),
not as source embedded in genesis.

The initialization design refers to the archived #285 secondary artifact as
“#276 parent-a”; this is the same snapshot, not a second candidate.
The #285 secondary holder and the current secondary holder have the same
seed-derived address. That address does not identify either snapshot. In
particular, the historical #285 parent is already bound to its retired instance;
the current zero-genesis parent is unbound and has different package metadata.
The [state auditor](../../tools/v3-integration-native/src/bin/audit-genesis.rs)
accepts the current parent against the committed profile and rejects the #285
parent for a root mismatch. This comparison does not extend the secondary
holder's identity or observations to #280's primary holder.

| Reader or test | Which snapshot it uses |
| --- | --- |
| [Genesis builder and auditor](../../tools/v3-integration-native/README.md) and [standalone module audit](../../tools/genesis-module-audit/README.md) | Current `cbc24b90…` recipe and profile. #332 reproduced its parent, bundle, genesis changes and manifest byte-for-byte. The module audit is not an authority certificate. |
| [Signed storage-refund test](../../tools/v3-integration-native/tests/v3_storage_refund_native.rs), [minimum-gas test](../../tools/v3-integration-native/tests/v3_min_gas.rs), [registered-recipient test](../../tools/v3-integration-native/tests/v3_exit_recipient_native.rs) | Supplied local parent and committed current profile. The [native workflow](../../.github/workflows/verify.yml) supplies a freshly generated parent. A configured workflow is not a hosted test result. |
| [Earlier chain-184 builder](../../crates/ranvier-aptos-executor/examples/chain184_v3_genesis_candidate.rs), [JMT export](../../crates/ranvier-aptos-executor/examples/v3_genesis_jmt_export.rs) and [retained JMT fixtures](../../contracts/aptos-jmt/fixture) | Retained #222 primary-holder root `a57b8a04…`, not the `cbc24b90…` candidate and not the #285 parent. The word “candidate” in an older filename is not a pin. |

The [integration ledger](issues-283-296-integration.md#immutable-candidate-qualification)
records local signed transitions and the separate, isolated private-chain run
with real SP1 proofs. No new proof was made for this comparison.
None establishes global capability closure, production authority or behavior
under a production activation and verifier. Those remain open in #316. No old
root, proof or artifact has been reassigned to the current recipe.
