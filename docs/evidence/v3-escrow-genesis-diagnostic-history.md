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

#280 is historical for the current secondary-holder design. #285 still
requires reconciliation against the final reviewed #276 framework; some
inherited frozen tests refer to old primary-holder pins, and the #285 base
has since changed. Rebuild and independently verify matching fixtures rather
than substituting a root or reusing historical pins. These diagnostics do not
qualify funding, admission, settlement, or a proof.
