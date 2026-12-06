<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Open-user-publish lab guest (source only)

This is an inactive diagnostic, not an accepted root, proof, finality or production
admission. The #236 laboratory seam permits only guarded module writes; this
fixture has not executed through it. No successful publish execution or
native/RV64 parity is claimed. SP1 `read_vec` allocates before the guest's
length checks. A prover controls its stdin and can exhaust its own resources;
this does not authorize a proof. The host must enforce pinned input and witness
caps before starting the guest, and forced-entry queue caps must be enforced
separately. This host preflight is not implemented here.

Fixture assumptions are copied from the independent #235 native full-state
capture at bc3f709, upstream Aptos chain 4 (not Ranvier genesis): parent root
`19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9`,
version 2, 24 transactions, block gas threshold 100000000. The transaction BCS
is 171820 bytes with SHA3-256
`e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997`.
These are lab fixture values, not consensus limits. The source fixture has
feature 36 off and feature 41 on; effective delayed-field optimization was
observed false in the native oracle. `pins/features-no-delayed.bcs` and
`pins/gas-v2.bcs` are recorded from that full parent; SHA-256
`9f320b621f2d193e27508b56fce86ad7b325a218889e43765b3adcc7c0777933` and
`d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31`.
Gas v1 is pinned absent. This local consistency evidence does not establish prior
module verification or genesis induction. The earlier `pins/features.bcs` is
retained only as evidence of the superseded profile; it is not used by this
guest. Other VM environment inputs, the implementation identity and validation
of the pinned builtin identities remain open.

The guest reads witness and signed BCS as two SP1 byte vectors; it commits a
BCS tuple containing, in order: domain, parent root bytes, parent version,
transaction SHA3 bytes, lab profile SHA3 bytes, complete output BCS, ordered
`(post_root_bytes, version)` pairs, swap observations, pool module hash bytes,
and probe hash bytes. It commits only after witness closure. The guest checks
the final root, not each intermediate root. An independent host must compare
every output byte, each of the 24 ordered roots and versions, and the observation
fields to the full-state oracle before claiming parity. The ignored crate unit
test `guest_public_matches_independent_amm_oracle` performs this local artifact
comparison using `RANVIER_LAB_ORACLE_DIR`, `RANVIER_LAB_GUEST_PUBLIC`,
`RANVIER_LAB_EXPECTED_OBSERVATIONS`, `RANVIER_LAB_EXPECTED_OBSERVATIONS_SHA3`
and `RANVIER_LAB_EXPECTED_PROFILE_SHA3`. Both expected digests must be supplied
independently; the capture candidate cannot pin itself. The test does not
verify an ELF, execution or proof.
A complete sparse witness has not yet been generated for this fixture. The
guest now invokes #237's shared cumulative-overlay balance, price and code
observer before closure and checks the locally recorded module hashes and
fixture swap effects. This is unbuilt and must be checked against the capture
and independent full-state oracle. Host-side preflight caps, nested BCS/row
allocation limits, complete VM configuration and effective builtin identity
checks are also outstanding.
