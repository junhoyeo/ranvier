<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Open-user-publish lab guest (source only)

This is an inactive diagnostic, not an accepted root, proof, finality or production
admission. The #236 laboratory seam permits only guarded module writes; this
fixture has not executed through it. No successful publish execution or
native/RV64 parity is claimed. Inputs are not safe for
untrusted callers: SP1 `read_vec` allocates before length checks.

Fixture assumptions are copied from the independent #235 native full-state
capture at b6cbed6, upstream Aptos chain 4 (not Ranvier genesis): parent root
`3a437d36ed6a9b9dfd35b983f9026c41bf096ffc75cb60d1ca429cd0be42ce86`,
version 2, 24 transactions, block gas threshold 100000000. The transaction BCS
is 171820 bytes with SHA3-256
`e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997`.
These are lab fixture values, not consensus limits. `pins/features.bcs` and
`pins/gas-v2.bcs` are independently recorded from that full parent; SHA-256
`fb9ba6b964ad9f2869ea0d2baee740c0c74a60580fb4a2060f9563d29e5dc12d` and
`d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31`.
Gas v1 is pinned absent. This local consistency evidence does not establish prior
module verification or genesis induction. Other VM environment inputs, the
implementation identity and overridden builtin module identities remain open.

The guest reads witness and signed BCS as two SP1 byte vectors; it commits a
BCS tuple containing, in order: domain, parent root bytes, parent version,
transaction SHA3 bytes, lab profile SHA3 bytes, complete output BCS, ordered
`(post_root_bytes, version)` pairs, swap observations, pool module hash bytes,
and probe hash bytes. It commits only after witness closure. The guest checks
the final root, not each intermediate root. An independent host must compare
every output byte, each of the 24 ordered roots and versions, and the observation
fields to the full-state oracle before claiming parity.
A complete sparse witness has not yet been generated for this fixture. The
guest now invokes #237's shared cumulative-overlay balance, price and code
observer before closure and checks the locally recorded module hashes and
fixture swap effects. This is unbuilt and must be checked against the capture
and independent full-state oracle. Fixed pre-allocation bootstrap bounds,
complete VM configuration and effective builtin identity checks are also
outstanding.
