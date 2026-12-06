# Minimal initial AMM publication laboratory

This is a separate, in-progress proof-cost fixture. It does not replace the
24-transaction AMM native/RV64 comparator. It is not a production profile,
accepted head, proof or L1 settlement.

The planned independently pinned parent is reached by real signed funding,
dependency publication and staged CLMM uploads. It retains the authenticated
staging state and the publisher and caller sequences. Feature 36 is disabled
before setup, feature 41 remains on, and delayed-field optimization is off for
both native and guest. The measured ordered batch contains the publisher's
final staged initial CLMM publication followed by a distinct ordinary caller's
entry in the published CLMM. That entry executes CLMM tick math and writes the
computed value in a resource under the caller. Verify full output BCS, exact
resource bytes, intermediate roots and state effects. This is not a swap.

PGU has not been measured; no bound, proving feasibility or proof is claimed.
No proof is requested before the other required proof work and coordination.

Refs #225
