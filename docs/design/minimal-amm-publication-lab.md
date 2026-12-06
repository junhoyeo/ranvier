# Minimal initial AMM publication laboratory

This is a separate, in-progress proof-cost fixture. It does not replace the
24-transaction AMM native/RV64 comparator. It is not a production profile,
accepted head, proof or L1 settlement.

The candidate parent is reached by real signed funding,
dependency publication and staged CLMM uploads. Its root must be pinned independently by the future verifier; the fixture does not authenticate its own parent as an accepted chain head. It retains the authenticated
staging state and the publisher and caller sequences. Feature 36 is disabled
before setup, feature 41 remains on, and delayed-field optimization is off for
both native and guest. The measured ordered batch contains the publisher's
final staged initial CLMM publication followed by a distinct ordinary caller's
entry in the published CLMM. That entry executes CLMM tick math and writes the
computed value in a resource under the caller. Verify full output BCS, exact
resource bytes, intermediate roots and state effects. This is not a swap.

The generator adds `record_tick_zero` to the actual CLMM pool module. It asserts the real `tick_math::get_sqrt_price_at_tick(i32::from(0))` result, then writes that `u128` to a new `TickDiagnostic` resource under the caller. The fixture checks every CLMM module is absent in the candidate parent, the final publication installs exact compiled bytes, the second transaction creates the exact resource value, and that transaction changes the root. It retains signed setup and prerequisite transactions, full outputs and per-transaction roots; it compares both the prerequisite window and the final two transactions with their single ordered native replays.

Generate source separately with `tools/generate_minimal_amm_sources.py`, using the deterministic address printed by `minimal_amm_fixture addresses`; compile it with the pinned `tools/compile_amm_guest_sources.py` workflow documented in the full AMM diagnostic. Run `minimal_amm_fixture <generated-source-root> <new-export-dir>` from the executor crate with the coordinated native toolchain. Source and export directories must be new. This workflow has not yet been built or run.

PGU has not been measured; no bound, proving feasibility or proof is claimed.
No proof is requested before the other required proof work and coordination.

Refs #225
