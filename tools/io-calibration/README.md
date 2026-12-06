<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# I/O calibration fixture — work in progress

This is uncompiled fixture source, not a measurement. It creates small resources
at distinct deterministic resource-account addresses in a setup transaction.
The measured transactions use the same parent, entry function, signer and full
address vector, changing only the count from N to 10N. The harness must verify
that the supplied vector is the ordered, distinct set created during setup,
and that each output changes exactly the expected resource keys and values.
Choose N only after observing setup and guest execution feasibility. No N is
selected here and no resource limit is implied.

The two signed BCS lengths should be measured and reported, not assumed equal.
The signed bytes and post-roots differ. Witness bytes, execution gas, loop work,
number of writes, and output size also co-vary. Execution cannot be held flat
when a Move loop actually touches more resources. For each case, require full
and sparse native output and root equality, no extra witness, successful typed
FeeStatement events and exact public byte parity with the patched generic guest.
Report guest PGU and global clock, signed length, witness length, native gas
components, roots and resource-key counts. No proof is required.

For the pair, report the W-covarying residual
`(ΔPGU - 119 * Δwitness_bytes - 1_237_514 * Δexecution_gas) / Δio_gas`
only when Δio_gas is nonzero. The coefficients are supplied calibration
assumptions; this residual is not an isolated causal estimate of I/O cost.
The native setup/capture code is a source-only draft: it prepares a shared
parent, signs the pair, validates Cell contents and typed fee events, and
compares full/sparse output and roots with witness closure. It is uncompiled
and unreviewed. Guest orchestration, pairwise verification, and the frozen
snapshot run remain to be implemented and independently reviewed. The native
statement exposes external gas units; the draft does not collect raw internal
units, and reports those as unavailable.

`python3 tools/io-calibration/residual.py LOW.json HIGH.json` computes the
exact rational residual from recorded integer fields `pgu`, `witness_bytes`,
`execution_gas`, and `io_gas`. It does not validate their provenance; only
feed it values from the independently reviewed, parity-checked captures.
