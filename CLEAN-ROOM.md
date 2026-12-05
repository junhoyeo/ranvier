# Tick math clean room

The first-party clean-room implementation and generated tests are licensed under AGPL-3.0-or-later. Other ported code retains its own notices in `move-packages/ranvier-clmm/LICENSE-THIRD-PARTY`.

The tick math module was written independently from the mathematical definition
in the supplied interface specification, the definition of the price base
1.0001 and Q64.64 scaling, and the `i32` helper API in this package. The
interface was revised by the project to specify exact mathematical floors rather
than compatibility with an earlier implementation. No pre-existing tick_math
file or implementation, upstream source, restricted study notes, or restricted
source directory was read. The existing source file was deleted without opening
it. Other package files read were the Move manifest, constants and boundary tests.

The generator derives factors via integer square root of exact rational powers.
It independently verifies every valid tick using 90-digit outward-rounded
Decimal intervals. Each multiplication truncates in Q128; the sweep verifies
that this truncation produces the exact Q64.64 floor throughout the finite domain.
The inverse uses binary search over those represented prices, with the maximum
price excluded. In particular, the round-trip at the maximum tick is excluded.
The existing boundary test was updated to use the mathematically exact maximum.

Run `python3 scripts/generate_clmm_tick_constants.py` to regenerate the factors
and perform the exhaustive check. Add `--vectors` to emit the 930 Move test
vectors after the proof; they include endpoints, signed powers of two and a
regular sweep with tick spacing 997.
