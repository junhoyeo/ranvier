# Fixture Alpha effects vectors

Three JSON cases (`success.json`, `abort.json`, `full.json`) for the
fixture-only Alpha effects commitment, plus a Python reconstruction.

This is a **fixture-only candidate**. It is not a settlement statement, a
proven transition, or a claim about real subnet collateral. `verify.py`
reconstructs the commitments from the recorded fields; its own docstring says
it does not verify execution. The background, the field layout and the native
projection that produced the values are in
[`docs/evidence/alpha-effects-fixture.md`](../../docs/evidence/alpha-effects-fixture.md).

`test_vectors.py` checks each file's recorded `alpha_effects` digest against
`verify.py` and checks that changing a root, a digest, an effect or the effect
order changes the result.

The Rust encoder is `ranvier_core::alpha_effects`
(`crates/ranvier-core/src/alpha_effects.rs`). Its test,
`crates/ranvier-core/tests/alpha_effects.rs`, uses values written inline and
does not read these JSON files.

## Check

From the repository root, as given in the evidence document:

```sh
python3 fixtures/alpha-effects/verify.py
python3 -m unittest discover -s fixtures/alpha-effects -v
cargo test -p ranvier-core --test alpha_effects
```

Added in PR #135.
