# Chain-83 local offline envelope vectors

These are the small cross-language decode vectors for the offline-only
chain-83 local signed-user batch envelope (`RVQBAT01`), produced from the
measured local windows of the combined TaoCoin corpus. They let any
implementation, including a zkVM guest, decode and hash the envelope exactly
as the native executor does, so issue #123's `ordered_inputs` digest can be
derived without the large parent snapshots.

- `payment-envelope.bcs`: the v7->v9 window (two sponsored agent payments).
- `withdrawal-envelope.bcs`: the v9->v10 window (one signed withdrawal burn).
- `vectors.json`: the frozen qualification identity, the measured preimage
  digests, and per-window anchors (parent version, root, snapshot SHA3,
  input count, `ordered_inputs`).
- `verify.py` / `test_vectors.py`: an independent Python decoder, canonical
  re-encoder, digest re-derivation and negative test set.

The envelope layout is the established native batch BCS:
`{ tag: [u8;8], build_identity: String, chain_id: u8, parent_version: u64,
parent_root: 32 raw bytes, transactions: Vec<Vec<u8>> }` with each
transaction in canonical signed BCS. `ordered_inputs` is SHA3-256 of the
full canonical envelope bytes. The `build_identity` is not a choice: it is
the recomputed chain-83 local execution-spec identity, and the Python
vectors re-derive it from the documented pinned inputs.

What these vectors are **not**: proof, admission, funded activation, a
verifier key, L1 authority, or evidence of backing. The envelope binds the
before-state (parent root and version plus the state-derived qualification)
and the ordered signed inputs only. Post-state roots, versions and outputs
are execution-derived facts outside the envelope. The parent snapshots stay
out of the repository; the withdrawal window's committed v9 snapshot lives
in `../tao-withdraw-linear/` and is hash-checked here. The v7 payment parent
is a local run artifact recorded in `vectors.json` by SHA3 only.

Run from this directory with only the standard library:

```sh
python3 verify.py
python3 -m pytest -q test_vectors.py
```
