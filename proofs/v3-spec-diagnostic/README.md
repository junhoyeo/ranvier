# Isolated v3 spec diagnostic graph

Source-only draft. This separate package stages its own diagnostic guest graph;
it does not change the historical payment guest manifest or overlay. The
preparer checks the existing graph's recorded input tree and the v3 block
executor patch output tree; it refuses to replace an existing staged graph.

```sh
python3 proofs/v3-spec-diagnostic/prepare.py APTOS_CHECKOUT REGISTRY_CACHE [RANVIER_REPO]
```

The included spec is an intentionally synthetic wire test vector. Its
verifier bytes are not a usable verifier configuration. The present entrypoint
checks only the compiled bytes and fails closed at finalization; it does **not**
observe an effective verifier configuration. A valid synthetic embedded profile
and a reviewed spec-derived cap API are required before implementing that
observer. No ELF, guest run, proof, verifier key, qualified spec, genesis
identity, or production VM policy is established by this source.

The Cargo manifest and lock are derived from the historical guest graph and
select the local draft environment overlay. They have not been checked by Cargo
for this graph. The staged graph is local generated source, not proof evidence.
