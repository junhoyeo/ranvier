# Isolated v3 spec diagnostic graph

Source-only draft. This separate package stages its own diagnostic guest graph;
it does not change the historical payment guest manifest or overlay. The
preparer checks the existing graph's recorded input tree and the v3 block
executor patch output tree; it refuses to replace an existing staged graph.

```sh
python3 proofs/v3-spec-diagnostic/prepare.py APTOS_CHECKOUT REGISTRY_CACHE [RANVIER_REPO]
```

The embedded chain-4 spec and sparse witness are synthetic #273 fixtures,
not v3 genesis or an approved deployment profile. The source derives the full
verifier configuration from that compiled spec, compares it to production
configuration derived from the same synthetic state's features and gas feature
version with the spec's function cap, constructs an environment, and checks
its full effective bytes. A lower-cap control is an in-memory mutation, not a
second pinned profile. The source expects finalization to reject and emits no
public values. It does not execute a transaction through the environment.
No ELF, guest run, proof, verifier key, qualified spec, genesis identity, or
production VM policy is established by this source.

The Cargo manifest and lock are derived from the historical guest graph and
select the local draft environment overlay. They have not been checked by Cargo
for this graph. The staged graph is local generated source, not proof evidence.
