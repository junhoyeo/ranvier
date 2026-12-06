# Local v3 CLMM parity preparation (incomplete)

This directory is a source-only draft, not an execution result, proof, deployment,
or evidence of backing. No build or parity run has been performed.

The CLMM package was copied with trailing whitespace normalized from Ranvier commit
`d45c5ba8b4807734326dbcc0bfd7061caf17305a`, `move-packages/ranvier-clmm`.
The local asset and rollback fixture sources were copied from
`origin/research/defi-settlement-guest`, under
`tools/defi-settlement-scratch/clmm/move-profiles`. Their named publisher
addresses are intentionally unresolved in the copied manifests. Resolve them
only to local test accounts before building. `source-sha256.json` records
both source and draft hashes, including manifest and whitespace changes. Neither these sources nor their
old bytecode establish compatibility with the v3 framework. The CLMM package
is unaudited and carries third-party provenance and license-review caveats;
see its README and LICENSE-THIRD-PARTY.

The intended input is the separately retained #222 `parent-a.bcs`, version 0,
chain ID 184, root
`a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`,
framework digest
`558cf90cd194839b787f1cbc31c27b76783f76eaa8673a86c9c2fa4b23101000`.
Genesis has zero supply; there are no provided funded keys. It is not the old
CLMM fixture's locally rebuilt genesis and no chain-83 state is an input.

The planned setup uses two ordered synthetic local system-dispatch deposits,
then publishes freshly built packages and creates the pool with local signed
transactions. Both deposits, every setup output, their order, and intermediate
roots must be retained. Local synthetic issuance is neither an authenticated L1
deposit nor live funding. Account creation and signed execution against the
actual parent are not yet established.

`prepare_sources.py` checks both retained framework and fixture source hashes,
then materializes the named-address and local-framework substitutions in a new
output directory. It does not build or sign anything. Its output has not been
compiled.

The unbuilt `v3_clmm_capture` example starts from the pinned genesis bytes, not
a caller-trusted post-parent. It replays and records the two synthetic deposit
outputs using a canonical local witness bound to the two local key-derived
addresses and amounts (10,000,000,000 and 1,000,000,000 rao). It then attempts
signed package publication, asset issuance, pool setup, a swap and a frozen
swap control. It writes each transaction vector, parent, output and pre/post
root separately. The example accepts raw 32-byte test seeds from private files;
it never records them. The caller must retain and verify bytecode provenance.
The optional staging source must match the SHA-256 in the preparation script.

Remaining work: compile against the exact retained framework; run setup and AMM
capture; independently sparse-replay the captured inputs; run guest execution
and compare full output bytes and computed roots, including the frozen control. Do not claim parity from this source handoff. No proof or
circuit-cache operation is part of this experiment.
