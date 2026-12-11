# Single-ELF scoped verification diagnostic — source only

This scratch guest has been built and run in the coordinated local experiment.
It takes four `read_vec` inputs: root.bcs, transactions.bcs, witness.bcs, selector (one byte 00 cold or
01 scoped). Both paths live in the same ELF. The parent root is supplied by the
caller; accepted genesis, historical publication and verifier-config provenance
remain assumptions. No settlement proof or production policy is established.

After deriving witness config identity, the guest resets the verifier-miss
recorder, executes the full signed vector in the selected mode, then collects
hashes. Both modes reject output module/config writes and commit BCS
`(Vec<u8>, Vec<[u8; 32]>)`: the first field is the complete canonical BCS
`Vec<TransactionOutput>`, including status, gas, writes, events and all other
serialized fields. Compare that field between modes and to native output bytes,
not the whole result including the miss list. The second is the complete
recorded hash list: cold must record at least one; scoped must record no hash
matching an authenticated parent module. At 4096 recorded hashes the guest
rejects rather than pretending an exact count. On success with fewer than 4096,
the list length exactly counts recorder calls in that execution window.

No runtime modification is required for this diagnostic: 40b48b3 exports
`take_verified_module_cache_misses`, and its instrumented
`build_locally_verified_module_for_publish` records before calling the local
`verify_module_with_config` on cold misses and staged publications. This is a
count of that specific local bytecode-verifier call site, NOT all linking,
dependency verification, reads or module loads. A zero count on trusted-parent
hashes does not prove safe publication: rejecting output module writes is not
publication verification, and attempted/mid-transaction writes are not
qualified by this diagnostic. No code in the detached snapshot is modified.

`decode_result.py` decodes the canonical tuple and compares the output field
to a native BCS file, printing count and hashes. It does not authenticate the
input, prove publication provenance, or itself test a verifier policy. Keep all
prior separate-ELF measurements separate from the same-ELF results. The latter
are retained in `scratch-artifacts/verify-once-matched/miss-diagnostic/manifest.json`:
all 0/1/2 tick cold/scoped outputs match native, cold recorded 35/38/38 local
verifier calls and scoped recorded 0/0/0. See the manifest for raw hash lists,
source/ELF/input hashes, exact counters, scope and provenance.
Guest instrumentation and serialization affect measurements; profiler cycles
and gas for this diagnostic should not be mistaken for uninstrumented results.
