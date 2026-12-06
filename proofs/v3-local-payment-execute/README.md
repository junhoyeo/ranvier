# Local payment guest diagnostic (source only)

This unbuilt source accepts caller-provided parent root, version, signed vector
and sparse witness and returns the actual output vector and computed post root.
It does not authenticate the parent or genesis, establish deposit eligibility,
or implement settlement. Its output format is eight-byte big-endian output
length, BCS output vector, then the 32-byte post root. This is local diagnostic
framing, not v3 public values.

No Cargo manifest, pinned guest dependency graph, profiler, fixture or build is
provided yet. These must be coordinated separately; this source is not evidence
that native and guest execution are equivalent or even that this guest builds.
