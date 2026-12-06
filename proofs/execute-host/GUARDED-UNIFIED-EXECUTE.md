# Guarded unified execute-only runner — review required

This wrapper is unreviewed source. Do not execute a real guest until tests and
an independent source/config review are complete, real publication inputs and
the 873-byte expected public value are independently verified, and the parent
has authorized the run. It creates no proof, performs no chain calls, and gives
no finality or settlement claim.

It hard-pins runner SHA-256
`f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`
and bb93 ELF SHA-256
`43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c`.
The runner pin is used by separate #184 qualification evidence. The retained
historical bb93 logs do **not** record which binary was used; this pin does
not establish their runner provenance. Actual runner source, binary and
runtime environment require independent review. Do not reuse synthetic
publication contexts as real values.

After review, supply a private JSON config with `mode` (`positive`, `reject`,
or `mismatch`) and `pins` containing exactly `runner`, `elf`, `witness`,
`envelope`, `context`, `expected`. Each entry has an absolute `path`, exact
integer `size` and lowercase SHA-256 `sha256`. The expected file is exactly
873 bytes; the input records are witness, envelope, context, in that order.
Expected bytes are an external comparator, not guest stdin. Every input and
comparator must be independently prepared and reviewed. `reject` additionally
requires a nonempty exact `reject_marker` expected in the guest log.

Only after authorization, invoke in a durable shell against a new absolute
attempt directory under an existing owner-only parent with no symlinked path:

```text
/usr/bin/python3 proofs/execute-host/guarded_unified_execute.py <private-reviewed-config.json> <new-private-attempt-directory>
```

The guard copies and hashes private inputs to an exclusive 0500 `inputs`
directory (0400 data files, 0500 runner). Its separate 0700 `output` directory
is the only ordinary writable sandbox subtree; writes are also allowed to
`/dev/null` and `/dev/tty`. The sandbox denies networking and denies process
execution except the exact snapshotted runner. The runner uses a new process
session and executes as `RUNNER ELF NEW_PUBLIC WITNESS ENVELOPE CONTEXT`.

It samples descendants every 150 ms and immediately kills the observed tree
and process group before telemetry writes if aggregate RSS or physical
footprint exceeds 50 GiB (53,687,091,200 bytes). After reaping the runner it
checks for remaining group members and previously observed descendants. It
rehashes all input snapshots and the comparator before judging output. A
symlink, directory or other non-regular output is a failure, not absence.

The cap is sampled, not a measured requirement or hard ceiling. There is no
wall-clock timeout, disk threshold, or quota. Sampling can overshoot and miss a
process that reparents before it is observed; there is no independent guardian
if the supervisor dies. Inspect and stop any remaining workload before another
attempt. Same-user processes can modify snapshots despite their modes and the
sandbox only constrains the child; exclude concurrent same-user writers. No
retry is automatic.

`positive` requires process exit 0, VM exit 0, 873 committed bytes, and exact
byte-for-byte equality to the reviewed comparator. `reject` requires process
and VM exit 1, zero public bytes, no output and the exact expected log marker.
`mismatch` requires successful 873-byte guest execution with bytes different
from the original comparator; it is useful for a valid changed context whose
guest is not expected to abort. Each control gets separately reviewed/pinned
inputs and a separate fresh attempt directory. Receipt records hashes, metrics
and sampled peaks, not input contents. Guest logs and output may contain
private data; never publish the attempt directory.

Tests use mocked guest processes and a harmless synthetic `/bin/bash` sandbox
probe, not the SP1 runner; run them in normal and optimized mode:

```text
python3 proofs/execute-host/test_guarded_unified_execute.py
python3 -O proofs/execute-host/test_guarded_unified_execute.py
```
