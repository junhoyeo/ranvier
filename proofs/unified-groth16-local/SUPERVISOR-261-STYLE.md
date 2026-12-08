# Private unified proof supervisor: review required

This is a source adaptation of PR #261's supervisor for the **three-record**
`bb93b22` unified guest. It is not independently reviewed and is not proof
approval. Do not start a proof until the real deposit bundle and the actual
publication contexts and expected public bytes are independently verified,
the proof slot is assigned, and an independent reviewer approves this source,
config, circuit baseline and exact tip. Never use the #261 AMM host or inputs.

The supervisor hard-pins the preserved unified host SHA-256
`54d3e53350342fa10a74ac4000fdc08030a7f9cb074956511f20a365e444755a`,
ELF SHA-256 `43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c`,
and guest vkey `0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17`.
The fixed host itself derives and compares that vkey and compares returned
public values against the supplied expected bytes. Snapshots and proof inputs
are private; do not publish configs, inputs, logs, telemetry, or outputs.

After review, provide a private JSON config with `memory_limit` 53687091200,
`vkey` equal to the pinned string, `pins` with exactly `binary`, `elf`,
`expected`, `witness`, `envelope`, `context`; each pin has absolute `path`,
exact integer `size`, and lowercase SHA-256 `sha256`. Expected public bytes
must be exactly 873 bytes. Input order to guest: witness, envelope, context;
expected bytes are a comparator, not a guest input. Independently derive and
review each record and public value: a digest does not establish correctness.

`circuits` contains exactly `.complete`, `groth16_vk.bin`,
`groth16_circuit.bin`, `groth16_pk.bin`, with independently reviewed exact
`size` and `sha256`. The VK must match SDK pin
`4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696`;
`.complete` is empty. These checks are baseline comparisons, not independently
authenticated circuit/PK provenance. The SDK reopens the shared cache after
checking; another process with the same user can modify it. Exclude concurrent
writers to the cache, snapshots and attempt directory. Read-only modes and
hashes are not an immutable filesystem or a security boundary against the
same user.

Once authorized, run in a durable supervised shell, using a new absolute
attempt directory under an existing owner-only, non-symlink parent:

```text
/usr/bin/python3 proofs/unified-groth16-local/supervise_261_style.py <reviewed-private-config.json> <new-private-attempt-directory>
```

It invokes `caffeinate -i` and a network-denying macOS sandbox, snapshots
inputs exclusively (0500 executable / 0400 data), uses four Rayon/Tokio/Go
threads, one worker and buffer per stage and global memory buffer two. It
samples tree RSS and physical footprint once per second and kills the observed
process tree and group above 50 GiB or on monitor failure. The cap is sampled,
not a kernel hard ceiling; it can overshoot or miss reparented descendants.
There is no independent guardian if the supervisor dies: inspect and stop any
remaining workload before another attempt. No automatic retry, disk limit,
proof finality, or on-chain acceptance is provided. A and B need separate private
attempts, sequentially, with a verified A predecessor/parent and contexts.

Synthetic-only tests, no proof or network:

```text
python3 proofs/unified-groth16-local/test_supervise_261_style.py
python3 -O proofs/unified-groth16-local/test_supervise_261_style.py
```
