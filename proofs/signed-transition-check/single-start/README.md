# Signed single-start diagnostic — no public output

This extends the prepared #163 guest graph. It is **not a proof program, not
an admission route, and must never have a verification key registered**. The
upstream sequential delayed-ID start is randomly selected to catch exchange
errors. This diagnostic hardcodes only the first legal prefix, 1,000,000,
and refuses parallel execution. It does not establish correctness for any
other prefix. The guest emits no SP1 public values and always panics after the
comparison, even on a match. Do not remove that terminal guard.

The target-only delta removes wall-clock-only measurements from VM/block
execution and replaces the Move VM histogram RAII timer with an empty guest
RAII guard. Native timers and all transaction execution, bytecode verification,
state-derived clock, expiration, signature, gas and output checks remain.
`diagnostic.patch` retains the full gas accounting and limits. This folder
contains no hardcoded successful output or root; expected bytes are input.

## Prepare and build

First prepare a **fresh** stage using the immutable-input preparer in
`../guest-graph` (#163), including its tree verification. Then:

```sh
proofs/signed-transition-check/single-start/prepare.sh <fresh-stage> <pinned-aptos-checkout>
cd <fresh-stage>/guest
# Use the compiler, target, flags and cross AR/RANLIB from ../guest-graph/README.md.
# The new local metrics crate changes lock resolution; resolve offline once.
cargo tree --offline --target riscv64im-succinct-zkvm-elf >/dev/null
cargo build --release --locked --offline --target riscv64im-succinct-zkvm-elf
```

The guest reads four raw input records: canonical parent, signed batch,
recorded `BCS(Vec<TransactionOutput>)`, and recorded canonical post snapshot.
It checks exact output bytes, parent and final roots, complete poststate
key/value BCS rows including metadata, and post version = parent version +
kept count. Its diagnostic stderr prints hashes after all assertions pass;
it then deliberately panics. Inputs and roots are **not authenticated** by
this diagnostic. No stdout/stderr text is a proof or trusted statement.

## Measured evidence and limits

Against #108's two independently recorded branded sponsored payment windows,
the earlier scratch implementation passed all those checks for success and
kept-abort at prefix 1,000,000; swapping expected outputs and corrupting the
parent each halted with zero public bytes. A separate scratch-only prefix
2,000,000 also matched both windows. Those observations do not show
all-prefix invariance. Logs and original ELFs are retained locally, not
committed as proof artifacts.

This portable layer was built and the success window replayed through the
SP1 6.10 portable interpreter with ELF SHA-256
`e8946f8e1e170ca269b597e38abca9db56ebe8bbe6ea8cb966f7f5606719f14b`.
It passed all comparisons before the mandatory panic: 737,284,256 clocks,
exit 1, zero public bytes. It was run with a 180-second wall timeout,
network-denied sandbox, and a sampled RSS monitor attached to the actual
interpreter PID; the monitor used a 2 GiB stop threshold and 13 GiB free-disk
floor. The monitor sampled a peak, not a kernel-enforced hard cap. The SP1
runtime printed its insecure RNG warning, which remains an independent
qualification issue. This is not a signed proof, funded chain-83 replay,
production output comparison or permission to publish a program key.

`evidence-portable-success.log` and `evidence-portable-monitor.log` are local
measurement records. Rebuilding can change ELF bytes and clocks; it does not
establish bit-for-bit reproducibility with the earlier scratch graphs. Full
native regression gates and a validated all-999 or no-delayed-ID eligibility
route remain outstanding.
