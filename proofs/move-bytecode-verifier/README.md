# Static Move bytecode verifier guest (link spike)

`ranvier-sp1-move-verifier-spike` is the first SP1 RV64 guest added to this
repository (PR #58). It answers one question: does the pinned Move bytecode
verifier link into a real SP1 entrypoint?

The program reads one input record with `sp1_zkvm::io::read_vec`,
deserializes it as a pinned `CompiledScript`, and calls
`move_bytecode_verifier::verify_script`. A decode or verification failure
panics.

It has **no signed transaction, no parent state, no state transition and no
public output**. It is not a settlement verifier. Do not register a key for it.

| Dependency | Pin |
| --- | --- |
| `sp1-zkvm` | `=6.10.0` |
| `move-binary-format`, `move-bytecode-verifier` | `aptos-core` `e33e3c1b9e8c4780b488df66fed58ee990de8b16` |

## Build

The compiler archive, `RUSTC`, `CARGO_TARGET_DIR` and `target` variable are set
up in
[`docs/evidence/sp1-guest-dependency.md`](../../docs/evidence/sp1-guest-dependency.md).
That document gives this command, run from the repository root:

```sh
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
cargo +1.97.1 build --manifest-path proofs/move-bytecode-verifier/Cargo.toml \
  --release --locked --offline --target "$target"
```

The same document records the size and SHA-256 of the one ELF that was
measured. It describes that hash as an observed artifact, not a
reproducible-build guarantee, and states that the guest was not run on
`agent_pay.mv` at that time.

## Run

[`proofs/execute-host`](../execute-host/README.md) executes a guest ELF without
proving. Its README uses a compiled `agent_pay.mv` as the single input record
for "the static verification guest", and notes that this guest commits no
public bytes, so an empty output file means only that the guest exited
successfully.

## Status

Diagnostic. No other package in the repository depends on this crate. Later
guests under `proofs/` link the full Move VM and loader, which run the
bytecode verifier as part of loading. Whether this spike is still exercised by
anyone is not determined from the repository.
