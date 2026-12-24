# Ranvier subnet prover

`ranvier-subnet-prover` is the CUDA prover used by the subnet miner. It reads one
JSON batch request per line from stdin and writes one JSON proof response per line.

## SP1 6.10.0 proof-nonce patch

SP1 6.10.0's `SP1LocalNode::prove_with_mode` sends controller inputs in this order:

```
[elf, stdin, mode, proof_nonce]
```

`ControllerInputs::try_from` expects:

```
[elf, stdin, mode, cycle_limit, proof_nonce, metadata]
```

The proof nonce is therefore read as an invalid `cycle_limit` and the controller
falls back to the default proof nonce `[0, 0, 0, 0]`. The final Groth16 proof can
still verify, but it does not match the miner's assigned nonce and the board
correctly rejects it.

`patches/sp1-v6.10.0-proof-nonce.patch` inserts the empty cycle-limit slot and
adds a unit test named `controller_inputs_preserve_proof_nonce`.

Apply the patch to an SP1 v6.10.0 checkout and build the server:

```sh
git apply /path/to/proofs/subnet-prover/patches/sp1-v6.10.0-proof-nonce.patch
CUDA_ARCHS=86 cargo build --release --locked --bin sp1-gpu-server
mkdir -p "$HOME/.sp1/bin"
install -m 0755 target/release/sp1-gpu-server "$HOME/.sp1/bin/sp1-gpu-server"
```

The SDK starts `$HOME/.sp1/bin/sp1-gpu-server` automatically. Build the miner
prover separately with `cargo build --release --locked` from this directory.

Regression test in an SP1 checkout with its test artifacts available:

```sh
cargo test -p sp1-prover --lib controller_inputs_preserve_proof_nonce
```

## Checking a returned proof

`verify_nonce.py` checks that a 356-byte proof contains the assigned nonce and verifies the statement:

```sh
python proofs/subnet-prover/verify_nonce.py proof.bin expected.bin W0 W1 W2 W3
```
