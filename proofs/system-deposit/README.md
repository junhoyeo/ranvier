# Execute the private TAO deposit system transition in RV64

This diagnostic runs the fixed `0x1::tao_deposit::consume` function in the pinned MoveVM. The inputs are **two separately framed SP1 records**: the complete `RVAPAR01` parent and the canonical [deposit witness](../../fixtures/chain83-deposit-witness/README.md). The entry point uses the same native/guest `wire::execute_chain83_genesis_deposits` code. It commits one diagnostic result **only after** the entire suffix checks and executes. No network access, test signers, mint transaction supplied by the caller, or host-supplied Move output is needed.

## What is checked

- Scope is the independently pinned chain-83 v0 snapshot and retained private inbox instance. The starting state (including metadata) must reproduce root `16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2`. This qualification accepts one or two consecutive nonzero deposits starting from an empty supply and cursor, not a general later head.
- Recompute the #116 deposit prefix over each raw receiver, refund identity, index, and amount. Reject an inconsistent end, wrong vault or trailing input before a public result. Eligibility of the **claimed end against a real L1 vault** is not established by this hash; the L1 verifier must perform that independent comparison. A different internally consistent suffix is not by itself evidence of an L1 deposit.
- Execute each fixed private call, materialize the genuine VM output (including V1 deltas; unhandled V2 delayed fields are rejected), and apply its write set. The actual receiver’s total TaoCoin balance must increase by exactly the deposit; the Move cursor, digest and cumulative amount must match after each call. Compare the final total supply across the CoinInfo V1 aggregator/integer and paired `0xa` concurrent FA representation. The code checks both directions of the Coin–FA pairing; untracked supply is not zero. No other transaction or arbitrarily named system call is accepted.
- Commit both endpoints, versions, state roots, full output-vector SHA3 and observed supplies in the [328-byte public format](../../docs/evidence/chain83-deposit-witness.md). This is a qualification domain, **not** the 808-byte settlement statement. Neither public bytes nor a proof about this guest alone entitles anyone to withdraw.

On the two independently recorded private deposits (100,000 and 1,000,000,000 rao), the native function and the real RV64 interpreter produced exactly the 328 bytes from the independent native qualification, including post-root `e81a3a60a45e125b31b5956a446e3b2931bb3b1d8a578b2d46d3c300821fd5d4`, output-vector SHA3 `26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52`, and total supply **0 → 1,000,100,000 rao**. The run using the #163 graph used 247,779,670 guest clocks. The one-deposit prefix alone produced the independently reconstructed intermediate native root `cc2ab87ec3654199ec11e9117c9e6d256c8f09a33f4e6c5d95ed001874866315` and supply 100,000. See [the observed controls](observations.json). Changing the final amount without changing the recorded endpoint, adding an extra witness byte, selecting another instance, or changing the parent version each halted with no public output. These results are interpreter runs; **no deposit proof, complete payment proof, finality or native payout is claimed**. See also the [signed payment/withdrawal observations](../../fixtures/taocoin-combined-local-observations/).

## Reproduce

Use the actual combined local genesis, not chain 79 or the old inert chain 80; its parent file SHA3 is `5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee`. The genesis [builder and source pins](../../move-profiles/taocoin-combined-experiment/) are separate. To run the native differential:

```sh
(cd crates/ranvier-aptos-executor && RANVIER_CHAIN83_GENESIS_SNAPSHOT="$PARENT" \
    cargo +1.90.0 test --offline --locked --test chain83_deposit_transition -- --include-ignored)
```

For RV64, `GRAPH` must be the Cargo manifest of an independently prepared and reviewed SP1 signed-guest overlay graph. The recorded run used the portable graph preparer from [#163](https://github.com/junhoyeo/ranvier/pull/163), commit `bc6d6611da3afe39ad48b6cce18872913bb3dc6a`. Its pinned cryptographic backends, storage-family and host-runtime partitions remain necessary; this directory is **not** a self-contained distribution or certification of them. `prepare.py` retains those dependency patches, uses *this checkout's* native adapter and witness codec, and extracts `move-vm-metrics` from Aptos `e33e3c1` in a fresh directory. Only on zkVM, `VM_TIMER.timer_with_label` returns an opaque guard with no elapsed time API: there is no operating-system wall clock. All calls in the pinned Move and Aptos VM use this for diagnostics only. No gas charging, module verification, consensus timestamp, expiry, serialization, signature handling, or VM bytecode is stubbed. Native timer behavior is unchanged.

Use Python 3.12, the pinned SP1 `succinct-1.96.0-64bit-v3` compiler, SP1 6.10.0, the flags and RISC-V CC/AR/RANLIB from the [diagnostic guest instructions](../signed-transition-check/README.md), the prepared graph lockfile, and the offline [execution host](../execute-host). From this directory:

```sh
python3.12 prepare.py "$APTOS_CHECKOUT" "$GRAPH" "$NEW_STAGE"
cargo +1.97.1 tree --offline --target riscv64im-succinct-zkvm-elf --depth 0 --manifest-path "$NEW_STAGE/guest/Cargo.toml"
cargo +1.97.1 build --locked --release --offline --target riscv64im-succinct-zkvm-elf --manifest-path "$NEW_STAGE/guest/Cargo.toml"
python3.12 verify.py "$RUNNER" "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-system-deposit-qualification" "$PARENT" "$NEW_RESULTS" --other-genesis "$INERT_CHAIN80_PARENT"
```

The measured local diagnostic ELF SHA-256 was `35066c5fd101743fa60e0feb0433b2421e3deaf293bb9f8b3ccd2598f637240b`; source paths and other graph overlays can affect the ELF. The interpreter emitted its insecure-RNG warning. Neither bit-reproducible program identity nor the safety of substituting guest randomness for protocol entropy is asserted. Do not register a program key for this experiment.
