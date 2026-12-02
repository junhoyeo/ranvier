# Link the payment script with authenticated code reads

`authenticated-link` verifies inclusion of each **direct** module dependency at the same independently supplied root before passing the bytes to the [core script loader](MODULE-LINK.md). The requested module IDs come from the script, not the witnesses. The [inclusion verifier](../authenticated-module-read/README.md) hashes the module key and the complete persisted `StateValue`, including metadata. The loader checks each module's own ID and the script's link signatures. There is no fallback to the full catalog or host-provided module resolution.

The three raw SP1 inputs are a 32-byte root, script bytecode, and a BCS vector of `(persisted_value_bytes, siblings_root_to_leaf)` witnesses in the script's direct dependency order. This guest places the root in its public record; a consumer must independently know which root and which script it intended. The BCS output is `(b"RVMAUT01", root, LoadReport)` with the nested `RVMLNK01` record described in [MODULE-LINK.md](MODULE-LINK.md). A `Linked` status means the core loader linked the script, not that an Aptos transaction ran. An invalid inclusion or a witness-count mismatch fails the guest before any public record is written.

## Reproduce the measured fixture

From `proofs/move-core-session` run `cargo +1.97.1 test --locked --bin authenticated-link`. The committed `fixture/payment-loader/agent_pay.mv` is the 311-byte script extracted from the local signed `b-alt.bcs`; it contains no signer credentials. The root file contains the independently exported native version-9 root `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. The native [witness exporter](../authenticated-module-read/README.md#reproduce) generates both module inclusions from that same parent. For this two-item vector, one byte (`02`) followed by the two BCS tuples is the entire canonical bundle:

```sh
D=$(mktemp -d)
F=fixture/payment-loader
(printf '\002'; cat "$F/aptos-coin-read.bcs" ../authenticated-module-read/fixture/payment-vault-read.bcs) > "$D/bundle.bcs"
cargo +1.97.1 run --locked --bin authenticated-link -- "$F/parent-root.bin" "$F/agent_pay.mv" "$D/bundle.bcs" "$D/native.bcs"
```

Use the [SP1 compiler and flags](README.md#reproduce) to build `--bin authenticated-link --release --locked --target riscv64im-succinct-zkvm-elf`. With the [SP1 6.10.0 execution host](https://github.com/junhoyeo/ranvier/tree/8d56523/proofs/execute-host):

```sh
"$HOST" "$ELF" "$D/guest.bcs" "$F/parent-root.bin" "$F/agent_pay.mv" "$D/bundle.bcs"
cmp "$D/guest.bcs" "$D/native.bcs"
```

| Inputs | SP1 exit | `global_clk` | Public bytes |
| --- | ---: | ---: | ---: |
| Actual root, witnesses for `0x1::aptos_coin` and `0xa11ce::payment_vault` | 0 | 12370121 | 207 |
| Different root | 1 | 371833 | 0 |
| Same root, witnesses swapped | 1 | 565069 | 0 |
| Same root, vault witness omitted | 1 | 89966 | 0 |

The successful public bytes matched native exactly (SHA-256 `dfa7b6e43b2122a8329f5c6d64785287a6ff4e86ca3a9d63b11d6fa50a0981c6`). They identify both direct dependencies and seven parameters. The host created no output file for the other runs. As in the core fixture, SP1 printed its standard insecure-RNG warning; no application entropy was supplied.

There is no authenticated signer, Aptos prologue, resource/table witness, runtime gas schedule, transaction status, payment output, or proof here. The first native on the execution path is `signer::borrow_address`, which requires `SignerRef` and an Aptos gas context. A standalone signature check is not enough to provide either. These module witnesses do not authenticate any later transitive module or resource read.
