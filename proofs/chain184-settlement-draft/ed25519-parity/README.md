<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Pinned Aptos Ed25519 verification parity

The native reference uses Aptos `aptos-crypto` at commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. The Ed25519 source files in the
payment guest's local Aptos patch are byte-identical to that revision. The
reference constructs `Ed25519PublicKey` and `Ed25519Signature` and calls
`verify_arbitrary_msg`. It compares each result with the helper in this tree.

The production-routed SP1 guest `src/bin/ed25519-aptos-parity.rs` calls the
same Aptos wrappers, reaching the patched dalek 1 strict entry point. Its
public stream is one byte per case: 0 for reject, 1 for accept. `compare.py`
rejects a different length or any differing byte. This is local execution;
it is not a proof unless a separate proof run succeeds.

## Signature vectors

`fixtures/cases.bin` contains 1,502 cases, ordered as follows:

* 12 cases from `novifinancial/ed25519-speccheck` commit
  `65519336fda78a3d016e947df6d82848aca0c9da`, `cases.json` SHA-256
  `08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450`.
* 210 cases from `C2SP/wycheproof` commit
  `c0cfeee0654850a5f407628a00381e6e685227cd`,
  `testvectors_v1/ed25519_test.json` SHA-256
  `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`.
* 256 deterministic signed messages and four mutations per message. The secret
  seed is SHA-256 of each little-endian u64 from 0 through 255; the message is
  that u64. Mutation `j` flips bit `j+1` in signature byte
  `(17*i + 13*j) % 64`, for `j` in 0..4.

`generate_extra.py` reproducibly derives another 187 named records from that
fixture. It tests y=p+j and canonical y=j for all j=0..18 and both sign bits
as both A and R; x=0 encodings at y=±1; all eight torsion points as A and R;
A lengths 0, 31 and 33; S values L-1, L, L+1, 2^253 and 2^255; and named
mixed-order speccheck cases. Among y=j, 2, 7, 8, 11, 12, 13 and 17 are
nonsquare cases. Labels are in `fixtures/extra-cases-labels.txt`.

Each signature record contains three length-prefixed byte strings: A,
signature, and message. Each length is a little-endian u32. Both upstream
vector sets are Apache-2.0; their licenses are retained in `fixtures/`.

| File | SHA-256 |
| --- | --- |
| `cases.bin` | `648b1bd3a5832428551eb47edbc72009e626d9e78be297e412dd6e1aa40a0dbe` |
| `aptos-acceptance.bin` | `b84e3f960ec5dbe31d0c201b62461f655373ac730ba0d9927df753409b5b023a` |
| `extra-cases.bin` | `f5ea5ae5e72129690c72fcb596f84cd84de5add3369df3c89ed4e77201e0d56e` |
| `extra-acceptance.bin` | `1e70af87da2eeec3d5283302fa22cfb008aee2d1c241e0170fcd48d95e6c3678` |
| `point-cases.bin` | `1e58536c8aca1fdc637726a6773d1ebfbde0975664e0a64281f1be1dc8c3d713` |
| `point-expected.bin` | `eb5b99d62172543722b723d9749828ba30c0249349c631fd3bb77826c585d21b` |

## Additional gates

The native `point-reference` and diagnostic SP1 `point-guest` compare
fallibility, recompressed point bytes and the reduced raw-byte SHA-512
challenge for 88 records (82 distinct A encodings). This directly checks raw hashing even when
a valid signature for a noncanonical point is unavailable. The fixed R is 32
bytes of `0x42`; the message is `ranvier-ed25519-raw-hash-test`.

The shared `wrapper_cases.rs` runs valid and mixed-invalid signature-trait
batch verification, verifying-key batch verification, and 2-of-2
MultiEd25519 verification using two independent keys on the native reference
and production-routed SP1 guest. Each path checks valid, mixed-invalid and
swapped signatures; their results are `[1, 0, 0, 1, 0, 0, 1, 0, 0]`. The `legacy` workspace is a
negative build control: on the SP1 target it must fail with
`SP1 strict verification does not support legacy_compatibility`. After
running `cargo check --offline --locked --target riscv64im-succinct-zkvm-elf`
in `legacy/` with the pinned RV64 toolchain and flags, record its exit status
and log, then run `python3 check_legacy.py BUILD_LOG EXIT_CODE` from this
directory. The checker rejects a successful build or a failure without the
specific diagnostic.

To run the native checks after fetching the pinned sources, from `native/`:

```sh
RUSTFLAGS='--cfg tokio_unstable --cap-lints warn' CARGO_BUILD_JOBS=2 cargo run --offline --locked --bin ranvier-ed25519-aptos-ref
RUSTFLAGS='--cfg tokio_unstable --cap-lints warn' CARGO_BUILD_JOBS=2 cargo run --offline --locked --bin point-reference
RUSTFLAGS='--cfg tokio_unstable --cap-lints warn' CARGO_BUILD_JOBS=2 cargo run --offline --locked --bin wrapper-reference
```

Build both production parity binaries in the payment guest workspace using the
same pinned RV64 toolchain, flags and dependency patches as the payment ELF.
The payment workspace still has pre-existing machine-local dependencies; #197
tracks making those reproducible. Build the diagnostic `guest/` with that same
RV64 toolchain. Run each ELF with the specified input through an SP1 6.10
executor that saves its public stream, confirm exit 0, and use these automated
comparisons from this directory:

```sh
python3 compare.py fixtures/aptos-acceptance.bin "$BASE_PUBLIC"
python3 compare.py fixtures/extra-acceptance.bin "$EXTRA_PUBLIC"
python3 compare.py fixtures/point-expected.bin "$POINT_PUBLIC"
python3 compare.py fixtures/wrapper-expected-v2.bin "$WRAPPER_PUBLIC"
```

Pass `cases.bin` and `extra-cases.bin`, respectively, to
`ed25519-aptos-parity`; pass `point-cases.bin` to `point-guest`.
`ed25519-wrapper-parity` requires no input. These finite tests do not prove
acceptance equivalence for all inputs or replace review of the SP1 patch.

## Local core-proof smoke

An earlier version of the production-routed `ed25519-wrapper-parity` ELF,
using the same key twice, was locally core-proved and verified with the SP1 6.10 streaming CPU driver. It generated five shards
at 1,466,369 cycles, verified against its six expected public bytes, and the
driver rejected an altered public stream. The ELF SHA-256 was
`5493e7dddcfac1d1c41a33ae9bc83dfd1816848f11034a72a1d5f7bac57ef803`;
the driver SHA-256 was
`49811daf39b02c41aedce2b50a060a40484e74f10805dd24686191f823298c5e`;
the core proof SHA-256 was
`7f2bfb15de6f9006220682198ae1c36d74b386027fd710ff6f1c6294f22be5ae`.
The verification key was
`0x0023bfe71af348dd1882173963c38844313c3504196ba909064514d80dd19ddf`.
This is a test-guest core proof, not a payment-guest or Groth16 proof.
