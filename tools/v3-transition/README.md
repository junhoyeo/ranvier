<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 public-values codec vector

The proposed 906-byte codec follows `docs/design/V3-INTEGRATION.md` in draft
[#269](https://github.com/junhoyeo/ranvier/pull/269). It reuses the existing
#205 boundary encoders and adds no verifier, state transition or admission.
Rust uses the original boundary append function. Solidity calls unchanged
`S.encode` on a legacy statement and extracts its boundary byte range `[464,768)`;
this deliberately trades additional gas for preserving v2 Solidity source and
its codehashes. The legacy statement length and offsets are fixed by #205 and
must be regression-tested if its codec ever changes.
The ExecutionSpec digest is the sole guest-committed spec identity; no guest
verification key, ELF hash, or standalone verifier-config digest is encoded.

`input_count` denotes canonical VM transaction inputs including system inputs;
a forced Discard is a separate proof-bound consumed outcome, not an output
vector element. The currently proposed #205 fee policy transfers fees to a
holding account and rejects Burn; another policy requires a separately
qualified version. Neither convention is enforced by this codec.

The independent Python vectors include arbitrary repeated bytes and asymmetric
big-endian patterns with leading zero and high-bit-set values. They are not
admissible transitions or proofs.
Regenerate to a new path with `python3 tools/v3-transition/generate_vector.py
/tmp/new-v3-transition.bin` and compare to
`contracts/tao-proof/test/vectors/v3-transition.bin`. Pass `--asymmetric` and
a different output path for `v3-transition-asymmetric.bin`. Rust and Solidity tests
compare their encoders to those same 906 bytes and SHA-256. Those tests verify
only encoding, not guest derivation or vault acceptance.
