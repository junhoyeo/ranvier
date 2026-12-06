<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Generic calibration guest (source only)

`src/bin/calibration.rs` is a separate SP1 entry point for fixture-self-consistent
sparse replay. It accepts kept failure outcomes when they match the supplied
native result. It is not an authenticated parent, proof, production admission,
resource bound, or fee claim. No guest build or execution is claimed.

## Input contract

Provide three ordered raw SP1 input vectors: canonical BCS `Profile`, witness
bytes, and the canonical signed transaction vector. `Profile` is the struct in
`calibration.rs`; fields are serialized in declaration order. In particular,
roots, input digests and builtin hashes are fixed `[u8; 32]`, not BCS byte vectors.
The versioned profile binds explicit nonempty family/case names and the SHA3-256
of both input vectors; a pinned profile prevents swapping cases or inputs. The profile
contains the native output vector's **BCS bytes** and every expected post-root.
The caller must independently fix the full profile, including feature, gas,
VM override and parent assumptions, from a recorded fixture. The guest does
not establish those assumptions. The wrapper derives its signed-byte limit from
the supplied vector; this is not an admission limit.

The guest checks canonical profile encoding, signed batch canonicality and
signatures (in the shared replay path), count, exact serialized transaction
outputs, every post-root, post-version, and returned witness closure. It does not
require every transaction to succeed. `read_vec` allocates before checking: use
only trusted local input and perform appropriate host-side preflight separately.
The shared replay path is experimental and assumes parent module validity;
its VM configuration is not a complete execution-specification identity.

Public values are one BCS tuple, in order: `Vec<u8>` domain
`ranvier/lab-calibration/v1`; `Vec<u8>` SHA3-256 of the exact profile bytes;
`Vec<u8>` SHA3-256 of signed bytes; parent root `[u8; 32]`; parent version
`u64`; actual output BCS `Vec<u8>`; actual ordered roots `Vec<[u8; 32]>`; and
post-version `u64`. A separate comparator must pin the profile and compare the
actual public bytes and all fields against independently preserved native
capture artifacts. Matching self-supplied expected values alone is not evidence
of native parity.
Existing capture formats differ: do not treat their context bytes as this profile.
`tools/proving_calibration.py prepare --help` describes the explicit offline
conversion. Supply root, version, chain, count, VM pins and capture artifacts
from independently recorded sources. It checks vector counts and encodings of
roots, but does not deserialize or authenticate transactions, outputs, parent,
or fixture provenance. It writes a profile, expected public bytes and a manifest
of input paths, hashes and supplied parameters into a new directory. Preserve
and independently pin that manifest and the original capture before running the
guest. Supply either `--roots` for a native BCS roots vector or explicitly
select `--roots-manifest` for ordered `roots_after` in the native JSON manifest.
The latter checks root count, parent root/version, chain and transaction count,
and records the source manifest and conversion recipe. Family `260` requires the
native parent artifact, replay-only receipt and an explicit `--capture-recipe`.
`amm-replay-empty-v1` checks the receipt's SHA3 of empty bytes: this is a
placeholder, not an observation, and no observation oracle or observation file
is required. `amm-replay-observed-v1` instead binds an explicitly supplied
sidecar. Both verify the complete receipt using domain
`ranvier/amm-replay-only-bundle/v1` and reject the legacy observed domain.
Artifact and receipt hashes are run provenance, not an attestation; the parent
artifact's root is not independently recomputed by this adapter.

`tools/proving_calibration.py compare --prepared DIR --public FILE
--manifest-sha256 PIN` requires the independently pinned SHA-256 of the exact
manifest bytes, rechecks recorded files, rejects paths aliasing expected public
values, and compares all public bytes. The comparator cannot prove that FILE
came from a fresh run or from the intended ELF; independently verify the runner,
ELF and provenance. A self-edited or self-pinned manifest is not independent
evidence. A witness with
observation-only reads fails closure: recapture the replay-only witness or use
separately reviewed matching postchecks. This guest does not observe those
application-level effects.

After committing the guest and preparing the documented toolchain/overlays,
`build_guest.sh` builds the package's binaries, including `calibration`.
The generic proving-gas host can supply the profile, witness, and signed files
in that order. It reports a diagnostic execution, not a proof. Compare its
public values and exit with the separate execution host and native capture.
PGU and clock measurements cover the whole wrapper, including profile and
witness hashing and output serialization; they are not isolated VM costs.
Family-specific assertions such as required success remain external.
