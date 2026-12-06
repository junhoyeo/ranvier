# Restricted RS256 JWT diagnostic

This is a **fail-closed diagnostic**, not a general keyless verifier. It uses
pinned `jsonwebtoken` 8.3.0, Aptos rev `e33e3c1b9e8c4780b488df66fed58ee990de8b16`,
and the RSA-only ring RV64 overlay from #141. On zkVM it retains the upstream
RS256 verification branch for both DER and modulus/exponent keys, while every
other verification algorithm and all JWT signing panic. Native behavior is
unchanged. The verifier still performs JWT header, algorithm, signature and
claims validation; no verifier success is synthesized.

`RSA_JWK::verify_signature_without_exp_check` explicitly disables expiration
validation, and the upstream default also disables nbf validation. The
original library fetches system time even when neither is enabled. On zkVM
this overlay fetches time only when either check is enabled, preserving both
checks and halting on unsupported system time rather than inventing a value.
It keeps required exp presence and all other configured claim checks. This
does not authenticate time, validate a real account, or qualify keyless.

Preparation (Python 3.12+):

```sh
python3 proofs/signed-transition-check/jwt-rs256/prepare.py /path/to/jsonwebtoken-8.3.0.crate /new/scratch
patch -p1 -d /new/scratch/jsonwebtoken-8.3.0 < proofs/signed-transition-check/jwt-rs256/rs256.patch
```

The pinned archive SHA-256 is checked. Add the resulting path to a diagnostic
Cargo patch; this folder alone does not supply the full overlay graph.

## Local RV64 evidence

The pinned upstream `sdk/src/types.rs::test_derive_keyless_account` contains
a public signed token, matching `types/src/jwks/rsa/secure_test_jwk.json`.
Only the token string and public JWK were used; the Devnet test was not run,
no secret key was read, and no RPC was contacted. The token is used only for
`verify_signature_without_exp_check`; it is not a live authentication.

SP1 6.10 interpreter of `control.rs`: with native exp/nbf checks disabled,
the matching RS256 token succeeds; wrong public JWK, modified signed payload,
and modified signature fail with zero public bytes; an ES256 header halts
with zero public bytes; enabling expiration validation halts with zero public
bytes on unsupported system time. The success case emitted SP1's insecure
RNG warning, which is not a security qualification. A prior full signed guest
diagnostic linked against this restricted verifier and the exact #141 ring
port, but that program still contains fail-closed delayed-ID guards and no
public output. It is not a proof or an acceptance route.

The final seven-case control ELF SHA-256 is
`0dea21b75979af64a2419206ca9855c106a229a5e5fbaaabb4db57cee56b8eaf`.
`evidence-0.log` is the historical positive; `evidence-1` through `-6`
are wrong key, changed message, changed signature, unsupported algorithm,
expiration enabled, and nbf-only enabled respectively. Each negative has zero
public bytes. The nbf-only path independently halts on unsupported time.
The exact public token SHA-256 is
`0397f2601aaf27075d1832cc6f427311d666ecfea6fc693e3a15fbee5efc9019`;
the pinned SDK source SHA-256 is
`81ac965aa26c411e327ee3ad4242854a5e88dc8b90033fd6d7c679bda787d5a5`;
the secure public JWK file SHA-256 is
`0f61e9d06ae8175497e72fe290e03ad88065c8335948866593422249c8fce463`.
`prepare-vectors.py <pinned sdk/src/types.rs> <new output>` checks and
extracts the public token and generates its negative inputs.

Native end-to-end gates and full callsite audit remain outstanding. Unsupported
algorithms or unresolved execution constraints must not be silently rejected
as ordinary transaction results in any future proof path.
