# Prepared TEST profile: native issuance, payment and withdrawal

This is native local evidence for draft #205, not an SP1 proof or an accepted
L1 head. Both publication contexts are synthetic and the deposit records are
provisional fixtures. The normalized prepared genesis is documented in
`chain184-prepared-genesis-draft.md`.

At frozen `62a6b30`, the prepared-genesis sparse issuance capture reproduced
both native outputs and state roots. Its independent full-state and sparse
paths reached version 2 root
`4acbc47ebb5f2ffcabce9282fa05a87cef631a6749e8ebdc9edd45f6d886e8ea`.
Missing, extra, stale, corrupted, and forged-child sparse openings were
rejected. The diagnostic witness SHA-256 is
`ca9006af5aead9305ab9cee70b1c0a9a3d85d95d68b7aea4ba4215364908bba5`.

At frozen `bcaf306`, native signed execution from the same v2 root performed
one TESTALPHA payment and one 40,000-rao TAO withdrawal, ending at version 4
root `b47f8cabee72a008d41a93ad06e21485865a808e717994e4cbd44f74ab8268db`.
The unified native checker compared both 873-byte outputs and the signed
statement's output digest and post-root with independent native output. It
verified the withdrawal leaf's **outbox position zero**, amount 40,000 and
single-leaf inclusion. Its synthetic A and B public SHA-256 hashes were
`874928ff16ef9b946e71a8d0bfd0ac4ba642c561dd2cfabc002712f7fef9f865` and
`fa85977dcc9a36ef86887ff1754f4ed296d1b01de64ce2d31b42a6b2d3a818e9`.
A validly signed fixture package-upgrade transaction was rejected by the
sequence admission guard; a validly signed type-swapped withdrawal was rejected
by the exact withdrawal-entry guard. These are native controls, not yet
controls against a built unified guest.

A separate payment-only sparse replay returned outbox count zero and empty
root, with byte-equal native outputs and post-root. A complete native
payment-to-withdrawal state diff contained six changed keys: TAO metadata,
three TAO account/store groups, the owner's account resource, and the TAO
withdrawal request resource. It found no Alpha-key changes in this fixture;
this observation is not a general code-authority proof.

## RV64 execute-only evidence

The canonical-stage build at frozen `bb93b22d1b519a0d940dca9ed4625b332b611f95`
produced ELF SHA-256
`43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c`.
Offline SP1 LightProver setup derived vkey
`0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17`.
That key is for this exact ELF only, not an arbitrary later build.

Both three-record executions used the same ELF in a network-denied sandbox.
The public values matched the separately calculated native outputs byte for
byte, with 873 bytes each:

| Branch | Instructions | Execute-only PGU | Public SHA-256 |
| --- | ---: | ---: | --- |
| A issuance | 109,979,287 | 114,660,034 | `d04a8ff89e1f01da48bc9aaeddf310aba9c2b11ab47c5a1a527a1d18caacb750` |
| B signed payment + withdrawal | 128,195,173 | 128,569,589 | `8f9a623514d5b3b4560dda2e1ae910b41231c95ff8b47405ffe56f1d92fe676d` |

The execute-only PGU estimates are not proof cost or time. Both guest runs
logged `WARNING: Using insecure random number generator`; do not treat this
as a production-security qualification. The synthetic contexts use a
placeholder program key and vault account, not deployed values. ELF, input,
context, output and logs are retained under
`~/ranvier-worktrees/ranvier-prepared-batch-5d74518/` (`guest-bb93b22.elf`,
`unified-export-bb93b22/`, and `interpreter-bb93b22/`). Native fixture artifacts
and logs are in `~/ranvier-worktrees/ranvier-prepared-batch-3170028/`.

The old test signer defaulted to absolute expiry 4,000,000 seconds, which is
before real current L1 timestamps. The later host fixture requires an explicit
absolute expiry; tests against actual publication time are pending. Actual
finalized inbox records, real program-key context, finalized chain history,
negative controls through the vault, proofs and a paid claim remain open.
