<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Execution spec v1 (draft)

This is a design in progress for #225, not a qualified execution profile.
Legacy test and chain-specific identities remain unchanged. The new identity must
commit to canonical BCS bytes under a distinct SHA3-256 domain. Its fields must
bind genesis and execution rules, verifier configuration, witness limits,
proving work, data availability, forced inclusion and exits. Instance-specific
contract addresses belong in the separately bound instance domain, not in a
spec that would create a deployment-address cycle.

Parameters without measurement and explicit approval remain placeholders. A
placeholder cannot authorize finalization. The draft is stacked on the shared
proving-work types from #218. The finalization method always rejects, even if
those types later pass validation. No untrusted decoder is exposed: nested BCS
sequences need independently enforced allocation bounds before decoding.
Verifier validation, independent supported-kind inventories, queue semantics,
upstream builtin-override selection and effective-byte hash verification,
runtime parity for all execution paths, effective builtin-byte verification,
and integration with the settlement pin remain incomplete. A draft-only reader
checks a witness root and version supplied from an independently trusted source,
canonical Features BCS, flag 36 and the independently pinned flag 41. It can
compare feature controls against an actual Aptos environment but does not
establish the root's provenance or verify the effective builtin module bytes. The owner intends
flag 36 disabled in the future v3 profile; this draft selects no value for it. Builtin feature controls
and the SHA3 hashes of effective `0x1::option` and `0x1::mem` bytes are bound
as explicit placeholders or values; neither a witness nor this draft authenticates
the effective bytes. Encoding and fields
are provisional, and this document does not authorize opening deployments or
changing the current settlement protocol.
