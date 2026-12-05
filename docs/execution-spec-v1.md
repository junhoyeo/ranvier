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
and integration with the settlement pin remain incomplete. Encoding and fields
are provisional, and this document does not authorize opening deployments or
changing the current settlement protocol.
