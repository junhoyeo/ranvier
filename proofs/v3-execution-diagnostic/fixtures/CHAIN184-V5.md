# Synthetic chain-184 v5 diagnostic spec

This is an unqualified diagnostic vector, not a production spec, proof key,
or deployment authorization. The v5 work policy remains placeholder and must
be regenerated when the reviewed v6 schema lands. No proof can finalize it.

It was assembled using `generate_spec.py` with chain ID 184 and state-derived
bytes from the local two-deposit synthetic issuance capture, which is not an
L1-authenticated deposit. The capture reports post root
`68551066d83e54f3a7716e9d2024f6e174bb98d31ba3827ea938e4b79ff9604e`
and version 2. These inputs must still be authenticated against the actual
pre-publish witness and its R0 root; the capture does not establish that binding.

| Component | SHA-256 |
| --- | --- |
| verifier config BCS | `cc3e026acaaea9a961ddfbd875a597857f659ab91f9fb94c610eef358f25a311` |
| features BCS | `0bb63a16b0f87ed9e09da20d7ddbc3ad32d11ce1e275367f2068e02d7b9fd97e` |
| gas schedule BCS | `d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31` |

The generated full spec digest is
`027c61dd7bb7e3fcdd68beff2a0c931dcedcfaf3a1947af32e3a5a6a7e89b873`.
The fixed provisional 39-byte exit policy Keccak is
`9200b22a40290716b1a163d81fd8e4392a6526d6fa6d72c19f4f4b2126ca0808`.
`cast keccak` over the exact 29-byte no-NUL component-commitment domain and
those two digests returned
`e33e1792c73a4b5d2af9bae7dbeccb3afbe0a688ff39ba2ebe0c6e7278dad1b9`.
The guest source compares this fixture value with the value computed from the
same embedded spec. Those checks authenticate neither the source state nor policy.
