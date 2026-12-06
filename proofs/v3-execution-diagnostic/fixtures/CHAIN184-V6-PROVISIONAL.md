# Synthetic chain-184 v6 provisional work spec

The 490-byte spec is a local diagnostic fixture, not an approved deployment
pin, proof key, calibrated bound or authority. It extends `CHAIN184-V6.md` with
exactly the owner-selected provisional v6 proving-cost policy. Native builder
`v3_provisional_cost_spec` at commit `639d9360` produced it from the retained
synthetic publish/call outputs and witness. Its source output-to-transaction
association is not authenticated by that builder; the guest must derive all
facts again from its own execution. Independent review checked every encoded
policy field and the component digests.

- BCS SHA-256: `b441831df4d99ea9b81c585b699701e5ae2f3a939424af4c4ae8d343a0ff4452`
- Full spec domain SHA3-256: `b277aa7ab896d5aa51154fd603adda153dadc567513831aa593575f07833ef6a`
- Exit-policy Keccak-256: `9200b22a40290716b1a163d81fd8e4392a6526d6fa6d72c19f4f4b2126ca0808`
- No-NUL component commitment: `14b4df6039eb2b03a9270f3e72a54a9e200d5011f43ad571360376a045687c35`

The native preview for the one local fixture is 287,382,546 work units. This
is not a guest result and does not establish a proving bound. Qualification
remains disabled. A different work policy requires a new spec, guest ELF and
verifier key.
