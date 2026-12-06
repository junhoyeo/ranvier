# Synthetic chain-184 v6 diagnostic spec

This is an unqualified local diagnostic vector, not a production spec, proof
key, deployment authorization or authenticated L1 history. The v6 cost policy
coefficients and limits remain placeholders, and finalization stays disabled.

It uses the same state-derived local two-deposit capture and component SHA-256
identities listed in `CHAIN184-V5.md`. The captured gas schedule observation
reports a minimum user gas price of 100. The generator explicitly encodes that
minimum and the provisional `ZeroPriceWithoutUserSlotRefunds` system issuance
policy; the guest and native caller must verify them against the witnessed state
and actual runtime before drawing conclusions. These declarations do not prove
fee semantics or qualify the system path.

The 304-byte canonical spec has domain-separated SHA3-256
`00d9aed6b41e3187b7e53f06997ab45c8c4a6b04de2a7a542781872e7af5b64e`.
The 39-byte provisional exit policy Keccak is
`9200b22a40290716b1a163d81fd8e4392a6526d6fa6d72c19f4f4b2126ca0808`.
Independent `cast keccak` of the no-NUL commitment domain followed by those
two digests gives
`232c51b3a709ad508de68ebba40cf26d1bdf5856afdf1475c8da3901c1aa1054`.
The guest source computes the value from its same embedded spec and checks this
vector. No execution, build or proof is claimed by this file.
