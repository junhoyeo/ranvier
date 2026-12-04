# Root-relative private deposit qualification (source-only)

This fixture reuses #178's frozen header and independent `sp-trie` proof. The
new `main` reads two deposit witnesses from the same capture and checks each
SHA-256 prefix and cumulative amount against storage values read from that
proof. It reads the full native account record and checks its free balance. It
writes a bounded JSON file for the fresh Move lineage example. Captured receiver
and amount and the fixed refund are preimage witnesses. Their digest is bound
by the trie proof only under the assumed inbox semantics. Neither signed
transaction inclusion nor receipt inclusion is established.

The separately supplied manual-seal root is a trust assumption. This does not
prove GRANDPA finality, contract bytecode, the inbox instance, deployment or L1
admission. The address, instance, digest algorithm and intended contract code
are assumed to have been audited externally. #178 did not prove
`EVM.AccountCodes` for the inbox or its immutable values. A stronger claim
needs proof of the independently derived `EVM.AccountCodes` storage key and
binding of the relevant immutable/code semantics, under the same header and
complete history; no prior or later capture can supply that authority.

The paired `verified_l1_fresh_lineage` example independently validates the
bounded record file against the two fixture prefix digests and uses those
records for dispatch. Its negatives reject the old refund and changed receiver.

Measured on 2026-12-04 (local, offline, single job, warm targets): `cargo +1.90.0
test --locked --offline` passed (1 trie test, 5 SHA-256 tests; trie-db 0.30.0
keeps its future-incompatibility warning). The producer wrote a 899-byte record
file, sha256 `f8b25e3678bd821eb0e3d6f14ceeb8a7fa93d32307228f9a8bd1f8fafce17b57`;
a second invocation reproduced it byte-for-byte. The example then built and ran
twice; both runs produced sixteen byte-identical artifacts, including new
issuance/setup/payment/withdrawal roots for the actual-refund records. Evidence,
commands and the trust boundary are documented in
`docs/evidence/verified-deposit-issuance.md`. This is not a public-chain or paid
qualification.

Invocation after building the pinned crate offline:
`subtensor-local-trie-qualification OUTPUT.json`, then pass OUTPUT.json to
`verified_l1_fresh_lineage` as its penultimate argument.
