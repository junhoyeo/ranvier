# AMM native and RV64 diagnostic fixture

This work is in progress. It is a local diagnostic, not a proof or a production
admission path. It builds on the scoped publishing experiment in #224 and must
not change the existing chain-83 or settlement profile guards.

The planned corpus uses separately key-derived publisher and caller accounts,
created and funded through signed framework transactions, and compiles the AMM
and its dependencies for the publisher address. The ordered transaction batch
must publish, call, upgrade compatible code, and call again. A cold native
execution supplies full output and post-state data for comparison with scoped
native and RV64 executions. Separate controls cover reserved-address publishing,
incompatible upgrade, candidate/output mismatch and wrong verifier configuration.

The initial exporter derives publisher and caller from distinct deterministic test keys. Only a test faucet is inserted into the initial local state. Two signed faucet transfers create and fund the key-derived accounts, and the post-transfer parent anchors the ordered batch. This is not a public faucet or production genesis. All fixture modules are relocated to the publisher address before compilation. The 100,000,000 block-gas cap and 2,000,000 per-transaction maximum are diagnostic constants, not production limits.

The exported parent, signed transactions, native outputs, intermediate roots and final state are full-state oracle artifacts, not sparse witnesses. Config files contain the parent's raw feature and gas schedule bytes when present; hashes or null identify each in the manifest. The exporter checks each transaction succeeds, both swaps transfer the expected assets and move price, and the upgraded probe's stored module matches compiled bytecode. A separate native oracle window stages an incompatible revision, requires the exact kept backward-incompatible status, and checks that all published module bytes remain unchanged. Per-transaction recorded state-key reads are exported as hints; they are not authenticated openings or proof that the guest has all required reads. Sparse witness capture, scoped candidate/config mismatch controls and the RV64 adapter remain unfinished. This upstream Aptos corpus does not enforce or demonstrate Ranvier's reserved-address publishing guard; that requires a separately authenticated custom-framework profile or the separately scoped protocol-control test.

An export is not evidence of success until the native and RV64 gates execute and
compare complete outputs and state roots. The artifact format is being coordinated
with the shared execution adapter and guest work.

Refs #225
