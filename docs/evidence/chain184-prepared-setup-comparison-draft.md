# Chain 184 prepared setup comparison — draft

This is a **private TEST profile**, not a production genesis, authorization, reserve proof, or release certification. The comparison describes fixed local artifacts. It does not change V3 production rules. The retained setup includes published modules and package state that are not necessarily in the base MRB.

## Inputs

All hashes below are over the complete input BCS bytes. Roots are the native state commitments computed by the comparator.

| Input | Local artifact | SHA-256 | SHA3-256 | State root |
| --- | --- | --- | --- | --- |
| Strict-zero base | `/Users/junhoyeo/ranvier-worktrees/chain184-genesis-4e3a3cde-one/parent.bcs` | `af947ffebec0832cea1311293949f2d2c1436a8a09bda6585c145e121f416335` | `927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923` | `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26` |
| Priced post-setup state | `/Users/junhoyeo/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/parent.bcs` | `fa8ac3919732ffd015947522ab75244561c4adc3b512efffd52a338dd8448f55` | `ab7a6806d803aede0492c605a8e57bdd3f0e9373a8613a638f0b6d71f37a997c` | `4c95956ea57abdd280f2ab4245b09b0a4e977b7316375b2c6693fcf09ea2f610` |
| Normalized candidate, builder `6f3ec52` | `/Users/junhoyeo/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/prepared-genesis-6f3ec52.bcs` | `6ca090a8e12959d531f23068aac3017b57564d3fcc74be45799d7ee546f4e1b0` | `0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647` | `ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7` |

The [machine-readable report](chain184-prepared-setup-comparison-draft.json) lists the complete BCS key IDs and setup metadata rows. It contains 250 setup keys and 248 candidate keys. The prior candidate `prepared-genesis-c899f4e.bcs` (SHA-256 `2dceb0e0e6c0c322838a39a551108cb70566e6881c3b2045d06dba02bb573790`) is the negative fixture.

## Comparison

Exactly five named **data-key exceptions** are restored to the base value or absence: `0x1::tao_deposit::Consumed`, the object group at gas metadata `0xa`, and the gas store object groups for the fee holder, owner, and sponsor. Their full BCS key IDs are in `excluded_key_bcs_hex`. The candidate must equal the base for each of these keys. For every other key, the candidate and setup data bytes must match in both directions; metadata is separately normalized, so full StateValues are not claimed identical.

All base and all candidate StateValues have absent metadata (legacy V0), not merely zero-valued metadata. Eleven retained setup keys had nonzero V1 storage metadata: **440,000 rao slot deposits + 354,480 rao byte deposits = 794,480 rao**. Their data is retained, and their metadata is removed. Two excluded recipient stores also carry zero-deposit metadata in the setup and are absent in the candidate. Thus exactly 16 full StateValue keys differ between setup and candidate: five exceptions plus 11 metadata-only changes. All 16 complete IDs and all setup metadata rows are in the report. Historical metadata was not proof of funded escrow; normalization removes those recorded deposits from this candidate, without proving that all later refund paths are safe.

The setup has FA supply 1,000,100,000 rao; owner 100,000; sponsor 999,200,100; and fee holder 799,900. The measured consumed cursor has count 2, cumulative 1,000,100,000 rao, and digest `72e29d38cc95870de36e7a8963855ff90fe7ac851e8f5608724871d3c78bbd71`. Candidate supply, these three balances, and the cursor are zero. The typed checks also compare group members and recipient identities. The holding/sponsor difference is a state-flow observation; it is not independent proof of transaction FeeStatements or the origin of fees.

## Reproduction and results

From the repository root, with the local artifacts above:

```sh
cd crates/ranvier-aptos-executor
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 build --offline --locked --example chain184_setup_compare
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 test --offline --locked --example chain184_setup_compare
cd ../..
B=~/ranvier-worktrees/shared-executor-target-2/debug/examples/chain184_setup_compare
BASE=~/ranvier-worktrees/chain184-genesis-4e3a3cde-one/parent.bcs
D=~/ranvier-worktrees/ranvier-priced-setup-ac4e6e6
nice -n 10 "$B" "$BASE" "$D/parent.bcs" "$D/prepared-genesis-6f3ec52.bcs"
nice -n 10 python3 tools/test_chain184_setup_compare.py "$B" "$BASE" "$D/parent.bcs" "$D/prepared-genesis-6f3ec52.bcs" "$D/prepared-genesis-c899f4e.bcs"
```

Build passed. The comparator accepted the normalized candidate and produced the linked report. The external golden test passed, including under Python `-O`, with exact five exclusion IDs, the count (not exact contents) of the 16 full-StateValue difference IDs, the 11 nonzero metadata-row count and aggregate deposit amounts, and rejection of the old metadata-bearing candidate. The Rust helper test passed (1 test): its data/key/metadata and reintroduced excluded-slot mutations are **synthetic**, not mutations of the actual artifact. The comparator's nested structural checks are adapted from the earlier builder and are not independent implementation of those checks.

## Module diagnostic

A separate production-feature module diagnostic ran with the prepared TEST
parent, the pinned base MRB, the five signed setup transactions and the two
published module artifacts. The report is
[`chain184-prepared-setup-module-audit-draft.json`](chain184-prepared-setup-module-audit-draft.json).
It checked 164 state modules, chain ID and signatures on all five transactions,
the first transaction's publisher, entry and metadata, registry equality, and
exact signed/artifact/state module bytes. Base modules were staged under the
genesis configuration; the added package was staged with the projected
post-genesis configuration over a synthetic module-only store. This is not the
actual prepublication state or execution of `publish_package_txn`.

The report describes in-process negative controls, not end-to-end negative
fixture replays: modified final authenticator signature, a wrong expected
publisher, modified metadata in the local registry matcher, missing vault
dependency in the pre-link resolver, and modified vault bytecode in the direct
verifier. Signature verification does not prove on-chain key authorization,
sequence, admission or inclusion.
This diagnostic ends with an intentional noncertificate error and does not
establish projection correctness, native ABI/behavior, authenticated build
provenance or publication write conversion. It is not a production audit.

## Open qualification

- The comparator pins input hashes but does not execute or authenticate the priced setup replay, independently establish fees, or validate genesis authority.
- Published setup bytecode must be pinned and validated against the actual execution/verifier semantics; equality with the base MRB is not established. Package upgrade authority and test key holders require explicit accounting; do not assume nobody can sign.
- The fixture package uses a compatible upgrade policy. The proposed mitigation is the #205 guest's rejection of module writes; an actual signed upgrade transaction must be tested for rejection against this profile before treating that mitigation as qualified.
- TESTALPHA is an unbacked non-TAO test asset. Its isolation from TAO custody, withdrawal leaves and settlement/outbox requires explicit testing; do not infer that no Alpha vault exists.
- Owner sequence 4 and provider sequence 1 are explicit test-genesis allocations, not evidence of a zero-sequence replay history. None of these statements authorizes a funded profile.
