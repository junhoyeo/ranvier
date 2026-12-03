# Sponsored Ed25519 account authentication (not settlement)

This is a restricted input precheck for the two #108/#109 test TaoCoin signed entry functions. It is not a transition, a payment result, a proof, or authority to release funds. Do not register its guest as a settlement verifier. The root must be independently authenticated as the right chain, version and execution specification by the caller. A domain string in output is a label, not evidence of genesis, framework, finality, or root provenance. The caller must bind those independently and enforce expiration, gas, payer balance, features other than the default-account case, VM prologue, execution, state updates, and every other consensus condition. Chain ID is authenticated from `0x1::chain_id::ChainId` at the same root, not supplied by the witness.

The library accepts only EntryFunction + FeePayer + Ed25519 sender/payer with no secondary signers, canonical BCS, and account sequence below 2^63. It uses the pinned Dalek strict check used by Aptos. Sender signatures can sign either the actual fee-payer address or zero, while the payer must sign the actual address, as in pinned Aptos `TransactionAuthenticator::verify`; all messages use `APTOS::RawTransactionWithData`. The full signed bytes are committed by hash, along with root and both signer identities. The opaque result has no public constructor. The payer sequence is neither checked nor incremented. The guest requires authenticated chain ID 79 and labels its output with the test TaoCoin specification, not production identity. Only an external verifier can pin the actual root, version and specification.

The Account resource inclusion or non-inclusion proof is verified at that same root. For absence only, feature 91 (`DEFAULT_ACCOUNT_RESOURCE`) must be proven enabled via `0x1::features::Features`; then pinned `account.move` returns the address as authentication key and sequence zero. Existing accounts use their stored key and sequence, allowing key rotation. These checks do not support other missing-account prologue paths and may reject otherwise valid Aptos transactions.

## Corpus and observations

The committed small witnesses were exported by `account_read_witness` / `state_read_witness` from the separate native parents and verified using upstream sparse Merkle proofs. The signed records are the exact contents of split native batches; the independent native executions and results are recorded by #108/#109. The v6 parent is **split/success.post.bcs**, not the original batch parent.

| Input | Independently committed parent root | sender Account | payer Account | native execution | RV64 precheck |
| --- | --- | --- | --- | --- | --- |
| success | `cf4ec37feeca9f67ce32c63ce7242215a7afc9fb934461d81aa451c9cd673b0a` | absent, default sequence 0 | absent, default key | success | accepted, 3,136,251 cycles |
| abort | `a42f7d245fffefd512884eb353be7dc3dd4bcbd4a45d0972969e9029ba41c364` | present, sequence 1 | absent, default key | kept abort 204 | accepted, 3,183,143 cycles |

Both parents authenticate chain ID 79 and enabled default-account feature. The local SP1 interpreter, not a prover, rejected a changed signature, wrong root, a payer absence witness substituted for sender, a Features proof from the other root, and the second input against the first parent sequence. Each rejection had zero public bytes. A passed precheck says nothing about whether the transaction succeeds.

## Repeat

Build with the SP1 RV64 toolchain and flags in `docs/evidence/sp1-guest-dependency.md`. The standalone binary is `check-sponsored`. Feed six records to `proofs/execute-host`: root, signed bytes, sender state witness, payer state witness, chain state witness, and Features state witness. The fixtures in `fixtures/sponsored` use these names with `success` or `abort` prefixes. The guest commits the fixed domain label, root, SHA3-256 signed bytes, sender and payer, in that order. The outputs must be compared against independent expected values. No prover, wallet, RPC or deployment is used.
