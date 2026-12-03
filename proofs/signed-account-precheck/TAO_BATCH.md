# Test TaoCoin batch envelope and first-input authentication

This component checks the **exact native batch envelope** and authenticates its first signed input against the envelope's parent. It does not execute transactions, establish intermediate roots, authenticate later inputs against intermediate state, or prove any payment. Do not register its guest as a settlement key.

`tao_batch::verify_envelope(bytes, anchor)` deserializes and round-trips canonical BCS. Its layout matches pinned native `crates/ranvier-aptos-executor/src/wire.rs::Batch`: `RVRBAT01`, execution-spec string, chain ID, parent version, 32-byte parent root and ordered `Vec<Vec<u8>>` of signed bytes. It compares tag, spec, chain, parent version/root, count and SHA3-256 of the **complete envelope** with caller-supplied `BatchAnchor`. The caller must independently authenticate every anchor value, including root/version/spec and the expected digest. The function never authenticates the provenance of caller-supplied anchors. The full digest is the native `batch_digest` and frozen statement's `ordered_inputs`, not SHA3 of a single signed transaction.

The returned `VerifiedBatch` exposes ordered signed bytes immutably. `precheck_first` uses only entry zero and the original parent. It additionally proves the parent chain resource and signed chain match that envelope and delegates to the sponsored-account precheck. To check another entry in the same batch, a full executor must establish and use the correct intermediate state. A root supplied by an untrusted caller, or a root taken from a native receipt without an independent trust anchor, is not sufficient. The existing `check-sponsored` ABI is unchanged.

## Native corpus and RV64 observation

The three small batches are copied unchanged from the native #108/#109 corpus. The full input is byte-identical to `fixtures/tao-sponsored-vectors/batch.bcs`; its SHA3 matches that fixture's independent native receipt. Split inputs are from #109. The split abort's trusted native parent is the actual `split/success.post.bcs`, not the original parent. This comparison does not turn the native oracle into a cryptographic state-transition proof.

| Batch | Parent | Count | Native batch SHA3-256 | RV64 cycles |
| --- | --- | ---: | --- | ---: |
| full | v5 `cf4ec37feeca9f67ce32c63ce7242215a7afc9fb934461d81aa451c9cd673b0a` | 2 | `31d09e806a6c07495eefd0277981628a4d4b2d867534897119319780632403c4` | 3,247,006 |
| success | same v5 | 1 | `2006c02956fdd07c794d7b71c4923e1c896d86f1394745c18c8f0b69f10d57d8` | 3,204,253 |
| abort | v6 `a42f7d245fffefd512884eb353be7dc3dd4bcbd4a45d0972969e9029ba41c364` | 1 | `3228976678e945e707e678c8c27df608f840a7edca962a502fe5c2b8e9975f34` | 3,251,145 |

A fresh independent native `wire::execute` replay returned the exact digest, root, version and count for all three. It reported success and abort 204 for the full batch; the split success post-root matched the split abort parent. The SP1 local interpreter accepted each and returned 152 public bytes independently reconstructed as domain, root, version LE, full batch digest, count LE and first signed-byte digest. The two signed records in the full batch exactly match the corresponding split records in order. Swapping inputs against the original digest, changing count, version, root, spec or chain, and trying the second signed transaction against the v5 account state with a recomputed batch digest all rejected with zero public bytes. No paid prover or network submission was used.

The `check-tao-batch` guest reads a BCS `BatchAnchor`, the batch, then sender, payer, chain and Features witnesses, in that order. It requires authenticated test chain ID 79. Its public output is a diagnostic, not a claim about VM execution or a complete statement. See `SPONSORED.md` for signature rules and account-witness details. Build with `docs/evidence/sp1-guest-dependency.md` and the existing `proofs/execute-host` local interpreter. The native `native_batch_oracle` example replays a parent and batch through the pinned native wire adapter; it has no dependency on the guest checker.
