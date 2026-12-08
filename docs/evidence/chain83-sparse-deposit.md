# Chain-83 sparse deposit reference

**In short.** This note asks whether the chain-83 deposit steps can run against proven openings of only the touched state rows, and what a verifier of those openings must check. Natively they can: each step opened 37 keys and wrote four, the openings were 257,307 bytes against a 580,884-byte full parent, and the roots and outputs matched full-snapshot execution. The note also explains why sibling node types must be authenticated, a gap in the upstream proof format. Deposit records are taken as witness input and are not authenticated here. *Last checked against commit `63def1e` (2026-12-06).*

This is a local native experiment, not an L1 verifier, finality proof, valid SP1 proof, or payout path. It accepts deposit records as witness input; the receiving verifier must independently authenticate their eligible historical prefix and the eventual guest's program identity. The full-snapshot #156 path remains separate.

The host exporter reads the strict-zero local genesis and runs the pinned MoveVM's fixed private deposit dispatch in record order. A recording state view captures all dispatch, total-supply, paired-coin mapping, consumed cursor and receiver-balance reads, before and after each mint, plus all writes. For each step it constructs full-value Aptos `SparseMerkleProofExt` openings against that step's full parent root. The receiving sparse state verifies each full-depth proof against the pinned root, including non-inclusion, and verifies internal-child preimages for opaque non-placeholder siblings. This matters because the upstream extended proof hashes a sibling but does not authenticate its `Leaf` versus `Other` label; mislabeling can alter deletion compression. Each complete native write set is applied atomically by the pinned Aptos scratchpad. The next step's proofs are checked against the preceding computed root. Missing and unused keys fail closed.

The state root authenticates the state key and complete persisted state value, including storage metadata. It does not authenticate the value's last-change version, hotness or total storage usage. The experimental view matches the #156 full-snapshot model (cold slots, parent version for existing values and untracked usage); it is not a general Aptos ledger state view.

## Native qualification

With the separately retained strict-zero genesis and local #133-record witness:

```sh
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --offline --example chain83_deposit_state_witness -- \
  /path/to/strict-genesis-parent.bcs \
  ../../fixtures/chain83-deposit-witness/witness-v1.bcs /new/path/sparse-witness.bcs
```

On the local two-record fixture, each step read/opened 37 keys and wrote four. The BCS of both steps' openings was 257,307 bytes; the full parent was 580,884 bytes. Each full-snapshot and witness-backed Move output matched. Sequential roots matched at `cc2ab87ec3654199ec11e9117c9e6d256c8f09a33f4e6c5d95ed001874866315` and `e81a3a60a45e125b31b5956a446e3b2931bb3b1d8a578b2d46d3c300821fd5d4`. The independently retained 328-byte native public-values fixture matched the sparse and full results. Actual missing, extra, stale and corrupted opening controls reject; unit tests cover leaf-type substitution and deletion compression. Byte size is not a cycle or proving cost measurement.

There is no sparse guest caller yet. (*Update, checked at `63def1e`:* [`proofs/sparse-system-deposit/`](../../proofs/sparse-system-deposit/README.md), added by PR #171, runs this sparse path in the SP1 RV64 interpreter and reports the same 328 public bytes. It is an interpreter diagnostic with no proof, so the next sentence still applies.) Guest execution, memory/cycles, a real proof, program identity, and a finality-anchored L1 integration must be qualified separately before any acceptance or release of funds.
