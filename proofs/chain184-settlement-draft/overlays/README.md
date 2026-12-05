# Chain184 block-executor overlay

`aptos-block-executor-hardened.patch` is the exact seven-file delta from the
#163 guest-graph preparer's `aptos-block-executor` baseline to the hardened
block-executor used by the chain184 guest. It does not replace or modify the
preparer. The historical source was the `stage-baseline-1` output, and its
input digest equals the value recorded in #163's `expected-trees.json` at
merge commit `5cd7ac4`. The target was
`no-namespace-hardened-vq9yuj_w/stage/aptos-block-executor` in the historical
`tao-proof-settlement-dec3` worktree. Neither local path is needed to apply
the patch after reconstructing the baseline with #163's preparer.

| Tree | SHA-256 |
| --- | --- |
| #163 prepared block executor | `4fa02d993cc80c128ca1b5482e7cdc9728dcbd317d2132fc37c026be730d8739` |
| Hardened block executor | `4109db9f192204c2be5f5a792d85cf6ad61247633ddd4c1d461656e84172429f` |

These use #163's `tree_digest`: sort all regular file paths, excluding files
named `.DS_Store`; for each path append its UTF-8 relative path and the ASCII
hex SHA-256 of its bytes to a SHA-256 hash, with no separators. This digest
does not cover file modes or empty directories. Input and output contained
identical file sets; all differences are captured in the patch.

Integration should reconstruct and verify the #163 stage first, verify the
input digest, apply `patch -p1 --batch --forward -i <absolute-patch-path>`
inside its `aptos-block-executor` directory, then verify the output digest
before using it. #163 is not an ancestor of this branch, so this patch alone
does not wire up the guest manifest or produce a portable guest build.

The zkVM-only delta rejects delayed-field reads, writes, materialization,
exchange and ID operations instead of allocating a numeric namespace. It
requires the delayed-field feature and optimization to be disabled, and
requires single-threaded block execution without fallback or failed-block
discard. It also removes guest wall-clock/cache timer operations. Non-zkVM
behavior is unchanged except for equivalent restructuring of two exchange
return expressions. The guards deliberately panic rather than implementing
unsupported operations; they do not establish proof eligibility or replace
witness, root, and verification checks.

Validation performed: applied this patch to a copy of the historical #163
baseline, checked its input digest against #163's recorded digest, and checked
its output digest against the historical hardened tree. No native or RV64
builds, signature differential tests, negative controls, output comparisons,
or cycle measurements were run. Those remain required for qualification.
