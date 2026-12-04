# Chain83 signed-window SP1 interpreter diagnostic

**Non-authorizing experimental artifact. Never prove with or register this ELF.**
The scratch graph uses a fixed delayed-field ID start; that is not a sound
namespace policy. It also emits an SP1 insecure RNG warning. This entrypoint
runs the real #160 chain83 native projection against four records, compares the
complete VM-produced output and poststate with independently recorded bytes,
then unconditionally panics. It never calls an SP1 public commit. The expected
bytes are comparison inputs, not execution outputs. An illustrative Alpha
digest is checked for local instance and epoch 0, height 1; those are not
accepted context. No VK, predecessor, proof, v2 publication or admissible
statement is emitted.

The source and manifests are a snapshot of the local scratch build. Absolute
paths in `Cargo.toml` deliberately point to the local patched graph and #160
worktree; this is **not a portable graph or a reproducible release**. The ELF
was built under SP1 6.10.0 using the existing shared RV64 warm target; it was
not committed. The fixed-start and timer overlays are test-only and must never
be promoted into a proof path. Full dependency provenance and allocator
soundness require independent review.

## Recorded replay

ELF SHA-256 `3ebb67ef14ea0caecf405e3eeb7b653f0bea72c8bf3bed4ac6cfa504f7066ec6`.
The input record SHA-256 values are:

| Record | SHA-256 |
| --- | --- |
| v7 parent | `b3d981572b2e2562c476b7dc3cfb195663c514f4d92a11c3fbe1bc590f84795b` |
| canonical payment envelope | `e705e7ad208274555b200d4ef26c905e859dcd4110f43719fdc74fbd01247791` |
| full native outputs | `df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9` |
| v9 post parent | `f0b150db31576fcc08fed5a5a6bc0aef14592d968c648c285292fe23a786e2bf` |

Positive run reached the in-guest full-output/poststate/illustrative-digest
comparison marker, then the mandatory panic: guest exit 1, 1,190,699,521
clocks, 102,226 ms, zero public bytes, no public file. Actual interpreter PID
72405 was monitored for 687 samples over 105.659 s, peak sampled RSS
496,238,592 bytes, footprint 494,716,864 bytes. A negative run substituted a
canonical withdrawal output (SHA-256
`b1cd9e4adcb005da4d34558d504758141c2e5a891f2d3cc2374999ec4635b204`)
as the expected payment output. The in-guest equality assertion rejected it;
the positive marker was absent, guest exit 1, 1,189,154,353 clocks,
99,907 ms, zero public bytes, no public file. PID 73449 was monitored for
669 samples over 102.865 s, peak sampled RSS 489,930,752 bytes, footprint
488,408,896 bytes. Sampled memory peaks are not hard limits.

The included launchers are snapshots of those two local runs, with their fixed
machine paths. They spawn `sandbox-exec` with network denied, monitor the same
PID after exec, require its executable to be the interpreter, and kill it if
PID identity/resource monitoring fails, 180 seconds elapse, sampled RSS or
physical footprint reaches 4 GiB, or free disk reaches 10.5 GiB. Each refuses
to overwrite prior artifacts and records a receipt. The positive launcher
requires the comparison marker and forced panic; the negative requires the
mismatch marker. Both require a nonzero guest exit, zero public bytes and no
public file. These are sampled controls, not hardware-enforced memory bounds.
The JSON receipts are preserved here; full local logs remain in
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/chain83-rv64-no-output/`.
Their SHA-256 values are `ca52cf91c78162247b6b08fd503a2ef01561094a704dfaeac2b3c838a47b235d`
and `2030cc4b60e7194d6beb6b54c8ebbf882a963209e31118a6bf883b62de00a4a1`.

A previous attempt without a working macOS `ulimit -v` was stopped and is not
used for these measurements. Its aborted `run.log` was subsequently overwritten
by an accidental repeat of that unguarded command, which was also terminated;
neither run is evidence here. The guarded positive and negative logs and
receipts use separate paths and remain intact. Namespace and random-source soundness, guest
production public-values derivation, onchain verifier compatibility, and a
real proof remain unresolved.

## Delayed-ID audit on the same fixture

`delayed-audit.patch` instruments an isolated copy of the **same unsound fixed-start**
block executor. Dry-run it against that scratch copy; it is not a source patch
for a proof path. The actual execution invoked value-to-ID conversion, one ID
allocation and validation, a delta outcome, resource and group exchange checks,
a sequential delayed change and write, ID-to-value conversion and a delayed
read. The first transaction's change-set count was one; its written/read ID had
`unique_index=1000000,width=16`. The kept-abort transaction's count was zero.
A no-delayed-ID shortcut is therefore invalid for this workload. The traced
hooks are not exhaustive coverage of every VM-internal resolution path and do
not establish a sound namespace policy.

Audit ELF SHA-256 `96752057603d423acf70d6f60e85f32e56635fda6ad4be6335d0a1a64cbee32f`.
The actual-PID fail-closed audit launcher checks the interpreter, ELF and all
four input hashes before starting. It matched complete native outputs and v9
poststate, then hit the mandatory panic: exit 1, zero public bytes and no public
file, 1,189,564,640 clocks, 100,047 ms. PID 77574 had 672 samples across
103.312 s, peak sampled RSS 490,258,432 and footprint 488,703,808 bytes. The
retained audit interpreter log SHA-256 is
`84b0855a056b55cdc6a6aa05274f62a06e281ff0108c272f37db015383d397cc`;
the actual-PID receipt and local launcher are included. The audit does not make
the fixed-start overlay, RNG, public output or any proof sound.
