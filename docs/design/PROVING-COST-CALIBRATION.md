<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Execute-only proving-cost calibration plan

This plan proposes local diagnostics for the owner-selected model
`F + D_issue(deposit_count) + W * total_batch_witness_bytes + Σ item_cost`, where Kept items cost
`A[auth] + B * signed_bytes + C_exec * execution_gas + C_io * io_gas` and forced Discards cost
`D_discard + B * signed_bytes`. The sum covers user Keeps and forced Discards;
system issuance is accounted only by D_issue, not user A/B/gas terms.
D_issue(0) = 0; for positive n, D_issue(n) is a base plus n times a per-deposit
allowance. The owner-selected values and caps remain provisional and unqualified. The formula is not an established upper bound, fee policy or proof of safety. Existing samples do not establish its coefficients. These experiments execute guests; they do not generate proofs or measure proof time, monetary cost or prover capacity. No production VM hook is proposed here.

## Freeze and common recording

For each run, preserve the exact source revision and diff, source preparation and dependency locks, pinned Aptos revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, gas schedule bytes and hash, feature and verifier configuration, compiler and host identities, ELF hash, input and witness hashes, parent root and version, native output and post-root, and logs. Use isolated output paths, offline preparation and network-denied execution. Record actual-process resource observations and any sampling gaps. Treat local keys and signed inputs according to their fixture's handling rules; never broadcast them.

Use the same ordered input records with `proofs/execute-host` for `global_clk` and `proofs/proving-gas-host` for normalized SP1 PGU, instruction count and reported syscall counts. For positive cases, both runs must succeed and return the same public bytes
as the independent expected result. Negative controls may be expected to fail
without output; record and verify that expected failure separately. Zero or absent syscall entries do not alone prove that an operation did not run. Obtain actual native gas snapshots from the pinned production meter where the fixture supports them. Record raw internal execution and I/O counters, scale, storage charge/refund, external `gas_used`, status and gas price separately; do not substitute a net fee for gas or silently mix rounded units. Distinguish successful guest reporting of a Move abort or discard from successful transaction execution.

A full-transaction fixture must compare full native `TransactionOutput` and post-root against an independently produced sparse/native replay, then compare the guest's exact public output with its documented expected bytes. If the guest commits a hash or projection rather than the raw output, say so; projection parity is not raw-output parity. Capture actual parent and signed bytes rather than trusting host-supplied summaries. Negative controls must identify their expected failure and whether any output is allowed. The guest's caller-supplied root is not an accepted chain head.

## Establish the baseline, then vary one dimension

The frozen direct-call baseline is `61c133a26e6a50e4c41f6fbb4afb06fd5fbbb7bb`: [`proving-work-real-gas-61c133a.md`](../evidence/proving-work-real-gas-61c133a.md) and [`proofs/work-gas-bench/README.md`](../../proofs/work-gas-bench/README.md) specify the existing ELF, input format, fixture and 12 arithmetic/vector/SHA3 cells. Its production-shaped meter uses authenticated gas/features witnesses, but the local compiled modules are not authenticated by the root. It omits signed transaction verification, intrinsic gas, prologue, epilogue, storage settlement and write/event I/O. Its numerator includes whole-guest setup outside the metered direct call. It therefore cannot by itself calibrate full-transaction coefficients. Re-run its preserved records as controls before using a changed diagnostic.

For full signed transactions, use the exact historical #188 `1d71844` payment capture and its source/overlay provenance, and #187 `dc51737` 1/10/100 batch fixtures as separate baselines; see [`docs/STATUS.md`](../STATUS.md). The #187 10-payment case also includes a withdrawal, the 100-payment case
contains a kept abort, and different batch sizes change witness shape. Draft #208 `0744994e2f497355e025cada66550e3a580bfd48` has separate local CLMM and Aave manifests; obtain the original local input bytes by their recorded hashes or mark the runs blocked. Its warm experiments assume prior module verification and are not production-sound. Do not use these unlike guests as matched points. The #238 `0b81263` lab has a local comparator pass retained at
`/Users/junhoyeo/ranvier-worktrees/lab-open-publish-logs-0b81263/comparator-retry.log`
(SHA-256 `ef21cb5b42e69ea7f24e2d3a33d3d13dda3da8ca0ff7a5c04758b28e0d46d615`).
The associated execute-only evidence is under
`/Users/junhoyeo/ranvier-worktrees/lab-run-parent-9484290/amm-run-01/`;
its public bytes SHA-256 is `73cf437434978a8170aea03f2feff1b75890d943e04091c637d361f4852b7604`,
with 797,574,532 clocks and 803,989,471 PGU. The retained guest ELF SHA-256 is
`9ccbfc750a15230664db8c72919d0e18d3d3e12f0fd7e961f47bdc7c8195adda`.
The executions warned about insecure RNG. Its README remains source-only. This
is a distinct lab comparison, not a proof or evidence that this calibration plan
or a production profile is complete. Preserve its exact source, overlays, inputs and results before reuse.

## `F`, issuance and `D_discard`: batch base and forced failure

Measure full guest setup, DA-hash base, witness/root verification base,
output commitments and finalization. Use a valid empty batch if the selected
profile permits one; otherwise any intercept fitted from nonempty runs is an
extrapolation, not a directly measured fixed cost. Record whether empty witness
and empty forced prefix are allowed. Do not move proof-path or per-byte work
into F without bounded accounting.

Measure one same-ELF variable-issuance guest at one, two and four deposits,
plus zero if supported; reject five. The forced-only reservation includes the
maximum allowed deposit count. The historical two-deposit whole-wrapper
measurement overlaps setup and witness work; it does not independently fit the
new base or per-deposit components.

For D_discard, construct authenticated forced-prefix cases for malformed bytes
with no parseable authenticator, well-formed invalid signatures and, only if
allowed, late AA-validation Discard. Verify queue origin and reason in the
guest; for each valid consumed outcome, check unchanged L2 root, no L2 fee or
sequence writes and exactly one queue-cursor advance. Invalid batch or host
failure consumes nothing. Record the full verification and proof-bound outcome
work; a decoded error code alone is not a cost bound. The forced-discard path
is not yet implemented in this lab and may block these runs.

Exercise mixed forced Keep/Discard and ordinary Keeps against the one
recomputed sum using the final canonical witness. Test the exact due FIFO
prefix and the spec inequality using K and
`max(D_discard, A_forced_max + C_exec * max_forced_execution_gas + C_io * max_forced_io_gas)`, with forced signed bytes separately capped. Independently establish
that each reported gas-component limit holds independently under the pinned meter, including rounding and OOG. Do not assume their sum equals total gas. Also establish
that the prefix actually fits byte/witness/shape caps; arithmetic alone does
not prove liveness. No new VM observer is implied.

## `B`: signed-byte and authentication work

Produce signed, accepted local transactions with independently known fields. Vary canonical signed byte length by changing and re-signing transactions while keeping the pinned authenticator, configuration and semantic work matched where possible. Include empty/small payloads and boundaries in the selected profile; choose values only after its actual caps are pinned. Record actual serialized length, not a display length. Use matched controls that keep framing, output length, transaction status and payload work equal. Separately vary authenticator type, bounded key/signature/signer counts and message size. Include valid signatures, malformed encodings, valid-shaped invalid signatures and late-failure cases, duplicate signers, invalid sequence and expired transactions. Include account abstraction only where the pinned profile permits it; record its separate initial validation budget and failure status. A discard can consume verification work without a charged transaction receipt, so bound its admission and forced-input handling separately. Do not fold unsupported authenticators into `B` without measuring and bounding them.

## `W`: witness, state and batch work

`W` is the proposed coefficient on total batch witness bytes, not a synonym for `B`; no value is selected. Capture full native reads and outputs using the existing recording state view. At #238 `0b81263`, `crates/ranvier-aptos-executor/src/sparse_openings.rs::export`
accepts a snapshot, root, recorded read set, outputs and `CaptureLimits` and
returns witness bytes; it does not itself run a replay. Use the separate
#237/#238 harness for full-state versus sparse replay and exact output/post-root
checks. Record encoded witness bytes, key and value bytes, row counts, present versus absent openings, proof-node counts/depth, duplicate and unused openings, module rows, write/event counts and bytes, and output/root-update sizes. Vary one dimension at a time with otherwise matched signed transactions and parent-state shape; include repeated reads, distinct keys, present/absent lookups, groups/tables, write-after-read and shared proofs. Do not assume a change in total witness bytes isolates hash or read cost.

Apply independently pinned host pre-proof caps, and check the selected guest
structural caps as early as the current input path permits. `read_vec` currently
allocates before its guest length check; the owner has deferred a new bounded
reader. A fixture's observed size is not a limit. Include oversized declarations, truncation, trailing bytes, duplicate/reordered keys, incorrect values, missing/extra openings, wrong roots and altered proof nodes. Record whether rejection occurs before expensive work or allocation. Bound and separately account for batch setup, witness proof validation, overlay/index construction, root updates and output serialization. Repeat with different transaction counts and shared versus disjoint reads, while reporting signed bytes, gas and witness dimensions independently. Batch overhead and witness work cannot be assumed to vanish into a per-transaction coefficient.

## `C_exec` and `C_io`: metered operations and unmetered boundaries

The following require research-only fixtures or guest extensions where existing sources do not already expose the actual native path. Pin the genuine meter and native implementations; never replace a missing native with a zero-cost stub. Use independently checked outputs, matched no-op controls with the same input/output encoding and loader path, repetitions at zero, one and several counts, and independently verified traces. Record full guest clocks/PGU as well as meter snapshots. Controls such as the existing SHA3 zero/one records have different output sizes and are not pure per-call subtraction.

* **Hashes and signatures.** Exercise the pinned SHA2-256 and SHA3-256 Move natives with identical input lengths, fixed-length data per iteration and block-boundary cases. Separately test the registered Ed25519 Move native on valid, well-formed invalid, malformed and late-rejection inputs, with bounded key, signature and message sizes. The existing work-gas guest registers hash but not Ed25519. Transaction-signature verification outside the Move meter is a separate experiment. Record actual syscall reporting and native output; do not infer costs for other algorithms.
* **BCS, vectors and tables.** Exercise bounded BCS serialization/deserialization and nested values, vector creation/growth/copy/borrow, and table present/absent read/write/delete operations. Vary sizes and operation counts independently, and verify results and abort paths. Table tests require authenticated openings and complete effect/output checks; direct-call empty-effect fixtures do not establish table or storage costs.
* **Storage and failure.** Use full signed fixtures for reads, writes, events, deletions and storage refunds. Distinguish transaction-byte I/O, storage charges and refunds, and verify the sender/payer fee effects independently. Include success, body abort, discarded validation and OOG at multiple boundaries. OOG may clamp the reported gas; separately bound attempted-operation and cleanup work. The current direct-call partition omits write/event I/O and storage settlement; zero I/O there is not a chain observation.
* **Module loading.** Compare cold and warm process states without treating cache-dependent timing as consensus semantics. Vary repeated versus distinct authenticated committed modules, byte sizes, dependency depth/fanout and cache traversal, including special-address paths, absence and failed resolution. Record exact root, module hashes and verifier configuration. Do not generalize an assumption-only warm guest to arbitrary state.
* **Publication.** In pinned `aptos_vm.rs`, module-bundle deserialization precedes dependency charging. Test staged and direct inputs, new modules and upgrades, valid and invalid bytecode, late verifier/link/compatibility failures, and OOG. Vary bounded bundle/module bytes and count, functions, dependencies, imported handles and depth; record existing verifier limits and all charges. [`defi-local-publish-profile.md`](defi-local-publish-profile.md) and [`clmm-execution-profile`](../evidence/clmm-execution-profile/README.md) are native publication starting points, not guest cost results. A separate research guest and authenticated publication path may be needed. Do not claim a maximum-size or deepest-module case until the actual independently pinned deserializer, verifier and profile caps are specified; verify that precharges or admission restrictions cover work before deserialization and verification.

## Qualification gates and remaining gaps

First pin independent limits for signed and batch bytes, transaction and authenticator counts, AA work, witness rows/nodes/depth and values, state and output sizes, module and staged-package dimensions, verifier budgets, memory and retries. Inputs beyond those limits need explicit deterministic rejection and bounded parsing. Until then, vary documented diagnostic inputs without labeling them production maxima.

Predeclare training and held-out sets across code, size, parent state, cache conditions, batch composition, status and adversarial failure paths. Compare like scopes and retain all raw samples, including zero gas and failures; characterize one-time setup and batch costs separately. Test overflow, rounding, budget exhaustion, warm/cold ordering, replay and rollback. A maximum observed ratio, regression or added margin is not a proof that all permitted operations fit. Full signed-transaction metering parity, unmetered admission and cleanup, publish verifier coverage, root/witness bounds, all supported native families, fee effects and held-out underprediction remain open. Even a successful execute-only matrix cannot establish proof memory/time or authorize a production constant without further qualification.
