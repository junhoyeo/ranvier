<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Open user publication: diagnostic implementation plan

This branch is not a production execution path and does not authorize a proof,
deployment, or change to the existing payment guests. It is stacked on #224
and tracks #225.

A new internal laboratory seam executes checked signed user transactions
sequentially against an opaque, root-pinned authenticated witness. It admits a
module write only after the same transaction passes the #224 publish
verification and output-bijection gate. All module writes to `0x0` through
`0xf` or `0xa11ce` are forbidden. Each output is checked using only #223's
`check_user_output` subset with no additional reserved addresses; exact features,
gas, clock and deposit-cursor writes are also rejected. This does not call
#223's supply checker or implement withdrawal or issuance accounting. Existing
payment and diagnostic wrappers continue to reject all module writes. The lab
seam is not a public admission interface.

Parent modules may be assumed verified only under an independently established
audited genesis, pinned verifier identity and accepted predecessor chain.
Fixture experiments explicitly assume these facts; a sparse root does not prove
them. Unknown or mismatched module provenance must reject instead of silently
falling back to verification. Newly staged modules always receive full
verification, including byte-identical republishes. No per-module certificate
state or synthetic certificate write is proposed.

The current integration seam is compiled only for crate unit tests and the
RV64 guest. A test-only full-state driver uses an owned root-checked recording
snapshot and the same scoped VM core and per-output policy. The sparse driver
uses independently verified witness openings and computes roots from those
openings. These are laboratory tools, not accepted-chain proofs. The native
full and sparse drivers and their root comparisons require actual execution
before any parity result can be claimed.

This preserves the legacy root workspace and node dependency graph. A production
native adapter must separately integrate and test the paired VM, VM-types, and
block-executor overlays at the root workspace; the test-only native driver does
not establish that integration.

Before either full or sparse VM execution, the same typed lab preflight reads
chain ID, Features, GasSchedule V1 presence/value and GasSchedule V2 from that
attempt's own view and compares independently pinned canonical bytes. It derives
the expected verifier/deserializer identity from the fixed bytes; the runtime
manager separately compares its effective config and pinned builtin behavior.
These checks do not bind every VM environment input or establish an execution spec.
The selected laboratory profile rejects `AGGREGATOR_V2_DELAYED_FIELDS` (feature
36) before VM execution and also rejects an effective delayed-field optimization.
The new fixture is constructed with feature 36 disabled before setup; feature 41
is not disabled by this profile. Native and RV64 must use the same pinned bytes.
An earlier feature-36-enabled corpus is a different profile and is unsupported by
this lab; its outputs do not qualify the new one. Existing RV64 delayed-field
assertions and runtime guards remain unchanged.

Each witness execution uses a fresh audit tracker and returns that attempt's
witness to the caller. The caller must use the returned witness for every later
observation and enforce its closure after all output and observation reads;
reads on the original caller-owned witness do not count. Post-validation runs
after VM execution; it is not a pre-execution work or DoS
bound. Whether a post-version of `u64::MAX` is permitted by the eventual spec
is unresolved. The lab checks arithmetic overflow but may produce that terminal
version; no successor can use the current witness constructor at that version.

Remaining work includes strict VM/cache scope and lock behavior, full output
policy integration, a calibrated proving-work policy, bounded witness and batch
decoding, immutable spec and guest-key binding, audit and native/RV64
output-root parity. Tests and proofs are required before any production claim.
