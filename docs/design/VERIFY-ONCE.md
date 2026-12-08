<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Verifying Move modules once: required trust and config binding

> **Status: partially implemented.** On main: a diagnostic, assumption-scoped warm-module path (PR #212, merged 2026-12-05; `patches/aptos-block-executor-verify-once/` and the paired runtime overlay). The trust requirements in this document are a proposal. The audited genesis inventory, the spec and config binding, publish-in-proof acceptance and the qualification matrix in the last section are not done. Last verified against commit `63def1e` (2026-12-06).

**In short.** This document asks under what conditions a guest may skip re-running the Move bytecode verifier on a module it reads from authenticated state, and what must be bound for that shortcut to be sound. The answer is an induction: an audited genesis in which every module was verified under one pinned verifier configuration, plus a rule that every later module write is verified inside the proof. Main has a diagnostic implementation that treats parent-module validity as an explicit assumption, scoped to one execution and one configuration. It is not a provenance certificate, and general verify-once is not activated.

**Design and qualification requirements, not an established deployment
property.** No audited genesis root, verifier-config identity, general module
publish proof, or production activation is established by this document.
A sparse proof authenticates bytes at a parent root; it does not itself prove
that a module passed a verifier. Never accept a witness-provided assertion of
verification as evidence.

## The invariant

For a particular execution spec `S`, define `G` as the canonical full effective
Move `VerifierConfig` plus the exact verifier, deserializer and native-struct
check implementation identities. A verifier revision or semantics change is a
new identity even if the serialized config bytes are unchanged. The guest
program key and on-chain `executionSpec` must bind `S` and these identities.
A module is locally qualified only for its authenticated module identity,
exact bytes and `G`. This records local bytecode validity; it is not a cached
assertion that arbitrary dependencies are linked, compatible or current.

The induction base must be an independently audited genesis construction: pin
its exact state root/version and module inventory, and establish that every
module was deserialized and passed the full verifier and native-struct check
under `G`, with the applicable dependency/linking checks. Reproduce the root
and inventory from the audited build, record input/toolchain/code digests, and
pin them in production deployment. The current vault constructor accepts a
caller-supplied genesis root; predecessor chaining alone does not prove this
base. The zero accounting boundary is not a verifier certificate. The local
payment capture likewise does not establish genesis provenance. No production
root or digest is asserted here.

For the induction step, the vault must accept only a proof whose predecessor,
parent root/version, execution spec and program identity match the accepted
head. The guest must inspect every transaction output, not merely the final
state diff. Under `S`, every accepted module introduction or update must be
shown to have passed the complete publish verifier under `G`, including the
upstream staging, dependency/linking, compatibility and initializer-order
rules applicable to that execution mode. A staged module must be verified even
if its bytes match a parent or previously staged module. A write that is later
undone is still a write and must meet the rule. Privileged direct write sets,
governance, migration, system transactions and other write sources are not
implicitly publish proofs: reject module writes from them unless the proven
transition independently verifies the exact introduced modules and their
required relationships.

The simplest initial spec forbids every verifier-configuration write in every
output, including writes that restore the same value, and rejects module writes
outside the proved publish path. A config or verifier upgrade requires a new
spec and an explicitly proven migration/re-verification of the complete
relevant module state. A final-root-only comparison cannot detect a temporary
config or module change. Module upgrade rules must also preserve any invariant
about dependency/link validity; a certificate for old bytes does not certify
changed dependencies. The verified-once cache may only avoid the local
verifier work it actually attests; it must not bypass remaining loader,
deserialization, metering, native resolution, linking or upgrade checks.

## Lookup and failure behavior

A trusted execution context must be bound to a parent root accepted under `S`.
Only after all sparse witness rows are authenticated against that root may a
qualified module-row inventory be considered for a warm set. Do not use a
fixed package allowlist or treat an unopened/absent module as valid. Compare
the exact bytes loaded by the VM, including built-in overrides, against the
qualified module identity and content digest. Newly staged bytes and overlay
writes have no parent-state authority; force the full verifier even if they
are byte-identical to an authenticated parent module. Failed or aborted
publishes never confer authority on subsequent executions.

Bind warm entries to `G` and an individual execution/environment. Do not use
a process-global, flush-resistant, hash-only set. A cache flush, new runtime,
config change or execution end invalidates its entries. Any reinstatement must
be derived again from the still-authenticated parent and exact spec/config;
no warm authority flows into a staged environment. The normal cache must not
inherit warm assertions in a way that survives their scope. A mismatch or
missing/unqualified provenance takes the normal full-verification path, never
a warm hit. If a statement claims execution under the fixed `G` but the
actual runtime uses `H`, cold verification under `H` does not prove execution
under `G`: reject that statement, or use a different spec that explicitly
permits cold `H`. A cold fallback must not create a `G` certificate for modules
published under `H`.

## Current code and work remaining

The #188 baseline payment guest authenticates a specific parent witness and
pins its feature/gas inputs; its wrapper rejects module/config writes in every
output. Its old warm-up assumes parent module validity and uses a
process-global, flush-resistant hash set; it is not a generic verify-once
mechanism. The parent root alone does not establish prior verification.

The candidate merged in PR #212 replaces that set with a diagnostic, one-shot
parent assumption scoped to the actual runtime environment after the cache
manager's readiness/flush step. A warm lookup requires the complete verifier
and deserializer configs, the requested storage ID matching both the module's
self-ID and authenticated row, the exact byte hash, and the current cache
generation. A flush or config switch invalidates it; a staging clone
has no parent scope; manager-guard drop clears it. The ordinary LRU is also
partitioned by verifier config. Unknown/mismatched entries take the full
verifier path; a fixed-spec config mismatch rejects instead of reporting an
execution under the wrong spec. The default executor API is cold. The fixed
payment path and the optional DeFi diagnostic API use an **assumption**, not a
provenance certificate; the production genesis/spec binding is not yet present.

Staged-module IDs and hashes bypass both caches on local verification. The
existing eager-loader mem/option override may link built-in bytes rather than
submitted bytes. In an explicitly assumed-parent execution, the candidate
additionally verifies submitted raw bytes; this is not a proof of their
linkage. The cold default retains upstream override behavior. The assumed
parent execution API rejects module and verifier-config writes in all outputs;
publish-in-proof acceptance stays blocked until those cases are qualified.
Other independent zkVM composition roots must select the paired runtime and
block-executor overlays explicitly. Do not treat this diagnostic API or a
guest-supplied config as authorization to activate general verify-once.

Qualification must demonstrate cold versus qualified warm equivalence for
payment, CLMM swaps crossing zero, one and two ticks, Aave supply and AA
supply: compare complete public bytes, transaction outputs, gas, writes,
events and VM statuses, not just success. Count actual verifier invocations;
verify no qualified parent module is reverified and every in-range staged
module is verified even when its hash matches a parent. Test a stricter config
that rejects bytes accepted under the earlier config, stale entries across
flush/execution, malformed or wrong-root module rows, absent provenance,
direct writes, intermediate publish-and-restore and failed publication. Test
both lazy and eager publishing and retain exact upstream link and compatibility
behavior. These tests require fixtures and build resources not currently
available for all four workloads; no results are claimed here.
