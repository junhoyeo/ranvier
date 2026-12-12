<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# genesis-module-audit

Standalone production-feature module audit of the v3 integration candidate
(genesis root `cbc24b90…`, profile SHA3 `d924ba56…`). Ports #210 / #301 to the
current candidate. It is **not a certificate or admission gate**: a completed
run prints the report on stdout, prints `Error: unqualified draft: no verifier
certificate or admission decision produced` on stderr, and exits 1.

## What it checks

- Parent BCS, release bundle and profile bytes match pinned SHA3-256 values;
  the parent is canonical, chain 184, and its recomputed root equals the pin.
- The profile must match the pinned digest, and name the same root and
  features as the independently read parent state.
- The genesis and post-genesis verifier configurations match a pinned hash.
- Every module in the parent: deserialization and bytecode verification under
  both configurations, no native structs, dependency linking, friend presence,
  dependency/friend cycles, and exact equality with the release bundle.
- Every native function is in the genesis and post-genesis native registries.
- Ordered package staging with the genesis runtime, then eager loading with the
  post-genesis environment; effective loader bytes equal the state bytes.
- Negative controls: wrong verifier config, missing dependency, dependency
  cycle, bytecode-mutated module.

## Graph

`Cargo.toml` is a standalone workspace that mirrors
`tools/v3-integration-native` (executor feature `v3-escrow-vm`, the same patch
table, `aptos-vm` from `../../.v3-guest/aptos-vm`). `Cargo.lock` was resolved
offline from that crate's lock and replaces the stale #210 lock (five old
pins, no executor patches). `make graph` fails if `feature "testing"` appears
anywhere in the graph.

## Use

```sh
make test
make graph
make run PARENT=/abs/parent.bcs BUNDLE=/abs/bundle.bcs REPORT=/abs/report.json
```

`PROFILE` defaults to the committed profile; set `BUILD_PROFILE=release` to use an optimized binary.
`make run` succeeds only when the process exited 1 with the final
non-certifying error on stderr **and** stdout holds a report with
`"completed": true`. Any earlier failure (wrong pin, verification error) has no
stdout report and fails `make run`. Needs `.v3-guest/aptos-vm`; build offline
with toolchain 1.97.1.

## Results (2026-12-12, candidate rebuilt from 1fe2b523)

- Positive run: 162 modules, all checks and 4 controls passed.
- Wrong parent, wrong bundle, wrong profile and swapped inputs all exit 1 with
  an input-pin error and no report.
- Not qualified: the pins are the rebuilt candidate's own hashes, so this is a
  self-consistency check. Native checks compare names only, not ABI or
  behavior. Executable and source revision are observations, not a
  reproducible-build attestation. Staging does not run initializers.
