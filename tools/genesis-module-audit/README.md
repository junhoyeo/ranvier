<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# genesis-module-audit

Standalone production-feature module audit of the v3 integration candidate
(genesis root `cbc24b90…`, profile SHA3 `d924ba56…`). Ports #210 / #301 to the
current candidate. It is **not a certificate or admission gate**. The state
audit prints its report on stdout, prints `Error: unqualified draft: no verifier
certificate or admission decision produced` on stderr, and exits 1 after a
completed run. The separate ABI comparison below reports declaration drift.

## What it checks

- Parent BCS, release bundle and profile bytes match pinned SHA3-256 values;
  the parent is canonical, chain 184, and its recomputed root equals the pin.
- The profile must match the pinned digest, and name the same root and
  features as the independently read parent state.
- The genesis and post-genesis verifier configurations match a pinned hash.
- Every module in the parent: deserialization and bytecode verification under
  both configurations, no native structs, dependency linking, friend presence,
  dependency/friend cycles, and exact equality with the release bundle.
- Every non-VM-lowered native function is in the genesis and post-genesis native registries.
- Ordered package staging with the genesis runtime, then eager loading with the
  post-genesis environment; effective loader bytes equal the state bytes.
- Negative controls: wrong verifier config, missing dependency, dependency
  cycle, bytecode-mutated module.

## Native declaration comparison

The state audit checks registrations by name. Its separate `compare-native-abi`
command compares Move native-function declarations with those of the stock Aptos
framework built at the same pinned Aptos revision. It checks both bundle digests
before parsing either one. It does not call the native handlers or certify their
Rust behavior, gas use, struct representation, authority or safety.

`export_vendor_framework` takes no candidate file. It uses the existing
`aptos-cached-packages` dependency of the integration tool: that crate builds
`ReleaseTarget::Head` from the pinned vendor Move packages. This is **not**
`releases/testnet.mrb` or a second copy of the Ranvier candidate. The standalone
audit does not link the exporter into its non-testing graph.

For the pinned `cbc24b90…` candidate, both releases declare the same 164 native
functions with matching nominal signatures. This includes the eight `0x1::vector`
intrinsics lowered by the VM. The state audit checks name registration in both VM
environments for the other 156. The candidate and vendor bundles contain 162 and
160 modules respectively; 158 are shared, and none of the six one-sided modules
declares a native function. Compatible declarations are not evidence that the
handlers have the intended behavior or that authority cannot be reached.

The vendor bundle SHA3-256 observed for Aptos
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` is
`72c97cb64f77f0bfb137e06efd640519886ac1b886055caa01f607b36398fb7b`.
A different build is not silently accepted or repinned.

Run the state audit first against the candidate parent, bundle and profile. Then,
from the repository root with the same `BUNDLE`, use a new reference-file path:

```sh
cargo +1.97.1 run --manifest-path tools/v3-integration-native/Cargo.toml \
  --locked --offline --example export_vendor_framework -- "$WORK/vendor-head.bcs"
make -C tools/genesis-module-audit abi BUNDLE="$BUNDLE" VENDOR_HEAD="$WORK/vendor-head.bcs"
```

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
  self-consistency check. This dated run compared native names only. The separate
  declaration check above does not certify behavior either. Executable and source revision are observations, not a
  reproducible-build attestation. Staging does not run initializers.
