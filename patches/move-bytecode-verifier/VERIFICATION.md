<!--
Copyright (c) Junho Yeo
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Acquires lookup qualification plan

This directory contains the Apache-2.0 verifier from aptos-core revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`; its upstream license and source
headers are retained. The manifest is adapted for a standalone Cargo patch.
The only source changes cache the function-handle lookup per module, lazily at
the original acquires-check point. Iteration and insertion order are unchanged,
including the last-definition-wins behavior for duplicate handles. Earlier
verification failures and modules with no non-native bodies do not build it.

## Required qualification (not yet run)

1. Freeze the same pinned baseline and patched input corpus and configuration.
   Generate 100, 500, 1,000, and 2,350-function publication fixtures, recording
   byte hashes and generator revision; include AMM, CLMM, and pinned framework
   modules. Run each verifier in a separate process against identical bytes.
2. Compare acceptance and full failure details: major and sub-status, location,
   all indices, all code offsets, and message where present. Preserve ordering.
   Include valid native-only and mixed native/non-native modules, early failures,
   duplicate handles and generic and ordinary calls. Mutate resource annotations
   to cover missing, extraneous, invalid and duplicate acquires, plus malformed
   indices and multiply-invalid modules to check first-error ordering. Record
   exact mutation descriptions, seeds, serialized inputs, and results.
3. Run the upstream pinned verifier unit, invalid-mutation and transactional
   suites using the patched source in the upstream workspace, and compare with
   unmodified upstream. Do not claim equivalence from a passing corpus alone.
4. Resolve and lock both native and generic guest dependency graphs; verify
   each resolves exactly one patched verifier with `cargo tree`, then build and
   run native and RV64 guest checks on the same input bytes. Confirm native
   publication fixture compatibility separately. Capture toolchain, revisions,
   commands, logs and guest artifact hashes. No alternate flags or feature
   switches select the verifier.

These checks have not been executed. Performance and semantic equivalence are
not established by this plan or by static inspection.
