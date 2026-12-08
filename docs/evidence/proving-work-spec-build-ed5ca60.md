<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Proving-work section: executor RV64 build

The `proving_work_spec` section at Ranvier commit
`ed5ca604605450f8d8d8912dd7297b03fba3c40f` was included in a chain184
settlement-draft guest build from a clean detached snapshot. This establishes
that the changed executor compiles for the guest target. It does not show that
the section is executed, enforced, calibrated, or usable in a qualified proof.

The repository's unchanged `proofs/chain184-settlement-draft/build_guest.sh`
was run with the pinned Aptos checkout at
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`, cached registry archives, the
SP1 RV64 compiler, and the script's staged guest overlays. The operator
recorded an isolated target, `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`,
`CARGO_NET_OFFLINE=true`, and nice 10. It exited 0;
the log reports the release build completed in 6m20s, with compiler warnings.
The resulting ELF SHA-256 is
`7a314d5424fd5a9ec2426b9ae55742b96bee7c1bef139658dcff8ad3a1707e85`.
The compiler binary SHA-256 is
`5e5a4a4007baba753d22592a48271074f51a486c93f28a25eddbf794ed64880e`.
The ELF, full build log and operator-recorded manifest are retained at
`/Users/junhoyeo/ranvier-worktrees/proving-cost-executor-evidence-ed5ca60/`.
The isolated target was removed after copying the ELF. No guest execution,
verification key, proof, resource bound or fee result was produced.

A separate native `cargo test --offline --locked --lib proving_work_spec`
command at this same frozen revision exited 0 according to the operator; its
detailed output and exit receipt were not retained in the evidence bundle. A zero exit is not evidence of guest execution or finalization.
