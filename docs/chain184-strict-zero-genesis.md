# Chain 184 strict-zero genesis candidate

`chain184_strict_zero_genesis` adapts the local chain 83
`combined_genesis_boot` recipe. It uses chain ID 184 and explicitly disables
`AGGREGATOR_V2_DELAYED_FIELDS` (feature 36) in the default genesis feature
set. It checks the resulting on-chain feature value as well as the inherited
zero-supply, holding-store and deposit-initializer checks, plus checks for
specific known top-level authority resources. It does not audit all capabilities.
It requires the same guarded release bundle SHA3 and framework digest as the
chain 83 probe. It does not assert the chain 83 genesis root.

This is a local candidate, not an audited genesis, accepted head, proof, or
redeemable deployment. Nothing in this recipe authenticates
ancestry. A separate post-build process must audit the result before making a
manifest or pinning a root. Existing chain 184 fixtures, proofs and profile
pins must not be assumed valid for this genesis; regenerate and qualify them.
The chain 83 bundle is the only local recipe currently identified; obtaining
its exact bytes is a prerequisite, not a claim that they are distributed here.

Build the guarded release bundle with the materializer and framework recipe in
[`taocoin-combined-experiment/README.md`](../move-profiles/taocoin-combined-experiment/README.md).
The local measurement used Rust 1.90.0, the dev profile and this executor
lockfile. From `crates/ranvier-aptos-executor`:

```sh
cargo +1.90.0 run --locked --offline --example chain184_strict_zero_genesis -- /absolute/path/to/guarded-release-bundle.bcs /absolute/path/to/new-output-directory
```

The output directory must not already exist. On success it contains
`parent.bcs`, a version-zero canonical parent snapshot. The process prints
`features_sha3` and `gas_sha3` over the exact on-chain BCS state value bytes,
`framework_digest`, and the state `root`, input `bundle` SHA3 and serialized
`parent` SHA3. Capture stdout and retain the exact bundle and source revision.
An error may leave a newly created incomplete directory; choose another fresh
path rather than treating it as output. No manifest is produced.

Reproduce independently with identical source revision, lockfile, native build
configuration, toolchain and exact bundle bytes, writing to a fresh directory.
Compare `parent.bcs` byte for byte and all printed values; then independently
verify the state and audit the intended profile. Assertions identify expected
inputs and contents only; they do not establish security or deployment approval.

## Local measurements

Two local runs of the builder before the addition of digest assertions produced
identical output, as reported by the qualification operator. The following
values are local measurements, not an independent audit or ancestry evidence:

- Genesis root: `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`
- Parent BCS SHA3: `927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923`
- Features state-value SHA3: `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316`
- Gas state-value SHA3: `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc`

The builder now asserts these values before writing `parent.bcs`. A subsequent
local rebuild and run passed those assertions; this is not an independent audit.

## Production-feature module diagnostic

The separate `tools/genesis-module-audit` Cargo graph was checked locally with
`cargo +1.90.0 tree --locked --offline -e normal,build,features -i aptos-vm`;
the output showed no `testing` feature. The JSON report does not attest the
build graph. The diagnostic uses pinned genesis and post-genesis verifier
configurations, checks module
bytes against the release bundle, direct verification, dependency and friend
graphs, native-name membership, ordered package staging and effective loader
bytes. It checks the hash of each verifier config and runs three narrow
negative controls. `evidence/chain184-production-module-audit-draft.json`
records a local run over 162 modules, including the exact configuration bytes
and module hashes. The process intentionally exits nonzero after producing
that diagnostic; it is not a certificate or admission gate. The historical
report records the earlier source revision of this tool; its source hash is
preserved in that report. A distinct run for the `f2c30c9` v3 candidate is
recorded in `evidence/chain184-v3-production-module-audit-draft.json` and
requires the explicit `--v3-f2c30c9` argument in the current tool. The
`f2c30c9` candidate was superseded
by #222 source `68c1c76`; its results do not authenticate the new profile.
It is equally noncertifying. The later `68c1c76` v3 run is in
`evidence/chain184-v3-68c1c76-module-audit-draft.json`, selected with `--v3`.
The diagnostic used the MRB from `ranvier-chain184-v3-f58c78c`; a separate
`68c1c76-repro` MRB had the same SHA3. This establishes byte equality, not
source-to-bundle provenance. Both parent runs were reported to use the
`68c1c76` builder; independently review that provenance. The result remains
noncertifying. The secondary candidate is separately selected by
`--v3-secondary`; its noncertifying summary is
`evidence/chain184-v3-secondary-module-audit-draft.json`. The prepared
`--v3-feature-off-800842e` selector for historical #222 was not run and has no
claimed result. Run from the repository root with the exact candidate inputs:

```sh
cd tools/genesis-module-audit
cargo +1.90.0 run --locked --offline -- /absolute/path/to/parent.bcs /absolute/path/to/guarded-release-bundle.bcs
```

The missing-dependency control exercises the local pre-link resolver, not the
upstream linker. Native-name membership is not ABI or behavioral verification.
Package staging does not reproduce initialization or every publication write.
The executable hash and source revision in the report are observations, not a
reproducible-build attestation. Production native implementation identity,
loader parity and independent build/source verification remain open.

## Test-feature module verification diagnostic

`draft_genesis_module_audit` is an experimental, deliberately non-certifying
check. It pins the exact parent and bundle bytes and emits a diagnostic module
hash list and runtime VM configuration only after its coded checks. It always
exits nonzero and must not authorize deployment. Run it from the executor
crate with the exact generated parent and bundle:

```sh
cargo +1.90.0 run --locked --offline --example draft_genesis_module_audit -- /absolute/path/to/parent.bcs /absolute/path/to/guarded-release-bundle.bcs
```

On one local run it reached
its final noncertificate marker after checking 162 modules. Altered parent and
bundle bytes were rejected before the report. The package-order loading path,
special modules, native binding, and parity with production loading are not
qualified. The example is built with `aptos-vm/testing`, which enables a test
native registry; a production audit needs a separately verified production
build and native implementation identity. VM configuration bytes alone do not
identify that registry.

Before any funded deployment, independently rebuild the genesis and audit all
module bytes under the exact production verifier and native implementation,
including dependency, friend and cycle rules; bind those identities to the
profile. Verify every later publish and configuration transition or prohibit it.
Proofs must start at that root or establish authenticated ancestry from it.
The current vault constructor's genesis root remains caller-supplied for local
tests. It is not a production genesis pin, and a production profile remains
blocked until the audit and an independently reviewed fixed pin exist.
