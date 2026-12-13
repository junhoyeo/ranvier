<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Bind-work diagnostic (#290), one pinned candidate

A small, local, single-sample diagnostic. It changes no profile, spec, guest,
contract or production pin, and it approves no value, fee, subsidy or funding
source. Records name files by role, digest and length only.

## What it binds

`pins.json` fixes one fixture: the immutable-candidate profile (SHA3
`d924ba56…82f8`), the generic guest ELF, one 721,179-byte bind request, its
906-byte public values, and the two execute-only host binaries. These pins are
audited constants for this fixture, not general trust roots.

- `examples/bind_work_canonical.rs` (in `tools/v3-integration-native`) loads the
  profile through `TrustedProfile::from_bytes_owned` against a pinned SHA3, decodes the request
  and envelope with the repository `Request`/`Envelope` types (canonical re-encoding
  required), requires a `Bind` whose instance equals the context, checks the witness
  length against the profile cap, and calls the repository `evaluate_cost` plus
  `bind_work` against the budget. It executes nothing.
- `measure.py` checks every input against `pins.json` before running two execute-only
  hosts, and the public length (906) and digest after.
- `reconcile.py` cross-checks the meter record and the canonical decode with the pins and
  the profile files. It also requires the complete decoder result to match the
  committed reference for this one fixture. This is a consistency check on
  records, not an attestation that the supplied meter was produced by a host;
  rerun `measure.py` to reproduce the counters.

## Recorded result (`evidence/`)

| Item | Value |
|---|---|
| `global_clk` (two runs) | 74,394,552, identical |
| PGU (SP1 SDK estimate) | 85,603,213; 12,234 KECCAK_PERMUTE |
| Public values | 906 bytes, `d78c60f7…e453`, identical on all hosts |
| `evaluate_cost` (witness 720,702 B, no items, no deposits) | 171,299,264 = 85,535,726 + 119 x 720,702 |
| `bind_work` | 85,535,726 (equal to `batch_fixed` in this profile) |
| Total charged for the bind batch | 256,834,990 of a 1,500,000,000 budget |
| Observed PGU / total charged | 0.3333 |

These are facts about one fixture. The coefficients being equal and the ratio are
established; how much of the observed run belongs to which charge is not, and this
record makes no marginal-cost or double-counting claim.

Not in this record: prover time and memory, L1 gas and any money figure. The earlier
real proof timing and local-chain submit are in the
[integration ledger](../../docs/evidence/issues-283-296-integration.md#immutable-candidate-qualification),
as separate historical evidence, not inputs here.

`TrustedProfile` requires `bind_work > 0`, so this profile admits no zero value.
The system bind call's `FeeStatement::zero()` (a Move fee statement, in `v3_general.rs`)
is a separate matter from the abstract `bind_work` charge. No funding mechanism exists
or is proposed here.

## Reproduce

Run from the repository root with the generated VM inputs described in the
[native tool setup](../../tools/v3-integration-native/README.md#compile-check).
Set `ELF`, `REQUEST`, `EXECUTE_HOST`, and `GAS_HOST` to the local files listed
by digest in `pins.json`. The immutable fixture and these exact binaries are
required to repeat the execution. No chain or prover is required.

```sh
out="$(mktemp -d)"
python3 qualification/bind-work/measure.py "$ELF" "$REQUEST" \
  "$EXECUTE_HOST" "$GAS_HOST" "$out/meter.json"
cargo +1.97.1 run --locked --offline --manifest-path tools/v3-integration-native/Cargo.toml \
  --example bind_work_canonical -- proofs/general-move-v3/profile/profile.bcs "$REQUEST" \
  > "$out/canonical.json"
python3 qualification/bind-work/reconcile.py "$out/meter.json" "$out/canonical.json" \
  proofs/general-move-v3/profile "$out/report.json"
cmp "$out/meter.json" qualification/bind-work/evidence/meter.json
cmp "$out/canonical.json" qualification/bind-work/evidence/canonical.json
cmp "$out/report.json" qualification/bind-work/evidence/report.json
python3 -m unittest discover -s qualification/bind-work
```

CI builds the decoder and runs the unit tests on the committed `evidence/` and
profile. It does not rerun the guest without the retained ELF and request. Negative runs of the
example on this fixture (truncated request, flipped bind instance, profile with an extra
byte) exit 1 with `unexpected end of input`, `bind instance differs from context` and
`untrusted profile bytes`.

## Limits

One fixture, one sample. PGU is an SDK estimate, not time, money or a bound. Host
binaries are accepted by digest; their build provenance is not re-established here.
