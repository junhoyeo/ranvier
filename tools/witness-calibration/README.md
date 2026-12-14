<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Witness-size calibration tools

Offline tools for the experiment feeding #309 item 1: how execution work
(PGU) changes with serialized witness size. They never run a VM, SP1, a node or
a chain call. They import no historical guest, ELF or exporter. They carry no
cost schedule; every output is descriptive and sets no cap, fee or admission
rule.

## Provenance

Ported from the closed #260 head `f44f3ca3`
(`test: prepare witness size calibration fixture`). The archived witness260
measurement comes only from two branches without a PR:

- `test/witness-replay-calibration` at `88b95ef43bfbb3853103e64152ae21beef9d27ee`
- `test/witness-replay-only` at `8e7890fde861c09b90e42c60c3483d1cdd1541fc`

`make_case.py`, `check_pair.py`, `preflight.py`, `compare_public.py` and
`read_probe.move` keep the #260 export schema, the 280-byte BCS `Case` layout,
the capture receipt framing and the public-value framing byte for byte. The
tools check those formats; the guest and exporter that produce the inputs are
not on main (see "Missing inputs"). Changes: the source generator rejects
reserved publishers (below) instead of pinning the lab account, and
`measure.py` is new.

## Files

| File | Purpose |
| --- | --- |
| `../generate_witness_size_sources.py` | Compose a new source tree: CLMM package, `defi_local::read_probe`, upgrade controls, rollback fixture, pinned staging package. Never overwrites; compiles nothing. Rejects publishers `0x0..0xf` and `0xa11ce`. |
| `read_probe.move` | `seed(owner, size)` writes a `Blob`; `check(owner)` reads it. |
| `make_case.py` | Build the 280-byte `Case` from an export (`transactions.bcs`, `outputs.bcs`, `manifest.json`, scope `witness-size-calibration-no-delayed-fields-lab`) and independent pins. Refuses on any mismatch. |
| `check_pair.py` | Check a pair of export directories (manifest, compiler record, readset, artifacts) against independent pins. Expects chain id 4, 2 transactions, 8 prerequisites, as recorded. |
| `preflight.py` | Check case, signed bytes, outputs, witness, observations, receipt and ELF against pins; copy them into a new private directory. |
| `compare_public.py` | Compare a guest public value with the one rebuilt from the pinned case, outputs and observations. |
| `measure.py` | Print secant slopes between fully pinned cells, by default for `pgu`; a second argument such as `clk` selects another integer field. Every field is required, none defaults to a clean control. |
| `tests/test_pipeline.py` | Offline synthetic positive and negative tests. |

Tests: `python3 -m unittest discover -s tools/witness-calibration/tests`.

## Pipeline and example commands

```
T=tools/witness-calibration
python3 $T/check_pair.py LEFT_EXPORT RIGHT_EXPORT --left-source-root ... (all pins required; see --help)
python3 $T/make_case.py --export EXPORT --out case.bcs --root HEX --version N \
  --signed-sha3 HEX --outputs-sha3 HEX --root-after-publish HEX --root-after-call HEX \
  --publisher HEX --caller HEX --pool-sha3 HEX --blob-bytes N \
  --max-signed-bytes N --max-output-bytes N --max-manifest-bytes N
python3 $T/preflight.py --case case.bcs --signed signed.bcs --outputs outputs.bcs \
  --bundle BUNDLE --elf guest.elf --out NEW_PRIVATE_DIR --case-sha3 HEX --witness-sha3 HEX \
  --witness-bytes N --observations-sha3 HEX --elf-sha256 HEX \
  --max-signed-bytes N --max-output-bytes N --max-observation-bytes N --max-elf-bytes N
# run the guest outside these tools (execute only), then:
python3 $T/compare_public.py --case case.bcs --outputs outputs.bcs --observations BUNDLE/observations.bcs \
  --public public.bin --case-sha3 HEX --outputs-sha3 HEX --observations-sha3 HEX \
  --max-output-bytes N --max-observation-bytes N --max-public-bytes N
python3 $T/measure.py cells.json
```

`BUNDLE` holds `witness.bcs`, `observations.bcs` and `receipt.bcs`. All hex
pins come from a source independent of the tool that produced the bytes.
`tests/test_pipeline.py` runs make_case, preflight and compare_public in
sequence on synthetic bytes, including mismatched pins.

## Protocol (retired lab formats)

1. Generate sources with the generator and the pinned staging source
   (`large_packages.move`, SHA-256 `442da1db...fdfae`). Compile with the pinned
   Move CLI (aptos 7.11.1) at the pinned framework revision.
2. Build cells that differ only in the seeded Blob size. Keep compiled modules,
   measured transaction bytes and Blob key identical. Record setup, roots and
   proofs, which will differ.
3. Pin and check: `check_pair.py`, `make_case.py`, `preflight.py`.
4. Measure PGU outside these tools (execute only, no proving). Repeat each cell
   to see spread. Put results in `cells.json` and run `measure.py`.
5. Run `compare_public.py` on the public value.
6. Report slopes with their confounders: different witness contents and roots,
   the post-execution Blob lookup, setup gas, host-side decoding. Do not add a
   slope to other whole-wrapper numbers.

## Scope of these tools

These tools check the #260 lab formats (the 280-byte `Case`, capture receipts,
the lab public framing) and compute secants. The retired lab guest and its
exporter are still not on main, so `make_case.py`, `check_pair.py`,
`preflight.py` and `compare_public.py` have no live producer.

The current-guest measurement lives in
[`qualification/witness-size`](../../qualification/witness-size/README.md): a
pinned ELF, signed workload cells on the pinned parent, execute-only runs and
controls. Its driver writes the `cells.json` that `measure.py` reads, and
`measure.py CELLS.json clk` reports the SP1 clock secants instead of PGU. See
its `RESULTS.md` for the numbers and their limits.

The only older numbers are the archived witness260 pair: 772,200 and
776,266 bytes, 239,482,675 and 239,724,163 PGU, a secant of 59.392031
PGU/byte. The cells differ in contents and roots, so it is confounded. The
test suite reproduces that secant from synthetic files of those sizes.
