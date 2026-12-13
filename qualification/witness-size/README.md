<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Witness-size cells on the current generic v3 guest (#309 item 1)

This procedure measures how the execution cost of the **current** generic
serial Move guest changes with the size of the sparse witness. It executes the
guest; it never proves, signs for a chain, contacts a node or changes a profile,
a setter or a limit. Results are descriptive. No coefficient, cap or fee follows
from them. The numbers live in [RESULTS.md](RESULTS.md).

The older tools in [`tools/witness-calibration`](../../tools/witness-calibration/README.md)
check formats and compute secants. They run no VM. This directory adds the part
they were missing: a pinned guest, a real signed workload on the pinned parent
and an execute-only run of both.

## Fixed inputs

| Input | Pin | Where the pin comes from |
| --- | --- | --- |
| Guest ELF | SHA-256 `4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef` | `proofs/settlement-aggregator/child_identity.rs` |
| Parent state | genesis root `cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9`, `parent.bcs` SHA-256 `27536e99eb15e968d033c5581a48dbf34d8b9ec91f58fdfb79581417fc68f0e3` | [integration ledger](../../docs/evidence/issues-283-296-integration.md#immutable-candidate-execution) and the retained build |
| Profile | `proofs/general-move-v3/profile/profile.bcs`, SHA3-256 `d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8` | `profile-sha3.bin`, compiled into the ELF |
| Aptos CLI | 7.11.1, SHA-256 `d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1` | [generic guest README](../../proofs/general-move-v3/README.md) |
| Framework sources | the 293 files of the qualified candidate (`source-sha3.json`) | materializer output compared with the retained manifest |
| Hosts | SP1 6.10.0 `proofs/execute-host` and `proofs/proving-gas-host` | built from this checkout, release profile; their hashes are recorded in [RESULTS.md](RESULTS.md) |
| Retained runner | `recursive-aggregation-runner`, SHA-256 `fa9abd8ac4fa06cbedf2df83568b6c27c8bea69bb2809e9e759cb1ce10c00cbb` | `qual/bin/pins.sha256` in the retained evidence (read only); compare with `shasum -a 256` before use |
| Retained native tool | `ranvier-v3-integration-native`, SHA-256 `859f9c88fe2773d5d28e00e17e4ddcf14463639f87a62a3735f4e58a03d62d8c` | `qual/bin/pins.sha256` in the retained evidence (read only); compare with `shasum -a 256` before use |

The ELF is the retained qualified child. A fresh rebuild is **not** byte
identical to it (see the generic guest README), so this procedure takes the
retained file and refuses any other hash.

## What the cells hold constant

All cells use the same signer, module bytes, signed measured transaction, parent
version, number of setup transactions and batches, envelope and ELF.
The measured batch is one signed `witness_probe::read`, which loads two seeded
resources and writes nothing to them. A cell is defined by how many bytes the
setup transactions seeded, never by a different workload.

Per cell the example `witness_size_cells` runs, through the production
`v3_general` path, with full-state execution, sparse export, sparse replay and an
equality check on every step:

1. bind, then one funding deposit;
2. publish `witness_probe` (sequence 0);
3. 24 setup batches of one `seed_left` or `seed_right` transaction each
   (sequences 1 to 24). The chunk size is the only knob. Two resources are used
   because one write may not exceed 1 MiB;
4. the measured batch: `read` at sequence 25.

The measured batch is also executed on the plain full state with the real witness
length. That gives a **cold reference** of the 906 public bytes that does not use
the witness. It is the same executor, so it checks the witness path and not the
implementation. The retained native tool and the RV64 guest are the other checks.

The generator refuses a parent that is not the profile's genesis (state
commitment, version and file hash) and checks that the measured read writes no
seeded resource.

## What still differs between cells (confounders)

These are measured and reported, never hidden:

- the witness bytes themselves, hash by hash, and the pre-state root;
- the seeded values and the setup transactions' arguments, sizes and fees;
- execution and I/O gas of the measured read (it loads more bytes), and therefore
  the model cost in the public values;
- the predecessor hash and the old boundary counters (they carry setup fees).

The witness row and proof-node counts are identical because the key set is
identical, so the witness grows by exactly the seeded bytes (each cell file
records this).

## Procedure

Run from the repository root. Set `EVIDENCE` to the read-only retained local
fixture directory (layout below), and use new directories for all outputs.
The qualified ELF, parent, and host binaries are not bundled with this tool.

```sh
set -eu
: "${EVIDENCE:?Set EVIDENCE to the retained fixture directory}"
ELF=$EVIDENCE/qual/bin/ranvier-general-move-v3
PARENT=$EVIDENCE/genesis-immutable-a/genesis/parent.bcs
RUNNER=$EVIDENCE/qual/bin/recursive-aggregation-runner
RETAINED_NATIVE=$EVIDENCE/qual/bin/ranvier-v3-integration-native
APTOS_CLI=$EVIDENCE/tools/aptos-7.11.1/aptos
APTOS_SOURCE=$HOME/.move/https___github_com_aptos-labs_aptos-core_git_e33e3c1b9e8c4780b488df66fed58ee990de8b16
REGISTRY_CACHE=$HOME/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f
RUN_DIR=/path/to/new-run-dir; mkdir "$RUN_DIR"
export CARGO_TARGET_DIR=/path/to/target CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
W=qualification/witness-size

# 0. Prepare the gitignored inputs as in the generic guest README, then materialize the sources.
python3 proofs/general-move-v3/prepare_overlays.py "$APTOS_SOURCE" "$REGISTRY_CACHE"
python3 tools/materialize_v3_integration.py --upstream "$APTOS_SOURCE" --out "$RUN_DIR/sources" --prepare-host

# 1. Check every pin, then compile the probe next to the framework tree.
python3 $W/run_cells.py pins --elf "$ELF" --parent "$PARENT" --profile proofs/general-move-v3/profile/profile.bcs \
  --aptos "$APTOS_CLI" --sources "$RUN_DIR/sources" --retained-source-sha3 "$EVIDENCE/genesis-immutable-a/sources/source-sha3.json" \
  --elf-sha256 4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef \
  --parent-sha256 27536e99eb15e968d033c5581a48dbf34d8b9ec91f58fdfb79581417fc68f0e3 \
  --profile-sha3 d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8 \
  --aptos-sha256 d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1 --out "$RUN_DIR/pins.json"
python3 $W/run_cells.py compile --aptos "$APTOS_CLI" --sources "$RUN_DIR/sources"
PKG=$RUN_DIR/sources/witness-probe/build/WitnessSizeProbe

# 2. Build the cell generator and the execute-only hosts (release, SP1 is slow otherwise).
cargo build --locked --offline --manifest-path tools/v3-integration-native/Cargo.toml --example witness_size_cells
cargo build --locked --offline --release --manifest-path proofs/execute-host/Cargo.toml
cargo build --locked --offline --release --manifest-path proofs/proving-gas-host/Cargo.toml
CELLS=$CARGO_TARGET_DIR/debug/examples/witness_size_cells
EXEC=$CARGO_TARGET_DIR/release/ranvier-guest-execute
GAS=$CARGO_TARGET_DIR/release/ranvier-proving-gas-host
PROFILE=proofs/general-move-v3/profile/profile.bcs

# 3. Cells: the smallest seeded state, a middle one and one fitted to the exact witness cap.
CAP=2097152
"$CELLS" cell "$PARENT" "$PROFILE" "$PKG" "$RUN_DIR/cell-a" 1
BASE=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['measured']['witness']['bytes'])" "$RUN_DIR/cell-a/cell.json")
"$CELLS" cell "$PARENT" "$PROFILE" "$PKG" "$RUN_DIR/cell-b" $(( (CAP - BASE) / 2 / 24 )) --controls
"$CELLS" cell "$PARENT" "$PROFILE" "$PKG" "$RUN_DIR/cell-c" $(( (CAP - BASE) / 24 - 100 )) --fit-witness "$CAP" --over-cap
```

Cell a seeds one byte per chunk. Cell b seeds about half of what cell c needs.
Cell c resizes only its last chunk so that the measured witness has exactly
2,097,152 bytes, the configured cap. `--over-cap` records a separate state with one more seeded byte,
a different pre-state root and a witness of 2,097,153 bytes. `--controls` writes the omitted and extra
opening variants.

```sh
# 4. The same measured batch through the retained qualified native tool: bytes must be equal.
for c in a b c; do
  python3 $W/run_cells.py cross --cell "$RUN_DIR/cell-$c" --native "$RETAINED_NATIVE" --profile "$PROFILE" --out "$RUN_DIR/cross-$c"
done

# 5. Execute-only on the exact ELF, twice per host program. Every run must equal the cold reference.
for c in a b c; do
  python3 $W/run_cells.py guest --cell "$RUN_DIR/cell-$c" --elf "$ELF" --runner "$RUNNER" \
    --execute-host "$EXEC" --gas-host "$GAS" --out "$RUN_DIR/rv64-$c"
done

# 6. Controls: every variant must make the guest exit nonzero and write no public file.
for c in b c; do
  python3 $W/run_cells.py controls --cell "$RUN_DIR/cell-$c" --elf "$ELF" --execute-host "$EXEC" --out "$RUN_DIR/controls-$c"
done

# 7. Match each RV64 record to the request, public values, witness, and installed
#    probe of its cell. Require a common ELF, profile, signed read and parent
#    version. Then write the table and descriptive secants.
python3 $W/run_cells.py report --probe "$RUN_DIR/sources/witness-probe/probe.json" \
  --cell a="$RUN_DIR/cell-a=$RUN_DIR/rv64-a" --cell b="$RUN_DIR/cell-b=$RUN_DIR/rv64-b" \
  --cell c="$RUN_DIR/cell-c=$RUN_DIR/rv64-c" --cells-json "$RUN_DIR/cells.json" --table "$RUN_DIR/table.md"
python3 tools/witness-calibration/measure.py "$RUN_DIR/cells.json" pgu
python3 tools/witness-calibration/measure.py "$RUN_DIR/cells.json" clk
```

A rerun into a new directory must reproduce every request, witness, public-value
and `pre-parent.bcs` byte, and every PGU and clock figure. [RESULTS.md](RESULTS.md)
lists the hashes to compare. The hosted workflow is configured to build the cell
generator and run the Python unit tests. It does not fetch the private inputs
or run the retained guest.

Offline tests: `python3 -m unittest qualification/witness-size/test_run_cells.py`.

## Controls

The profile limits are never changed. A control only changes the request. The
exporter limit is raised only to write the cap + 1 request.

| Control | Built by | Expected |
| --- | --- | --- |
| Witness at the cap | cell c, exactly 2,097,152 bytes | accepted, public bytes equal the reference |
| Witness over the cap | the same recipe as cell c with the last chunk one byte larger (a different seeded state and root), exporter limit raised to cap + 1 for this request only | native `witness cap`, and `LimitExceeded` from the cost policy's witness limit; the generator asserts both texts and that the two caps are equal |
| Omitted opening, read-only key | row removed from a valid witness | rejected |
| Omitted opening, written key | row removed from a valid witness | rejected |
| Extra opening of an existing key | valid row added | `unused witness row` |
| Extra opening of an absent key | valid absence proof added | `unused witness row` |

Native rejections are recorded with their text, and the generator asserts the
expected text for each opening variant. RV64 gives an exit status and no public
bytes; no rejection cause is claimed for it. These are ordinary validity checks
of well-formed requests.

## Limits

- Execute-only: no proof, proving time, memory peak or monetary cost.
- One workload shape, one signer, one module, one profile and one ELF.
  The result is not a bound for other row counts, depths, value shapes or paths.
- The setup chain is native only. Its steps check full-state and sparse parity,
  but they were not run through the guest and carry no authenticated parent.
- The context words (chain word, vault, queue, instance, anchor) are local
  constants, not a live L1 deployment.
- The cap is demonstrated at the configured value. No new cap or coefficient is
  proposed or implied.
