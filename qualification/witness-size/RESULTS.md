<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Witness-size cells: recorded run (#309)

**Scope.** One local run at `ad4ddbdd` on 2026-12-14. It executes the retained
qualified generic guest and does not prove anything. The figures are descriptive.
They are not a cost schedule, a coefficient, a cap or a bound, and no value here
is proposed for the execution spec. See [README.md](README.md) for the method and
[POLICY-REVIEW.md](POLICY-REVIEW.md) for the #251 evaluation.

## Kinds of evidence in this record

| Kind | In this record |
| --- | --- |
| Historical | The archived witness260 pair (59.39 PGU/byte, lab AMM guest), quoted for comparison only |
| Local VM | Native full-state execution, sparse export and sparse replay of every batch, aarch64 macOS, debug build, Rust 1.97.1 |
| Exact RV64 | SP1 6.10.0 execute-only on the retained ELF (full hash below), three host programs on one machine |
| Real proof | None |
| Authenticated finality | None. The parent is the retained genesis state. The setup chain was executed natively and never submitted anywhere |

## Pinned inputs and tools

All hashes are SHA-256 unless marked. Every file below is the one that ran. A
`shasum -a 256 -c` manifest with the same values and the local paths is kept with
the audit notes, not in the repository.

| Item | Value |
| --- | --- |
| Checkout | `ad4ddbddaf73aa38394ee9e8ac88f36175136307` (main after #331) |
| ELF (retained) | `4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef`, equals `child_identity.rs` |
| Parent (retained `parent.bcs`) | `27536e99eb15e968d033c5581a48dbf34d8b9ec91f58fdfb79581417fc68f0e3`, genesis root `cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9` |
| Profile `profile.bcs` | `371d7bdd85faa4df680a1df1e5d268d10d872c3c38983df34062e9f60aa5ccaf`; SHA3-256 `d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8`; witness cap 2,097,152 bytes |
| Aptos CLI 7.11.1 | `d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1` |
| Framework sources | 293 files, equal to the qualified candidate's `source-sha3.json` |
| Probe module `witness_probe.mv` | 662 bytes, `769f9d6b6f80c0515d1188f039ce5dc1cbe0af31e544194d17191585106f27e4`; SHA3-256 `7da871de91102d98248f34f6bbca0dfea36a32ba4bccf2c52214cbc69456e9cd`; two independent compiles are byte identical |
| Probe `package-metadata.bcs` | `4557441eb51b0e71c2e6bfb0e09cbd0b55079d50c5de80bbde0536bb753ec4ee` |
| Signer | public test seed `0x5c`, address `0x8d14e0469a2da488c525deaa22b266c35a4824b8057d9e91d970d115e3318210`; the Rust example and an independent Python derivation agree |
| `witness_size_cells` (debug example) | `ef001dec59e0b6fc5b7b4563d38df933112cee400edff10c399f6cdf41cfdf29`, used for the recorded repeat that checked the profile-bound genesis and exact cap. The reporter now also checks the installed probe digest and RV64 record identities. An earlier build before the generator's added assertions (`e6b1d6879368ae86a136db27c5c31ecb15089e81582c77bbe203c54f3fc91c88`) wrote byte-identical cells |
| `ranvier-guest-execute` (release) | `3c8374df823fe4ad72ea31c0dddc9ac9cbcf5fc46bf39f7b3776e9c46c9564a7`. The build was reused from an identical source tree built by another session, not rebuilt by this run; the hash equals the #331 record |
| `ranvier-proving-gas-host` (release) | `7ac6e9cb2ff5690b3258a56f597ad09a175201cc986df340b45c938c3c90dfff`, built from this checkout |
| Retained runner `recursive-aggregation-runner` | `fa9abd8ac4fa06cbedf2df83568b6c27c8bea69bb2809e9e759cb1ce10c00cbb` |
| Retained native tool `ranvier-v3-integration-native` | `859f9c88fe2773d5d28e00e17e4ddcf14463639f87a62a3735f4e58a03d62d8c` |
| Machine | Apple M1 Max, macOS 26.2, Rust 1.97.1; load average above 70 from other sessions (it changes run time, not results) |

## Cells

Every cell has the same signer, module, signed read (251 bytes, SHA3-256
`d36caac65d3abb731f415879c9f6e8938765dcbc8596f7a4f10278342d4bc3a9`, sequence 25),
envelope (257 bytes), batch height 28 and parent version 27, after the same bind,
deposit, publish and 24 seed batches. Only the bytes the setup transactions seeded
differ.

| Cell | Seeded bytes | Chunk bytes | Witness bytes | Rows | Proof nodes | Read exec / IO gas | Setup gas (publish and seeds) |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| a | 24 | 1 | 726,911 | 181 | 1,697 | 3 / 2 | 3,194 |
| b | 685,104 | 28,546 | 1,412,043 | 181 | 1,697 | 3 / 105 | 279,047 |
| c | 1,370,213 | 56,993 (last 59,374) | 2,097,152 | 181 | 1,697 | 3 / 208 | 554,909 |

The witness grows by the seeded bytes plus length prefixes. From b to c both grow by
685,109 because no prefix changes width. From a to b the witness grows 52 bytes more
than the seeded bytes (685,132 against 685,080). Two kinds of length prefix account
for the 52: each of the 24 chunks has a 3-byte prefix instead of 1 (48 bytes), and
each of the two seeded values has a 3-byte length prefix in its row instead of 1
(4 bytes).

The 163 module rows (684,008 bytes) are the same in every cell. They are 94% of
cell a's witness, 48% of cell b's and 33% of cell c's, so the constant module bytes
dominate the base and the slope below is over the seeded value bytes only.

The generator refuses a parent that is not the profile's genesis (state commitment,
version and file hash), and checks that the measured read writes no seeded
resource.

The 906 public bytes of the three cells agree in 34 of their 44 decoded fields,
including the spec digest, chain words, heights, versions, counts, DA commitment,
forced cursor, anchor, supply and deposit counters. They differ in ten: the
predecessor, the pre-state and post-state roots, the outputs hash, the old and new
fee counters (`feeAccountTransferred`, `escrowDeposited`), `gasUsedTotal` and
`provingCostTotal`. These are the confounders that cannot be removed:

- **Root.** Different state gives a different root and different sibling hashes.
- **Contents.** The two seeded rows have different lengths. Their bytes are all `0x07`.
- **Setup.** The 24 setup transactions carry chunks of different sizes and pay
  different fees. Setup gas is not part of the measured batch, but its fee counters
  appear in the public values.
- **Gas.** The read loads more bytes, so its I/O gas rises (2, 105, 208). The model
  charges I/O gas separately from witness bytes. See "Model check".

## Execute-only results

Each cell ran twice on each of the three host programs, on one machine. Both
repeats gave the same PGU and clock. Every run's 906 bytes equal the cell's cold
full-state reference and the sparse native result. The cold reference does not use
the witness but runs the same executor, so it checks the witness path and not the
implementation. The retained qualified native tool rebuilt the same request and
public bytes from the cell's pre-state, context and envelope.

| Cell | Witness bytes | PGU | `global_clk` | Keccak permutations | Model `provingCostTotal` | Model / PGU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| a | 726,911 | 135,969,459 | 125,397,646 | 12,881 | 262,824,633 | 1.93 |
| b | 1,412,043 | 194,663,705 | 183,092,438 | 17,919 | 365,172,259 | 1.88 |
| c | 2,097,152 | 253,776,048 | 239,414,423 | 22,957 | 467,517,148 | 1.84 |

Secants over witness bytes:

| Pair | Δ witness bytes | Δ PGU | PGU per byte |
| --- | ---: | ---: | ---: |
| a → b | 685,132 | 58,694,246 | 85.67 |
| a → c | 1,370,241 | 117,806,589 | 85.98 |
| b → c | 685,109 | 59,112,343 | 86.28 |

| Pair | Δ witness bytes | Δ clock | Clock per byte |
| --- | ---: | ---: | ---: |
| a → b | 685,132 | 57,694,792 | 84.21 |
| a → c | 1,370,241 | 114,016,777 | 83.21 |
| b → c | 685,109 | 56,321,985 | 82.21 |

The three PGU secants lie within 0.8% of each other. Over this range the cost is
close to linear in witness bytes for this workload. The only syscall count that
changes is `KECCAK_PERMUTE`: +5,038 between a and b and again between b and c.
That is about one SHA3-256 pass over the added bytes (5,038 blocks of 136 bytes is
685,168 against 685,132 added bytes; the difference is block rounding).
The other counts (`ED_ADD` 1,562, `ED_DECOMPRESS` 4) are equal in all cells.

Both PGU and clock figures are repeatable. Three regenerations of all three cells in
new directories reproduced every request, witness, public-value, envelope, context
and `pre-parent.bcs` byte, and every PGU and clock figure. The last one used the
final example source, rebuilt on the current checkout.

## Model check

`provingCostTotal` in the public values equals independent arithmetic from the
pinned coefficients in all three cells:
`F + A + B*251 + W*witness + C_exec*3 + C_io*io_gas`
with F = A = 85,535,726, B = 4,518, W = 119, C_exec = 1,237,514, C_io = 202,106.

Over a to c the model rises by 149.38 PGU per witness byte (119 for `W` and 30.38
for the I/O gas the read is charged). The measured rise is about 86. The model is
1.84 to 1.93 times the measured PGU in these cells.

This cannot split `W` from `C_io`. Every seeded byte is both a witness byte and an
I/O-charged byte, so the two terms move together. Only their sum is compared.

## Controls

Cap, with the profile limit unchanged (2,097,152 bytes in both `witness.max_bytes`
and `max_batch_witness_bytes`):

- Cell c has exactly 2,097,152 witness bytes. It is accepted natively and on RV64.
- The over-cap request is the same recipe with the last chunk one byte larger. It
  comes from a different seeded state with a different root, not from cell c with a
  byte appended. Its openings are valid, and the exporter limit is raised for this
  one request only. Natively `execute` rejects it with `witness cap`, and the cost
  policy rejects the same length with `LimitExceeded` (it accepts exactly the cap).
  The generator asserts both texts and that the two caps are equal. RV64 exits with
  status 1 and no public bytes; no rejection cause is claimed for RV64.

Omitted and extra openings on cell b. The generator asserts that each is rejected
natively with the text below (the sender-account case is a VM discard, not a witness
check). On RV64 each exits with status 1 and no public bytes; no cause is claimed:

| Variant | Native rejection |
| --- | --- |
| omitted seeded row | `state witness read was missing` |
| omitted sender account | `ordinary discard or discard effects: UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION` |
| extra existing key | `unused witness row` |
| extra absent key | `unused witness row` |

These are validity checks of well-formed requests. The cap is checked after the
request has been decoded. Input-size validation should come before expensive
decoding (`PROVING-COST-BOUND.md` already notes that the guest reads its input
before any length check). Changing the guest would change the ELF and the child key
and would need requalification. No production change is made here.

## Historical comparison

The archived witness260 pair (772,200 and 776,266 bytes, 239,482,675 and 239,724,163
PGU, 59.39 PGU/byte) came from a different guest, workload and setup, and its two
cells are only 4,066 bytes apart with different roots. The cells here are 685 KB
apart on the current guest and span the admitted range. Do not treat 59.39 and
85.7 to 86.3 PGU/byte as one slope.

## Limits

- Execute-only. No proof, proving time, memory peak or money. PGU is the SP1 SDK
  estimate. All runs warn about the insecure random number generator.
- One workload shape. Row count (181) and proof nodes (1,697) are the same in every
  cell, so the slope covers value bytes inside existing rows only. It says nothing
  about rows, proof depth, absence openings, module rows, write-heavy batches, other
  authenticators or failure paths.
- One machine, one ELF, one profile, one signer. The ELF is the retained file; a fresh
  rebuild is not byte identical, so none of this transfers to a rebuild without a rerun.
- The setup chain is native only. Its steps check full-state and sparse parity but
  were not run through the guest. The context words are local constants.
- No coefficient, schedule or upper bound is proposed. `W`, `C_io` and the cap stay
  owner decisions that need more shapes than this one. Do not use the figure of about
  86 PGU per witness byte as a schedule value.

## Hashes for a rerun

Compare these after rerunning the procedure into a new directory.

| Cell | `request.bcs` SHA-256 | Public values SHA-256 | Witness SHA3-256 | Pre-state root |
| --- | --- | --- | --- | --- |
| a | `95cdb5c9551c9da03ed9e948c14ef632779f09a211526a746681cd573209442c` | `2ca7e1946f0637d55630b8c1f083deab3b7aff9f6ff20f17fe3f481e89f5ce3f` | `fa0b2b6d8fc099d2f7799f5f109bd99c642873518edc7a1362e4af378a29a2ea` | `cce9df9958f0866a7133794cd5cd6de9ebe3a26b54acb7742786fda218e36189` |
| b | `30c4df4000f9e013b2c0d220a143aec88a162d03d954bcf890adc6ec3fc5ef18` | `f28e71547709f635fbfc058210885bdcc6a4e3ae05a6544e37e8bea0aa3f9529` | `dd6f3602e88709c83b41a6ef7de9e52e6c1f0a604f47700666dc6b55c9692a3d` | `f7a1ee9640616930c99cb22d5ea08d2f8c4e6d4eee34afdea9d2cef46f60237a` |
| c | `d403a649678dfe1086a3ec0e993415a311f06a41fe0651d3fdbcbdfa6cde26a2` | `a02c2a1611f7495ceec7bd279b33d47522ad60db07ce3f669069c328da0ab36e` | `22cd5f0f78ef66cf2850864923f176322acd64e58be0747c50e8e9763c8c3209` | `4e76e137e030b548d3a36cc9ad7f6c848e7b6c40a26db18a78f770570e066d29` |
