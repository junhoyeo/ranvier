# CLMM signed warm-batch diagnostic

Scratch experiment, no proof or production settlement/admission. Uses a
caller-provided root; assumes, but does not establish, parent module verification
and verifier-config provenance. It marks all authenticated parent witness
module hashes as already verified. It rejects output module writes, which does
not prove intra-range publication was verified. See warm guest EXPERIMENT.md.

1, 10 and 100 signed X-to-Y swaps share an initialized parent, input amount 10,
same witness and exact signed transaction prefixes with sequential nonces.
Balances and price evolve; these are not identical states. The native fixture
checks each success and confirms no initialized tick crossings and unchanged
tick/bitmap rows. Guest sequential block execution returns the entire output
vector, byte-equal to native in all cases. SP1 mock execute with gas metering,
not a proof; single run per size; gas and cycles include all this guest's input,
witness, signature, VM and output work, not a settlement statement.

| N | gas (PGU) | cycles |
|---:|---:|---:|
| 1 | 44434888 | 39298383 |
| 10 | 131033422 | 143578427 |
| 100 | 1002442519 | 1190459940 |

The 1-to-10 and 10-to-100 slopes are 9,622,059 and 9,682,323 PGU per swap;
cycles slopes 11,586,672 and 11,632,017. A straight line between N=1 and 100
has intercept 34,758,043 PGU / 27,670,488 cycles and slope 9,676,845 PGU /
11,627,895 cycles per swap. These are descriptive endpoints, not independently
instrumented fixed cost or a universal fee; changing state and encoding length
can affect the fit. Results omit settlement, accepted-root binding, verified
module provenance/config, publish semantics and proof cost.

Root `9224c7dde14ec60311363eda1339277866f89400fdaebfdc08b9386cb607168e`;
ELF SHA256 `9d1d8b16d77932725ee4902ff1712fa657d1dbc8881ac2c8b6cf327eda5305fe`.
Original raw artifacts and manifest are in `scratch-artifacts/batch/`; compact
hash manifest is `evidence/batch-manifest.json` in the integration handoff.

Security discussion: see `proofs/clmm-signed-warm/EXPERIMENT.md`.
