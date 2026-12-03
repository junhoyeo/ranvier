# Local sponsored Alpha regression vector (not a proof)

`batch.bcs` contains two canonical signed transactions. `outputs.bcs` is the **complete** canonical `Vec<TransactionOutput>` from native serial execution, including writes and events, not a projection or a synthetic result. In [the source qualification](https://github.com/junhoyeo/ranvier/pull/108), two-worker Block-STM produced identical output bytes. `receipt.json` records the same two transactions' measured readback and commits to the setup, parent and final snapshots without checking those large files in. The framework bundle digest covers the Ranvier-branded package release; the framework digest covers installed module identities and bytecode. Neither digest alone identifies genesis.

| Agent sequence (signed → after) | Alpha requested / delivered (raw) | Result | Gas units × rao/unit − refund (rao) | Sponsor debit (rao) |
|---|---|---|---|---:|
| 0 → 1 | 17 / 17 | success | 1461 × 100 − 0 | 146100 |
| 1 → 2 | 84 / 0 | kept abort 204 | 7 × 100 − 0 | 700 |

Sponsor sequence remains zero. Gas is test `0x1::tao_coin::TaoCoin` (9 decimals, 1 raw = 1 test rao); service payment is `0xa11ce::fixture_alpha::Alpha`. No redemption, deposit, real wallet or network required.

## Verify

From this directory in the repository's Python environment (`cryptography` is a project dependency):

```sh
python verify.py
python -m unittest -v
# Optional: reproduce the native sponsored export following PR #108, then compare
python verify.py --export /path/to/export
```

The host reconstructs the exact local entry-function payloads and checks the frame tag, spec ID, chain 79, parent version/root, signed gas fields, both Ed25519 signatures per transaction, fee arithmetic, complete output digest and fixed receipt. It checks only this vector: it does not decode arbitrary Aptos BCS, authenticate keys against account inclusion witnesses, or independently derive state changes from writes. With `--export` it compares all seven native BCS artifacts, anchor and readback. A separately trusted native execution is the source of the reported state roots and accounting. The receipt commitment is SHA3-256 of ASCII `kind`, a zero byte, then the complete receipt object as UTF-8 compact JSON with sorted keys. It is a **host regression pin**, not a signed receipt, settlement commitment, or public proof.

The legacy AptosCoin batch starts with `RVABAT01` and commits to the upstream build pin. This vector starts with `RVRBAT01` and commits to a distinct execution spec. Running the branded batch through the native `--backend aptos` selector returned `batch does not match requested Aptos profile`. Never relabel the raw signed transactions as another genesis: their signatures bind chain ID and fee payer, **not** framework digest, genesis or parent root. Those are separate receipt/frame checks.

The [legacy SP1 precheck at f62edbf](https://github.com/junhoyeo/ranvier/blob/f62edbff5ccec6118a9738ae54d46dfcf1150815/proofs/signed-account-precheck/README.md) supports only `Script` + single-sender Ed25519. This fixture is `EntryFunction` + `FeePayer`, with `APTOS::RawTransactionWithData` signatures and no secondary signers. The legacy guest was deliberately **not run**. These files are potential inputs for a future fee-payer-aware guest. No SP1 execution, cycle benchmark, proof, authenticated state witness or validity claim is provided for these transactions.
