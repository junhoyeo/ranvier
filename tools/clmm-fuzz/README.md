# CLMM model replay

This development harness replays an independently written Python integer model against the Move pool. It is not an audit, proof, or exhaustive equivalence result. The model and vectors live in `tools/clmm-reference`; the Move corpus is generated, test-only code.

## Regenerate and run

After the reference-model files from #201 are present in the checkout, run from the repository root with Python 3.12 and Aptos CLI 7.11.1:

```sh
python3 tools/clmm-reference/generate.py --seeds 1,2,3 --steps 18 --output /tmp/clmm-reference-vectors.json
cmp /tmp/clmm-reference-vectors.json tools/clmm-reference/vectors.json
python3 tools/clmm-fuzz/emit_move.py tools/clmm-reference/vectors.json /tmp/clmm-fuzz-vectors.move
cmp /tmp/clmm-fuzz-vectors.move move-packages/ranvier-clmm/sources/fuzz_vectors.move
aptos move test --package-dir move-packages/ranvier-clmm --dev --skip-fetch-latest-git-deps
aptos move compile --package-dir move-packages/ranvier-clmm --skip-fetch-latest-git-deps --save-metadata
```

Compiling the whole corpus takes about 37 GB of memory. CI tests it in six parts of about 9 GB: with a third argument
such as `2/6`, `emit_move.py` writes only that part of the tests.

The generator reports selected and excluded model-only cases. Each of three test wallets receives 100,000,000,000,000,000 units of each uncapped local fixture asset. Three wallets total 300,000,000,000,000,000 units per asset, below the u64 maximum. This is fixture funding, not an economic assumption or backed asset.

## Current corpus and checks

Seeds 1, 2 and 3 cover four fee tiers. There are 95 fresh-pool cases: 17 success cases and 78 terminal-abort cases, containing 1,191 model operation records (442 swaps, 427 mints, 210 burns and 112 collections). The emitter adds 78 separately tested success prefixes, for 173 Move tests. The 95 cases contain 921 reference swap-step records; prefix tests replay some records again. One synthetic initial fee-wrap case is marked model-only and explicitly excluded because this harness cannot inject its initial state. Existing isolated wrapping unit tests are not a substitute for differential replay of that case.

After every successful operation the replay compares return amounts, price, tick, active liquidity, global fee growth, reserves, all known positions and checkpointed debt, and initialized endpoint gross/net/outside growth. It checks price/tick consistency, active liquidity against positions, zero net sum, and reserve coverage of booked owed amounts, uncheckpointed fees, and round-down burnable principal. It reconstructs complete bitmap masks from position endpoints and checks all 256 aligned table slots in each word touched by those endpoints, including words cleared after burns. The checks do not enumerate arbitrary untouched words or unaligned ghost rows. They reuse production price/principal/inside-growth functions for some invariants; the independent model comparisons provide a separate reference, not a formal proof.

The emitter passes each model-supplied remaining amount to `swap_math::compute_swap_step` and compares the returned price, input, output and fee. It independently reconciles remaining amounts, validates model trace continuity and checks its totals; the Move step function does not return remaining amount. The production pool does not expose an iteration trace, so this is step-math parity on model-supplied targets and liquidity plus independently checked pool post-state. It does not compare the actual pool loop's boundary sequence; zero-cost extra or missing steps could be invisible.

Each terminal-abort case also generates a standalone successful prefix test, and its exact abort code and location are checked. The emitter verifies that the model's post-abort snapshot equals its pre-abort snapshot. Move unit tests cannot inspect post-abort state in the same transaction; the separate native rollback harness covers a specific crossed-tick frozen-output abort, not every generated abort.

The generator rejects floating-point JSON, non-boolean swap controls, duplicate IDs, position/tick set mismatches, inconsistent traces, unsupported initial overrides and unknown abort mappings. Model-only exclusions are printed, not silently treated as replayed. Fixture limits, token transfer failures, ownership transfers, oracles, VM integer-width and gross-cap failures remain outside the reference model's general coverage.
