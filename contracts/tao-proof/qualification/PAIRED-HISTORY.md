# Paired-inbox/settlement same-history runner

`qualification/paired_history.py` drives the born-pinned redemption pair on a
disposable, network-isolated spec-498 chain (the pinned image, the pinned
v498 Wasm, `--sealing manual`, fresh genesis): it deploys the pair, deposits
through the real precompiles, publishes, and submits a statement bound to the
exact same deposit history. Run from `contracts/tao-proof/qualification`:

```sh
uv run --offline --with eth-account==0.13.7 --with xxhash==3.6.0 \
  python3 paired_history.py <subtensor.wasm> <new-report.json>
```

Evidence: `qualification/evidence/paired-498-history.json`. That historical
run used the stock `0x6479470b…` verifier for the pair. The current pair pins
the adapted via-IR runtime `0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc`;
its runner now deploys that artifact. Historical evidence does not qualify the
new runtime or establish positive v6.1 proof verification. The separately
recorded adapted port `0x9ad75e83…` used a different build pipeline.

This is a
manual-seal disposable history, entirely separate from any real-finality
capture; it is not one accepted loop with those runs and must not be
conflated with them.

## What passed on the isolated 498 chain

- Precompile known answers: alt_bn128 addition at `0x09` (G+G=2G),
  multiplication at `0x07` (2G), the pairing check at `0x08` (identity pair
  returns 1, truncated input rejects), modexp at `0x05`, and the `0x06`
  dispatch reservation does not answer ECADD. The v498 precompile map the
  SP1 verifier targets is confirmed at the precompile level.
- A v6.1 `PRECOMPILE_ADD 0x06 -> 0x09` port built from the digest-checked
  vendored sources: deployed, `VERSION()` = v6.1.0, `eth_getCode` equals the
  rebuilt runtime, and the genuine v6.0 fixture fails closed under it with
  the `WrongVerifierSelector` error. No v6.1 fixture exists locally, so no
  positive v6.1 verification is claimed anywhere.
- The born-pinned pair (`NativePublicationRedemption`, via-ir + optimizer
  build): deployed with the exact 500-rao ed funding, inbox codehash and
  `VAULT()` pins verified, an overfunded deployment reverts, driver deposits
  land with exact native deltas, a publication against the live genesis head
  derives its actual ID, a wrong predecessor is rejected, and the same
  deposit history flowed through `submitPublication` in the recorded run:
  every admission and publication check passed and the then-pinned stock
  v6.1 verifier rejected the
  wrong-vk-root proof (`InvalidVkRoot`) with the head unmoved. A statement
  with a mismatched history is rejected before the verifier
  (`DepositRecordMismatch`), and the on-chain v2 public values equal the
  Python canonical encoding. `reserveAccounting()` on the real precompiles
  holds exactly: held = 1,600 = required = 500 ed + 1,100 unconsumed.
- Actual versus synthetic, stated exactly: the publication ID and deposit
  history are actual, from the container; the vkey is the pinned upstream SP1
  fixture program key (an SP1 program key, not a Ranvier v2 guest); the proof
  is a well-formed wrong-vk-root proof that must fail at the real verifier;
  instance/execution spec/fee policy/genesis roots are development constants.
  No payout, no accepted head, no mint, no public chain, no network egress
  from the container.

## Runtime constraints the runner measured (probed at the byte boundary)

1. EIP-3860 initcode limit 49,152 bytes, enforced exactly (49,152 succeeds,
   49,153 burns all gas), for both transaction-level and nested creates. The
   historical stock-pin pair had 55,304 bytes of unoptimized via-ir creation
   code and could not deploy; with the optimizer at 200 runs it was 28,565
   and deployed. The current pair has different creation code; remeasure it
   including constructor arguments before deployment.
2. Native existential deposit 500 RAO on whole-rao value transfers: any EVM
   transfer of >= 1 rao settles natively with keep-alive semantics, and the
   runtime's check requires the recipient's balance plus value to reach
   500 rao (499 fails, 500 succeeds; sub-rao values stay EVM-side and always
   work). The ed reserve is therefore funded at 500 rao, exactly the
   deployment-review rule NATIVE-PUBLICATION-REDEMPTION.md states: set
   `ED_RESERVE` at least the pinned runtime's actual existential deposit.
3. Because the inbox forwards every deposit through a zero balance, every
   deposit must carry at least 500 rao: a 5-rao deposit into the fresh inbox
   reverts with `OutOfFund` before any code runs, while 500 and 600 succeed
   and the exact native delta still holds.

## Limits

- No positive proof acceptance exists anywhere in this runner; the
  submission control is fail-closed at the real verifier by construction.
- The container is manual-seal and disposable; finality and justification
  behavior belong to the real-finality capture on a separate chain.
- The nested-transfer rollback and claim-path liveness remain unaudited.
- A future genuine v2 guest proof can be dropped into the same submission
  path; nothing here substitutes for it.
