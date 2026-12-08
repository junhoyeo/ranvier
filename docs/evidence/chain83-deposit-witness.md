# Chain-83 deposit witness and native-oracle differential

**In short.** This note asks whether the two recorded private deposits can be packed into one small canonical witness, and whether replaying that witness through the real Move deposit path reproduces the earlier native result exactly. It can: the witness is 329 bytes, the replay matched the #136 outputs and issued parent byte for byte, and the expected public bytes are fixed as a fixture. Everything measured is native execution. No guest was built and no proof exists.

*Checked at `63def1e` (2026-12-06):* `combined-final-genesis/parent.bcs`, `combined-final-issued-1` and `../chain83-deposit-witness-runs/` below are machine-local, unpublished artifacts. The #136 outputs are tracked as `fixtures/taocoin-combined-local-observations/deposit-outputs.bcs` (SHA3-256 `26f366dd...`, recomputed). `examples/` and `tests/` paths are relative to `crates/ranvier-aptos-executor/`.

Witness production for the chain-83 private system-deposit window, plus an
independent native-oracle differential of the same window. This is
qualification tooling: the witness vector, the fixture, and the expected
public bytes fix bytes and nothing else. No proof was produced, no guest was
run, no key, wallet, network, RPC write, or paid prover was used, and no
funded activation is claimed or implied.

## Provenance

| Input | Source | Identity |
| --- | --- | --- |
| Strict genesis (v0) | #137 `combined-final-genesis/parent.bcs` | SHA3 `5491cafe...`, root `16e2eb27...`, framework `1f6d96ba...`, chain 83 |
| Deposit records | #133 retained private runtime | `docs/evidence/tao-loop-live-498.json` (report) + `docs/evidence/tao-loop-live-readback-498.json` (independent readback) |
| Native reference | #136 `combined-final-issued-1` | outputs SHA3 `26f366dd...`, issued v2 parent SHA3 `7676edaa...`, root `e81a3a60...` |

The #137 genesis parent is a 581 kB untracked workspace artifact; it is not
duplicated here. It is pinned by the three identities above (the same pins
`combined_deposit_qualification` and
`move-profiles/taocoin-combined-experiment/README.md` carry) and the runner
rejects any other parent bytes.

## The witness vector

`fixtures/chain83-deposit-witness/witness-v1.bcs` is the canonical BCS of
`(instance: [u8;32], pre_version: u64, pre_state_root: [u8;32],
old: (u64, [u8;32], u128), end: (u64, [u8;32], u128),
records: Vec<([u8;32], [u8;32], u64)>)` — 329 bytes, SHA256
`b9cf973860710a8be8b7836d57e5761b8a6bcc3e5dd93b4bf050f30b071b3d05`:

- instance `888aae77...b9bdb` (externally fixed, the retained private #133
  chain-83 vault instance; a caller cannot select it),
- pre_version 0 and pre_state_root `16e2eb27...` (the #137 genesis),
- old prefix `(0, 0^32, 0)` and end prefix
  `(2, c2e312ba..., 1000100000)` — measured endpoints, recomputed below,
- records `(receiver, refund, amount_rao)`:
  `(76aaf2a5...554, a02a00e5...f9a9, 100000)` and
  `(9c385f8b...d3c6, a02a00e5...f9a9, 1000000000)`, with **no index, no
  signer, and no authority field**; the Move dispatch index is derived as
  `old.count + position`.

The #116 SHA-256 prefix fold (domain `ranvier/tao-deposit/v1`) recomputed
from these records lands on the readback history exactly:
`(0, 0, 0) -> (1, dfdaa299..., 100000) -> (2, c2e312ba..., 1000100000)`,
and `vault_free_rao == 1000100000`. This was recomputed independently in
Python (`fixtures/chain83-deposit-witness/verify.py`), in Rust
(`crates/ranvier-core/tests/tao_deposit_witness.rs`), and inside the native
replay below. The fold is internal consistency: it authenticates neither
finality nor the right to issue TaoCoin.

The guest consumes the vector as the **second of two SP1 `read_vec`
records**, after the raw `RVAPAR01` parent snapshot record, and must fail
closed on any trailing byte. The untagged layout is not a general
structural-disjointness guarantee; disjointness from the tagged offline wire
types holds because the instance is externally fixed
(`tests/chain83_deposit_witness.rs` in the executor crate checks the tagged
wire entry points reject these bytes).

## Native-oracle differential

`examples/chain83_deposit_witness.rs` (executor crate) owns two modes:

- `produce GENESIS.bcs OUT_DIR` — rebuilds the witness from the committed
  #133 evidence and the actual #137 genesis bytes, folds it checkpoint by
  checkpoint, and requires byte-identity with the committed fixture.
- `replay GENESIS.bcs WITNESS.bcs OUT_DIR [REFERENCE_OUTPUTS.bcs]` — decodes
  the witness strictly, pins it to the genesis (version, root, framework,
  instance), verifies the Move cursor and supply at the pre-state equal the
  old prefix, then dispatches every record through the real private Move
  system session (`0x1::tao_deposit::consume`, unchanged
  `system_dispatch_qualification` adapter), applying each output and bumping
  the version. Gap and replay controls must abort with the exact
  `tao_deposit` Move abort code 3. The full `Vec<TransactionOutput>` BCS and
  the post-root are compared byte-identically against the independent native
  reference (default: the committed #136 `deposit-outputs.bcs`; the pinned
  #136 issued parent SHA3 is checked too).

Every measured number below comes from this **native** execution, never from
a zkVM result. The run is fully offline and deterministic; two independent
replay runs plus the final-tip rerun produced byte-identical outputs,
post-root, issued parent, and public bytes (run artifacts under
`../chain83-deposit-witness-runs/`, untracked).

## Expected public bytes

`fixtures/chain83-deposit-witness/expected-public-v1.bin` — 328 bytes,
SHA256 `47ea9243f523171012e1cb0c767d7f0a3a0a8a6d6e43f5c6e0b17567758cf954`:

`ranvier/qualification/system-deposit/v1\0` || instance || pre_version u64 BE
|| pre_root || old (count u64 BE, digest, cumulative u128 BE) || end (count
u64 BE, digest, cumulative u128 BE) || post_version u64 BE || post_root ||
SHA3-256(BCS Vec<TransactionOutput>) || pre_total_supply u128 BE ||
post_total_supply u128 BE.

For this window: pre `(0, 16e2eb27...)`, post `(2, e81a3a60...)`,
outputs SHA3 `26f366dd...`, supplies `0 -> 1000100000` (the
`0x1::coin::supply<0x1::tao_coin::TaoCoin>` view value; a separate typed
state-read differential cross-checks the same values).

### What an accepting side MUST check versus what is derived

| Public field | Origin | Accepting side must |
| --- | --- | --- |
| domain string | format pin | reject any other domain (this is the version carrier) |
| instance | externally fixed pin | equal the pinned qualification instance; the guest cannot authenticate it |
| pre_version, pre_root | parent snapshot | equal the accepted head version/root (state continuity) |
| old prefix | accepted boundary | equal the accepted consumed-prefix boundary; a mismatch rejects skipping or replay |
| end prefix | measured history | authenticate against independent historical records outside the guest, then store atomically |
| post_version, post_root | executed | store as the new head; `post_version == pre_version + records` |
| outputs_sha3 | executed | store as the outputs commitment; cannot be independently recomputed, its trust is the proof |
| pre/post total supply | executed state | optional conservation policy: `post - pre == end.cumulative - old.cumulative` |

Everything from `old` onward is **derived by the guest from execution** (the
fold, the Move cursor, the executed writes and outputs); the guest must
never echo the witness or hardcode an accepted output. This diagnostic
concatenation is **not** the #123 808-byte statement and carries no
authority: acceptance still requires a genuine proof under the pinned
program identity plus the boundary checks above, all outside this fixture.

## Local gates (exact tip, offline, warm shared target)

- `cargo +1.90.0 test --offline --locked -p ranvier-core` — all suites
  green, including the 7 new `tao_deposit_witness` tests (canonical
  roundtrip, fold checkpoints, fail-closed decode mutations, public-value
  sensitivity).
- `python3 verify.py` and `python3 -m pytest -q test_vectors.py` in
  `fixtures/chain83-deposit-witness/` — 26 tests green.
- `cargo +1.90.0 test --offline --locked --test chain83_deposit_witness`
  (executor crate) — wire-collision rejection green.
- `cargo +1.90.0 build --example chain83_deposit_witness` then `produce`
  and `replay` at the exact committed tip — logs in
  `../chain83-deposit-witness-runs/{produce-final.log,replay-final.log}`;
  `replay` byte-matched the #136 outputs and issued parent and emitted the
  fixture public bytes. Re-run after the record-count arithmetic hardening
  (`produce-hardened.log`, `replay-hardened.log`): byte-identical again, no
  encoding or fixture change.
- `cargo fmt --check` clean on every new file.

Workspace-wide `cargo test` and clippy were NOT run locally: the machine
was at the shared disk floor while sibling sessions built. CI must be the
gate of record for those; nothing in this change touches node, worker, or
wire admission code paths beyond one new example and one new test.

## Not established

No SP1 guest was built or run for this window; no proof, VK binding, or
program identity exists yet. The deposit endpoints are retained private
runtime facts, not authenticated L1 history: maturity, finality, eligibility,
and replay protection are unqualified. Signed private-entry rejection,
funded fees, escrow, withdrawal interaction, and payout remain separate
workstreams. Nothing here is redeemable, transferable, or an activation
gate.
