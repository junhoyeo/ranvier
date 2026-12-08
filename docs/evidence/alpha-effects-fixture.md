# Fixture Alpha effects: native projection and candidate commitment

**In short.** This note asks which facts about an Alpha payment a future proof would have to commit to, and whether they can be derived from real native execution instead of being supplied by the caller. For one fixture (a success followed by a kept abort 204) a native diagnostic derives the rows from the signed transaction, the typed events and the Move state, and independent Rust and Python encoders agree on the candidate digest. The fixture's Coin supply is untracked, so global supply conservation is not shown. Nothing here changes the frozen statement. *Last checked against commit `63def1e` (2026-12-06).*

This is a **fixture-only candidate**, not a settlement statement, proven transition, supported general Alpha asset, or claim about real subnet collateral. It does not change the frozen proof-binding statement. `alpha_effects` remains an opaque statement field until its guest derivation and this preimage are reviewed and integrated. The code in `ranvier-core::alpha_effects` only encodes supplied fields; it does not authenticate or execute them. The actual native projection diagnostic executes the real signed batch with `wire::execute_serial_transition`, then derives the fields from the transaction, typed output events and Move state. A future proof guest must derive the same facts from its own authenticated execution, never echo the native JSON or trust the supplied roots. The dependency-free codec compiled as an RV64 library using the isolated SP1 toolchain; it was not linked or executed as a guest. No guest execution or proof of this projection is claimed here.

## Eligibility and rejection

`native_alpha_projection` accepts only this published, locally qualified `0xa11ce::fixture_alpha::pay` entry: exactly four canonical arguments (owner, nonce, payee, raw amount), no type arguments, fee-payer signatures and nonzero amount. It verifies signatures using pinned Aptos, canonical batch/transaction bytes, matching parent root/version/spec/chain, and equality between real native VM output and supplied expected output. The expected parent root must come from an independent trusted chain head, not from the batch or this diagnostic.

The authenticated parent must contain exactly the following code hashes: fixture module `929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c`, payment vault `a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea`. The fixture code determines the concrete Move type `0xa11ce::fixture_alpha::Alpha`; its **BCS TypeTag**, not its display string, is hashed into each row. The diagnostic obtains paired FA metadata from `coin::paired_metadata<Alpha>()` in the actual state and checks it stays fixed. It derives the recipient's primary store from metadata and payee and checks the typed fungible deposit event. It also verifies the typed `PaymentExecuted` data against signed owner/agent/nonce/payee/amount and the decoded actual `Vault<Alpha>`, `SpendCapability`, and nonce table row. Parent framework identity still requires external root provenance.

Only nonce 0 or 1 is supported by this fixture's `payment_state` view. Success must have exactly, in order, FA Deposit, PaymentExecuted, and FeeStatement events, consistent with the signed amount, grant ID, remaining budget and observed state changes. The other supported outcome is kept Move abort 204 at the qualified payment-vault module, with exactly one FeeStatement event and no change in the selected vault, grant, both nonce flags or payee state. Other entrypoints, assets, module versions, outcomes, event layouts and absent needed state fail closed. The projection checks vault decrease = grant remaining decrease = payee increase = paid amount, and receipt/nonce updates. It does not claim a full state-wide Alpha supply invariant or cover arbitrary user code/assets. It does not implement guest state authentication or VM execution.

The fee payer is the actual signed FeePayer address and remains distinct from the payee. The native full output digest also commits all FeeStatement bytes, but no fee is represented as Alpha payment. The separate native receipt reports a 146100 raw test-TAO charge on success and 700 on abort. Those are not Alpha amounts or a claim about live chain gas.

## Tracked supply limitation

The genuine #108 fixture calls `coin::initialize<Alpha>(..., false)`: its Coin supply is not tracked. Independent pinned native Move views return the following for the real parent and split post-states. `None` is **unknown**, not zero. The native `alpha_supply_diagnostic` obtains metadata using the typed Move view, checks the state root against a caller-provided expected root, compares `coin_supply + fungible_asset::supply == coin::supply` only when all three exist, and exits nonzero if any is untracked. Root equality is not itself chain-head authentication.

| State | Coin supply | paired FA supply | combined `coin::supply` |
| --- | --- | --- | --- |
| v5 parent | None | Some(0) | None |
| v6 success post-state | None | Some(17) | None |
| v7 kept-abort post-state | None | Some(17) | None |

The 17 increase in the FA branch is observed alongside a 17 decrease in the actual vault Coin balance. Since global Coin supply is untracked, these facts do **not** prove global supply conservation or that no other global issuance/burn occurred. A distinct tracked-supply fixture would be needed for that check; do not relabel these inputs. A positive diagnostic control using the same v5 snapshot and `0x1::tao_coin::TaoCoin` returned `Some(100000000) + Some(999252300) = Some(1099252300)`.

## Candidate bytes

SHA-256 preimage: ASCII `ranvier/qualification/fixture-alpha-effects/v1` and a zero byte; instance `[32]`; epoch and height (u64 BE); native full-batch SHA3 `[32]`; complete native `Vec<TransactionOutput>` SHA3 `[32]`; pre- and post-state roots `[32]`; row count (u64 BE); then rows in transaction order. Every row is: signed transaction SHA3, BCS TypeTag SHA3, paired metadata address, fixture code SHA3, vault code SHA3, owner, agent, sponsor, payee (nine fixed 32-byte fields); sequence, nonce, requested amount, paid amount, grant ID, grant total (six u64 BE); status byte (0 success, 1 kept abort); abort code u64 BE (zero on success); then before and after state. Each state is vault balance, grant remaining and receipt count (u64 BE each), nonce-0 and nonce-1 flags (one byte each), payee balance (u64 BE). There is no padding or text hex. Row position is its position in this ordered list. Full output digest preserves the exact native status, events and complete writes separately from this narrow projection.

With test-only instance `11` repeated 32 times, epoch 0 and heights 1/1/2 for full/success/abort, respectively, the independent Rust and Python encoders match these vectors:

| Native corpus | Candidate SHA-256 |
| --- | --- |
| v5 full batch (success, abort 204) | `3137a04034765d56bafe6976f99d77f0c9e27dca8effa7aa8a942d8c96f28c46` |
| v5 split success | `42387e95ccb5226b586d6be56e7fb41e86f584071bd6fa6e25f37b10db1a6f73` |
| v6 split abort | `250dc145d160bdcecfd54ee49a1915fda3fe550c0a38edb2f711bb910575cd0f` |

The v6 parent is `split/success.post.bcs` with root `a42f7d245fffefd512884eb353be7dc3dd4bcbd4a45d0972969e9029ba41c364`. In the full batch the two selected state tuples `(vault, grant remaining, receipts, nonce0, nonce1, payee balance)` are `(100,100,0,false,false,0) → (83,83,1,true,false,17) → unchanged`. The native projection was independently cross-checked with #108 `readback.json`, but JSON is not an input to derivation. Wrong parent, wrong supplied root, changed signed asset identifier, swapped valid inputs, and wrong outputs rejected. A changed signed identifier fails signature verification; that does not independently exercise every possible signed wrong-asset transaction.

## Reproduce

Run `python3 fixtures/alpha-effects/verify.py` and `python3 -m unittest discover -s fixtures/alpha-effects -v`; run `cargo test -p ranvier-core --test alpha_effects`. Build the examples with the native standalone adapter's lock and cached target. For the local corpus use `crates/ranvier-aptos-executor/examples/native_alpha_projection.rs` with arguments `PARENT BATCH EXPECTED_ROOT OUTPUTS INSTANCE_HEX EPOCH HEIGHT`. Run `alpha_supply_diagnostic SNAPSHOT EXPECTED_ROOT COIN_TYPE_TAG` separately. The examples accept local trusted test artifacts only, do not contact a network and generate no proof. The values in `fixtures/alpha-effects/*.json` are reproducibility vectors, not trust anchors.
