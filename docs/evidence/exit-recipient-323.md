<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Exit-recipient registration on the candidate genesis (#323)

**Scope:** local, serial execution on main `ad4ddbdd` plus the new test files below. It is not a proof, a finality
statement, a vault freeze or `claimEscape`, an L1 payout or a deployment. The candidate is the immutable v3 genesis
with root `cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9` (parent SHA3-256 `0e668f8b…`, profile
SHA3-256 `d924ba56…`), the root of the existing real-proof qualification; none of those proofs contains a
registration. Deterministic public test keys sign every transaction.

## What ran

| Layer | File | Result |
| --- | --- | --- |
| Native, production `v3_general` path on the real parent | `tools/v3-integration-native/tests/v3_exit_recipient_native.rs` | Registration, isolation, update, withdrawal and snapshot checks passed in one end-to-end fixture test |
| L1 resolver on exported rows | `contracts/v3-settlement/test/ExitRecipientNativeV3.t.sol` | 14 resolver and fixture tests passed |
| RV64 execute-only, retained generic guest | six captured requests | public values equal the native ones byte for byte |

A run with `RANVIER_EXIT_FIXTURE_CHECK` reproduces the 93,994-byte fixture
(`contracts/v3-settlement/test/fixtures/exit-recipient-native-cbc24b90.json`, SHA-256
`6ac013b2b002b69f7c006daef9bd450e0924004097e59561f499aa2a90be53bc`) and the six request files exactly. The Forge test
reads the fixture as it is, so a fixture that has drifted from the Rust source is detected only by that comparison.

## How each piece was produced

- **Every batch** goes through `Chain::step`: full-view execution over the complete parent, then sparse replay from
  openings exported over that same parent. The outputs are compared and the post root is recomputed.
- **Fixture rows** are fresh openings (`sparse_openings::export`) over the committed full snapshot at each named
  point, accepted by `WitnessState`, the guest's parent-state authenticator. They are not the guest's witness.
- **Six labelled batches** are executed again (full view and sparse) on their pre-state to write the guest
  `request.bcs` and its 906 public bytes. Those bytes must equal the committed step's. Only these six have an RV64 run.
- **The named points** (`funded`, `frozen`, `changed`) are snapshots of this local run. The test supplies their roots
  to the resolver. No vault accepts or freezes them and no proof exists for them.

## Transitions on the real parent

| Point | Version | Root | Supply (rao) | Fee holder (rao) |
| --- | ---: | --- | ---: | ---: |
| After bind and four deposits of 1,000,000,000 rao | 5 | `ca3bfe9f14b0ef0c4bbb7a78b52b062300c9cd59cea35ba85364be3aeb37d9c5` | 4,000,000,000 | 0 |
| `frozen` | 19 | `9c7aab98e635451b4c4e63813de059a2617ce991076513e1b01857118725f6d0` | 3,999,800,000 | 325,469 |
| `changed` | 21 | `46e97b69e15875318d049ccccb055b87cbec8c7e77581872d364a8a2bc2299bc` | 3,999,800,000 | 370,597 |

Each point is the `post_root` and `post_version` of the last kept transition; the fixture carries its 906 public
bytes. At each point the five participants and the fee holder account for the whole supply. That is a property of
these states, not a bound for other states: a vault bounds claims with per-account nullifiers and a paid counter.

| Step | Signed transaction | Outcome |
| --- | --- | --- |
| Wrong key | a registration for alice's address signed with bob's key, before alice has an account resource and again after her registration | discarded as `INVALID_AUTH_KEY`, the batch is refused. This is the VM prologue's check; the module has none |
| 1 | alice `set_exit_recipient`, a 32-byte value whose bytes all differ | kept; creates her `ExitRecipient` slot (value `0x20 ‖ recipient`) with a 45,120-rao refundable storage deposit; it is her first transaction, so the 94,284 gas also covers creating her account; writes only the slot and fee state; supply unchanged |
| 2 | bob registers `0x00…01` (the smallest valid value) | kept; alice's slot is byte-identical afterwards |
| 3 | alice sends zero, 31-byte, 33-byte and empty recipients | four kept aborts of `0xa11ce::exit_recipient` (codes 2, 1, 1, 1); fee state only; her slot is unchanged |
| 4 | alice and carol `withdraw` 100,000 rao to two explicit beneficiaries | kept; each outbox leaf names the explicit beneficiary with a matching intent; supply falls by the amount; alice's slot is not written and the beneficiary differs from her registered recipient; carol has no registration |
| 5 | carol sends the four invalid recipients, then a zero and a 31-byte beneficiary | recipients: four kept aborts, no slot; beneficiaries: abort code 3 of `0x1::tao_withdraw`, no obligation |
| 6 | alice changes her recipient; carol registers (both after `frozen`) | the change is a modification that keeps the slot deposit; the registration creates a slot |

At `frozen` a verifier reads alice and bob, and no recipient for carol, dave (funded, inactive) or erin (never
funded). At `changed` it reads alice's new recipient and carol's.

## Controls and what each consumer rejected

| Consumer | Real or modeled | Rejected |
| --- | --- | --- |
| Move `set_exit_recipient` | real VM and module | invalid recipients (kept aborts) on existing accounts; see the limit below for a fresh account |
| `WitnessState`, the guest's parent-state authenticator | real Aptos proofs and guest type | `frozen` openings at the `changed` root and the reverse; alice's row under bob's key; another value under alice's proof; absence claimed for a present slot; presence claimed for an absent slot; a key that was not opened is an error, not an absence |
| `TaoExitResolverV3` from the real `AggregateNativeJmtVaultV3` constructor | real contract code with a **supplied root snapshot**. The vault is built with a `VerifierStub` and a dummy child key, so no proof is checked; no freeze, `claimEscape`, nullifier or transfer runs. SHA3 is a test model | a recipient row from before the change under the later root; later balance rows with the old recipient row; registration and change after `frozen` under the `frozen` root; bob's row for alice and the reverse; one account's value under another's proof; an absent slot; an arbitrary root. Each asserts its exact error selector |
| `ExitRecipient.prove` on synthetic one-leaf trees built with the same hashing | real library, synthetic values | zero recipient, wrong length byte, 31-byte, 33-byte, trailing byte and empty values (`InvalidRecipient`); a leaf of another owner (`InvalidProof`) |
| `TaoProofStatement` outbox leaf of the two withdrawals | real library, real obligation | a beneficiary changed by one bit does not verify |

- **Exit policy.** The fixture carries the committed `proofs/general-move-v3/profile/exit-policy.bcs`, which the native
  test requires to equal the exit spec inside the SHA3-pinned `profile.bcs`. Forge builds the vault from those bytes,
  computes the expected profile hash from them, the root and `full_spec_sha3` instead of reading it back from the
  vault, and asserts the provisional limits (rows 8, calldata 81,920, value 4,096, siblings 256). Any other policy
  makes the vault constructor revert.
- **SHA3 model.** A Keccak-f[1600] sponge, checked against FIPS 202 on 13 inputs (empty, `abc` and sizes up to 4,097
  bytes across the 136-byte rate edges). The 24 rows of the four registered claims verify against the Aptos roots
  through the Solidity library under it. It is not the target-runtime precompile, and the Forge gas figures (up to
  about 3×10⁸ per test) are the model's, not the runtime's.
- **Public values.** Forge checks that each supplied root and version equal the `post_root` and `post_version` of the
  fixture's 906 public bytes and that `post_version = pre_version + kept_count`. It does not check `pre_root`
  chaining or that anything accepted those bytes. Real witnesses are 4,900 to 4,932 bytes of call data, at most 12
  siblings per proof and a 644-byte metadata row, inside the policy limits.
- **Recipient values.** Alice, carol and the beneficiaries use byte ramps (every byte differs), so a shift or
  byte-order error would change them. Bob's `0x00…01` covers the smallest value.
- **Mutations.** Seven edits of the fixture each failed the tests that name them: a changed expected recipient, a
  changed sibling, an absence replaced by a later registration row, a changed `frozen` root, a changed fee-holder
  balance, a changed exit policy (the vault constructor reverts with `InvalidPolicy()`) and a changed kept count.

## RV64 execute-only

The retained runner (SHA-256 `fa9abd8a…`) ran the retained generic guest ELF (SHA-256 `4664d52f…`) under a macOS
sandbox that denies the network, and produced the native public values for each request:

| Request | Request bytes | Request SHA-256 | Public values SHA-256 (906 bytes) |
| --- | ---: | --- | --- |
| alice registers | 723,921 | `c9d029bab02b…` | `b9b773981e40c06a228b7b03267721170de57ffcf1adaf00df8052155158558b` |
| alice's four invalid recipients | 724,302 | `445c4515ae7f…` | `79e0df1e1f60626a12cd80483671f6f7bf8739cab00c55362c21be630d023cea` |
| alice withdraws to an explicit beneficiary | 725,307 | `bbd5ed1ae8da…` | `b304c4206528fd71649cd58b5e48efc3b65d2786c87ab5058798460a64ffdc1b` |
| carol's refused beneficiaries (ends `frozen`) | 724,284 | `e92613912600…` | `7952f961fd3bc377bdcf14a3dcddcea068529699adcfeafa7c4565350feb2ca8` |
| alice changes her recipient | 724,725 | `711002aeda86…` | `950c4fda788b885f242a56b11b321662ff769696370c6e438ec565d3316c851d` |
| carol registers (ends `changed`) | 724,897 | `51195e2a3c6e…` | `2ab6b774bfbabffccccb88e279f3e780fe3a6007d8ea9b18e07accb2bdcd0d16` |

The fixture's `frozen` and `changed` public bytes equal the last two rows. Not covered by RV64: bob's registration, the
`funded` point's four deposits and every other batch. Three controls failed as expected and wrote no file: the
expected values of another request, a flipped signature byte (`invalid signature`) and a flipped witness byte
(`Value hashes do not match`). No prover ran. No proof, key or ELF was produced or changed.

## Evidence that is not in the repository

The genesis `parent.bcs` (SHA3-256 `0e668f8b…`) and the patched VM inputs are generated, not committed. The RV64
runner and ELF are the retained qualification binaries. The six request files, the independent `hashlib` check of all
48 rows (its script is not committed), the mutation logs and the RV64 control logs are local evidence that this
repository cannot repeat on its own. `RANVIER_EXIT_CAPTURE_DIR` regenerates the request files, and the RV64 command
is under Reproduce.

## Limits seen in this run

- Invalid-recipient controls cover established accounts. The v3 model's
  [account-creation limits](../design/v3-secondary-fee-holding.md#outcomes) are outside this qualification.
- Observed case for the forced queue: one registration payload (single Ed25519 signer, one 32-byte argument) is signed
  twice for a funded address that has no account yet, differing only in max gas. At the forced cap, `min(100, 200)` =
  100, the VM returns `MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS` and the queue consumes the item with no output.
  At 200,000 the same payload is kept. Other transaction fields were not varied, so this does not generalize beyond
  that payload shape and this profile's cap.
- Absence is fail-closed. A funded account with no registration in the root has no exit path in this resolver:
  dave (1,000,000,000 rao) and carol before her registration (999,806,966 rao at `frozen`). A registration after
  `frozen` is not in that root. The registrant's refundable storage deposit and the fee holdings stay in the escrow
  and are not part of any exit amount, so registration costs its fee.

## Not established (remaining #323 gates)

- A real SP1 proof of a batch that contains `set_exit_recipient`, and the aggregate proof and L1 acceptance that
  would put such a root in a vault.
- A vault freeze from an accepted aggregate and `claimEscape` with its nullifier, native transfer and rollback.
  The resolver test calls the resolver with a supplied root.
- The SHA3 precompile and the JMT call cost on the target runtime.
- Policy decisions: provisional exit limits, how an account that cannot register before a freeze exits, freeze
  timing. No external audit.

## Reproduce

From `tools/v3-integration-native`, with the generated inputs in its README and
`RANVIER_V3_PARENT` set to the absolute path of the generated candidate `parent.bcs`.
The native CI workflow is configured to run this test on its freshly built genesis
and compare the complete output to the tracked Forge fixture. The hosted workflow
does not run the retained guest.

```sh
RANVIER_V3_PROFILE=../../proofs/general-move-v3/profile/profile.bcs \
RANVIER_EXIT_FIXTURE_CHECK=../../contracts/v3-settlement/test/fixtures/exit-recipient-native-cbc24b90.json \
cargo test --locked --offline --test v3_exit_recipient_native -- --nocapture --test-threads=1
cd ../../contracts/v3-settlement && forge test --offline
```

`RANVIER_EXIT_FIXTURE_OUT=<new file>` regenerates the fixture and `RANVIER_EXIT_CAPTURE_DIR=<new directory>` writes the
six guest requests. The RV64 comparison is
`recursive-aggregation-runner --execute-only <ELF> <public-values.bin> <new output> <request.bcs>`.
