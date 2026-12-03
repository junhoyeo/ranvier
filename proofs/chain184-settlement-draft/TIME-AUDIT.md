# Payment and withdrawal time audit — source only

Status: **not an exhaustive bytecode/call-graph proof**. This is a source audit
of the pinned prototype and Aptos e33e3c1 sources, not a build, runtime trace,
proof, or L1 qualification. The v9 withdrawal settlement guest does not yet
exist; none of its proposed publication checks may be represented as enforced.
The fresh #178 lineage has not produced replayed signed transactions, bytecode,
or complete dependencies. Verify source/bytecode correspondence and the full
reachable framework/native graph before verifier registration.

| Check or time use (source) | Clock and current enforcement |
|---|---|
| Payment `fixture_alpha::pay`, `fixtures/tao-sponsored/fixture_alpha.move:20–21` | Direct call to `payment_vault::execute_payment`; no clock read in wrapper. Exact payload and fixture module hash restricted in `wire/chain184_sparse_alpha.rs`. |
| Payment capability expiration `move/sources/payment_vault.move:339` | Move uses parent `timestamp::now_seconds()` and permits equality. `chain184_settlement.rs` additionally checks each pre-output authenticated/derived capability expiry ≥ publication timestamp (seconds), including the kept abort. Python vectors cover equal and expired. |
| Payment `executed_at_secs`, same file:360 | Records parent Move clock, **not** publication timestamp; event BCS is committed in the complete output digest. The guest checks parent clock ≤ publication, but imposes no maximum lag. Consumers requiring publication-time execution must not interpret this field as such. |
| Transaction expiry, Aptos `aptos-framework/sources/transaction_validation.move:125–141` | Prologue uses parent Move seconds and strict `now < txn_expiration_time`. Payment guest additionally requires every signed transaction expiration > publication seconds. The singleton withdrawal guest must implement the same strict publication check; it does not yet exist. Fee payer shares the signed RawTransaction expiry; no distinct fee-payer expiration field was found in `types/src/transaction/mod.rs:190–202` and the fixed fee-payer authenticator path. |
| Orderless replay, Aptos `transaction_validation.move:168–183,251–261` and `nonce_validation.move:136–143,226` | If a transaction uses the orderless replay protector, expiry upper-bound and nonce retention use the parent Move clock. The current payment draft assumes its pinned vector is a regular sequential transaction; it checks consecutive `sequence_number()` but does not explicitly assert the replay-protector variant. Audit pinned bytes/type and add an explicit regular-variant check or publication-time rule before qualification. Withdrawal scope must make the same choice; it is not implemented. |
| Permissioned signer handle expiry, Aptos `permissioned_signer.move:253–267,325–335` | Uses parent Move seconds on creation or conversion from a stored handle; not a separate expiration on the signed Ed25519 fee-payer. Current payment restricts sender and fee-payer authenticators to Ed25519, but whether every framework signer reaching the prologue is necessarily a master signer must be confirmed against the pinned VM bytecode. No publication-time handle check exists. Fail closed on an unproven permissioned-signer path in a future scoped implementation. |
| Vault capability creation/renewal, `payment_vault.move:199–208,274–283` | Uses parent seconds, but these functions are outside the fixed `fixture_alpha::pay` entry. They belong to the v2→v7 setup, whose builder and publication-time rules are not implemented. |
| Withdrawal `move-profiles/tao-withdraw-prototype/sources/tao_withdraw.move:24–43` | The entry checks amount, beneficiary, and sequential nonce; it contains no timestamp, intent-expiration or claim-expiration field. Its `coin::withdraw` and `coin::burn` source files contain no direct timestamp reads. A complete transitive framework and native audit remains open. Withdrawal signed transaction still passes the time-sensitive prologue above. |
| Withdrawal intent/claim, `crates/ranvier-core/src/tao_statement.rs` obligation/intent fields and redemption branch `contracts/tao-proof/src/NativePublicationRedemption.sol` | No expiry or deadline field is encoded in the withdrawal intent/leaf or seen in the source claim path; replay/nullifier and inclusion are separate checks. No publication-time claim-expiry rule is claimed. |
| Publication age, `NativePublicationInbox.sol:183`, `NativePublicationSettlement.sol:90–103` at redemption commit 7c18126 | Inbox stores L1 `block.timestamp` in seconds and ID; settlement checks publication age using **block.number**, not seconds. Contract, not guest, enforces that window. A block window must not be converted to seconds without a specified consensus rule. |

## Clock source and boundary

`AptosExecutor::execute` (`crates/ranvier-aptos-executor/src/vm.rs:89–105`)
converts the supplied transactions to `Transaction::UserTransaction`; this
path injects no block-metadata transaction. The payment qualification rejects
clock-resource writes for each output and authenticates the parent clock under
the sparse root. The guest only permits that parent microsecond clock to be ≤
publication seconds × 1,000,000, and checks the two publication-time expiry
conditions above. This source reasoning still needs a pinned-bytecode/native
trace audit. Fee charging and framework dispatch paths are not proven free of
additional indirect time-sensitive authorization merely by direct grep.

`test_publication_time.py` exercises accepted capability equality, strict signed
expiry at equality, expired capability, future parent clock, and timestamp
range. It tests a Python codec helper, not an SP1 guest. Withdrawal requires
its own singleton vectors and a real guest implementation before any test can
establish its behavior.
