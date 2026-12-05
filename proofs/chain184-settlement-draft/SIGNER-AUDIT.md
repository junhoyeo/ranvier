# Payment signer reachability — source audit only

Scope: v7→v9 fixed chain184 payment source in this branch, and the selected
`single-start-fresh` patched `aptos-vm`/`aptos-framework` sources at the
manifest paths plus pinned Aptos e33e3c1 Move framework source. No build,
bytecode disassembly, guest run or whole-program proof was performed. This
analysis relies on the independently anchored parent-root→framework induction;
the sparse guest does not hash the entire framework. A fresh lineage must
re-establish that base and audit deployed bytecode and the selected native graph.

## Transaction boundary

`chain184_sparse_alpha.rs` permits only `TransactionAuthenticator::FeePayer`
with Ed25519 sender and fee-payer, **empty** secondary signer vectors, fixed
agent sender and fixed payer address. It checks both signatures with
`verify_signature()`, restricts payload to the pinned fixture module's `pay`
entry and exact parameters, and requires sequence replay protection. It rejects
single-sender, multi-agent, account-abstraction, keyless and permissioned
signer authenticators. The VM prologue also checks state authentication keys;
the guest requires the measured successful first output and kept abort second.

## Actual signer construction and reachable operations

* `single-start-fresh/aptos-vm/src/aptos_vm.rs:1830–1867,1871–1907` routes
  abstract authentication proofs through `dispatchable_authenticate`; other
  proofs use `serialized_signer` for fee payer and sender. The scoped Ed25519
  authenticators select the latter branch, not the abstract authenticator
  branch. `aptos_vm.rs:254–256` serializes `MoveValue::Signer(address)`.
* Legacy fee-payer prologue in e33e3c1
  `aptos-framework/sources/transaction_validation.move:440–465,480–505`
  invokes `create_signer::create_signer(fee_payer_address)`. The selected
  native implementation `single-start-fresh/aptos-framework/src/natives/
  create_signer.rs:20–31` returns `Value::master_signer(address)`. Thus a
  master signer **is** reached for the authenticated fee payer; it is not a
  caller-supplied permissioned handle. The sender is an ordinary serialized
  transaction signer, also with master authority in the transaction context.
* `transaction_validation.move:186–210` calls
  `permissioned_signer::check_permission_capacity_above` for the gas payer;
  `permissioned_signer.move:558–565` returns true immediately for a signer
  that is not permissioned. The ordinary epilogue also calls permission
  helpers (`transaction_validation.move:844–852`); do not describe the path
  as never entering the permissioned-signer module. Handle creation and
  conversion (`permissioned_signer.move:253–267,325–335`) read clock and
  check a stored handle, but the fixed fixture entry and direct fee path do
  not call these functions in the inspected source.
* `fixtures/tao-sponsored/fixture_alpha.move:20–21` calls only
  `payment_vault::execute_payment<Alpha>`. `move/sources/payment_vault.move`
  validates the agent capability and transfers vault custody; it exposes no
  permissioned-signer handle call in this path. Module digests are fixed and
  module/config/cursor/clock writes are rejected per output; this is not a
  substitute for authenticating all framework code and dispatch callees.

## Finding and limitations

The intended path necessarily uses master signer authority for the real sender
and fee payer. The inspected Ed25519 path does not select dispatchable abstract
authentication or a stored permissioned-signer handle. The payload whitelist,
signer/address/signature restrictions and no-secondary rule already fail
closed on transactions that try to select those other paths; no additional
source restriction is justified merely by the fee prologue's legitimate master
signer. This is **not** a proof that arbitrary modified framework bytecode or a
native implementation cannot create a signer: full framework identity,
source-to-bytecode correspondence, feature configuration, and the transitive
call graph are external qualification blockers. The source-only audit does not
establish receipt-level or L1 authority. Revisit if authenticator types, native
patches, fee hooks, script entry, or framework/profile pins change.
