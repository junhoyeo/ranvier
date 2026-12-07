# Chain 184 v3 secondary escrow: rooted bytecode observations

This is a local diagnostic, not a production qualification, authority
exclusivity proof or assertion that the candidate parent is an accepted head.
It covers secondary candidate parent SHA3-256
`15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c`,
state root `e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae`,
chain 184 and version zero. The profile-pinned extractor checked the parent
bytes, canonical encoding, root and chain and emitted 162 module debug dumps.
Its rooted `0x1::transaction_fee` bytes have SHA3-256
`b8afc7e4667acecebc530b89c7e87ea4555b5c1064c9e1386208cd620ee447f3`
and match `/Users/junhoyeo/ranvier-worktrees/v3-secondary-evidence-144082c3/transaction_fee.mv`
byte for byte. The extractor is not a verifier and does not establish native
or production loader parity. The dump contains raw `CompiledModule` tables;
indexes below were manually resolved. Offsets are zero-based instruction
positions, not source-line numbers.

## Local static state observation

The separately produced
`chain184-secondary-feature-ref-observations.txt` reports the decoded
`0x1::transaction_fee::StorageEscrow` at `0x1`, with `reserved=0`, `earned=0`,
`holder.inner=0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d`,
and `transfer_ref.metadata.inner=0xa`. These are typed-decoder observations
for the candidate root; they do not prove decoder parity, parent ancestry, or
that no other usable or later authority exists.

## Rooted transaction_fee module

All 13 local function definitions were inspected for direct global operations
on struct-definition 5, `StorageEscrow`, and return signatures. Its fields
are `reserved: u64`, `earned: u64`, `holder: Object<FungibleStore>`, and
`transfer_ref: TransferRef`. The field handle indexes 0, 1, 2, 3 resolve to
holder, reserved, earned, transfer_ref respectively. The module declares
`0x1::block`, `0x1::genesis`, `0x1::reconfiguration` and
`0x1::transaction_validation` as friends.

| Function | Rooted visibility and instructions |
|---|---|
| `initialize_storage_escrow` | Friend, non-entry. At 0–4 it checks the framework signer and calls its private initializer. |
| `initialize_storage_escrow_impl` | Private, non-entry. Offsets 0–1 test for existing escrow at `0x1`; 3–8 call `coin::take_fee_transfer_ref<TaoCoin>` and require the paired transfer ref option to be empty. Offsets 9–10 select metadata constant `0xa`; 12–20 create a named, untransferable object and fungible store. Offsets 22–26 require holder address `0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d`; 27–40 freeze it and check zero balance/frozen state; 41–47 pack and store the escrow at the framework account. |
| `settle_storage_fee` | Friend, non-entry. This is the only definition with `acquires StorageEscrow` and the only direct global borrow (`MutBorrowGlobal` at 1). It checks payer differs from holder, frozen state and `balance == reserved + earned`; calculates the next allocation; checks the resulting balance/accounting relation; and writes reserved and earned at 108–119. |
| Ref access in `settle_storage_fee` | The ref is immutably borrowed from field 3 for `fungible_asset::transfer_ref_metadata` at 53, `deposit_with_ref` at 72 and `withdraw_with_ref` at 147. No `ReadRef` of that field, value copy, `MoveFrom<StorageEscrow>`, or returned TransferRef appears in the inspected local definitions. No local return signature contains TransferRef. This is not a transitive non-extraction proof. |
| Successful-path balance movement | If `gross > refund`, offsets 59–72 withdraw the difference from the payer's primary store and deposit it into the holder using the escrow ref. If `refund > gross`, offsets 132–151 withdraw the difference from the holder using the ref and deposit it to the payer's primary store. If equal, neither transfer branch runs. |

The rooted `coin::take_fee_transfer_ref` is friend/non-entry. It checks the
framework signer and requested type, resolves the paired metadata, compares
its address to `0xa`, extracts the paired transfer ref from its option and
destroys the supplied freeze capability. Those observations do not prove
that no other future ref exists or can be produced.

The ref arguments can reach other Move/native code. In particular, payer
primary-store withdrawal/deposit and dispatchable FA paths must be traced with
the actual metadata and hook configuration; a local absence of a ref-return
signature does not prove absence of reentrancy, data-dependent dispatch,
native/host visibility bypass, serialization-based construction, or a later
code/config upgrade. Establish the actual friend call sites, production
verifier and native registry, admitted transaction classes, and the exact
state/ancestry before drawing a non-extractability or conservation conclusion.

## Rooted direct friend call sites and host boundary

The rooted `0x1::transaction_validation` module has SHA3-256
`3f63ddbd4cb805c6930ce1b028b92edc62725c841448ee777f5d9f50912d5fac`.
A scoped search of the 162 rooted module dumps found the
`settle_storage_fee` identifier only in `transaction_fee` (its definition)
and `transaction_validation`. In the latter, function-handle 52 resolves to
`0x1::transaction_fee::settle_storage_fee`; the only direct `Call(52)`
observed is at offset 53 of `transaction_validation::unified_epilogue_v3`.
No `PackClosure` of that handle was found in that module. This scan does not
resolve every possible indirect call, native, closure, host bypass or future
module. Friendship itself does not make a function externally callable.

The rooted `unified_epilogue_v3` is private and non-entry. At offsets 0–10 it
rejects permissioned signers and branches on the FA gas-mode predicate;
11–29 calculates gross from gas price and used gas. At 31–48, simulation
with payer `0x0` jumps from 44 to 54, skipping balance and settlement;
otherwise it checks payer balance. Only the non-shortcut path passes payer
signer, gross, deposit and refund to `settle_storage_fee` at 49–53. It then
increments sender sequence unless orderless. Ordinary external entry dispatch cannot directly
invoke this private non-entry function under the expected verifier rules;
actual host bypass and system call paths still need separate proof.

A separate draft VM patch in
`/Users/junhoyeo/ranvier-worktrees/v3-secondary-vm-test-b0d67775/tools/v3-vm-draft/epilogue.patch:12–43,203–253,263–288`
defines a visibility-bypass `run_v3_epilogue` and proposes
`diagnostic_v3`-gated failure and success cleanup calls with storage deposit
and refund arguments. Its opening comment describes the helper as inert,
while later hunks add conditional calls; review the materialized exact
revision and selection instead of inferring live behavior from either
comment. This patch is not evidence that a deployed VM, guest or verifier
uses the function. The unpatched pinned VM has its normal v2/legacy selectors.

For initialization, the rooted private `genesis::initialize_aptos_coin`
directly calls friend `transaction_fee::initialize_storage_escrow` at offset
11. Determine which authenticated genesis host actually executes that call,
and whether any other system or visibility-bypass path can invoke either
friend function. No claim that all signer, native or state-write paths are
closed follows from this direct-call inventory.

## Reproduction and test scope

The current extractor adds a separately pinned `v3-secondary` profile. From
`crates/ranvier-aptos-executor`, its test and build were run with
`CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2`,
`CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`, `nice -n 10`, and
`cargo +1.90.0 ... --locked --offline --example chain184_module_extract`.
The combined test/build command exited 0; its test exercises profile selection,
not this authority analysis.

The built example was run as:

```sh
~/ranvier-worktrees/shared-executor-target-2/debug/examples/chain184_module_extract \
  v3-secondary \
  /Users/junhoyeo/ranvier-worktrees/v3-secondary-evidence-144082c3/parent-a.bcs \
  /tmp/ranvier-v3secondary-rooted-dump-7c7ec8e6
```

The output directory must not already exist. The run exited 0; the adjacent
`.log` includes module hashes and the directory contains `.mv.debug.txt`
files. These temporary files are mutable and are not durable proof artifacts;
re-extract in a controlled new directory from the pinned parent before
relying on the table. No proof or circuit cache was used for this work.
