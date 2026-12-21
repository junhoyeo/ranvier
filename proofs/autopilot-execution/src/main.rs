// SPDX-License-Identifier: AGPL-3.0-or-later
//! A real Move VM replay receipt for one Ranvier strategy-vault CLMM swap.
//!
//! The guest receives a complete canonical native snapshot, its one-transaction
//! batch, and that transaction separately.  It re-executes the signed Aptos
//! transaction through the pinned VM and commits only facts derived from that
//! replay.  An external predecessor must authenticate the input parent root
//! before interpreting this as an accepted ledger transition.

#![no_main]

#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!(
    "../../../proofs/chain184-settlement-draft/src/memcmp.s"
));

sp1_zkvm::entrypoint!(main);

use aptos_types::{
    account_address::AccountAddress,
    on_chain_config::CurrentTimeMicroseconds,
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::language_storage::{ModuleId, TypeTag};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};

const MAX_PARENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 1024 * 1024;
const MAX_TRANSACTION_BYTES: usize = 1024 * 1024;
const PUBLIC_LEN: usize = 282;

pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let batch = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    assert!(parent.len() <= MAX_PARENT_BYTES, "parent too large");
    assert!(batch.len() <= MAX_BATCH_BYTES, "batch too large");
    assert!(
        signed.len() <= MAX_TRANSACTION_BYTES,
        "transaction too large"
    );

    let tx: SignedTransaction = bcs::from_bytes(&signed).expect("invalid signed transaction BCS");
    assert_eq!(
        bcs::to_bytes(&tx).expect("encode transaction"),
        signed,
        "noncanonical signed transaction"
    );
    let call = swap_call(&tx);
    let owner: Vec<u8> = canonical_arg(&call.args()[0]);
    assert_eq!(owner.len(), 20, "invalid EVM owner");
    let expected_epoch: u64 = canonical_arg(&call.args()[1]);
    let expected_action_nonce: u64 = canonical_arg(&call.args()[2]);
    let operation: u8 = canonical_arg(&call.args()[3]);
    let recipient: AccountAddress = canonical_arg(&call.args()[4]);
    let amount_in: u64 = canonical_arg(&call.args()[5]);
    let min_output: u64 = canonical_arg(&call.args()[6]);
    let _: u64 = canonical_arg(&call.args()[7]); // vault enforces its deadline.
    assert_eq!(operation, 1, "wrong strategy operation");
    assert!(amount_in > 0, "zero swap input");

    let rows =
        ranvier_aptos_executor::wire::decode_snapshot(&parent).expect("invalid canonical parent");
    let pre_root = root_bytes(&rows.root);
    let (executed_at, state_root) = parent_clock_secs(rows.entries);
    let expected_batch = ranvier_aptos_executor::wire::encode_batch(
        rows.version,
        state_root,
        rows.chain_id,
        std::slice::from_ref(&tx),
    )
    .expect("encode singleton batch");
    assert_eq!(
        batch, expected_batch,
        "batch is not this exact singleton transaction"
    );

    let native = ranvier_aptos_executor::wire::execute_serial_transition(&parent, &batch)
        .expect("Move VM replay failed");
    assert_eq!(
        native.parent_version, rows.version,
        "parent version mismatch"
    );
    assert_eq!(
        root_bytes(&native.parent_root),
        pre_root,
        "parent root mismatch"
    );
    assert_eq!(native.chain_id, rows.chain_id, "parent chain mismatch");
    assert_eq!(native.kept, 1, "batch was not one kept transaction");
    assert_eq!(
        native.batch_digest,
        ranvier_aptos_executor::wire::batch_digest(&batch),
        "batch digest mismatch"
    );

    let outputs: Vec<TransactionOutput> =
        bcs::from_bytes(&native.outputs_bcs).expect("invalid VM output BCS");
    assert!(
        matches!(outputs.as_slice(), [output] if matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success))),
        "swap did not succeed"
    );
    let receipt = receipt(&outputs[0]);
    assert_eq!(
        receipt.agent,
        AccountAddress::from(*tx.sender()),
        "receipt agent differs from signer"
    );
    assert_eq!(
        receipt.epoch, expected_epoch,
        "receipt epoch differs from call"
    );
    assert_eq!(
        receipt.action_nonce, expected_action_nonce,
        "receipt nonce differs from call"
    );
    assert_eq!(
        receipt.amount_in, amount_in,
        "receipt input differs from call"
    );
    assert_eq!(
        receipt.min_output, min_output,
        "receipt minimum differs from call"
    );
    assert_eq!(
        recipient, receipt.vault,
        "recipient is not the isolated vault"
    );
    assert!(
        receipt.amount_out >= receipt.min_output,
        "filled below minimum output"
    );
    assert!(
        receipt.spent_after >= receipt.amount_in,
        "invalid cumulative spending"
    );

    let mut public = Vec::with_capacity(PUBLIC_LEN);
    public.extend_from_slice(b"RVAE");
    public.push(1);
    public.push(native.chain_id);
    public.extend_from_slice(&native.parent_version.to_be_bytes());
    public.extend_from_slice(&pre_root);
    public.extend_from_slice(&root_bytes(&native.final_root));
    public.extend_from_slice(&ranvier_core::sha256::sha256(&signed));
    public.extend_from_slice(&ranvier_core::sha256::sha256(&native.outputs_bcs));
    public.extend_from_slice(receipt.vault.as_ref());
    public.extend_from_slice(receipt.agent.as_ref());
    public.extend_from_slice(&owner);
    public.extend_from_slice(&executed_at.to_be_bytes());
    public.extend_from_slice(&receipt.epoch.to_be_bytes());
    public.extend_from_slice(&receipt.action_nonce.to_be_bytes());
    public.extend_from_slice(&receipt.amount_in.to_be_bytes());
    public.extend_from_slice(&receipt.amount_out.to_be_bytes());
    public.extend_from_slice(&receipt.min_output.to_be_bytes());
    public.extend_from_slice(&receipt.spent_after.to_be_bytes());
    assert_eq!(public.len(), PUBLIC_LEN, "public ABI length");
    sp1_zkvm::io::commit_slice(&public);
}

fn swap_call(tx: &SignedTransaction) -> &aptos_types::transaction::EntryFunction {
    let TransactionPayload::EntryFunction(call) = tx.payload() else {
        panic!("not an entry transaction")
    };
    let module: ModuleId = "0x5a17::vault".parse().expect("static module");
    assert_eq!(call.module(), &module, "wrong target module");
    assert_eq!(
        call.function().as_str(),
        "execute_swap",
        "wrong target function"
    );
    assert!(
        call.ty_args().is_empty() && call.args().len() == 8,
        "wrong strategy argument shape"
    );
    call
}

fn canonical_arg<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> T {
    let value: T = bcs::from_bytes(bytes).expect("invalid argument BCS");
    assert_eq!(
        bcs::to_bytes(&value).expect("encode argument"),
        bytes,
        "noncanonical argument"
    );
    value
}

fn parent_clock_secs(entries: Vec<(Vec<u8>, Vec<u8>)>) -> (u64, aptos_crypto::HashValue) {
    let clock_key =
        StateKey::on_chain_config::<CurrentTimeMicroseconds>().expect("clock state key");
    let mut state = StateSnapshot::new();
    for (key, value) in entries {
        let key = bcs::from_bytes(&key).expect("parent state key");
        let value: StateValue = bcs::from_bytes(&value).expect("parent state value");
        assert!(
            state.insert(key, value).is_none(),
            "duplicate parent state key"
        );
    }
    let clock: CurrentTimeMicroseconds =
        bcs::from_bytes(state.get(&clock_key).expect("missing clock").bytes())
            .expect("invalid clock");
    (
        clock.microseconds / 1_000_000,
        state_commitment(&state).expect("commit parent state"),
    )
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ExecutionReceipt {
    vault: AccountAddress,
    agent: AccountAddress,
    epoch: u64,
    action_nonce: u64,
    amount_in: u64,
    amount_out: u64,
    min_output: u64,
    spent_after: u64,
}

fn receipt(output: &TransactionOutput) -> ExecutionReceipt {
    let wanted: TypeTag = "0x5a17::vault::ExecutionReceipt"
        .parse()
        .expect("static receipt tag");
    let receipts: Vec<_> = output
        .events()
        .iter()
        .filter(|event| event.is_v2() && event.type_tag() == &wanted)
        .collect();
    assert_eq!(receipts.len(), 1, "expected exactly one vault receipt");
    let value: ExecutionReceipt =
        bcs::from_bytes(receipts[0].event_data()).expect("invalid receipt BCS");
    assert_eq!(
        bcs::to_bytes(&value).expect("encode receipt"),
        receipts[0].event_data(),
        "noncanonical receipt"
    );
    value
}

fn root_bytes(root: &str) -> [u8; 32] {
    assert_eq!(root.len(), 64, "state root length");
    let mut output = [0u8; 32];
    for (index, pair) in root.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex(pair[0]) << 4) | hex(pair[1]);
    }
    output
}

fn hex(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => panic!("non-lowercase hexadecimal state root"),
    }
}
