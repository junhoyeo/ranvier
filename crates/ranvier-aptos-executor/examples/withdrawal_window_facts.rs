//! Fresh withdrawal-window facts from the retained v9 snapshot. No proof, L1
//! admission or payout. Applies the signed burn once and reports typed fields;
//! the replay rejection is checked by the lineage runner, not here.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_resource_address, transaction::ExecutionStatus,
    transaction::SignedTransaction, transaction::TransactionOutput, transaction::TransactionStatus,
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use std::{env, fs, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
#[derive(serde::Deserialize)]
struct WithdrawalRequested {
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: Vec<u8>,
}
fn view<T: serde::de::DeserializeOwned>(
    state: &InMemoryStateStore,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {module}::{function}: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}
fn supply(state: &InMemoryStateStore) -> Result<u128> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let total: Option<u128> = view(state, "coin", "supply", vec![tao], vec![])?;
    total.context("untracked supply")
}
fn balance(state: &InMemoryStateStore, address: AccountAddress) -> Result<u64> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    view(
        state,
        "coin",
        "balance",
        vec![tao],
        vec![bcs::to_bytes(&address)?],
    )
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [parent_path, transaction_path, outputs_path, out_path] = args.as_slice() else {
        anyhow::bail!("usage: withdrawal_window_facts V9_PARENT WITHDRAW_TRANSACTION WITHDRAW_OUTPUTS OUT_JSON")
    };
    let parent_bytes = fs::read(parent_path)?;
    let tx_bytes = fs::read(transaction_path)?;
    let outputs_bytes = fs::read(outputs_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 9,
        "wrong parent"
    );
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let pre_root = state_commitment(&state.to_btree_map())?;
    ensure!(
        format!("{pre_root:x}")
            == "daa0838b18d63747e86c7f5e9c60fd0e4e95c5fe1013b7365679b570da057c7d",
        "wrong fresh v9 root"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&tx_bytes))
            == "c177f128dff3a80269c9eecd87d3e5db4cc3d3ab2340efd8cf47bf9023197562",
        "wrong signed withdrawal"
    );
    let tx: SignedTransaction = bcs::from_bytes(&tx_bytes)?;
    tx.verify_signature()?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&outputs_bytes)?;
    ensure!(outputs.len() == 1, "wrong output count");
    let output = &outputs[0];
    ensure!(
        output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "withdrawal did not succeed: {:?}",
        output.status()
    );
    let fee = output
        .try_extract_fee_statement()?
        .context("missing fee statement")?;
    ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
    let net_fee = fee
        .gas_used()
        .checked_mul(tx.gas_unit_price())
        .and_then(|gross| gross.checked_sub(fee.storage_fee_refund()))
        .context("fee arithmetic")?;
    let event_tag: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let events: Vec<_> = output
        .events()
        .iter()
        .filter(|event| *event.type_tag() == event_tag)
        .collect();
    ensure!(events.len() == 1, "unexpected withdrawal request count");
    let event: WithdrawalRequested = bcs::from_bytes(events[0].event_data())?;
    let sender = tx.sender();
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let supply_before = supply(&state)?;
    let sender_before = balance(&state, sender)?;
    let holder_before = balance(&state, holder)?;
    state.apply_write_set(output.write_set())?;
    let post_root = state_commitment(&state.to_btree_map())?;
    ensure!(
        format!("{post_root:x}")
            == "5f5378b75da3fcf82e7777e3a5e9c0244869a2bdf2ad7aeac8c799a4856bf58d",
        "wrong fresh v10 root"
    );
    let supply_after = supply(&state)?;
    let sender_after = balance(&state, sender)?;
    let holder_after = balance(&state, holder)?;
    ensure!(
        supply_before.checked_sub(supply_after) == Some(u128::from(event.amount))
            && sender_before.checked_sub(sender_after) == Some(event.amount)
            && holder_after.checked_sub(holder_before) == Some(net_fee),
        "withdrawal conservation failure"
    );
    let facts = serde_json::json!({
        "parent_version": 9,
        "pre_root": format!("{pre_root:x}"),
        "post_root": format!("{post_root:x}"),
        "status": "Keep(Success)",
        "gas_used": output.gas_used(),
        "gas_unit_price": tx.gas_unit_price(),
        "storage_fee_refund": fee.storage_fee_refund(),
        "net_fee_rao": net_fee,
        "supply_before": supply_before.to_string(),
        "supply_after": supply_after.to_string(),
        "sender": sender.to_hex_literal(),
        "sender_before": sender_before,
        "sender_after": sender_after,
        "fee_holder": holder.to_hex_literal(),
        "fee_holder_before": holder_before,
        "fee_holder_after": holder_after,
        "withdrawal_requested": {
            "sender": event.sender.to_hex_literal(),
            "nonce": event.nonce,
            "amount": event.amount,
            "beneficiary": event.beneficiary.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        },
    });
    let bytes = serde_json::to_vec_pretty(&facts)?;
    let out = Path::new(out_path);
    ensure!(!out.exists(), "output already exists");
    fs::write(out, bytes)?;
    println!(
        "LOCAL ONLY v10={post_root:x} amount={} nonce={} net_fee={net_fee} supply {supply_before}->{supply_after}",
        event.amount,
        event.nonce
    );
    Ok(())
}
