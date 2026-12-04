//! Fresh payment-window facts read from the retained v7 snapshot. No proof, L1
//! admission or payout. The inputs are the fresh #178-records lineage artifacts;
//! every pin below rejects the older refund=receiver corpus. The capability is
//! read independently at v7 and again at the intermediate v8 state after the
//! first payment, each bound to that state's version and committed root.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::SimulationStateStore;
use aptos_types::{
    account_address::AccountAddress,
    account_config::AccountResource,
    on_chain_config::{CurrentTimeMicroseconds, OnChainConfig},
    state_store::{state_key::StateKey, table::TableHandle, TStateView},
    transaction::{ReplayProtector, SignedTransaction, TransactionOutput, TransactionPayload},
};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use std::{env, fs, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Vault {
    owner: AccountAddress,
    custody: u64,
    capabilities: AccountAddress,
    next_capability_id: u64,
    receipts_issued: u64,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Capability {
    capability_id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    budget_total: u64,
    budget_spent: u64,
    expires_at_secs: u64,
    nonce_min: u64,
    nonce_max: u64,
    allowed_recipients: Vec<AccountAddress>,
    revoked: bool,
    used_nonces: AccountAddress,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct CapabilityIssued {
    capability_id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    budget_total: u64,
    expires_at_secs: u64,
    nonce_min: u64,
    nonce_max: u64,
    recipient_count: u64,
}
fn read_vault_capability(
    state: &aptos_transaction_simulation::InMemoryStateStore,
    owner: AccountAddress,
    agent: AccountAddress,
) -> Result<(Vault, Capability)> {
    let vault_tag: move_core_types::language_storage::StructTag = format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        owner.to_hex_literal(),
        owner.to_hex_literal()
    )
    .parse()?;
    let vault_bytes = state
        .get_state_value(&StateKey::resource(&owner, &vault_tag)?)?
        .context("vault absent")?;
    let vault: Vault = bcs::from_bytes(vault_bytes.bytes())?;
    let cap_bytes = state
        .get_state_value(&StateKey::table_item(
            &TableHandle(vault.capabilities),
            agent.as_ref(),
        ))?
        .context("grant absent")?;
    let capability: Capability = bcs::from_bytes(cap_bytes.bytes())?;
    ensure!(
        vault.owner == owner && capability.owner == owner && capability.agent == agent,
        "typed grant owner mismatch"
    );
    Ok((vault, capability))
}
fn nonce_used(
    state: &aptos_transaction_simulation::InMemoryStateStore,
    used_nonces: AccountAddress,
    capability_id: u64,
    nonce: u64,
) -> Result<bool> {
    let value: Option<u64> = match state.get_state_value(&StateKey::table_item(
        &TableHandle(used_nonces),
        &bcs::to_bytes(&nonce)?,
    )) {
        Ok(Some(bytes)) => Some(bcs::from_bytes(bytes.bytes())?),
        _ => None,
    };
    Ok(value == Some(capability_id))
}
fn balance(
    state: &aptos_transaction_simulation::InMemoryStateStore,
    address: AccountAddress,
) -> Result<u64> {
    let tao: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        move_core_types::language_storage::ModuleId::new(
            AccountAddress::ONE,
            move_core_types::identifier::Identifier::new("coin")?,
        ),
        move_core_types::identifier::Identifier::new("balance")?,
        vec![tao],
        vec![bcs::to_bytes(&address)?],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view coin::balance: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}
fn replay_protector(r: ReplayProtector) -> serde_json::Value {
    match r {
        ReplayProtector::SequenceNumber(n) => serde_json::json!({"kind": "sequence", "value": n}),
        ReplayProtector::Nonce(n) => serde_json::json!({"kind": "nonce", "value": n}),
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [parent_path, signed_path, setup_outputs_path, out_path] = args.as_slice() else {
        anyhow::bail!(
            "usage: payment_window_facts V7_PARENT PAYMENT_TRANSACTIONS SETUP_OUTPUTS OUT_JSON"
        )
    };
    let parent_bytes = fs::read(parent_path)?;
    let signed_bytes = fs::read(signed_path)?;
    let setup_outputs_bytes = fs::read(setup_outputs_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 7,
        "wrong parent"
    );
    let state =
        aptos_transaction_simulation::InMemoryStateStore::new_with_state_values(parent.values);
    let root = state_commitment(&state.to_btree_map())?;
    ensure!(
        format!("{root:x}") == "d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0",
        "wrong fresh v7 root"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&signed_bytes))
            == "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872",
        "wrong signed payment vector"
    );
    ensure!(state.get_chain_id()?.id() == 184, "wrong chain");
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes)?;
    ensure!(txs.len() == 2, "wrong payment count");
    for tx in &txs {
        tx.verify_signature()?;
    }
    let TransactionPayload::EntryFunction(entry) = txs[0].payload() else {
        anyhow::bail!("wrong payload")
    };
    let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
    let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
    let agent = txs[0].sender();
    ensure!(
        owner.to_hex_literal()
            == "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
            && agent.to_hex_literal()
                == "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83",
        "wrong payment actors"
    );
    let (vault, capability) = read_vault_capability(&state, owner, agent)?;

    let state_values = aptos_vm::AptosVM::execute_view_function(
        &state,
        move_core_types::language_storage::ModuleId::new(
            owner,
            move_core_types::identifier::Identifier::new("fixture_alpha")?,
        ),
        move_core_types::identifier::Identifier::new("payment_state")?,
        vec![],
        vec![
            bcs::to_bytes(&owner)?,
            bcs::to_bytes(&agent)?,
            bcs::to_bytes(&provider)?,
        ],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view payment_state: {e:?}"))?;
    ensure!(state_values.len() == 6, "payment_state count");
    let state_view: (u64, u64, u64, bool, bool, u64) = (
        bcs::from_bytes(&state_values[0])?,
        bcs::from_bytes(&state_values[1])?,
        bcs::from_bytes(&state_values[2])?,
        bcs::from_bytes(&state_values[3])?,
        bcs::from_bytes(&state_values[4])?,
        bcs::from_bytes(&state_values[5])?,
    );
    let setup_outputs: Vec<TransactionOutput> = bcs::from_bytes(&setup_outputs_bytes)?;
    ensure!(setup_outputs.len() == 5, "wrong setup output count");
    let issued_tag: move_core_types::language_storage::TypeTag = format!(
        "{}::payment_vault::CapabilityIssued",
        owner.to_hex_literal()
    )
    .parse()?;
    let issued: Vec<CapabilityIssued> = setup_outputs
        .iter()
        .flat_map(|output| output.events())
        .filter(|event| *event.type_tag() == issued_tag)
        .map(|event| bcs::from_bytes::<CapabilityIssued>(event.event_data()))
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(
        issued.len() == 1
            && issued[0].capability_id == capability.capability_id
            && issued[0].agent == agent,
        "capability issuance not found"
    );
    let nonce0_used = nonce_used(&state, capability.used_nonces, capability.capability_id, 0)?;
    let nonce1_used = nonce_used(&state, capability.used_nonces, capability.capability_id, 1)?;
    let clock = CurrentTimeMicroseconds::fetch_config(&state).context("missing parent clock")?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&fs::read(
        Path::new(signed_path)
            .parent()
            .context("no payment directory")?
            .join("payment-outputs.bcs"),
    )?)?;
    ensure!(outputs.len() == txs.len(), "output count mismatch");
    let mut payments = Vec::new();
    let mut intermediate = None;
    for (index, (tx, output)) in txs.iter().zip(&outputs).enumerate() {
        let payer = tx
            .authenticator_ref()
            .fee_payer_address()
            .context("missing fee payer")?;
        let sender_resource = state.get_resource::<AccountResource>(tx.sender())?;
        let sender_sequence = sender_resource.map(|account| account.sequence_number());
        // A missing sender account is the prologue's deferred creation: the
        // sponsored transaction itself creates it, so the signed sequence must
        // be zero and the protector state comes from the applied history.
        ensure!(
            sender_sequence.is_some() || tx.sequence_number() == 0,
            "missing sender account with nonzero sequence"
        );
        let payer_sequence = state
            .get_resource::<AccountResource>(payer)?
            .map(|account| account.sequence_number());
        let payer_balance = balance(&state, payer)?;
        payments.push(serde_json::json!({
            "sender": tx.sender().to_hex_literal(),
            "sender_account_present_before": sender_sequence.is_some(),
            "replay_protector": replay_protector(tx.replay_protector()),
            "signed_sequence": tx.sequence_number(),
            "stored_sequence_before": sender_sequence,
            "expiration_timestamp_secs": tx.expiration_timestamp_secs(),
            "fee_payer": payer.to_hex_literal(),
            "fee_payer_account_present_before": payer_sequence.is_some(),
            "fee_payer_sequence_before": payer_sequence,
            "fee_payer_balance_before": payer_balance,
        }));
        state.apply_write_set(output.write_set())?;
        if index == 0 {
            // Second, independent capability read at the intermediate state
            // after the first payment, bound to that state's version and root.
            let intermediate_root = state_commitment(&state.to_btree_map())?;
            ensure!(
                format!("{intermediate_root:x}")
                    == "cf066b1df0c4cdd3c613078090e06297bd54be6dc349da22af59db2f64117956",
                "wrong fresh v8 root"
            );
            let (vault8, capability8) = read_vault_capability(&state, owner, agent)?;
            intermediate = Some(serde_json::json!({
                "bound_version": 8,
                "bound_state_root": format!("{intermediate_root:x}"),
                "capability_id": capability8.capability_id,
                "owner": capability8.owner.to_hex_literal(),
                "agent": capability8.agent.to_hex_literal(),
                "budget_total": capability8.budget_total,
                "budget_spent": capability8.budget_spent,
                "expires_at_secs": capability8.expires_at_secs,
                "nonce_min": capability8.nonce_min,
                "nonce_max": capability8.nonce_max,
                "recipient_count": capability8.allowed_recipients.len(),
                "revoked": capability8.revoked,
                "vault_custody_rao": vault8.custody,
                "vault_next_capability_id": vault8.next_capability_id,
                "vault_receipts_issued": vault8.receipts_issued,
                "nonce_0_used": nonce_used(
                    &state,
                    capability8.used_nonces,
                    capability8.capability_id,
                    0
                )?,
                "nonce_1_used": nonce_used(
                    &state,
                    capability8.used_nonces,
                    capability8.capability_id,
                    1
                )?,
            }));
        }
    }
    let facts = serde_json::json!({
        "parent_version": 7,
        "parent_root": format!("{root:x}"),
        "chain_id": 184,
        "parent_clock_microseconds": clock.microseconds,
        "payments": payments,
        "capability_authenticated_at_v7": {
            "bound_version": 7,
            "bound_state_root": format!("{root:x}"),
            "capability_id": capability.capability_id,
            "owner": capability.owner.to_hex_literal(),
            "agent": capability.agent.to_hex_literal(),
            "budget_total": capability.budget_total,
            "budget_spent": capability.budget_spent,
            "expires_at_secs": capability.expires_at_secs,
            "nonce_min": capability.nonce_min,
            "nonce_max": capability.nonce_max,
            "recipient_count": capability.allowed_recipients.len(),
            "revoked": capability.revoked,
            "vault_custody_rao": vault.custody,
            "vault_next_capability_id": vault.next_capability_id,
            "vault_receipts_issued": vault.receipts_issued,
            "nonce_0_used": nonce0_used,
            "nonce_1_used": nonce1_used,
        },
        "capability_authenticated_after_payment_0": intermediate
            .context("intermediate capability export missing")?,
        "capability_derived_from_setup_event": {
            "capability_id": issued[0].capability_id,
            "agent": issued[0].agent.to_hex_literal(),
            "budget_total": issued[0].budget_total,
            "expires_at_secs": issued[0].expires_at_secs,
            "nonce_min": issued[0].nonce_min,
            "nonce_max": issued[0].nonce_max,
            "recipient_count": issued[0].recipient_count,
        },
        "payment_state_derived": {
            "vault_custody_rao": state_view.0,
            "grant_remaining_rao": state_view.1,
            "receipts_issued": state_view.2,
            "nonce_0_used": state_view.3,
            "nonce_1_used": state_view.4,
            "provider_balance_rao": state_view.5,
        },
    });
    let bytes = serde_json::to_vec_pretty(&facts)?;
    ensure!(bytes.len() < 4096, "facts file too large");
    let out = Path::new(out_path);
    ensure!(!out.exists(), "output already exists");
    fs::write(out, bytes)?;
    println!(
        "LOCAL ONLY clock_us={} expirations=[{},{:?}] capability_expires_at={} nonce_window=[{},{}]",
        clock.microseconds,
        txs[0].expiration_timestamp_secs(),
        txs[1].expiration_timestamp_secs(),
        capability.expires_at_secs,
        capability.nonce_min,
        capability.nonce_max
    );
    Ok(())
}
