// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native B diagnostic; not L1 authority, a proof, or submission.
//! Uses pinned module bytecode and Aptos VM views; the caller must separately
//! authenticate A acceptance and the B publication timestamp. No signing.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_resource_viewer::{AnnotatedMoveStruct, AnnotatedMoveValue, AptosValueAnnotator};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{CurrentTimeMicroseconds, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        table::TableHandle, StateViewResult, TStateView,
    },
    transaction::{
        ExecutionStatus, ReplayProtector, SignedTransaction, TransactionPayload, TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
    move_resource::MoveStructType,
};
use ranvier_aptos_executor::{
    authenticated_state::WitnessState, state_commitment, AptosExecutor, ExecutionSettings,
    StateSnapshot,
};
use ranvier_core::{
    sha256::{hex, sha256},
    Mode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, fs::OpenOptions, io::Write};

const ROOT: &str = "4acbc47ebb5f2ffcabce9282fa05a87cef631a6749e8ebdc9edd45f6d886e8ea";
const PARENT_SHA: &str = "e6aeffff395325d6fcc085e806fe5651083df9d5d9087cf0bc6d7e7f31c9a014";
const TX_SHA: &str = "8815d2d9c97794fae7a6eab410977513d5c712dd0e1f49cd2f2fd0663582202a";
const OUTPUT_SHA: &str = "86875a63a5eb3d2601e13b143d495b624762b142a45df8df100b22a52cf73038";
const POST_SHA: &str = "f969e2f191647b8eac2e6f0a2073d0022fb5eda53b6c6821c6a22d9491809d89";
const WITNESS_SHA: &str = "821815146efd2283f7f96034ef5b06726623a31cd7b53db1fbfd9ffdf499622e";
const FIXTURE_SHA3: &str = "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21";
const VAULT_SHA3: &str = "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb";
const FRAMEWORK: &str = "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf";
const INSTANCE: &str = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";

#[derive(Clone, Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}
fn read_pin(path: &std::ffi::OsStr, expected: &str) -> Result<Vec<u8>> {
    let data = fs::read(path)?;
    ensure!(hex(&sha256(&data)) == expected, "input SHA-256 mismatch");
    Ok(data)
}
fn field<'a>(v: &'a AnnotatedMoveStruct, name: &str) -> Result<&'a AnnotatedMoveValue> {
    v.value
        .iter()
        .find(|(n, _)| n.as_str() == name)
        .map(|(_, v)| v)
        .context("missing annotated field")
}
fn nested<'a>(v: &'a AnnotatedMoveValue) -> Result<&'a AnnotatedMoveStruct> {
    match v {
        AnnotatedMoveValue::Struct(s) => Ok(s),
        _ => bail!("expected struct"),
    }
}
fn number(v: &AnnotatedMoveValue) -> Result<u64> {
    match v {
        AnnotatedMoveValue::U64(n) => Ok(*n),
        _ => bail!("expected u64"),
    }
}
fn address(v: &AnnotatedMoveValue) -> Result<AccountAddress> {
    match v {
        AnnotatedMoveValue::Address(a) => Ok(*a),
        _ => bail!("expected address"),
    }
}
fn bytes(v: &AnnotatedMoveValue) -> Result<&[u8]> {
    match v {
        AnnotatedMoveValue::Bytes(b) => Ok(b),
        _ => bail!("expected bytes"),
    }
}
fn resource(state: &Parent, key: &StateKey, tag: &StructTag) -> Result<AnnotatedMoveStruct> {
    let raw = state.get_state_value(key)?.context("state value missing")?;
    AptosValueAnnotator::new(state).view_resource(tag, raw.bytes())
}
fn module_id(addr: AccountAddress, name: &str) -> Result<ModuleId> {
    Ok(ModuleId::new(addr, Identifier::new(name)?))
}
fn view_values(
    state: &Parent,
    module: ModuleId,
    name: &str,
    ty: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>> {
    aptos_vm::AptosVM::execute_view_function(
        state,
        module,
        Identifier::new(name)?,
        ty,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))
}
fn view<T: serde::de::DeserializeOwned>(
    state: &Parent,
    module: ModuleId,
    name: &str,
    ty: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = view_values(state, module, name, ty, args)?;
    ensure!(values.len() == 1, "wrong view arity");
    Ok(bcs::from_bytes(&values[0])?)
}
fn balance(state: &Parent, who: AccountAddress) -> Result<u64> {
    view(
        state,
        module_id(AccountAddress::ONE, "coin")?,
        "balance",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&who)?],
    )
}
fn supply(state: &Parent) -> Result<u128> {
    view::<Option<u128>>(
        state,
        module_id(AccountAddress::ONE, "coin")?,
        "supply",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![],
    )?
    .context("untracked TAO supply")
}
fn payment_state(
    state: &Parent,
    owner: AccountAddress,
    agent: AccountAddress,
    provider: AccountAddress,
) -> Result<Value> {
    let v = view_values(
        state,
        module_id(owner, "fixture_alpha")?,
        "payment_state",
        vec![],
        vec![
            bcs::to_bytes(&owner)?,
            bcs::to_bytes(&agent)?,
            bcs::to_bytes(&provider)?,
        ],
    )?;
    ensure!(v.len() == 6, "wrong payment view arity");
    Ok(
        json!({"vault":bcs::from_bytes::<u64>(&v[0])?,"grant_remaining":bcs::from_bytes::<u64>(&v[1])?,
        "receipts":bcs::from_bytes::<u64>(&v[2])?,"nonce0_used":bcs::from_bytes::<bool>(&v[3])?,
        "nonce1_used":bcs::from_bytes::<bool>(&v[4])?,"payee_balance":bcs::from_bytes::<u64>(&v[5])?}),
    )
}
fn capability(
    state: &Parent,
    owner: AccountAddress,
    agent: AccountAddress,
    provider: AccountAddress,
) -> Result<(u64, u64, u64, u64)> {
    let vault_tag: StructTag = format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        owner.to_hex_literal(),
        owner.to_hex_literal()
    )
    .parse()?;
    let vault = resource(state, &StateKey::resource(&owner, &vault_tag)?, &vault_tag)?;
    ensure!(
        address(field(&vault, "owner")?)? == owner,
        "wrong vault owner"
    );
    let handle = address(field(nested(field(&vault, "capabilities")?)?, "handle")?)?;
    let tag: StructTag =
        format!("{}::payment_vault::SpendCapability", owner.to_hex_literal()).parse()?;
    let cap = resource(
        state,
        &StateKey::table_item(&TableHandle(handle), agent.as_ref()),
        &tag,
    )?;
    ensure!(
        address(field(&cap, "owner")?)? == owner && address(field(&cap, "agent")?)? == agent,
        "wrong capability actors"
    );
    ensure!(
        matches!(field(&cap, "revoked")?, AnnotatedMoveValue::Bool(false)),
        "capability revoked"
    );
    let recipients = match field(&cap, "allowed_recipients")? {
        AnnotatedMoveValue::Vector(_, v) => v,
        _ => bail!("bad recipient vector"),
    };
    ensure!(
        recipients
            .iter()
            .any(|v| matches!(v,AnnotatedMoveValue::Address(a) if *a==provider)),
        "provider not allowed"
    );
    let id = number(field(&cap, "capability_id")?)?;
    let total = number(field(&cap, "budget_total")?)?;
    let spent = number(field(&cap, "budget_spent")?)?;
    ensure!(
        number(field(&vault, "next_capability_id")?)? > id
            && spent <= total
            && number(field(&cap, "nonce_min")?)? == 0
            && number(field(&cap, "nonce_max")?)? >= 2,
        "invalid capability budget or nonce range"
    );
    Ok((id, total, spent, number(field(&cap, "expires_at_secs")?)?))
}
fn sequence(state: &Parent, who: AccountAddress) -> Result<u64> {
    let key = StateKey::resource(&who, &AccountResource::struct_tag())?;
    Ok(match state.get_state_value(&key)? {
        Some(v) => bcs::from_bytes::<AccountResource>(v.bytes())?.sequence_number(),
        None => 0,
    })
}
fn event(
    state: &Parent,
    output: &aptos_types::transaction::TransactionOutput,
    tag: &str,
) -> Result<AnnotatedMoveStruct> {
    let parsed: StructTag = tag.parse()?;
    let wanted = TypeTag::Struct(Box::new(parsed.clone()));
    let matches: Vec<_> = output
        .events()
        .iter()
        .filter(|e| e.type_tag() == &wanted)
        .collect();
    ensure!(matches.len() == 1, "wrong typed event count");
    AptosValueAnnotator::new(state).view_resource(&parsed, matches[0].event_data())
}
fn check_output_parity(full: &[u8], pinned: &[u8], sparse: &[u8]) -> Result<()> {
    ensure!(
        full == pinned,
        "full native outputs differ from pinned fixture"
    );
    ensure!(
        full == sparse,
        "sparse native outputs differ from full execution"
    );
    Ok(())
}
fn require_publication_time(
    clock: u64,
    timestamp: u64,
    tx_expiry: u64,
    capability_expiry: u64,
) -> Result<()> {
    ensure!(
        u128::from(clock) <= u128::from(timestamp) * 1_000_000
            && tx_expiry > timestamp
            && capability_expiry >= timestamp,
        "invalid publication time or expiry"
    );
    Ok(())
}
fn withdrawal_request(
    sender: AccountAddress,
    nonce: u64,
    amount: u64,
    beneficiary: &[u8],
) -> Result<[u8; 32]> {
    ensure!(
        amount > 0 && beneficiary.len() == 32,
        "invalid withdrawal request"
    );
    let mut bytes = b"ranvier/tao-withdrawal/request/v1\0".to_vec();
    bytes.extend_from_slice(sender.as_ref());
    bytes.extend_from_slice(&nonce.to_be_bytes());
    bytes.extend_from_slice(&amount.to_be_bytes());
    bytes.extend_from_slice(beneficiary);
    Ok(sha256(&bytes))
}
fn write_new(path: &std::ffi::OsStr, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, tx_path, outputs_path, post_path, witness_path, timestamp_path, out_outputs, out_json] =
        args.as_slice()
    else {
        bail!("usage: chain184_b_native_observation PARENT TX OUTPUTS POST WITNESS TIMESTAMP_SECS NEW_OUTPUTS NEW_JSON")
    };
    ensure!(out_outputs != out_json, "output paths must differ");
    let timestamp: u64 = timestamp_path
        .to_str()
        .context("timestamp encoding")?
        .parse()?;
    let parent_bytes = read_pin(parent_path, PARENT_SHA)?;
    let signed = read_pin(tx_path, TX_SHA)?;
    let expected_outputs = read_pin(outputs_path, OUTPUT_SHA)?;
    let expected_post = read_pin(post_path, POST_SHA)?;
    let witness_bytes = read_pin(witness_path, WITNESS_SHA)?;
    let mut state: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        state.tag == *b"RVAPAR01" && state.version == 2 && bcs::to_bytes(&state)? == parent_bytes,
        "wrong parent"
    );
    let root = state_commitment(&state.values)?;
    ensure!(format!("{root:x}") == ROOT, "wrong A root");
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&state.values)? == FRAMEWORK,
        "wrong framework"
    );
    let owner: AccountAddress =
        "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
    let agent: AccountAddress =
        "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83".parse()?;
    let payer: AccountAddress =
        "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?;
    let provider: AccountAddress =
        "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68".parse()?;
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    for (name, pin) in [
        ("fixture_alpha", FIXTURE_SHA3),
        ("payment_vault", VAULT_SHA3),
    ] {
        let value = state
            .get_state_value(&StateKey::module(
                &owner,
                Identifier::new(name)?.as_ident_str(),
            ))?
            .context("module missing")?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(value.bytes())) == pin,
            "wrong module"
        );
    }
    let clock = CurrentTimeMicroseconds::fetch_config(&state)
        .context("missing clock")?
        .microseconds;
    ensure!(
        u128::from(clock) <= u128::from(timestamp) * 1_000_000,
        "publication before parent clock"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txs.len() == 2
            && bcs::to_bytes(&txs)? == signed
            && txs[0].sender() == agent
            && txs[1].sender() == owner,
        "wrong signed transaction vector"
    );
    let parent_sequences = [sequence(&state, agent)?, sequence(&state, owner)?];
    for (i, tx) in txs.iter().enumerate() {
        tx.verify_signature()?;
        ensure!(
            tx.chain_id().id() == 184
                && matches!(tx.replay_protector(),ReplayProtector::SequenceNumber(n) if n==parent_sequences[i])
                && tx.expiration_timestamp_secs() > timestamp,
            "wrong transaction replay or expiry"
        );
    }
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = executor.execute(&state, txs.clone(), Mode::SequentialOnly)?;
    ensure!(outputs.len() == 2, "wrong full native output count");
    let output_bytes = bcs::to_bytes(&outputs)?;
    let sparse = WitnessState::new(root, 2, &witness_bytes)?;
    // The reviewed guest disables framework prefetch for sparse execution.
    // Keep the full-state reference executor above unchanged.
    let sparse_executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: 4_000_000,
    })?;
    let sparse_outputs = sparse_executor.execute(&sparse, txs.clone(), Mode::SequentialOnly)?;
    let sparse_output_bytes = bcs::to_bytes(&sparse_outputs)?;
    check_output_parity(&output_bytes, &expected_outputs, &sparse_output_bytes)?;
    let sparse_roots = sparse.roots_after(&sparse_outputs)?;
    let pre_supply = supply(&state)?;
    let holding_before = balance(&state, holding)?;
    let mut fees = Vec::new();
    let mut roots = Vec::new();
    let mut expirations = Vec::new();
    let mut payment_before = None;
    let mut payment_after = None;
    let mut cap_payment = None;
    let mut withdrawal = None;
    for (i, (tx, output)) in txs.iter().zip(&outputs).enumerate() {
        ensure!(
            matches!(
                output.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            ),
            "non-success output"
        );
        let (grant_id, grant_total, grant_spent, cap_expiry) =
            capability(&state, owner, agent, provider)?;
        require_publication_time(clock, timestamp, tx.expiration_timestamp_secs(), cap_expiry)?;
        expirations.push(cap_expiry);
        let before_payment = payment_state(&state, owner, agent, provider)?;
        ensure!(
            before_payment["grant_remaining"].as_u64() == grant_total.checked_sub(grant_spent),
            "capability budget view mismatch"
        );
        let before_holding = balance(&state, holding)?;
        let before_payer = balance(&state, payer)?;
        let before_supply = supply(&state)?;
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        let fee_event = event(&state, output, "0x1::transaction_fee::FeeStatement")?;
        let fee_json = serde_json::to_value(&fee_event)?;
        ensure!(
            fee.gas_used() == output.gas_used()
                && fee.storage_fee_refund() == 0
                && number(field(&fee_event, "total_charge_gas_units")?)? == fee.gas_used()
                && number(field(&fee_event, "storage_fee_octas")?)? == fee.storage_fee_used()
                && number(field(&fee_event, "storage_fee_refund_octas")?)?
                    == fee.storage_fee_refund(),
            "unexpected fee"
        );
        let transfer = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            bail!("wrong payload")
        };
        if i == 0 {
            ensure!(
                entry.module() == &module_id(owner, "fixture_alpha")?
                    && entry.function().as_str() == "pay"
                    && entry.ty_args().is_empty()
                    && entry.args().len() == 4,
                "wrong payment entry"
            );
            let sender_owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
            let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
            let target: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
            let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
            ensure!(
                sender_owner == owner && nonce == 0 && target == provider && amount == 17,
                "wrong payment arguments"
            );
            let e = event(
                &state,
                output,
                &format!("{}::payment_vault::PaymentExecuted", owner.to_hex_literal()),
            )?;
            ensure!(
                number(field(&e, "capability_id")?)? == grant_id
                    && address(field(&e, "owner")?)? == owner
                    && address(field(&e, "agent")?)? == agent
                    && address(field(&e, "recipient")?)? == provider
                    && number(field(&e, "nonce")?)? == nonce
                    && number(field(&e, "amount")?)? == amount,
                "wrong payment event"
            );
            payment_before = Some(before_payment.clone());
            cap_payment = Some((grant_id, grant_total));
        } else {
            ensure!(
                entry.module() == &"0x1::tao_withdraw".parse::<ModuleId>()?
                    && entry.function().as_str() == "withdraw"
                    && entry.ty_args().is_empty()
                    && entry.args().len() == 3,
                "wrong withdrawal entry"
            );
            let e = event(&state, output, "0x1::tao_withdraw::WithdrawalRequested")?;
            let nonce = number(field(&e, "nonce")?)?;
            let amount = number(field(&e, "amount")?)?;
            let beneficiary = bytes(field(&e, "beneficiary")?)?;
            ensure!(
                address(field(&e, "sender")?)? == owner
                    && amount == 40_000
                    && beneficiary == [1u8; 32]
                    && bcs::from_bytes::<u64>(&entry.args()[0])? == nonce
                    && bcs::from_bytes::<u64>(&entry.args()[1])? == amount
                    && bcs::from_bytes::<Vec<u8>>(&entry.args()[2])? == beneficiary,
                "wrong withdrawal event"
            );
            let request = withdrawal_request(owner, nonce, amount, beneficiary)?;
            let mut intent = b"ranvier/tao-intent/withdrawal/v1\0".to_vec();
            intent.extend_from_slice(&hex_to_bytes(INSTANCE)?);
            intent.extend_from_slice(&request);
            withdrawal = Some(
                json!({"index":0,"sender":hex(owner.as_ref()),"nonce":nonce,"amount":amount,
                "beneficiary":hex(beneficiary),"request_digest":hex(&request),"intent":hex(&sha256(&intent))}),
            );
        }
        ranvier_aptos_executor::apply_outputs(&mut state.values, std::slice::from_ref(output));
        state.version += 1;
        let current = state_commitment(&state.values)?;
        ensure!(
            current == sparse_roots[i],
            "full/sparse intermediate root mismatch"
        );
        roots.push(format!("{current:x}"));
        let after_cap = capability(&state, owner, agent, provider)?;
        ensure!(
            after_cap.0 == grant_id
                && after_cap.1 == grant_total
                && after_cap.3 == cap_expiry
                && grant_spent.checked_add(if i == 0 { 17 } else { 0 }) == Some(after_cap.2),
            "capability changed unexpectedly"
        );
        let after_holding = balance(&state, holding)?;
        let after_payer = balance(&state, payer)?;
        let after_supply = supply(&state)?;
        ensure!(
            u128::from(
                before_payer
                    .checked_sub(after_payer)
                    .context("payer balance increased")?
            ) == transfer
                && before_supply.checked_sub(if i == 1 { 40_000 } else { 0 }) == Some(after_supply),
            "per-transaction fee or supply mismatch"
        );
        ensure!(
            u128::from(
                after_holding
                    .checked_sub(before_holding)
                    .context("holding decreased")?
            ) == transfer,
            "holding fee mismatch"
        );
        fees.push(
            json!({"gas_used":fee.gas_used(),"gas_unit_price":tx.gas_unit_price(),
            "storage_fee":fee.storage_fee_used(),"storage_refund":fee.storage_fee_refund(),
            "fee_transfer":transfer,"annotated_fee_event":fee_json}),
        );
        let after_payment = payment_state(&state, owner, agent, provider)?;
        if i == 0 {
            ensure!(
                before_payment["vault"]
                    .as_u64()
                    .and_then(|v| v.checked_sub(17))
                    == after_payment["vault"].as_u64()
                    && before_payment["payee_balance"]
                        .as_u64()
                        .and_then(|v| v.checked_add(17))
                        == after_payment["payee_balance"].as_u64()
                    && before_payment["grant_remaining"]
                        .as_u64()
                        .and_then(|v| v.checked_sub(17))
                        == after_payment["grant_remaining"].as_u64()
                    && before_payment["receipts"]
                        .as_u64()
                        .and_then(|v| v.checked_add(1))
                        == after_payment["receipts"].as_u64()
                    && before_payment["nonce0_used"] == false
                    && after_payment["nonce0_used"] == true
                    && before_payment["nonce1_used"] == after_payment["nonce1_used"],
                "unexpected Alpha state transition"
            );
            payment_after = Some(after_payment);
        } else {
            ensure!(
                before_payment == after_payment,
                "withdrawal changed Alpha state"
            );
        }
    }
    ensure!(
        bcs::to_bytes(&state)? == expected_post && state.version == 4,
        "wrong full poststate"
    );
    let after_supply = supply(&state)?;
    ensure!(
        pre_supply.checked_sub(40_000) == Some(after_supply),
        "wrong supply burn"
    );
    let holding_after = balance(&state, holding)?;
    let before = payment_before.context("payment prestate missing")?;
    let after = payment_after.context("payment poststate missing")?;
    let (grant_id, grant_total) = cap_payment.context("grant missing")?;
    let alpha_type: TypeTag =
        format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
    let metadata: Option<AccountAddress> = view(
        &state,
        module_id(AccountAddress::ONE, "coin")?,
        "paired_metadata",
        vec![alpha_type.clone()],
        vec![],
    )?;
    let metadata = metadata.context("Alpha metadata missing")?;
    let TransactionPayload::EntryFunction(payment) = txs[0].payload() else {
        unreachable!()
    };
    let alpha = json!({"signed_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&txs[0])?)),
        "asset_type_bcs_sha3":format!("{:x}",HashValue::sha3_256_of(&bcs::to_bytes(&alpha_type)?)),
        "metadata":hex(metadata.as_ref()),"fixture_module_sha3":FIXTURE_SHA3,"vault_module_sha3":VAULT_SHA3,
        "owner":hex(owner.as_ref()),"agent":hex(agent.as_ref()),"sponsor":hex(payer.as_ref()),"payee":hex(provider.as_ref()),
        "sequence":txs[0].sequence_number(),"nonce":bcs::from_bytes::<u64>(&payment.args()[1])?,
        "requested":17,"paid":17,"grant_id":grant_id,"grant_total":grant_total,"status":0,"abort_code":0,
        "before":before,"after":after});
    let obs = json!({"diagnostic_only":true,"pre_root":ROOT,"pre_version":2,"post_root":format!("{:x}",state_commitment(&state.values)?),
        "post_version":4,"kept_count":2,"outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&output_bytes)),
        "parent_clock_microseconds":clock,"publication_timestamp_secs":timestamp,
        "timestamp_scope":"caller supplied; independently authenticate publication",
        "expiration_timestamp_secs":txs.iter().map(|tx|tx.expiration_timestamp_secs()).collect::<Vec<_>>(),
        "capability_expirations":expirations,"replay_protectors":txs.iter().enumerate().map(|(i,tx)|json!({"sender":hex(tx.sender().as_ref()),
            "kind":"sequence_number","value":tx.sequence_number(),"parent_sequence":parent_sequences[i]})).collect::<Vec<_>>(),
        "alpha_effect_rows":[alpha],"pre_supply":pre_supply,"post_supply":after_supply,"holding_before":holding_before,
        "holding_after":holding_after,"holding_inflow_rao":holding_after-holding_before,"fees":fees,
        "withdrawal":withdrawal.context("missing withdrawal")?,"intermediate_roots":roots});
    write_new(out_outputs, &output_bytes)?;
    write_new(out_json, &serde_json::to_vec_pretty(&obs)?)?;
    println!("diagnostic native full/sparse replay; not finality, proof or authority");
    Ok(())
}
fn hex_to_bytes(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() % 2 == 0, "invalid hex");
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_types_fail_closed() {
        assert_eq!(number(&AnnotatedMoveValue::U64(7)).unwrap(), 7);
        assert!(number(&AnnotatedMoveValue::Bool(false)).is_err());
        assert!(hex_to_bytes("xyz").is_err());
    }
    #[test]
    fn output_parity_rejects_either_reference_mismatch() {
        assert!(check_output_parity(b"native", b"native", b"native").is_ok());
        assert!(check_output_parity(b"native", b"changed", b"native").is_err());
        assert!(check_output_parity(b"native", b"native", b"changed").is_err());
    }
    #[test]
    fn time_and_request_vectors() {
        assert!(require_publication_time(100_000_000, 100, 101, 100).is_ok());
        assert!(require_publication_time(100_000_001, 100, 101, 100).is_err());
        assert!(require_publication_time(100_000_000, 100, 100, 100).is_err());
        assert!(require_publication_time(100_000_000, 100, 101, 99).is_err());
        assert_eq!(
            hex(&withdrawal_request(AccountAddress::ONE, 3, 40_000, &[1; 32]).unwrap()),
            "bffc53b952f32f12404c25ca54b7726c1936ce0da744b96ae1de00b69e47bcc4"
        );
        assert!(withdrawal_request(AccountAddress::ONE, 3, 40_000, &[1; 31]).is_err());
    }
}
