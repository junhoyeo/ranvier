//! Local unbacked chain184 history reconstruction. No proof, L1 admission or payout.
//! The two signer paths are local fixture keys; never use this example with funded keys.
#[allow(dead_code)]
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_resource_address,
    account_config::AccountResource,
    chain_id::ChainId,
    on_chain_config::FeatureFlag,
    transaction::{
        EntryFunction, ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::{
    state_commitment,
    tao_system_dispatch::{dispatch, Deposit},
    wire::encode_parent,
    AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{fs, path::Path};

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
fn account(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)?;
    let private = Ed25519PrivateKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid local fixture key"))?;
    let public = Ed25519PublicKey::from(&private);
    Ok(Account::with_keypair(private, public))
}
fn view<T: serde::de::DeserializeOwned>(
    state: &InMemoryStateStore,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let result = aptos_vm::AptosVM::execute_view_function(
        state,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {module}::{function}: {e:?}"))?;
    let [value] = result.as_slice() else {
        anyhow::bail!("unexpected view count")
    };
    Ok(bcs::from_bytes(value)?)
}
fn supply(state: &InMemoryStateStore) -> Result<(u128, u128, u128)> {
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    let total: Option<u128> = view(state, "coin", "supply", vec![tao.clone()], vec![])?;
    let coin: Option<u128> = view(state, "coin", "coin_supply", vec![tao], vec![])?;
    let fa: Option<u128> = view(
        state,
        "fungible_asset",
        "supply",
        vec![metadata],
        vec![bcs::to_bytes(&AccountAddress::TEN)?],
    )?;
    let (total, coin, fa) = (
        total.context("untracked supply")?,
        coin.context("untracked coin")?,
        fa.context("untracked FA")?,
    );
    ensure!(
        coin.checked_add(fa) == Some(total),
        "supply branches mismatch"
    );
    Ok((total, coin, fa))
}
fn balance(state: &InMemoryStateStore, address: AccountAddress) -> Result<u64> {
    view(
        state,
        "coin",
        "balance",
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![bcs::to_bytes(&address)?],
    )
}
fn take_fee(output: &TransactionOutput, tx: &SignedTransaction) -> Result<u64> {
    let fee = output
        .try_extract_fee_statement()?
        .context("missing fee statement")?;
    ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
    fee.gas_used()
        .checked_mul(tx.gas_unit_price())
        .and_then(|gross| gross.checked_sub(fee.storage_fee_refund()))
        .context("fee arithmetic")
}
/// Observe one actual output, then apply it. Fees and principal are measured
/// independently; principal is part of the holder inflow, not an extra fee.
fn observe_and_apply(
    state: &InMemoryStateStore,
    output: &TransactionOutput,
    tx: Option<&SignedTransaction>,
    payer: AccountAddress,
    holder: AccountAddress,
    version: u64,
    kind: &str,
) -> Result<serde_json::Value> {
    let before = state.to_btree_map();
    let previous_supply = supply(state)?;
    let payer_before = balance(state, payer)?;
    let holder_before = balance(state, holder)?;
    let principal = ranvier_aptos_executor::storage_principal::storage_principal(&before, output);
    let fee = tx.map(|t| take_fee(output, t)).transpose()?;
    state.apply_write_set(output.write_set())?;
    let payer_after = balance(state, payer)?;
    let holder_after = balance(state, holder)?;
    if let Some(net) = fee {
        ensure!(
            payer_before.checked_sub(payer_after) == Some(net)
                && holder_after.checked_sub(holder_before) == Some(net),
            "setup/payment fee transfer mismatch"
        );
    }
    let current_supply = supply(state)?;
    let root = state_commitment(&state.to_btree_map())?;
    Ok(
        serde_json::json!({"kind":kind,"version":version,"state_root":format!("{root:x}"),
        "supply_before":{"total":previous_supply.0.to_string(),"coin":previous_supply.1.to_string(),"fungible":previous_supply.2.to_string()},
        "supply_after":{"total":current_supply.0.to_string(),"coin":current_supply.1.to_string(),"fungible":current_supply.2.to_string()},
        "payer_before":payer_before,"payer_after":payer_after,"holding_before":holder_before,"holding_after":holder_after,
        "net_fee":fee,"storage_principal":principal,"status":format!("{:?}",output.status())}),
    )
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [genesis_path, setup_path, payment_dir, sender_path, sponsor_path, out_dir] =
        args.as_slice()
    else {
        anyhow::bail!("usage: chain184_linear_withdrawal GENESIS SETUP_TRANSACTIONS PAYMENT_DIR LOCAL_SENDER_KEY LOCAL_SPONSOR_KEY NEW_OUTPUT_DIR")
    };
    let genesis_bytes = fs::read(genesis_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&genesis_bytes))
            == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
        "unexpected genesis bytes"
    );
    let genesis: Parent = bcs::from_bytes(&genesis_bytes)?;
    ensure!(
        genesis.tag == *b"RVAPAR01"
            && genesis.version == 0
            && bcs::to_bytes(&genesis)? == genesis_bytes,
        "invalid genesis"
    );
    ensure!(
        format!("{:x}", state_commitment(&genesis.values)?)
            == "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
        "wrong genesis root"
    );
    let state = InMemoryStateStore::new_with_state_values(genesis.values);
    ensure!(
        state.get_chain_id()?.id() == 184
            && !state
                .get_features()?
                .is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "wrong local chain or features"
    );
    ensure!(supply(&state)? == (0, 0, 0), "genesis supply nonzero");
    let sender = account(Path::new(sender_path))?;
    let sponsor = account(Path::new(sponsor_path))?;
    ensure!(
        sender.address().to_hex_literal()
            == "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
            && sponsor.address().to_hex_literal()
                == "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6",
        "wrong local signers"
    );
    let instance: AccountAddress =
        "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb".parse()?;
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let mut trace = Vec::new();
    let mut issued = Vec::new();
    let mut expected_prefix = ranvier_core::tao_deposits::DepositPrefix::default();
    for (index, who, rao) in [(0, &sender, 100_000u64), (1, &sponsor, 1_000_000_000u64)] {
        let output = dispatch(
            &state,
            &Deposit {
                instance: instance.into_bytes(),
                receiver: *who.address(),
                refund: *who.address(),
                index,
                rao,
            },
        )?;
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "local issuance failed"
        );
        trace.push(observe_and_apply(
            &state,
            &output,
            None,
            *sponsor.address(),
            holder,
            index + 1,
            "provisional-system-issuance",
        )?);
        expected_prefix = expected_prefix
            .append(
                &instance.into_bytes(),
                &ranvier_core::tao_deposits::TaoDeposit {
                    move_receiver: who.address().into_bytes(),
                    native_refund_account: who.address().into_bytes(),
                    amount_rao: rao,
                },
            )
            .context("invalid issued prefix")?;
        issued.push(output);
    }
    let root2 = state_commitment(&state.to_btree_map())?;
    let v2 = encode_parent(2, state.to_btree_map())?;
    ensure!(
        supply(&state)?.0 == 1_000_100_000,
        "issuance supply mismatch"
    );
    let (_, _, agent, provider) = tao_genesis::actors();
    let setup_bytes = fs::read(setup_path)?;
    let old_setup: Vec<SignedTransaction> = bcs::from_bytes(&setup_bytes)?;
    ensure!(
        bcs::to_bytes(&old_setup)? == setup_bytes && old_setup.len() == 5,
        "invalid setup input"
    );
    let setup = old_setup
        .iter()
        .map(|old| -> Result<SignedTransaction> {
            let signer = [&sender, &sponsor, &agent, &provider]
                .into_iter()
                .find(|a| *a.address() == old.sender())
                .context("unknown setup signer")?;
            let entry = match old.payload() {
                TransactionPayload::EntryFunction(e) => e.clone(),
                _ => anyhow::bail!("unsupported setup input"),
            };
            let builder = signer
                .transaction()
                .sequence_number(old.sequence_number())
                .chain_id(ChainId::new(184))
                .gas_unit_price(old.gas_unit_price())
                .entry_function(entry);
            let tx = if signer.address() == sponsor.address() {
                builder.sign()
            } else {
                builder.fee_payer(sponsor.clone()).sign_fee_payer()
            };
            tx.verify_signature()?;
            Ok(tx)
        })
        .collect::<Result<Vec<_>>>()?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let setup_outputs = vm.execute(&state, setup.clone(), Mode::SequentialOnly)?;
    ensure!(
        setup_outputs.len() == 5
            && setup_outputs
                .iter()
                .all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success)),
        "setup did not succeed"
    );
    for (index, (tx, output)) in setup.iter().zip(&setup_outputs).enumerate() {
        trace.push(observe_and_apply(
            &state,
            output,
            Some(tx),
            *sponsor.address(),
            holder,
            3 + u64::try_from(index)?,
            "setup",
        )?);
    }
    let root7 = state_commitment(&state.to_btree_map())?;
    let v7 = encode_parent(7, state.to_btree_map())?;
    let payment_dir = Path::new(payment_dir);
    ensure!(
        v7 == fs::read(payment_dir.join("parent.bcs"))?,
        "reconstructed setup does not reach retained v7"
    );
    let signed_bytes = fs::read(payment_dir.join("transactions.bcs"))?;
    let payments: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes)?;
    ensure!(
        payments.len() == 2 && bcs::to_bytes(&payments)? == signed_bytes,
        "invalid signed payment vector"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&signed_bytes))
            == "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872",
        "wrong retained payment vector"
    );
    let payment_outputs = vm.execute(&state, payments.clone(), Mode::SequentialOnly)?;
    ensure!(
        payment_outputs.len() == 2,
        "unexpected payment output count"
    );
    ensure!(
        matches!(
            payment_outputs[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ) && matches!(payment_outputs[1].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code: 204, .. }) if location == &move_core_types::vm_status::AbortLocation::Module("0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554::payment_vault".parse()?)),
        "unexpected payment statuses"
    );
    ensure!(
        format!(
            "{:x}",
            HashValue::sha3_256_of(&bcs::to_bytes(&payment_outputs)?)
        ) == "573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35",
        "wrong retained payment outputs"
    );
    ensure!(
        bcs::to_bytes(&payment_outputs)? == fs::read(payment_dir.join("outputs.bcs"))?,
        "recorded payment outputs mismatch"
    );
    for (index, (tx, output)) in payments.iter().zip(&payment_outputs).enumerate() {
        trace.push(observe_and_apply(
            &state,
            output,
            Some(tx),
            *sponsor.address(),
            holder,
            8 + u64::try_from(index)?,
            "payment",
        )?);
    }
    let withdrawal_event_type: TypeTag = "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    ensure!(
        issued
            .iter()
            .chain(&setup_outputs)
            .chain(&payment_outputs)
            .all(|output| output
                .events()
                .iter()
                .all(|event| event.type_tag() != &withdrawal_event_type)),
        "withdrawal request already present in local history"
    );
    let v9 = encode_parent(9, state.to_btree_map())?;
    ensure!(
        v9 == fs::read(payment_dir.join("poststate.bcs"))?,
        "reconstructed payments do not reach retained v9"
    );
    ensure!(
        format!("{:x}", state_commitment(&state.to_btree_map())?)
            == "a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1",
        "wrong v9 root"
    );
    let sequence = state
        .get_resource::<AccountResource>(*sender.address())?
        .context("missing sender account")?
        .sequence_number();
    let before_supply = supply(&state)?;
    let before_sender = balance(&state, *sender.address())?;
    let before_sponsor = balance(&state, *sponsor.address())?;
    let before_holding = balance(&state, holder)?;
    let beneficiary = vec![1u8; 32];
    let amount = 40_000u64;
    let entry = EntryFunction::new(
        "0x1::tao_withdraw".parse()?,
        Identifier::new("withdraw")?,
        vec![],
        vec![
            bcs::to_bytes(&0u64)?,
            bcs::to_bytes(&amount)?,
            bcs::to_bytes(&beneficiary)?,
        ],
    );
    let tx = sender
        .transaction()
        .sequence_number(sequence)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .fee_payer(sponsor.clone())
        .entry_function(entry.clone())
        .sign_fee_payer();
    tx.verify_signature()?;
    let output = vm.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
    ensure!(output.len() == 1, "unexpected withdrawal output count");
    ensure!(
        output[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "withdrawal failed: {:?}",
        output[0].status()
    );
    let typ = withdrawal_event_type;
    let events: Vec<_> = output[0]
        .events()
        .iter()
        .filter(|event| event.type_tag() == &typ)
        .collect();
    ensure!(events.len() == 1, "unexpected withdrawal request count");
    let event: WithdrawalRequested = bcs::from_bytes(events[0].event_data())?;
    ensure!(
        event.sender == *sender.address()
            && event.nonce == 0
            && event.amount == amount
            && event.beneficiary == beneficiary,
        "withdraw request mismatch"
    );
    let fee = take_fee(&output[0], &tx)?;
    state.apply_write_set(output[0].write_set())?;
    let after_supply = supply(&state)?;
    let after_sender = balance(&state, *sender.address())?;
    let after_sponsor = balance(&state, *sponsor.address())?;
    let after_holding = balance(&state, holder)?;
    ensure!(
        before_supply.0.checked_sub(after_supply.0) == Some(u128::from(amount))
            && before_sender.checked_sub(after_sender) == Some(amount),
        "withdraw supply or sender mismatch"
    );
    ensure!(
        before_sponsor.checked_sub(after_sponsor) == Some(fee)
            && after_holding.checked_sub(before_holding) == Some(fee),
        "withdraw fee transfer mismatch"
    );
    let root10 = state_commitment(&state.to_btree_map())?;
    let v10 = encode_parent(10, state.to_btree_map())?;
    let replay = sender
        .transaction()
        .sequence_number(sequence.checked_add(1).context("sequence overflow")?)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .fee_payer(sponsor.clone())
        .entry_function(entry)
        .sign_fee_payer();
    replay.verify_signature()?;
    let replay_output = vm.execute(&state, vec![replay.clone()], Mode::SequentialOnly)?;
    ensure!(
        replay_output.len() == 1
            && matches!(
                replay_output[0].status(),
                TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code: 4, .. })
                    if location == &move_core_types::vm_status::AbortLocation::Module("0x1::tao_withdraw".parse()?)
            ),
        "request replay not rejected"
    );
    ensure!(
        replay_output[0]
            .events()
            .iter()
            .all(|event| event.type_tag() != &typ),
        "replay issued request"
    );
    let replay_fee = take_fee(&replay_output[0], &replay)?;
    state.apply_write_set(replay_output[0].write_set())?;
    let final_supply = supply(&state)?;
    let final_sender = balance(&state, *sender.address())?;
    let final_sponsor = balance(&state, *sponsor.address())?;
    let final_holding = balance(&state, holder)?;
    ensure!(
        final_supply == after_supply
            && final_sender == after_sender
            && after_sponsor.checked_sub(final_sponsor) == Some(replay_fee)
            && final_holding.checked_sub(after_holding) == Some(replay_fee),
        "replay conservation failure"
    );
    let root11 = state_commitment(&state.to_btree_map())?;
    let v11 = encode_parent(11, state.to_btree_map())?;
    let count: u64 = view(&state, "tao_deposit", "next_index", vec![], vec![])?;
    let cumulative: u128 = view(&state, "tao_deposit", "cumulative_rao", vec![], vec![])?;
    let prefix: Vec<u8> = view(&state, "tao_deposit", "prefix_digest", vec![], vec![])?;
    ensure!(
        count == 2
            && cumulative == 1_000_100_000
            && prefix.as_slice() == expected_prefix.digest
            && count == expected_prefix.count
            && cumulative == expected_prefix.cumulative_rao
            && before_supply.0 == cumulative
            && final_supply.0.checked_add(u128::from(amount)) == Some(cumulative),
        "unexpected prefix or outstanding withdrawal accounting"
    );
    let out = Path::new(out_dir);
    fs::create_dir(out)?;
    for (name, bytes) in [
        (
            "lineage-observations.json",
            serde_json::to_vec_pretty(&trace)?,
        ),
        ("issuance-outputs.bcs", bcs::to_bytes(&issued)?),
        ("v2-parent.bcs", v2),
        ("setup-transactions.bcs", bcs::to_bytes(&setup)?),
        ("setup-outputs.bcs", bcs::to_bytes(&setup_outputs)?),
        ("v7-parent.bcs", v7),
        ("payment-transactions.bcs", signed_bytes),
        ("payment-outputs.bcs", bcs::to_bytes(&payment_outputs)?),
        ("v9-parent.bcs", v9),
        ("withdraw-transaction.bcs", bcs::to_bytes(&tx)?),
        ("withdraw-outputs.bcs", bcs::to_bytes(&output)?),
        ("v10-parent.bcs", v10),
        ("replay-transaction.bcs", bcs::to_bytes(&replay)?),
        ("replay-outputs.bcs", bcs::to_bytes(&replay_output)?),
        ("v11-parent.bcs", v11),
    ] {
        fs::write(out.join(name), bytes)?;
    }
    println!("LOCAL ONLY sender_sequence={sequence} consumed_count={count} consumed_rao={cumulative} consumed_digest={}",ranvier_core::sha256::hex(&prefix));
    println!("LOCAL ONLY request amount={amount} nonce=0 beneficiary={} still-unpaid; no L1 acceptance or proof",ranvier_core::sha256::hex(&beneficiary));
    println!("LOCAL ONLY supply={before_supply:?}->{after_supply:?}->{final_supply:?} sender={before_sender}->{after_sender}->{final_sender} sponsor={before_sponsor}->{after_sponsor}->{final_sponsor} holding={before_holding}->{after_holding}->{final_holding} fees={fee},{replay_fee}");
    println!("LOCAL ONLY roots v0=6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26 v2={root2:x} v7={root7:x} v9=a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1 v10={root10:x} v11={root11:x}");
    Ok(())
}
