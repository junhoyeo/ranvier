//! Optional second workload: real storage slot deposit and excess refund to the fee payer.
use super::{sequence, tao, tao_genesis};
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{AccountResource, CoinInfoResource, CoinStoreResource, ObjectGroupResource},
    on_chain_config::GasScheduleV2,
    state_store::state_key::StateKey,
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
    move_resource::MoveStructType,
};
use ranvier_aptos_executor::{
    profile::{encode_test_tao_batch, test_tao_spec},
    state_commitment,
    wire::encode_parent,
    AptosExecutor,
};
use ranvier_core::Mode;
use std::{fs, path::Path};

pub fn qualify(
    state: &InMemoryStateStore,
    vm: &AptosExecutor,
    payment_package: &Path,
    export: &Path,
    version: u64,
    payment_state: impl Fn() -> Result<Vec<Vec<u8>>>,
) -> Result<()> {
    let (owner, sponsor, agent, provider) = tao_genesis::actors();
    let chain = state.get_chain_id()?;
    let package = payment_package.with_file_name(format!(
        "{}-refund",
        payment_package
            .file_name()
            .context("missing package name")?
            .to_str()
            .context("invalid package name")?
    ));
    fs::create_dir(&package)?;
    fs::create_dir(package.join("sources"))?;
    fs::write(
        package.join("sources/refund_slot.move"),
        include_bytes!("../../../../fixtures/tao-sponsored/refund/refund_slot.move"),
    )?;
    fs::write(
        package.join("Move.toml"),
        include_bytes!("../../../../fixtures/tao-sponsored/refund/Move.toml"),
    )?;
    let compiled = aptos_framework::BuiltPackage::build(
        package,
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let publish = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![
            bcs::to_bytes(&bcs::to_bytes(&compiled.extract_metadata()?)?)?,
            bcs::to_bytes(&compiled.extract_code())?,
        ],
    );
    let schedule = state
        .get_on_chain_config::<GasScheduleV2>()?
        .into_btree_map();
    let minimum = *schedule
        .get("txn.min_price_per_gas_unit")
        .context("missing minimum gas unit price")?;
    let price = minimum.max(1); // exercise nonzero gas, including when the chain accepts zero
    let sign = |who: &Account, seq, price, entry| {
        who.transaction()
            .sequence_number(seq)
            .chain_id(chain)
            .gas_unit_price(price)
            .entry_function(entry)
            .fee_payer(sponsor.clone())
            .sign_fee_payer()
    };
    let module = ModuleId::new(*owner.address(), Identifier::new("refund_slot")?);
    let slot = StateKey::resource(
        agent.address(),
        &format!("{}::refund_slot::Slot", owner.address().to_hex_literal()).parse()?,
    )?;
    let agent_seq = sequence(state, &agent)?;
    let batch = vec![
        sign(&owner, sequence(state, &owner)?, 100, publish),
        sign(
            &agent,
            agent_seq,
            100,
            EntryFunction::new(
                module.clone(),
                Identifier::new("create")?,
                vec![],
                vec![bcs::to_bytes(&vec![0x5au8; 4096])?],
            ),
        ),
        sign(
            &agent,
            agent_seq + 1,
            price,
            EntryFunction::new(module, Identifier::new("remove")?, vec![], vec![]),
        ),
    ];
    for tx in &batch {
        tx.verify_signature()?;
        ensure!(tx.authenticator_ref().fee_payer_address() == Some(*sponsor.address()));
    }
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    let parent = state.to_btree_map();
    let root = state_commitment(&parent)?;
    let spec = test_tao_spec(&parent)?;
    ensure!(!parent.contains_key(&slot));
    let application = payment_state()?;
    let outputs = vm.execute(state, batch.clone(), Mode::BothComparison)?;
    let payment_keys = [
        StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag()),
        StateKey::resource_group(
            &create_derived_object_address(*sponsor.address(), AccountAddress::TEN),
            &ObjectGroupResource::struct_tag(),
        ),
        StateKey::resource_typed::<AccountResource>(agent.address())?,
        slot.clone(),
        // The refund epilogue mints TaoCoin before depositing the paired FA;
        // that path can also touch the exact native coin supply aggregator.
        state
            .get_resource::<CoinInfoResource<tao_genesis::TaoCoinType>>(AccountAddress::ONE)?
            .context("missing TaoCoin supply")?
            .supply_aggregator_state_key(),
    ];
    let mut deposit = 0;
    let mut rows = vec![];
    for (i, (tx, out)) in batch.iter().zip(&outputs).enumerate() {
        ensure!(
            out.status() == &success,
            "refund transaction {i}: {:?}",
            out.status()
        );
        if i != 0 {
            for (k, _) in out.write_set().write_op_iter() {
                ensure!(
                    payment_keys.contains(k),
                    "unrelated write during slot operation: {k:?}"
                );
            }
        }
        let before = tao(state, &sponsor)?;
        state.apply_write_set(out.write_set())?;
        // The sponsor's typed total is entirely its primary FA store paired to TaoCoin at 0xa.
        ensure!(state
            .get_resource::<CoinStoreResource<tao_genesis::TaoCoinType>>(*sponsor.address())?
            .is_none_or(|s| s.coin() == 0));
        let after = tao(state, &sponsor)?;
        for who in [&owner, &agent, &provider] {
            ensure!(tao(state, who)? == 0);
        }
        ensure!(payment_state()? == application, "Alpha state changed");
        let statement = out
            .try_extract_fee_statement()?
            .context("missing FeeStatement")?;
        ensure!(statement.gas_used() == out.gas_used());
        let gross = statement
            .gas_used()
            .checked_mul(tx.gas_unit_price())
            .context("gas charge overflow")?;
        let refund = statement.storage_fee_refund();
        let net = i128::from(gross) - i128::from(refund);
        ensure!(
            net == i128::from(before) - i128::from(after),
            "fee payer does not match signed net fee"
        );
        if i == 1 {
            let map = state.to_btree_map();
            let value = map.get(&slot).context("missing stored slot")?;
            ensure!(bcs::from_bytes::<Vec<u8>>(value.bytes())? == vec![0x5a; 4096]);
            deposit = value.metadata().total_deposit();
            ensure!(
                deposit > 0 && statement.storage_fee_used() >= deposit && refund == 0,
                "slot lacked a paid deposit"
            );
        } else if i == 2 {
            ensure!(!state.to_btree_map().contains_key(&slot) && refund==deposit && refund>gross,"full excess storage refund not observed: deposit={deposit} refund={refund} charge={gross} min_price={minimum}");
        }
        let row = serde_json::json!({"operation":(["publish","create","remove"][i]),"gas_used":out.gas_used(),"gas_unit_price_rao":tx.gas_unit_price(),"gross_charge_rao":gross,"storage_charge_rao":statement.storage_fee_used(),"storage_refund_rao":refund,"net_fee_rao":i64::try_from(net)?,"sponsor_before_rao":before,"sponsor_after_rao":after});
        println!("{row}");
        rows.push(row);
    }
    let final_state = state.to_btree_map();
    let final_root = state_commitment(&final_state)?;
    let refund_export = export.join("refund");
    fs::create_dir(&refund_export)?;
    fs::write(
        refund_export.join("batch.bcs"),
        encode_test_tao_batch(&spec, version, root, &batch)?,
    )?;
    fs::write(refund_export.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(
        refund_export.join("final.bcs"),
        encode_parent(version + 3, final_state)?,
    )?;
    let report = serde_json::json!({"slot_payload_bytes":4096,"slot_deposit_rao":deposit,"minimum_gas_unit_price_rao":minimum,"fee_payer":sponsor.address().to_hex_literal(),"parent_root":format!("{root:x}"),"final_root":format!("{final_root:x}"),"transactions":rows});
    fs::write(
        refund_export.join("readback.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(())
}
