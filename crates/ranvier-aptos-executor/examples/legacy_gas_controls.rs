//! Native reference and local signed controls for the version-9 vault_smoke parent.
mod read_witness;
use anyhow::{bail, ensure, Result};
use aptos_crypto::HashValue;
use aptos_gas_algebra::{Gas, GasExpression};
use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
use aptos_transaction_simulation::Account;
use aptos_types::{
    on_chain_config::{ApprovedExecutionHashes, GasScheduleV2, OnChainConfig},
    state_store::state_key::StateKey,
    transaction::{Script, SignedTransaction, TransactionPayload},
};
use aptos_vm::transaction_metadata::TransactionMetadata;
use move_core_types::transaction_argument::TransactionArgument;
use ranvier_aptos_executor::wire::{encode_batch, execute};
use ranvier_core::Mode;
use std::{env, fs, path::Path};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, dir] = args.as_slice() else {
        bail!("usage: legacy_gas_controls AFTER_A.bcs ROOT_HEX NEW_DIRECTORY");
    };
    let dir = Path::new(dir);
    fs::create_dir(dir)?;
    let parent_bytes = fs::read(parent)?;
    let (approved, proof) = read_witness::make(
        parent,
        root,
        StateKey::on_chain_config::<ApprovedExecutionHashes>()?,
    )?;
    let approved = ApprovedExecutionHashes::deserialize_into_config(approved.bytes())?;
    fs::write(dir.join("approved.witness.bcs"), proof)?;
    let (schedule, _) =
        read_witness::make(parent, root, StateKey::on_chain_config::<GasScheduleV2>()?)?;
    let schedule = GasScheduleV2::deserialize_into_config(schedule.bytes())?;
    let version = schedule.feature_version;
    let gas = AptosGasParameters::from_on_chain_gas_schedule(&schedule.into_btree_map(), version)
        .map_err(anyhow::Error::msg)?;
    let txn = &gas.vm.txn;
    let original: SignedTransaction = bcs::from_bytes(include_bytes!(
        "../../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs"
    ))?;
    original.verify_signature()?;
    ensure!(
        original.chain_id().id() == 4 && original.sequence_number() == 1,
        "expected local fixture"
    );
    let TransactionPayload::Script(script) = original.payload() else {
        bail!("expected script")
    };
    let metadata = TransactionMetadata::new(&original, &Default::default());
    ensure!(
        !metadata.is_keyless()
            && !approved
                .entries
                .iter()
                .any(|(_, hash)| hash == &metadata.script_hash),
        "unsupported reference branch"
    );
    let minimum: Gas = txn
        .calculate_intrinsic_gas(metadata.transaction_size)
        .evaluate(version, &gas.vm)
        .to_unit_round_up_with_params(txn);
    let hash = HashValue::from_hex(root)?;
    let signed = bcs::to_bytes(&original)?;
    let record = (
        b"RVLGAS01",
        hash.as_ref(),
        HashValue::sha3_256_of(&signed).as_ref().to_owned(),
        version,
        u64::from(metadata.transaction_size),
        original.max_gas_amount(),
        original.gas_unit_price(),
        u64::from(minimum),
    );
    fs::write(dir.join("native.public"), bcs::to_bytes(&record)?)?;
    // Recreate only vault_smoke's deterministic simulation agent (no wallet or network).
    let mut keys = aptos_keygen::KeyGen::from_seed([17; 32]);
    let _other = Account::new_from_seed(&mut keys);
    let agent = Account::new_from_seed(&mut keys);
    ensure!(*agent.address() == original.sender());
    let signed_control = |max, price, script: Script| {
        agent
            .transaction()
            .sequence_number(1)
            .chain_id(original.chain_id())
            .gas_unit_price(price)
            .max_gas_amount(max)
            .script(script)
            .sign()
    };
    let mut padded = script.args().to_vec();
    *padded.last_mut().unwrap() = TransactionArgument::U8Vector(vec![
        42;
        u64::from(txn.max_transaction_size_in_bytes)
            as usize
    ]);
    let too_large = Script::new(script.code().into(), script.ty_args().into(), padded);
    let max = original.max_gas_amount();
    let price = original.gas_unit_price();
    for (name, tx, status) in [
        ("b-alt", original.clone(), "success"),
        (
            "too-large",
            signed_control(max, price, too_large),
            "discard:EXCEEDED_MAX_TRANSACTION_SIZE",
        ),
        (
            "high-max",
            signed_control(
                u64::from(txn.maximum_number_of_gas_units) + 1,
                price,
                script.clone(),
            ),
            "discard:MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND",
        ),
        (
            "low-max",
            signed_control(u64::from(minimum) - 1, price, script.clone()),
            "discard:MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS",
        ),
        (
            "low-price",
            signed_control(
                max,
                u64::from(txn.min_price_per_gas_unit) - 1,
                script.clone(),
            ),
            "discard:GAS_UNIT_PRICE_BELOW_MIN_BOUND",
        ),
        (
            "high-price",
            signed_control(
                max,
                u64::from(txn.max_price_per_gas_unit) + 1,
                script.clone(),
            ),
            "discard:GAS_UNIT_PRICE_ABOVE_MAX_BOUND",
        ),
    ] {
        tx.verify_signature()?;
        fs::write(dir.join(format!("{name}.signed.bcs")), bcs::to_bytes(&tx)?)?;
        let batch = encode_batch(9, hash, 4, &[tx])?;
        let report: serde_json::Value =
            serde_json::from_str(&execute(&parent_bytes, &batch, Mode::SequentialOnly, 1)?)?;
        println!("{name}: {}", report["statuses"]);
        ensure!(
            report["statuses"] == serde_json::json!([status]),
            "unexpected full VM status"
        );
    }
    Ok(())
}
