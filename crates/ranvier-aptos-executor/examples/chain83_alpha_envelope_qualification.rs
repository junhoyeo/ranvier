//! Offline chain83 composition only; no admissible statement is produced.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use ranvier_aptos_executor::wire::{
    chain83_alpha::TrustedPins,
    chain83_alpha_envelope::{self, EffectsContext},
    chain83_local::{self, LocalBatchAnchor},
};
use std::{env, fs};

fn hash(s: &str) -> Result<HashValue> {
    Ok(HashValue::from_hex(s)?)
}
fn anchor(version: u64, root: &str, count: u64, inputs: &str) -> Result<LocalBatchAnchor> {
    Ok(LocalBatchAnchor {
        execution_spec_id: chain83_local::CHAIN83_LOCAL_EXECUTION_SPEC_ID.into(),
        chain_id: 83,
        parent_version: version,
        parent_root: *hash(root)?.as_ref(),
        input_count: count,
        ordered_inputs: *hash(inputs)?.as_ref(),
    })
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent_path, output_path, final_path, payment_path, withdrawal_path, wrong_output_path, instance, epoch, height] =
        args.as_slice()
    else {
        anyhow::bail!("usage: chain83_alpha_envelope_qualification PARENT OUTPUTS FINAL_PARENT PAYMENT_ENVELOPE WITHDRAWAL_ENVELOPE WRONG_OUTPUT INSTANCE_HEX EPOCH HEIGHT")
    };
    let parent = fs::read(parent_path)?;
    let expected_output = fs::read(output_path)?;
    let expected_final = fs::read(final_path)?;
    let payment = fs::read(payment_path)?;
    let withdrawal = fs::read(withdrawal_path)?;
    let payment_anchor = anchor(
        7,
        "8e8c7a4f42c3aaeb36bf2a13677845422836a2d075e57802d48d43da30fad57c",
        2,
        "75bf86f6558aea4de735c4e1af94147db62173f190b82576734111d278af102e",
    )?;
    let withdrawal_anchor = anchor(
        9,
        "4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9",
        1,
        "1768e20fc64f1f71766d08cf4ca724f8defa24e7aed8ace342017c58e33fe886",
    )?;
    let pins = TrustedPins {
        parent_version: payment_anchor.parent_version,
        parent_root: HashValue::new(payment_anchor.parent_root),
        framework_digest: chain83_local::CHAIN83_LOCAL_FRAMEWORK_DIGEST.into(),
        owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?,
        agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83".parse()?,
        payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?,
        provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68".parse()?,
        fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
            .parse()?,
        fixture_module_sha3: hash(
            "5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f",
        )?,
        vault_module_sha3: hash(
            "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb",
        )?,
    };
    let context = EffectsContext {
        instance: *hash(instance)?.as_ref(),
        epoch: epoch.parse()?,
        height: height.parse()?,
    };
    // Both inputs are valid individually, but the withdrawal envelope belongs to v9.
    chain83_local::verify_chain83_local_batch(&withdrawal, &withdrawal_anchor)?;
    ensure!(
        chain83_local::verify_chain83_local(&parent, &withdrawal).is_err(),
        "wrong-parent withdrawal envelope accepted"
    );
    ensure!(
        chain83_alpha_envelope::execute(
            &expected_final,
            &payment,
            &payment_anchor,
            &pins,
            &context
        )
        .is_err(),
        "payment accepted against v9 parent"
    );
    let projection =
        chain83_alpha_envelope::execute(&parent, &payment, &payment_anchor, &pins, &context)?;
    ensure!(
        projection.transition.outputs_bcs == expected_output,
        "actual output mismatch"
    );
    let wrong_output = fs::read(wrong_output_path)?;
    let other: Vec<aptos_types::transaction::TransactionOutput> = bcs::from_bytes(&wrong_output)?;
    ensure!(
        bcs::to_bytes(&other)? == wrong_output && !other.is_empty(),
        "wrong output control is not canonical"
    );
    ensure!(
        projection.transition.outputs_bcs != wrong_output,
        "foreign canonical output matched"
    );
    ensure!(
        projection.transition.final_parent_bcs == expected_final,
        "actual final parent mismatch"
    );
    ensure!(
        *projection.transition.final_root.as_ref() == withdrawal_anchor.parent_root
            && projection.transition.final_version == withdrawal_anchor.parent_version,
        "withdrawal anchor mismatch"
    );
    let next =
        chain83_local::verify_chain83_local(&projection.transition.final_parent_bcs, &withdrawal)?;
    ensure!(
        *next.digest().as_ref() == withdrawal_anchor.ordered_inputs
            && *next.parent_root().as_ref() == withdrawal_anchor.parent_root
            && next.parent_version() == withdrawal_anchor.parent_version,
        "withdrawal envelope mismatch"
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "diagnostic_only":true, "context_authenticated":false, "instance":instance, "epoch":context.epoch, "height":context.height,
            "ordered_inputs":hex(&projection.ordered_inputs), "outputs":hex(&projection.outputs), "alpha_effects":hex(&projection.alpha_effects),
            "pre_root":format!("{:x}",projection.transition.parent_root), "post_root":format!("{:x}",projection.transition.final_root),
            "post_version":projection.transition.final_version, "withdrawal_anchor_verified":true,
            "execution_spec_id":projection.execution_spec_id, "fee_policy_id":projection.fee_policy_id,
            "fees":projection.transition.fees, "tao_supply":projection.transition.tao_supply, "alpha_total_supply":projection.transition.alpha_total_supply,
            "payer_balances":projection.transition.payer_balances, "holding_balances":projection.transition.holding_balances
        }))?
    );
    Ok(())
}
fn hex(value: &[u8]) -> String {
    ranvier_core::sha256::hex(value)
}
