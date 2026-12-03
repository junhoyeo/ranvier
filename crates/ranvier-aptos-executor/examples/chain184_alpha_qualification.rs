//! Local measurement; pins here do not establish an accepted chain head.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::{Features, GasScheduleV2},
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionPayload},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{
        chain184_alpha::{self, Chain184Pins},
        chain83_alpha::TrustedPins,
    },
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{env, fs, path::PathBuf};
#[derive(Clone, Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
/// Existing alpha_effects::PaymentEffect canonical row order, without a
/// statement context or a #123 digest.
fn effect_row(e: &ranvier_core::alpha_effects::PaymentEffect) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [
        &e.signed_sha3,
        &e.asset_type_bcs_sha3,
        &e.metadata,
        &e.fixture_module_sha3,
        &e.vault_module_sha3,
        &e.owner,
        &e.agent,
        &e.sponsor,
        &e.payee,
    ] {
        out.extend_from_slice(value);
    }
    for value in [
        e.sequence,
        e.nonce,
        e.requested,
        e.paid,
        e.grant_id,
        e.grant_total,
    ] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.push(e.status);
    out.extend_from_slice(&e.abort_code.to_be_bytes());
    for state in [e.before, e.after] {
        for value in [state.vault, state.grant_remaining, state.receipts] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.push(u8::from(state.nonce0_used));
        out.push(u8::from(state.nonce1_used));
        out.extend_from_slice(&state.payee_balance.to_be_bytes());
    }
    out
}

fn main() -> Result<()> {
    let paths: Vec<PathBuf> = env::args_os().skip(1).map(Into::into).collect();
    let [parent_path, signed_path, outputs_path, post_path] = paths.as_slice() else {
        anyhow::bail!("usage: chain184_alpha_qualification PARENT SIGNED OUTPUTS POST")
    };
    let parent_bytes = fs::read(parent_path)?;
    let signed = fs::read(signed_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 7 && txs.len() == 2,
        "wrong fixture"
    );
    let root = state_commitment(&parent.values)?;
    ensure!(
        format!("{root:x}") == "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917",
        "unexpected parent"
    );
    let TransactionPayload::EntryFunction(entry) = txs[0].payload() else {
        anyhow::bail!("wrong payload")
    };
    let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
    let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
    let hash_key = |key: StateKey| -> Result<HashValue> {
        Ok(HashValue::sha3_256_of(
            parent
                .values
                .get(&key)
                .context("state key missing")?
                .bytes(),
        ))
    };
    let module_hash = |name: &str| -> Result<HashValue> {
        hash_key(StateKey::module_id(&ModuleId::new(
            owner,
            Identifier::new(name)?,
        )))
    };
    let pins = Chain184Pins {
        parent: TrustedPins {
            parent_version: 7,
            parent_root: root,
            framework_digest: "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf"
                .into(),
            owner,
            agent: txs[0].sender(),
            payer: txs[0]
                .authenticator_ref()
                .fee_payer_address()
                .context("missing payer")?,
            provider,
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()?,
            fixture_module_sha3: module_hash("fixture_alpha")?,
            vault_module_sha3: module_hash("payment_vault")?,
        },
        genesis_root: HashValue::from_hex(
            "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
        )?,
    };
    let mut wrong = pins.clone();
    wrong.genesis_root = HashValue::sha3_256_of(b"wrong genesis");
    ensure!(
        chain184_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong genesis accepted"
    );
    wrong = pins.clone();
    wrong.parent.parent_root = HashValue::sha3_256_of(b"wrong parent");
    ensure!(
        chain184_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong root accepted"
    );
    wrong = pins.clone();
    wrong.parent.fixture_module_sha3 = HashValue::sha3_256_of(b"wrong module");
    ensure!(
        chain184_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong module accepted"
    );
    let mut reversed = txs.clone();
    reversed.reverse();
    ensure!(
        chain184_alpha::execute(&parent_bytes, &bcs::to_bytes(&reversed)?, &pins).is_err(),
        "reordered signed batch accepted"
    );
    let mut bad_signature = signed.clone();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 1;
    ensure!(
        chain184_alpha::execute(&parent_bytes, &bad_signature, &pins).is_err(),
        "modified signature accepted"
    );
    let mut wrong_chain = parent.clone();
    let key = StateKey::on_chain_config::<aptos_types::chain_id::ChainId>()?;
    let old = wrong_chain.values.get(&key).context("chain id absent")?;
    let replacement = aptos_types::state_store::state_value::StateValue::new_with_metadata(
        bcs::to_bytes(&aptos_types::chain_id::ChainId::new(83))?.into(),
        old.metadata().clone(),
    );
    wrong_chain.values.insert(key, replacement);
    let error = chain184_alpha::execute(&bcs::to_bytes(&wrong_chain)?, &signed, &pins)
        .err()
        .context("chain83 accepted")?;
    ensure!(
        format!("{error:#}").contains("wrong chain184 chain id"),
        "wrong chain rejection: {error:#}"
    );
    let mut feature_on = parent.clone();
    let key = StateKey::on_chain_config::<Features>()?;
    let old = feature_on.values.get(&key).context("features absent")?;
    let mut features: Features = bcs::from_bytes(old.bytes())?;
    features.enable(aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    let replacement = aptos_types::state_store::state_value::StateValue::new_with_metadata(
        bcs::to_bytes(&features)?.into(),
        old.metadata().clone(),
    );
    feature_on.values.insert(key, replacement);
    let error = chain184_alpha::execute(&bcs::to_bytes(&feature_on)?, &signed, &pins)
        .err()
        .context("enabled feature accepted")?;
    ensure!(
        format!("{error:#}").contains("feature 36 enabled"),
        "wrong enabled-feature rejection: {error:#}"
    );
    let mut gas_changed = parent.clone();
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let old = gas_changed.values.get(&gas_key).context("gas absent")?;
    let mut bytes = old.bytes().to_vec();
    bytes[0] ^= 1;
    let replacement = aptos_types::state_store::state_value::StateValue::new_with_metadata(
        bytes.into(),
        old.metadata().clone(),
    );
    gas_changed.values.insert(gas_key, replacement);
    let error = chain184_alpha::execute(&bcs::to_bytes(&gas_changed)?, &signed, &pins)
        .err()
        .context("changed gas accepted")?;
    ensure!(
        format!("{error:#}").contains("profile pin mismatch"),
        "wrong gas rejection: {error:#}"
    );
    let projection = chain184_alpha::execute(&parent_bytes, &signed, &pins)?;
    ensure!(
        format!("{:x}", projection.signed_vector_sha3)
            == "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872"
            && format!("{:x}", projection.native_outputs_sha3)
                == "573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35",
        "unexpected signed/output digest"
    );
    ensure!(
        projection.new_refundable_principal_rao == 144320
            && projection.holding_inflow_rao == 146800
            && projection.non_storage_remainder_rao == 2480
            && projection.new_withdrawal_obligations == 0
            && projection.new_withdrawal_rao == 0,
        "unexpected observed deltas"
    );
    let result = projection.transition;
    // Compare these rows to the existing canonical digest implementation using
    // test-only context. This does not construct an accepted statement.
    let zero = [0u8; 32];
    let canonical = ranvier_core::alpha_effects::digest(
        &zero,
        0,
        0,
        &zero,
        &zero,
        &zero,
        &zero,
        &result.alpha_effects,
    );
    let mut check = ranvier_core::sha256::Sha256::new();
    check.update(ranvier_core::alpha_effects::DOMAIN);
    check.update(&zero);
    check.update(&0u64.to_be_bytes());
    check.update(&0u64.to_be_bytes());
    for _ in 0..4 {
        check.update(&zero);
    }
    check.update(&(result.alpha_effects.len() as u64).to_be_bytes());
    for e in &result.alpha_effects {
        check.update(&effect_row(e));
    }
    ensure!(
        check.finish() == canonical,
        "Alpha row encoding disagrees with canonical digest"
    );
    ensure!(
        result.outputs_bcs == fs::read(outputs_path)?
            && result.final_parent_bcs == fs::read(post_path)?,
        "native outputs/post mismatch"
    );
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"diagnostic_only":true,"chain":184,"pre_root":format!("{root:x}"),"post_root":format!("{:x}",result.final_root),"post_version":result.final_version,"signed_sha3":format!("{:x}",HashValue::sha3_256_of(&signed)),"outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&result.outputs_bcs)),"features_sha3":format!("{:x}",hash_key(StateKey::on_chain_config::<Features>()?)?),"gas_sha3":format!("{:x}",hash_key(StateKey::on_chain_config::<GasScheduleV2>()?)?),"fixture_sha3":format!("{:x}",pins.parent.fixture_module_sha3),"vault_sha3":format!("{:x}",pins.parent.vault_module_sha3),"alpha_effect_rows":result.alpha_effects.iter().map(|e| ranvier_core::sha256::hex(&effect_row(e))).collect::<Vec<_>>(),"fees":result.fees,"payment_states":result.payment_states,"tao_supply":result.tao_supply,"alpha_total_supply":result.alpha_total_supply,"payer_balances":result.payer_balances,"holding_balances":result.holding_balances,"direct_outbox_root":ranvier_core::sha256::hex(&ranvier_core::tao_statement::outbox_root(&[]).context("empty outbox")?),"new_withdrawal_obligations":projection.new_withdrawal_obligations,"new_withdrawal_rao":projection.new_withdrawal_rao,"new_refundable_principal_rao":projection.new_refundable_principal_rao,"holding_inflow_rao":projection.holding_inflow_rao,"non_storage_remainder_rao":projection.non_storage_remainder_rao})
        )?
    );
    Ok(())
}
