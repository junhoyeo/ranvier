//! Local-only fixture qualification. Pins printed here are not an accepted chain head.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionPayload},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::chain83_alpha::{self, TrustedPins},
    StateSnapshot,
};
use serde::Deserialize;
use std::{env, fs, path::PathBuf};

#[derive(Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = env::args_os().skip(1).map(Into::into).collect();
    let [parent_path, signed_path, expected_outputs_path, expected_final_path] = args.as_slice()
    else {
        anyhow::bail!("usage: chain83_alpha_qualification PARENT SIGNED OUTPUTS FINAL_PARENT");
    };
    let parent_bytes = fs::read(parent_path)?;
    let signed = fs::read(signed_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 7 && txs.len() == 2,
        "wrong fixture"
    );
    let TransactionPayload::EntryFunction(entry) = txs[0].payload() else {
        anyhow::bail!("wrong entry")
    };
    ensure!(entry.args().len() == 4, "wrong args");
    let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
    let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
    let module_hash = |name: &str| -> Result<HashValue> {
        let id = ModuleId::new(owner, Identifier::new(name)?);
        let value = parent
            .values
            .get(&StateKey::module_id(&id))
            .context("module missing")?;
        Ok(HashValue::sha3_256_of(value.bytes()))
    };
    // The witness-derived pins are for offline measurement only. A real verifier must
    // authenticate these identities and the root independently before calling execute.
    let pins = TrustedPins {
        parent_version: parent.version,
        parent_root: state_commitment(&parent.values)?,
        framework_digest: "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf".into(),
        owner,
        agent: txs[0].sender(),
        payer: txs[0]
            .authenticator_ref()
            .fee_payer_address()
            .context("payer")?,
        provider,
        fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
            .parse()?,
        fixture_module_sha3: module_hash("fixture_alpha")?,
        vault_module_sha3: module_hash("payment_vault")?,
    };
    let expected: Vec<aptos_types::transaction::TransactionOutput> =
        bcs::from_bytes(&fs::read(expected_outputs_path)?)?;
    for output in &expected {
        eprintln!(
            "fixture event types: {:?}",
            output
                .events()
                .iter()
                .map(|e| e.type_tag())
                .collect::<Vec<_>>()
        );
    }
    let mut wrong = pins.clone();
    wrong.framework_digest = "wrong".into();
    ensure!(
        chain83_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong framework accepted"
    );
    wrong = pins.clone();
    wrong.payer = owner;
    ensure!(
        chain83_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong payer accepted"
    );
    wrong = pins.clone();
    wrong.fixture_module_sha3 = HashValue::sha3_256_of(b"wrong");
    ensure!(
        chain83_alpha::execute(&parent_bytes, &signed, &wrong).is_err(),
        "wrong module accepted"
    );
    let mut reversed = txs.clone();
    reversed.reverse();
    ensure!(
        chain83_alpha::execute(&parent_bytes, &bcs::to_bytes(&reversed)?, &pins).is_err(),
        "reordered signed batch accepted"
    );
    let mut changed = signed.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    ensure!(
        chain83_alpha::execute(&parent_bytes, &changed, &pins).is_err(),
        "modified signature accepted"
    );
    let result = chain83_alpha::execute(&parent_bytes, &signed, &pins)?;
    ensure!(
        result.alpha_effects.len() == 2
            && result.alpha_effects[0].paid == 17
            && result.alpha_effects[0].nonce == 0
            && result.alpha_effects[0].status == 0
            && result.alpha_effects[1].paid == 0
            && result.alpha_effects[1].nonce == 1
            && result.alpha_effects[1].status == 1
            && result.alpha_effects[1].abort_code == 204,
        "wrong ordered Alpha effects"
    );
    ensure!(
        result.outputs_bcs == fs::read(expected_outputs_path)?,
        "native outputs differ"
    );
    ensure!(
        result.final_parent_bcs == fs::read(expected_final_path)?,
        "final parent differs"
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "diagnostic_only": true, "chain":83, "pre_root":format!("{:x}",result.parent_root),
            "post_root":format!("{:x}",result.final_root), "post_version":result.final_version,
            "signed_sha3":format!("{:x}",HashValue::sha3_256_of(&result.signed_bcs)),
            "outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&result.outputs_bcs)),
            "fixture_module_sha3":format!("{:x}",pins.fixture_module_sha3),
            "vault_module_sha3":format!("{:x}",pins.vault_module_sha3),
            "fees":result.fees, "payment_states":result.payment_states,
            "tao_supply":result.tao_supply,"alpha_total_supply":result.alpha_total_supply,"payer_balances":result.payer_balances,"holding_balances":result.holding_balances
        }))?
    );
    Ok(())
}
