// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-state native issuance observations, not guest output or L1 evidence.
//! Usage: chain184_issuance_native_observation GENESIS INPUT NEW_OUTPUTS NEW_OBSERVATION
//! No networking, signing or proof generation. Caller authenticates the inputs.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::state_store::{
    state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
    StateViewResult, TStateView,
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    tao_system_dispatch::{dispatch, Deposit},
    wire::deposit_transition::{balance, move_prefix, supply},
    StateSnapshot,
};
use ranvier_core::tao_deposit_witness::DepositWitness;
use std::{fs::OpenOptions, io::Write};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

struct FullView<'a> {
    parent: &'a Parent,
}
impl TStateView for FullView<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.parent.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.parent
                .values
                .get(key)
                .cloned()
                .map(|v| (self.parent.version, v)),
        ))
    }
}

fn check_step(
    pre_supply: u128,
    post_supply: u128,
    before: u64,
    after: u64,
    amount: u64,
) -> Result<()> {
    ensure!(
        pre_supply.checked_add(u128::from(amount)) == Some(post_supply)
            && before.checked_add(amount) == Some(after),
        "issuance supply or balance mismatch"
    );
    Ok(())
}

fn write_new(path: &std::ffi::OsStr, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [genesis_path, input_path, outputs_path, observation_path] = args.as_slice() else {
        anyhow::bail!(
            "usage: chain184_issuance_native_observation GENESIS INPUT NEW_OUTPUTS NEW_OBSERVATION"
        )
    };
    ensure!(outputs_path != observation_path, "output paths must differ");
    let genesis = std::fs::read(genesis_path)?;
    let mut parent: Parent = bcs::from_bytes(&genesis)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 0
            && bcs::to_bytes(&parent)? == genesis
            && format!("{:x}", HashValue::sha3_256_of(&genesis))
                == "0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647",
        "wrong canonical prepared genesis"
    );
    let bytes = std::fs::read(input_path)?;
    let w = DepositWitness::decode(&bytes)
        .map_err(|e| anyhow::anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(
        w.encode() == bytes && w.verifies_fold() && w.pre_version == 0 && w.records.len() == 2,
        "wrong deposit input"
    );
    let pre_root = ranvier_aptos_executor::state_commitment(&parent.values)?;
    ensure!(
        w.pre_state_root.as_slice() == pre_root.as_ref(),
        "wrong genesis root"
    );
    let mut prefix = w.old;
    let mut outputs = Vec::new();
    for (position, record) in w.records.iter().enumerate() {
        let view = FullView { parent: &parent };
        let receiver = AccountAddress::new(record.move_receiver);
        let before_supply = supply(&view)?;
        let before_balance = balance(&view, receiver)?;
        ensure!(
            before_supply == prefix.cumulative_rao && move_prefix(&view, &w.instance)? == prefix,
            "wrong prestate cursor or supply"
        );
        let next_prefix = prefix
            .append(&w.instance, record)
            .context("invalid prefix")?;
        let output = dispatch(
            &view,
            &Deposit {
                instance: w.instance,
                receiver,
                refund: AccountAddress::new(record.native_refund_account),
                index: w.dispatch_index(position).context("index overflow")?,
                rao: record.amount_rao,
            },
        )?;
        let mut next = Parent {
            tag: parent.tag,
            version: parent.version.checked_add(1).context("version overflow")?,
            values: parent.values.clone(),
        };
        ranvier_aptos_executor::apply_outputs(&mut next.values, std::slice::from_ref(&output));
        let after = FullView { parent: &next };
        let after_supply = supply(&after)?;
        let after_balance = balance(&after, receiver)?;
        check_step(
            before_supply,
            after_supply,
            before_balance,
            after_balance,
            record.amount_rao,
        )?;
        ensure!(
            after_supply == next_prefix.cumulative_rao
                && move_prefix(&after, &w.instance)? == next_prefix,
            "wrong poststate cursor or supply"
        );
        outputs.push(output);
        prefix = next_prefix;
        parent = next;
    }
    ensure!(prefix == w.end && parent.version == 2, "wrong issuance end");
    let output_bytes = bcs::to_bytes(&outputs)?;
    let root = ranvier_aptos_executor::state_commitment(&parent.values)?;
    let observation = serde_json::json!({"diagnostic_only":true,"pre_root":format!("{:x}",pre_root),
        "pre_version":0,"post_root":format!("{:x}",root),"post_version":parent.version,"kept_count":outputs.len(),
        "outputs_sha3":format!("{:x}",HashValue::sha3_256_of(&output_bytes)),"alpha_effect_rows":[],
        "deposit_count":prefix.count,"deposit_total":prefix.cumulative_rao,
        "deposit_digest":format!("{:x}",HashValue::new(prefix.digest)),"post_supply":supply(&FullView{parent:&parent})?});
    let metadata = serde_json::to_vec_pretty(&observation)?;
    write_new(outputs_path, &output_bytes)?;
    write_new(observation_path, &metadata)?;
    println!("diagnostic native execution only; not an authenticated publication or proof");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn balance_and_supply_controls() {
        assert!(check_step(7, 12, 3, 8, 5).is_ok());
        assert!(check_step(7, 11, 3, 8, 5).is_err());
        assert!(check_step(7, 12, 3, 9, 5).is_err());
        assert!(check_step(u128::MAX, 0, 3, 8, 5).is_err());
    }
}
