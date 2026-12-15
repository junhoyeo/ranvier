//! Local strict-genesis sparse-state deposit reference. No L1 admission or proof.
use super::deposit_transition::{balance, move_prefix, supply};
use crate::profile::TaoCoinType;
use crate::{
    authenticated_state::{OutputOverlay, WitnessRow, WitnessState},
    tao_system_dispatch::{dispatch, Deposit},
};
use anyhow::{anyhow, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::CoinInfoResource,
    state_store::{state_key::StateKey, TStateView},
};
use move_core_types::account_address::AccountAddress;
use ranvier_core::tao_deposit_witness::{DepositWitness, SystemDepositPublicValues};
use ranvier_core::tao_deposits::DepositPrefix;

/// Execute the real private deposit session on individually authenticated pre-state
/// openings. The first root is fixed local genesis; each subsequent witness must
/// verify against the preceding scratchpad-updated root. This is not finality.
pub fn execute_chain83_genesis_deposits_sparse(
    input: &[u8],
    witness_bytes: &[u8],
) -> Result<SystemDepositPublicValues> {
    ensure!(
        input.len() <= 329 && witness_bytes.len() <= 8 * 1024 * 1024,
        "oversized input"
    );
    let w = DepositWitness::decode(input).map_err(|e| anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(w.encode() == input, "noncanonical deposit witness");
    let instance = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
        .parse::<AccountAddress>()?
        .into_bytes();
    let genesis = "0x16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2"
        .parse::<AccountAddress>()?
        .into_bytes();
    ensure!(
        w.instance == instance
            && w.pre_state_root == genesis
            && w.pre_version == 0
            && w.old == DepositPrefix::default(),
        "wrong deposit anchor"
    );
    ensure!(
        !w.records.is_empty() && w.records.len() <= 2 && w.verifies_fold(),
        "invalid deposit suffix"
    );
    let openings: Vec<Vec<WitnessRow>> = bcs::from_bytes(witness_bytes)?;
    ensure!(
        bcs::to_bytes(&openings)? == witness_bytes && openings.len() == w.records.len(),
        "noncanonical or incomplete sparse witness"
    );
    let mut root = HashValue::new(genesis);
    let mut version = w.pre_version;
    let mut prefix = w.old;
    let mut outputs = Vec::with_capacity(w.records.len());
    for (record, rows) in w.records.iter().zip(openings.iter()) {
        ensure!(
            record.move_receiver != [0; 32] && record.native_refund_account != [0; 32],
            "missing deposit identity"
        );
        let state = WitnessState::new(root, version, &bcs::to_bytes(rows)?)?;
        ensure!(
            supply(&state)? == prefix.cumulative_rao && move_prefix(&state, &instance)? == prefix,
            "prestate supply or cursor mismatch"
        );
        let receiver = AccountAddress::new(record.move_receiver);
        let old_balance = balance(&state, receiver)?;
        let next = prefix
            .append(&instance, record)
            .context("invalid deposit record")?;
        let output = dispatch(
            &state,
            &Deposit {
                instance,
                receiver,
                refund: AccountAddress::new(record.native_refund_account),
                index: prefix.count,
                rao: record.amount_rao,
            },
        )?;
        let (post, next_root) = OutputOverlay::new(&state, &output)?;
        ensure!(
            move_prefix(&post, &instance)? == next && supply(&post)? == next.cumulative_rao,
            "poststate supply or cursor mismatch"
        );
        ensure!(
            old_balance.checked_add(record.amount_rao) == Some(balance(&post, receiver)?),
            "wrong receiver credit"
        );
        state.ensure_no_extra()?;
        root = next_root;
        version = version.checked_add(1).context("version overflow")?;
        prefix = next;
        outputs.push(output);
    }
    ensure!(prefix == w.end, "wrong end prefix");
    Ok(SystemDepositPublicValues {
        instance,
        pre_version: w.pre_version,
        pre_state_root: w.pre_state_root,
        old: w.old,
        end: prefix,
        post_version: version,
        post_state_root: *root.as_ref(),
        outputs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?).as_ref(),
        pre_total_supply: 0,
        post_total_supply: prefix.cumulative_rao,
    })
}

/// Narrow chain-184 genesis issuance diagnostic. The caller must separately
/// establish the code-authority audit, publication and L1 record eligibility.
pub fn execute_chain184_genesis_deposits_sparse(
    input: &[u8],
    witness_bytes: &[u8],
) -> Result<SystemDepositPublicValues> {
    execute_chain184_genesis_at_root(
        input,
        witness_bytes,
        "0x6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
    )
}

/// Separate TEST profile with preconfigured non-TAO setup and legacy genesis
/// metadata. Its root must also be pinned by the receiving vault.
pub fn execute_chain184_prepared_deposits_sparse(
    input: &[u8],
    witness_bytes: &[u8],
) -> Result<SystemDepositPublicValues> {
    execute_chain184_genesis_at_root(
        input,
        witness_bytes,
        "0xae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7",
    )
}

fn execute_chain184_genesis_at_root(
    input: &[u8],
    witness_bytes: &[u8],
    root: &str,
) -> Result<SystemDepositPublicValues> {
    ensure!(
        input.len() <= 329 && witness_bytes.len() <= 8 * 1024 * 1024,
        "oversized input"
    );
    let w = DepositWitness::decode(input).map_err(|e| anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(w.encode() == input, "noncanonical deposit witness");
    let instance = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
        .parse::<AccountAddress>()?
        .into_bytes();
    let genesis = root.parse::<AccountAddress>()?.into_bytes();
    ensure!(
        w.instance == instance
            && w.pre_state_root == genesis
            && w.pre_version == 0
            && w.old == DepositPrefix::default(),
        "wrong deposit anchor"
    );
    ensure!(
        !w.records.is_empty() && w.records.len() <= 2 && w.verifies_fold(),
        "invalid deposit suffix"
    );
    let openings: Vec<Vec<WitnessRow>> = bcs::from_bytes(witness_bytes)?;
    ensure!(
        bcs::to_bytes(&openings)? == witness_bytes && openings.len() == w.records.len(),
        "noncanonical or incomplete sparse witness"
    );
    let mut root = HashValue::new(genesis);
    let mut version = w.pre_version;
    let mut prefix = w.old;
    let mut outputs = Vec::with_capacity(w.records.len());
    for (record, rows) in w.records.iter().zip(openings.iter()) {
        ensure!(
            record.move_receiver != [0; 32] && record.native_refund_account != [0; 32],
            "missing deposit identity"
        );
        let state = WitnessState::new(root, version, &bcs::to_bytes(rows)?)?;
        ensure!(
            supply(&state)? == prefix.cumulative_rao && move_prefix(&state, &instance)? == prefix,
            "prestate supply or cursor mismatch"
        );
        let receiver = AccountAddress::new(record.move_receiver);
        let old_balance = balance(&state, receiver)?;
        let next = prefix
            .append(&instance, record)
            .context("invalid deposit record")?;
        let output = dispatch(
            &state,
            &Deposit {
                instance,
                receiver,
                refund: AccountAddress::new(record.native_refund_account),
                index: prefix.count,
                rao: record.amount_rao,
            },
        )?;
        // The CoinInfo resource is part of the authenticated witness; never
        // infer the permitted table key from the transaction's own writes.
        let coin_info_key =
            StateKey::resource_typed::<CoinInfoResource<TaoCoinType>>(&AccountAddress::ONE)?;
        let coin_info: CoinInfoResource<TaoCoinType> = bcs::from_bytes(
            state
                .get_state_value(&coin_info_key)?
                .context("missing CoinInfo")?
                .bytes(),
        )?;
        let tracked = coin_info
            .supply()
            .as_ref()
            .context("untracked Coin supply")?;
        let supply_key = tracked
            .aggregator
            .as_ref()
            .context("unsupported Coin supply layout")?
            .state_key();
        super::chain184_issuance_effects::check_issuance_output(
            &output,
            receiver,
            record.amount_rao,
            &supply_key,
        )?;
        super::chain184_issuance_effects::check_issuance_groups(
            &state,
            &output,
            receiver,
            record.amount_rao,
            &supply_key,
        )?;
        let (post, next_root) = OutputOverlay::new(&state, &output)?;
        ensure!(
            move_prefix(&post, &instance)? == next && supply(&post)? == next.cumulative_rao,
            "poststate supply or cursor mismatch"
        );
        ensure!(
            old_balance.checked_add(record.amount_rao) == Some(balance(&post, receiver)?),
            "wrong receiver credit"
        );
        state.ensure_no_extra()?;
        root = next_root;
        version = version.checked_add(1).context("version overflow")?;
        prefix = next;
        outputs.push(output);
    }
    ensure!(prefix == w.end, "wrong end prefix");
    Ok(SystemDepositPublicValues {
        instance,
        pre_version: w.pre_version,
        pre_state_root: w.pre_state_root,
        old: w.old,
        end: prefix,
        post_version: version,
        post_state_root: *root.as_ref(),
        outputs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?).as_ref(),
        pre_total_supply: 0,
        post_total_supply: prefix.cumulative_rao,
    })
}

#[cfg(test)]
mod chain184_issuance_tests {
    use super::*;
    #[test]
    fn retained_sparse_deposits_and_mutated_input() {
        // Issuance also loads Move modules into the process-wide verifier cache.
        let _guard = crate::VERIFIER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let input =
            include_bytes!("../../../../fixtures/chain184-fresh-issuance-sparse/deposit-input.bcs");
        let witness = include_bytes!(
            "../../../../fixtures/chain184-fresh-issuance-sparse/sparse-openings.bcs"
        );
        let public = execute_chain184_genesis_deposits_sparse(input, witness).unwrap();
        assert_eq!(public.post_version, 2);
        assert_eq!(public.end.cumulative_rao, 1_000_100_000);
        assert_eq!(
            public.post_state_root,
            "0x379e2974eec8598b6686a24d6e10ead75c32ea63971222cfc1eac892daa26d3e"
                .parse::<AccountAddress>()
                .unwrap()
                .into_bytes()
        );
        let mut changed = input.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(execute_chain184_genesis_deposits_sparse(&changed, witness).is_err());
    }
}
