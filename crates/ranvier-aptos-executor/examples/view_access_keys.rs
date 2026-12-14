// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local measurement helper: which state keys do the replaced Move
//! view functions read on the pinned witness? Runs each old view helper on a
//! fresh WitnessState and prints the recorded access set.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::OnChainConfig,
    state_store::{state_key::StateKey, TStateView},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::authenticated_state::WitnessState;
use std::{collections::BTreeSet, fs};

fn view<T: serde::de::DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    module: ModuleId,
    name: &str,
    types: Vec<move_core_types::language_storage::TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<T> {
    let values = aptos_vm::AptosVM::execute_view_function(
        state,
        module,
        Identifier::new(name)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))?;
    ensure!(values.len() == 1, "unexpected view result count");
    Ok(bcs::from_bytes(&values[0])?)
}

fn show(state: &WitnessState, label: &str) -> Result<()> {
    let accessed: BTreeSet<StateKey> = state.accessed_keys()?;
    let missing = state.missing_keys()?;
    println!(
        "--- {label}: accessed={} missing={}",
        accessed.len(),
        missing.len()
    );
    for key in &accessed {
        println!("    {:?}", key);
    }
    Ok(())
}

fn main() -> Result<()> {
    let witness_path = std::env::args().nth(1).expect("witness path");
    let root =
        HashValue::from_hex("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")?;
    let bytes = fs::read(witness_path)?;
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

    // 1. payment_state
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let values = aptos_vm::AptosVM::execute_view_function(
            &state,
            ModuleId::new(owner, Identifier::new("fixture_alpha")?),
            Identifier::new("payment_state")?,
            vec![],
            vec![
                bcs::to_bytes(&owner)?,
                bcs::to_bytes(&agent)?,
                bcs::to_bytes(&provider)?,
            ],
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("payment_state: {e:?}"))?;
        ensure!(values.len() == 6, "payment_state count");
        println!(
            "payment_state values: {:?}",
            values.iter().map(|v| v.len()).collect::<Vec<_>>()
        );
        show(&state, "payment_state")?;
    }
    // 2. coin::supply<TaoCoin>
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let coin: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
        let total: Option<u128> = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "supply",
            vec![coin],
            vec![],
        )?;
        println!("coin::supply<TaoCoin> = {:?}", total);
        show(&state, "coin supply")?;
    }
    // 3. coin::coin_supply<TaoCoin>
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let coin: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
        let c: Option<u128> = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "coin_supply",
            vec![coin],
            vec![],
        )?;
        println!("coin::coin_supply<TaoCoin> = {:?}", c);
        show(&state, "coin coin_supply")?;
    }
    // 4. fungible_asset::supply<Metadata>(0xa)
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let metadata = "0x1::fungible_asset::Metadata".parse()?;
        let f: Option<u128> = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("fungible_asset")?),
            "supply",
            vec![metadata],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?;
        println!("fungible_asset::supply(0xa) = {:?}", f);
        show(&state, "fa supply 0xa")?;
    }
    // 5. coin::supply<Alpha>
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let asset: move_core_types::language_storage::TypeTag =
            format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
        let a: Option<u128> = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "supply",
            vec![asset],
            vec![],
        )?;
        println!("coin::supply<Alpha> = {:?}", a);
        show(&state, "alpha supply")?;
    }
    // 6. coin::balance<TaoCoin>(payer/holding)
    for (name, address) in [("payer", payer), ("holding", holding)] {
        let state = WitnessState::new(root, 7, &bytes)?;
        let b: u64 = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "balance",
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(&address)?],
        )?;
        println!("coin::balance<TaoCoin>({name}) = {b}");
        show(&state, &format!("balance {name}"))?;
    }
    // 7. coin::paired_metadata<Alpha>
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let asset: move_core_types::language_storage::TypeTag =
            format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
        let m: Option<AccountAddress> = view(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "paired_metadata",
            vec![asset],
            vec![],
        )?;
        println!(
            "coin::paired_metadata<Alpha> = {:?}",
            m.map(|a| a.to_hex_literal())
        );
        show(&state, "paired_metadata Alpha")?;
    }
    // 8. chain id fetch (for completeness)
    {
        let state = WitnessState::new(root, 7, &bytes)?;
        let chain = ChainId::fetch_config(&state).context("chain fetch")?;
        println!("chain = {}", chain.id());
        show(&state, "chain_id fetch")?;
    }
    Ok(())
}
