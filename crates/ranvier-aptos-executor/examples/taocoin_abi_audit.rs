//! Offline ABI gate for the compiled local TEST framework (not a genesis verifier).
use anyhow::{ensure, Context, Result};
use move_binary_format::{access::ModuleAccess, file_format::*};
use move_core_types::account_address::AccountAddress;
use std::{collections::BTreeMap, fs};

fn fields<'a>(m: &'a CompiledModule, name: &str) -> Result<&'a [FieldDefinition]> {
    let def = m
        .struct_defs
        .iter()
        .find(|d| {
            m.identifier_at(m.struct_handle_at(d.struct_handle).name)
                .as_str()
                == name
        })
        .with_context(|| format!("missing {name}"))?;
    match &def.field_information {
        StructFieldInformation::Declared(f) => Ok(f),
        _ => anyhow::bail!("expected declared fields of {name}"),
    }
}

fn is_framework_type(m: &CompiledModule, idx: StructHandleIndex, module: &str, name: &str) -> bool {
    let h = m.struct_handle_at(idx);
    let id = m.module_id_for_handle(m.module_handle_at(h.module));
    id.address() == &AccountAddress::ONE
        && id.name().as_str() == module
        && m.identifier_at(h.name).as_str() == name
}

fn fee_abi(m: &CompiledModule) -> Result<()> {
    let abi = fields(m, "FeeStatement")?;
    let names = [
        "total_charge_gas_units",
        "execution_gas_units",
        "io_gas_units",
        "storage_fee_octas",
        "storage_fee_refund_octas",
    ];
    ensure!(abi.len() == names.len(), "FeeStatement length");
    for (field, expected) in abi.iter().zip(names) {
        ensure!(
            m.identifier_at(field.name).as_str() == expected
                && field.signature.0 == SignatureToken::U64,
            "FeeStatement field {expected}"
        );
    }
    for (store, field, cap) in [
        ("AptosCoinCapabilities", "burn_cap", "BurnCapability"),
        ("AptosCoinMintCapability", "mint_cap", "MintCapability"),
    ] {
        let [f] = fields(m, store)? else {
            anyhow::bail!("unexpected {store} layout");
        };
        ensure!(
            m.identifier_at(f.name).as_str() == field
                && matches!(&f.signature.0,
            SignatureToken::StructInstantiation(c, args) if is_framework_type(m, *c, "coin", cap)
            && matches!(args.as_slice(), [SignatureToken::Struct(t)] if is_framework_type(m, *t, "tao_coin", "TaoCoin"))),
            "wrong {store} capability type"
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    use aptos_types::{
        account_config::{ObjectGroupResource, TypeInfoResource},
        state_store::{
            state_key::{inner::StateKeyInner, StateKey},
            state_value::StateValue,
        },
    };
    let file = std::env::args_os()
        .nth(1)
        .context("expected exported TEST parent.bcs")?;
    let snapshot = ranvier_aptos_executor::wire::decode_snapshot(&fs::read(file)?)?;
    ensure!(
        snapshot.chain_id == 79 && snapshot.version == 0,
        "not a local TaoCoin genesis"
    );
    let mut modules = BTreeMap::new();
    let mut checked_metadata = false;
    for (k, v) in snapshot.entries {
        let key: StateKey = bcs::from_bytes(&k)?;
        let StateKeyInner::AccessPath(p) = key.inner() else {
            continue;
        };
        let val: StateValue = bcs::from_bytes(&v)?;
        if p.address == AccountAddress::TEN
            && p.is_resource_group()
            && p.get_struct_tag() == Some("0x1::object::ObjectGroup".parse()?)
        {
            let group: ObjectGroupResource = bcs::from_bytes(val.bytes())?;
            let paired: TypeInfoResource = bcs::from_bytes(
                group
                    .group
                    .get(&"0x1::coin::PairedCoinType".parse()?)
                    .context("no paired coin")?,
            )?;
            ensure!(
                paired.account_address == AccountAddress::ONE
                    && paired.module_name == b"tao_coin"
                    && paired.struct_name == b"TaoCoin",
                "wrong coin paired at 0xa"
            );
            let (_, symbol, decimals, _, _): (String, String, u8, String, String) =
                bcs::from_bytes(
                    group
                        .group
                        .get(&"0x1::fungible_asset::Metadata".parse()?)
                        .context("no FA metadata")?,
                )?;
            ensure!(
                symbol == "TAO" && decimals == 9,
                "gas FA symbol or display precision mismatch"
            );
            checked_metadata = true;
        }
        let Some(id) = p.try_get_module_id() else {
            continue;
        };
        let m = CompiledModule::deserialize(val.bytes())
            .with_context(|| format!("deserialize {id}"))?;
        ensure!(
            m.self_id() == id && p.address == *id.address(),
            "wrong module storage key for {id}"
        );
        for h in &m.module_handles {
            let dep = m.module_id_for_handle(h);
            ensure!(
                dep.address() != &AccountAddress::ONE || dep.name().as_str() != "aptos_coin",
                "{id} links old gas module"
            );
        }
        ensure!(modules.insert(id.clone(), m).is_none(), "duplicate {id}");
    }
    ensure!(checked_metadata, "missing gas FA metadata group");
    let tao = modules
        .get(&"0x1::tao_coin".parse()?)
        .context("missing tao_coin")?;
    fields(tao, "TaoCoin")?;
    fee_abi(
        modules
            .get(&"0x1::transaction_fee".parse()?)
            .context("missing transaction_fee")?,
    )?;
    println!("{} genesis modules audited at {}; gas FA, TaoCoin capability types and FeeStatement layout match", modules.len(), snapshot.root);
    Ok(())
}
