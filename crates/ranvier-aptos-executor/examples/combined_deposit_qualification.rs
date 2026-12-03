//! Local combined-candidate probe. Input/readback files are NOT settlement proof.
#[allow(dead_code)]
#[path = "system_dispatch_qualification.rs"]
mod system;
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_core::tao_deposits::{DepositPrefix, TaoDeposit};
use serde_json::Value;
use system::{Deposit, Parent};

fn addr(v: &Value) -> Result<AccountAddress> {
    Ok(v.as_str()
        .ok_or_else(|| anyhow::anyhow!("expected address"))?
        .parse()?)
}
fn prefix(v: &Value) -> Result<DepositPrefix> {
    Ok(DepositPrefix {
        count: v["count"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("count"))?,
        digest: addr(&v["digest"])?.into_bytes(),
        cumulative_rao: v["cumulative_rao"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("total"))?
            .into(),
    })
}
fn view(
    parent: &Parent,
    module: &str,
    function: &str,
    types: Vec<TypeTag>,
    args: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>> {
    AptosVM::execute_view_function(
        parent,
        ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
        Identifier::new(function)?,
        types,
        args,
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, report_path, readback_path, out] = args.as_slice() else {
        anyhow::bail!("usage: combined_deposit_qualification PARENT REPORT INDEPENDENT_READBACK NEW_OUTPUT_DIR");
    };
    let bytes = std::fs::read(parent_path)?;
    let mut parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == bytes,
        "invalid parent"
    );
    ensure!(
        ChainId::fetch_config(&parent).map(|c| c.id()) == Some(83),
        "wrong chain"
    );
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "78297c05bec8ca0dca68edc654e650affff9d212150516ddfb9fd9fb1d16c157",
        "wrong parent identity"
    );
    ensure!(
        format!(
            "{:x}",
            ranvier_aptos_executor::state_commitment(&parent.values)?
        ) == "891ba8f50dc452be32ea4cbc54ba9cc4c931f1efbd7278b7fd0d2bebb5083704",
        "wrong root"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)?
            == "15b140e3e44f15de64cc9b9910cb91527062f357c2c03c5cf2281c5343c8dd70",
        "wrong framework"
    );
    let report: Value = serde_json::from_slice(&std::fs::read(report_path)?)?;
    let observed: Value = serde_json::from_slice(&std::fs::read(readback_path)?)?;
    for field in [
        "container",
        "substrate_genesis",
        "code_hash",
        "live_head",
        "inbox",
        "vault",
        "instance",
    ] {
        ensure!(
            !report[field].is_null() && report[field] == observed[field],
            "independent identity mismatch: {field}"
        );
    }
    let instance = addr(&report["instance"])?.into_bytes();
    ensure!(
        instance
            == "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
                .parse::<AccountAddress>()?
                .into_bytes(),
        "wrong instance"
    );
    let deposits = report["deposits"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing deposits"))?;
    let events = observed["events"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing events"))?;
    let history = observed["prefixes"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing prefixes"))?;
    ensure!(
        deposits.len() == 2 && events.len() == 2 && history.len() == 3,
        "wrong input length"
    );
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let meta: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    let supply = |p: &Parent| -> Result<u128> {
        let v = view(p, "coin", "supply", vec![tao.clone()], vec![])?;
        Ok(bcs::from_bytes::<Option<u128>>(&v[0])?
            .ok_or_else(|| anyhow::anyhow!("missing supply"))?)
    };
    let balance = |p: &Parent, a: AccountAddress| -> Result<u64> {
        let v = view(
            p,
            "primary_fungible_store",
            "balance",
            vec![meta.clone()],
            vec![bcs::to_bytes(&a)?, bcs::to_bytes(&AccountAddress::TEN)?],
        )?;
        Ok(bcs::from_bytes(&v[0])?)
    };
    ensure!(supply(&parent)? == 0, "nonzero genesis supply");
    let mut cursor = DepositPrefix::default();
    ensure!(prefix(&history[0])? == cursor, "wrong initial prefix");
    let mut outputs = Vec::new();
    for (i, (row, event)) in deposits.iter().zip(events).enumerate() {
        for field in [
            "index",
            "receiver",
            "refund",
            "amount_rao",
            "value_wei",
            "calldata",
        ] {
            ensure!(
                row[field] == event[field],
                "independent record mismatch: {field}"
            );
        }
        ensure!(
            event["tx"] == report["transactions"][i + 1]["tx"]
                && report["transactions"][i + 1]["status"] == "0x1",
            "receipt mismatch"
        );
        let receiver = addr(&event["receiver"])?;
        let refund = addr(&event["refund"])?;
        let amount = event["amount_rao"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("amount"))?;
        ensure!(
            event["index"].as_u64() == Some(i as u64)
                && event["value_wei"].as_u64() == amount.checked_mul(1_000_000_000),
            "index or unit mismatch"
        );
        ensure!(
            prefix(&row["before"])? == cursor && prefix(&history[i])? == cursor,
            "start mismatch"
        );
        let next = cursor
            .append(
                &instance,
                &TaoDeposit {
                    move_receiver: receiver.into_bytes(),
                    native_refund_account: refund.into_bytes(),
                    amount_rao: amount,
                },
            )
            .ok_or_else(|| anyhow::anyhow!("prefix overflow"))?;
        ensure!(
            prefix(&row["after"])? == next
                && prefix(&history[i + 1])? == next
                && addr(&event["digest"])?.into_bytes() == next.digest,
            "end mismatch"
        );
        ensure!(balance(&parent, receiver)? == 0, "receiver pre-funded");
        let record = Deposit {
            instance,
            receiver,
            refund,
            index: cursor.count,
            rao: amount,
        };
        let out = system::dispatch(&parent, &record)?;
        println!(
            "index={i} status={:?} writes={} events={}",
            out.status(),
            out.write_set().write_op_iter().count(),
            out.events().len()
        );
        ranvier_aptos_executor::apply_outputs(&mut parent.values, std::slice::from_ref(&out));
        outputs.push(out);
        parent.version += 1;
        ensure!(
            system::dispatch(&parent, &record).is_err(),
            "replay accepted"
        );
        ensure!(
            supply(&parent)? == next.cumulative_rao && balance(&parent, receiver)? == amount,
            "supply or recipient mismatch"
        );
        let idx = view(&parent, "tao_deposit", "next_index", vec![], vec![])?;
        let digest = view(&parent, "tao_deposit", "prefix_digest", vec![], vec![])?;
        ensure!(
            bcs::from_bytes::<u64>(&idx[0])? == next.count
                && bcs::from_bytes::<Vec<u8>>(&digest[0])? == next.digest,
            "Move cursor mismatch"
        );
        println!(
            "count={} digest={} cumulative_rao={} receiver={} balance={}",
            next.count,
            ranvier_core::sha256::hex(&next.digest),
            next.cumulative_rao,
            receiver,
            balance(&parent, receiver)?
        );
        cursor = next;
    }
    ensure!(
        observed["vault_free_rao"].as_u64().map(u128::from) == Some(cursor.cumulative_rao),
        "vault balance mismatch"
    );
    println!(
        "local provisional root={:x}",
        ranvier_aptos_executor::state_commitment(&parent.values)?
    );
    std::fs::create_dir(out)?;
    std::fs::write(
        std::path::Path::new(out).join("parent.bcs"),
        ranvier_aptos_executor::wire::encode_parent(parent.version, parent.values)?,
    )?;
    std::fs::write(
        std::path::Path::new(out).join("outputs.bcs"),
        bcs::to_bytes(&outputs)?,
    )?;
    Ok(())
}
