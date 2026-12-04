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

use anyhow::anyhow;
use aptos_types::{
    account_config::{
        CoinInfoResource, ConcurrentSupplyResource, ObjectGroupResource, TypeInfoResource,
    },
    state_store::state_key::StateKey,
};
use move_core_types::move_resource::MoveStructType;
use ranvier_aptos_executor::profile::TaoCoinType;
type Hash = [u8; 32];
type Prefix = (u64, Hash, u128);
fn read<'a>(state: &'a Parent, key: &StateKey) -> Result<&'a [u8]> {
    state
        .values
        .get(key)
        .map(|v| v.bytes().as_ref())
        .ok_or_else(|| anyhow!("missing typed state"))
}
fn raw_supply(state: &Parent) -> Result<(u128, u128)> {
    // Read the actual post-materialization V1/FA supply resources under the pinned framework.
    let info: CoinInfoResource<TaoCoinType> = bcs::from_bytes(read(
        state,
        &StateKey::resource_typed::<CoinInfoResource<TaoCoinType>>(&AccountAddress::ONE)?,
    )?)?;
    ensure!(
        info.decimals() == 9 && info.symbol()? == "TAO",
        "invalid gas metadata"
    );
    let track = info
        .supply()
        .as_ref()
        .ok_or_else(|| anyhow!("untracked Coin supply"))?;
    let coin: u128 = match (&track.aggregator, &track.integer) {
        (Some(a), None) => bcs::from_bytes(read(state, &a.state_key())?)?,
        (None, Some(i)) => i.value,
        _ => anyhow::bail!("invalid supply representation"),
    };
    let group: ObjectGroupResource = bcs::from_bytes(read(
        state,
        &StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag()),
    )?)?;
    let pair = TypeInfoResource::try_from_bytes(
        group
            .group
            .get(&"0x1::coin::PairedCoinType".parse()?)
            .ok_or_else(|| anyhow!("not paired"))?,
    )?;
    ensure!(
        pair.account_address == AccountAddress::ONE
            && pair.module_name == b"tao_coin"
            && pair.struct_name == b"TaoCoin",
        "incorrect 0xa pairing"
    );
    let cs: ConcurrentSupplyResource = bcs::from_bytes(
        group
            .group
            .get(&ConcurrentSupplyResource::struct_tag())
            .ok_or_else(|| anyhow!("missing ConcurrentSupply"))?,
    )?;
    Ok((coin, *cs.current.get()))
}
fn move_prefix(state: &Parent, instance: &Hash) -> Result<Prefix> {
    let k = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    // Consumed { instance: vector<u8>, next_index: u64, cumulative_rao:u128, prefix_digest:vector<u8> }
    let (bound, idx, cumulative, hash): (Vec<u8>, u64, u128, Vec<u8>) =
        bcs::from_bytes(read(state, &k)?)?;
    ensure!(bound.as_slice() == instance, "cursor instance mismatch");
    Ok((
        idx,
        hash.try_into()
            .map_err(|_| anyhow!("invalid cursor digest"))?,
        cumulative,
    ))
}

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
            == "5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee",
        "wrong parent identity"
    );
    ensure!(
        format!(
            "{:x}",
            ranvier_aptos_executor::state_commitment(&parent.values)?
        ) == "16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2",
        "wrong root"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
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
    let verify_raw = |p: &Parent| -> Result<()> {
        let (coin, fa) = raw_supply(p)?;
        let coin_view = view(p, "coin", "coin_supply", vec![tao.clone()], vec![])?;
        let fa_view = view(
            p,
            "fungible_asset",
            "supply",
            vec![meta.clone()],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?;
        let coin_view: Option<u128> = bcs::from_bytes(&coin_view[0])?;
        let fa_view: Option<u128> = bcs::from_bytes(&fa_view[0])?;
        ensure!(
            coin_view == Some(coin)
                && fa_view == Some(fa)
                && coin.checked_add(fa) == Some(supply(p)?),
            "raw/Move supply mismatch"
        );
        let (idx, digest, total) = move_prefix(p, &instance)?;
        let idx_view = view(p, "tao_deposit", "next_index", vec![], vec![])?;
        let digest_view = view(p, "tao_deposit", "prefix_digest", vec![], vec![])?;
        let total_view = view(p, "tao_deposit", "cumulative_rao", vec![], vec![])?;
        ensure!(
            bcs::from_bytes::<u64>(&idx_view[0])? == idx
                && bcs::from_bytes::<Vec<u8>>(&digest_view[0])? == digest
                && bcs::from_bytes::<u128>(&total_view[0])? == total,
            "raw/Move cursor mismatch"
        );
        println!("raw/Move agree: coin={coin} fa={fa} count={idx} cumulative={total}");
        Ok(())
    };
    verify_raw(&parent)?;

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
        let gap = Deposit {
            index: record.index + 1,
            ..record
        };
        system::expect_not_contiguous(system::dispatch(&parent, &gap))?;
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
        verify_raw(&parent)?;
        system::expect_not_contiguous(system::dispatch(&parent, &record))?;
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
