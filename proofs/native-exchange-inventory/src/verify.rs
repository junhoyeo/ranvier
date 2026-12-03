//! Admission policy for two fixed native diagnostic executions. No external trace input.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{SignedTransaction, TransactionOutput, TransactionPayload},
    write_set::TransactionWrite,
};
use move_core_types::{
    account_address::AccountAddress, language_storage::StructTag,
    transaction_argument::TransactionArgument,
};
use ranvier_aptos_executor::wire::{decode_snapshot, NativeOutput};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const PARENT: &str = "cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a";
const SUCCESS_BATCH: &str = "1446372db0ecb4fe299ed4f3a902faf4f904cafb8720aafe1609040b23f2aba5";
const ABORT_BATCH: &str = "3feeabed46e59bd25043eea93811f80903bc2440d444251bce4e4a7f0a921b6d";
const LAYOUT: &str = "Struct(Runtime([Struct(Runtime([Native(Aggregator, U128), U128]))]))";
const OPS: &[&str] = &[
    "start",
    "alloc",
    "lift",
    "validate",
    "bounded",
    "resolve",
    "ordinary",
    "v1",
    "group",
    "member",
    "group_bytes",
    "resource",
    "event",
    "totals",
    "seal",
];
const META: &str = "0x1::object::ObjectGroup";
const SUPPLY: &str = "0x1::fungible_asset::ConcurrentSupply";
fn bytes(r: &Value, key: &str) -> Result<Vec<u8>> {
    Ok(serde_json::from_value(
        r.get(key).context("missing byte field")?.clone(),
    )?)
}
fn strf<'a>(r: &'a Value, key: &str) -> Result<&'a str> {
    r.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string {key}"))
}
fn num(r: &Value, key: &str) -> Result<u64> {
    r.get(key)
        .and_then(Value::as_u64)
        .with_context(|| format!("missing integer {key}"))
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(data))
}
#[derive(Deserialize)]
struct Batch {
    tag: [u8; 8],
    aptos_pin: String,
    chain_id: u8,
    version: u64,
    root: HashValue,
    txns: Vec<Vec<u8>>,
}

pub(crate) fn require_supported_inputs(parent: &[u8], batch: &[u8]) -> Result<()> {
    ensure!(
        hash(parent) == "873a2725ecabf6ac440184794dd676a80bb4b31695819ad9a951d0442b941f4d",
        "unreviewed native parent bytes"
    );
    ensure!(
        matches!(hash(batch).as_str(), SUCCESS_BATCH | ABORT_BATCH),
        "unreviewed signed batch"
    );
    Ok(())
}

pub(crate) fn verify(
    parent: &[u8],
    batch: &[u8],
    native: &NativeOutput,
    observed: &[Value],
) -> Result<()> {
    let success = match hash(batch).as_str() {
        SUCCESS_BATCH => true,
        ABORT_BATCH => false,
        _ => bail!("unreviewed signed batch"),
    };
    let (baseline, post): (&[u8], &str) = if success {
        (
            include_bytes!("../reference/success-output.bcs"),
            "9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73",
        )
    } else {
        (
            include_bytes!("../reference/kept-output.bcs"),
            "4bd29d3357d4868b178be2b6345dd8f6da2b29fa36df48602286ecdafddb5b04",
        )
    };
    ensure!(
        native.outputs_bcs == baseline
            && native.final_root == post
            && native.outputs_digest == hash(baseline),
        "complete native output/root mismatch"
    );
    let rows = decode_snapshot(parent)?;
    ensure!(
        rows.root == PARENT
            && rows.version == 9
            && rows.chain_id == 4
            && native.parent_root == PARENT
            && native.parent_version == rows.version
            && native.batch_digest == hash(batch)
            && native.kept == 1,
        "unreviewed parent or execution"
    );
    let signed: Batch = bcs::from_bytes(batch)?;
    ensure!(
        signed.tag == *b"RVABAT01"
            && signed.chain_id == 4
            && signed.version == 9
            && format!("{:x}", signed.root) == PARENT
            && signed.aptos_pin == ranvier_aptos_executor::APTOS_PIN
            && signed.txns.len() == 1,
        "batch identity"
    );
    let tx: SignedTransaction = bcs::from_bytes(&signed.txns[0])?;
    tx.verify_signature()?;
    let TransactionPayload::Script(script) = tx.payload() else {
        bail!("not a script")
    };
    let [TransactionArgument::Address(_), TransactionArgument::U64(_), TransactionArgument::U64(_), TransactionArgument::Address(_), TransactionArgument::U64(amount), TransactionArgument::U8Vector(_)] =
        script.args()
    else {
        bail!("not the signed payment")
    };
    let out: Vec<TransactionOutput> = bcs::from_bytes(&native.outputs_bcs)?;
    ensure!(out.len() == 1, "one transaction required");
    let out = &out[0];
    let fee = out
        .gas_used()
        .checked_mul(tx.gas_unit_price())
        .context("fee overflow")?;
    let before: BTreeMap<StateKey, StateValue> = rows
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    let group_key = StateKey::resource_group(&AccountAddress::TEN, &META.parse::<StructTag>()?);
    let gkey = format!("{group_key:?}");
    let group: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(
        before
            .get(&group_key)
            .context("missing APT metadata group")?
            .bytes(),
    )?;
    let tag: StructTag = SUPPLY.parse()?;
    let stag = format!("{tag:?}");
    let (base, max): (u128, u128) =
        bcs::from_bytes(group.get(&tag).context("missing ConcurrentSupply")?)?;
    ensure!(max == u128::MAX, "unreviewed limit");

    let mut by: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    let mut vm = Vec::new();
    for e in observed {
        let op = strf(e, "op")?;
        if op.starts_with("vm_") {
            vm.push(e.clone());
            continue;
        }
        ensure!(OPS.contains(&op), "unreviewed inventory operation {op}");
        by.entry(op).or_default().push(e);
    }
    let all = |op: &str| by.get(op).map(Vec::as_slice).unwrap_or(&[]);
    let one = |op: &str| -> Result<&Value> {
        let v = all(op);
        ensure!(v.len() == 1, "expected one {op}, observed {}", v.len());
        Ok(v[0])
    };
    ensure!(
        strf(observed.last().context("no capture")?, "op")? == "seal",
        "missing final serialization seal"
    );
    let seal = one("seal")?;
    ensure!(
        bytes(seal, "bytes")? == baseline && strf(seal, "root")? == post,
        "final serialization seal mismatch"
    );
    let s = one("start")?;
    let idx = num(s, "start")?;
    ensure!(
        s["sequential"] == true && (1_000_000..=999_000_000).contains(&idx) && idx % 1_000_000 == 0,
        "wrong allocation mode/range"
    );
    let slot = |r: &Value| -> Result<()> {
        ensure!(
            num(r, "index")? == idx && num(r, "width")? == 16,
            "wrong allocation or width"
        );
        Ok(())
    };
    slot(one("alloc")?)?;
    let lift = one("lift")?;
    slot(lift)?;
    ensure!(
        strf(lift, "layout")? == "U128"
            && strf(lift, "kind")? == "Aggregator"
            && strf(lift, "base")? == format!("Aggregator({base})"),
        "incorrect authenticated lift"
    );
    let accepted = if success {
        vec!["try_add", "try_sub"]
    } else {
        vec!["try_sub"]
    };
    let mut chain: Vec<&str> = vec!["start", "alloc", "lift"];
    for _ in &accepted {
        chain.extend([
            "vm_agg_entry",
            "vm_cast_id",
            "validate",
            "bounded",
            "vm_agg_result",
        ]);
    }
    chain.extend(["resolve", "totals", "seal"]);
    let actual: Vec<_> = observed
        .iter()
        .filter_map(|e| e["op"].as_str())
        .filter(|op| chain.contains(op))
        .collect();
    ensure!(actual==chain,"missing, extra or reordered allocator/operation/resolution/serialization hooks: {actual:?}");
    let mut value = base;
    let mut prior = String::from("Positive(0)");
    for (i, op) in accepted.iter().enumerate() {
        let v = all("validate")[i];
        slot(v)?;
        ensure!(
            num(v, "start")? == idx && num(v, "end")? == idx + 1,
            "validation range"
        );
        let step = all("bounded")[i];
        slot(step)?;
        let (delta, next) = if *op == "try_add" {
            (
                format!("Positive({amount})"),
                value.checked_add(*amount as u128),
            )
        } else {
            (format!("Negative({fee})"), value.checked_sub(fee as u128))
        };
        ensure!(
            strf(step, "base")?.parse::<u128>()? == base
                && strf(step, "before")?.parse::<u128>()? == value
                && strf(step, "max")?.parse::<u128>()? == max
                && strf(step, "prior")? == prior
                && strf(step, "delta")? == delta
                && step["accepted"] == true,
            "unreviewed bounded operation {i}"
        );
        value = next.context("out of bounds")?;
        prior = if value >= base {
            format!("Positive({})", value - base)
        } else {
            format!("Negative({})", base - value)
        };
    }
    let resolved = one("resolve")?;
    slot(resolved)?;
    ensure!(
        strf(resolved, "layout")? == "U128"
            && strf(resolved, "value")? == format!("Aggregator({value})"),
        "incorrect final delayed value"
    );
    let lifted = bcs::to_bytes(&((((idx << 32) | 16) as u128), max))?;
    let materialized = bcs::to_bytes(&(value, max))?;
    let totals = one("totals")?;
    for (field, op) in [
        ("members", "member"),
        ("ordinary", "ordinary"),
        ("v1", "v1"),
        ("resources", "resource"),
        ("groups", "group"),
        ("events", "event"),
    ] {
        ensure!(
            num(totals, field)? == all(op).len() as u64,
            "incomplete {op} inventory"
        );
    }
    ensure!(
        num(totals, "module_count")? == 0
            && num(totals, "ordinary_layout")? == 0
            && all("resource").is_empty()
            && num(totals, "member_layout")? == 1,
        "unreviewed ordinary/member layout"
    );
    let final_rows: BTreeMap<_, _> = out
        .write_set()
        .write_op_iter()
        .map(|(k, op)| (format!("{k:?}"), (k, op)))
        .collect();
    let mut covered = BTreeSet::new();
    for kind in ["ordinary", "v1"] {
        for r in all(kind) {
            let k = strf(r, "key")?;
            let (_, op) = final_rows.get(k).context("unexpected non-group key")?;
            ensure!(
                covered.insert(k) && (kind != "ordinary" || r.get("layout") == Some(&Value::Null)),
                "duplicate or delayed ordinary write"
            );
            let val = op.as_state_value().context("unreviewed deletion")?;
            ensure!(
                bytes(r, "before")? == val.bytes().as_ref()
                    && strf(r, "metadata")? == format!("{:?}", Some(val.metadata())),
                "non-group write bytes or metadata differ"
            );
        }
    }
    let mut mseen = BTreeSet::new();
    let mut gbytes = BTreeMap::new();
    for e in all("group_bytes") {
        ensure!(
            gbytes.insert(strf(e, "key")?, bytes(e, "bytes")?).is_none(),
            "duplicate serialized group"
        );
    }
    let mut seen_members = 0;
    let mut seen_exchange = 0;
    for g in all("group") {
        let k = strf(g, "key")?;
        let (key, op) = final_rows.get(k).context("unknown final group")?;
        ensure!(covered.insert(k), "duplicate group");
        let val = op.as_state_value().context("unreviewed group deletion")?;
        ensure!(
            g["exchange"] == (k == gkey)
                && num(g, "size")? == val.bytes().len() as u64
                && strf(g, "metadata")? == format!("{:?}", Some(val.metadata())),
            "wrong group exchange/size/metadata"
        );
        let original = before.get(key).context("unreviewed new group")?;
        ensure!(
            val.metadata() == original.metadata(),
            "group metadata provenance differs from fixture"
        );
        ensure!(
            gbytes.remove(k).context("missing serialized group")? == val.bytes().as_ref(),
            "group bytes not final"
        );
        let members: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(val.bytes())?;
        ensure!(
            num(g, "count")? == members.len() as u64,
            "group member count"
        );
        let mut expected: BTreeMap<String, Vec<u8>> = members
            .into_iter()
            .map(|(t, b)| (format!("{t:?}"), b))
            .collect();
        for m in all("member").iter().filter(|m| m["key"] == k) {
            let name = strf(m, "tag")?;
            ensure!(mseen.insert((k, name)), "duplicate member");
            seen_members += 1;
            let old = bytes(m, "before")?;
            let new = bytes(m, "after")?;
            ensure!(
                new == expected.remove(name).context("unexpected group member")?,
                "member not in final group bytes"
            );
            if k == gkey && name == stag {
                ensure!(
                    strf(m, "layout")? == LAYOUT && old == lifted && new == materialized,
                    "wrong typed member exchange"
                );
                seen_exchange += 1;
            } else {
                ensure!(
                    m.get("layout") == Some(&Value::Null) && old == new,
                    "unreviewed member layout/change during exchange"
                );
            }
        }
        ensure!(expected.is_empty(), "omitted member");
    }
    ensure!(
        gbytes.is_empty()
            && seen_members == all("member").len()
            && seen_exchange == 1
            && covered.len() == final_rows.len(),
        "incomplete final materialization coverage"
    );
    ensure!(
        all("event").len() == out.events().len(),
        "event inventory count"
    );
    for (e, actual) in all("event").iter().zip(out.events()) {
        ensure!(
            e.get("layout") == Some(&Value::Null)
                && bytes(e, "before")? == actual.event_data()
                && bytes(e, "after")? == actual.event_data(),
            "unreviewed event layout/bytes/order"
        );
    }
    crate::vm_verify::verify_vm(&vm, &accepted, u32::try_from(idx)?)?;
    Ok(())
}
