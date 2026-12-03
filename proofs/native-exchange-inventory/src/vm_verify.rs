//! Source-instrumented VM evidence for the two sequential fixtures only.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use serde_json::Value;

// Filled only after manual inspection of diagnostic-only (output-rejected) captures.
const SUCCESS_VM: &str = "b9d1d4a19777014aa1f0ec9562bb1a0be2a5dd9e0705c4d6d4bf7cff0be807c2";
const OWNER_VM: &str = "b2a5adeaffd6e04c0f51968fe1b8f4500180e17772678d7a549341a6cb3899c0";

fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("missing VM {k}"))
}
fn function_tail(name: &str) -> Option<&str> {
    let (addr, tail) = name.split_once("::")?;
    (addr.strip_prefix("0x")?.trim_start_matches('0') == "1").then_some(tail)
}
pub(crate) fn verify_vm(
    records: &[Value],
    expected_ops: &[&str],
    expected_index: u32,
) -> Result<()> {
    let expected_digest = match expected_ops {
        ["try_add", "try_sub"] => SUCCESS_VM,
        ["try_sub"] => OWNER_VM,
        _ => bail!("unreviewed VM fixture"),
    };
    let mut last_pc = None;
    let mut entries = 0;
    let mut returns = 0;
    let mut results = 0;
    let mut casts = 0;
    let mut raw = 0;
    let mut mapped = 0;
    let mut ordered = Vec::new();
    for record in records {
        let op = text(record, "op")?;
        if !op.starts_with("vm_") {
            continue;
        }
        let mut r = record.clone();
        if matches!(
            op,
            "vm_cast_id"
                | "vm_copy"
                | "vm_visit"
                | "vm_raw_bits"
                | "vm_serialize_leaf"
                | "vm_deserialized_id"
        ) {
            ensure!(
                r["index"].as_u64() == Some(u64::from(expected_index)),
                "{op}: ID differs from validated block allocation"
            );
            // Only the single validated allocation may be alpha-renamed in the digest.
            r.as_object_mut().unwrap().remove("index");
        }
        if let Some(loc) = r.get_mut("caller") {
            let s = loc.as_str().context("missing VM caller")?;
            // Preserve the crate-local file, line and column, never the staging root.
            let (krate, local) = s
                .rsplit_once("/src/")
                .context("VM caller not from pinned crate")?;
            let expected_crate = match local.split(':').next().unwrap() {
                "delayed_values/delayed_field_id.rs" | "value_traversal.rs" => {
                    "third_party/move/move-vm/types"
                }
                "view.rs" | "value_exchange.rs" => "aptos-move/block-executor",
                "data_cache.rs" => "third_party/move/move-vm/runtime",
                _ => bail!("unreviewed typed sink source: {local}"),
            };
            ensure!(
                std::path::Path::new(krate).ends_with(expected_crate),
                "unknown VM caller crate: {krate}"
            );
            *loc = Value::String(local.to_owned());
        }
        match op {
            "vm_pc" => {
                last_pc = Some((
                    text(record, "function")?,
                    record["pc"].as_u64().context("pc")?,
                    text(record, "instruction")?,
                ));
            }
            "vm_branch" => {
                let (name, pc, _) = last_pc.context("branch without pc")?;
                if pc == 19
                    && matches!(
                        function_tail(name),
                        Some("fungible_asset::increase_supply" | "fungible_asset::decrease_supply")
                    )
                {
                    ensure!(
                        returns < entries && record["taken"] == false,
                        "supply abort branch or unmatched return"
                    );
                    returns += 1;
                }
            }
            "vm_agg_entry" => {
                let native = text(record, "native")?;
                ensure!(
                    expected_ops.get(entries) == Some(&native)
                        && text(record, "types")? == "[U128]",
                    "unreviewed V2 native/type"
                );
                let (name, pc, instr) = last_pc.context("V2 call without pc")?;
                let caller = if native == "try_add" {
                    "fungible_asset::increase_supply"
                } else {
                    "fungible_asset::decrease_supply"
                };
                ensure!(
                    function_tail(name) == Some(caller)
                        && pc == 18
                        && instr.starts_with("CallGeneric("),
                    "unexpected aggregator caller: {name}:{pc}:{instr}"
                );
                entries += 1;
            }
            "vm_agg_result" => {
                ensure!(
                    results < entries && record["result"] == true,
                    "unexpected V2 result"
                );
                results += 1;
            }
            "vm_cast_id" => {
                ensure!(record["width"] == 16, "unreviewed cast width");
                casts += 1;
            }
            "vm_copy" | "vm_visit" | "vm_deserialized_id" => {
                ensure!(record["width"] == 16, "non-u128 delayed value")
            }
            "vm_raw_bits" => {
                ensure!(
                    record["width"] == 16
                        && matches!(
                            text(&r, "caller")?.split(':').next(),
                            Some("delayed_values/delayed_field_id.rs" | "value_traversal.rs")
                        ),
                    "unreviewed raw ID consumer"
                );
                raw += 1;
            }
            "vm_serialize_leaf" | "vm_deserialize_leaf" => {
                ensure!(
                    text(record, "layout")? == "Native(Aggregator, U128)",
                    "unreviewed delayed layout {}",
                    record["layout"]
                );
                let loc = text(&r, "caller")?.split(':').next().unwrap();
                let mode = text(record, "mode")?;
                let allowed = match (op, text(record, "serde_op")?, mode, loc) {
                    ("vm_deserialize_leaf", "deserialize", "mapped", "view.rs") => true,
                    (
                        "vm_deserialize_leaf",
                        "deserialize",
                        "raw",
                        "view.rs" | "data_cache.rs" | "value_exchange.rs",
                    ) => true,
                    (
                        "vm_serialize_leaf",
                        "serialize",
                        "raw",
                        "view.rs" | "move_vm_ext/session/mod.rs",
                    ) => true,
                    ("vm_serialize_leaf", "serialize", "mapped", "view.rs") => {
                        mapped += 1;
                        true
                    }
                    _ => false,
                };
                ensure!(allowed, "unreviewed typed sink: {r}");
                if op == "vm_serialize_leaf" {
                    ensure!(record["width"] == 16, "invalid serialized ID width");
                }
            }
            _ => bail!("unreviewed VM site {op}"),
        }
        r.sort_all_objects();
        ordered.push(r);
    }
    ensure!(entries==expected_ops.len() && results==entries && casts==entries && returns==entries && raw>0 && mapped>0,"incomplete VM hooks: entries={entries}, results={results}, casts={casts}, returns={returns}, raw={raw}, mapped={mapped}");
    let digest = HashValue::sha3_256_of(&serde_json::to_vec(&ordered)?).to_hex();
    ensure!(
        digest == expected_digest,
        "unrecognized ordered VM observations: {} records digest={digest}",
        ordered.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    // A structural control, not execution evidence: only the reviewed live stream may pass.
    fn partial_owner() -> Vec<Value> {
        let caller = "0x1::fungible_asset::decrease_supply";
        vec![
            json!({"op":"vm_pc","function":caller,"pc":18,"instruction":"CallGeneric(0)"}),
            json!({"op":"vm_agg_entry","native":"try_sub","types":"[U128]"}),
            json!({"op":"vm_cast_id","index":7,"width":16}),
            json!({"op":"vm_agg_result","result":true}),
            json!({"op":"vm_pc","function":caller,"pc":19,"instruction":"BrFalse(21)"}),
            json!({"op":"vm_branch","taken":false}),
            json!({"op":"vm_raw_bits","index":7,"width":16,"caller":"third_party/move/move-vm/types/src/delayed_values/delayed_field_id.rs:1:1"}),
            json!({"op":"vm_serialize_leaf","mode":"mapped","serde_op":"serialize","layout":"Native(Aggregator, U128)","index":7,"width":16,"caller":"aptos-move/block-executor/src/view.rs:1:1"}),
        ]
    }
    #[test]
    fn rejects_observation_omissions_before_digest() {
        let all = partial_owner();
        assert!(verify_vm(&all, &["try_sub"], 7)
            .unwrap_err()
            .to_string()
            .contains("unrecognized ordered VM"));
        for op in [
            "vm_cast_id",
            "vm_agg_result",
            "vm_raw_bits",
            "vm_branch",
            "vm_serialize_leaf",
        ] {
            let rest: Vec<_> = all.iter().filter(|e| e["op"] != op).cloned().collect();
            assert!(
                verify_vm(&rest, &["try_sub"], 7)
                    .unwrap_err()
                    .to_string()
                    .contains("incomplete VM hooks"),
                "{op}"
            );
        }
    }
    #[test]
    fn rejects_width_preserving_index_substitution() {
        let mut all = partial_owner();
        all[2]["index"] = json!(8);
        assert!(verify_vm(&all, &["try_sub"], 7)
            .unwrap_err()
            .to_string()
            .contains("ID differs"));
    }
    #[test]
    fn rejects_unknown_vm_site_and_raw_sink() {
        let mut all = partial_owner();
        all.push(json!({"op":"vm_novel"}));
        assert!(verify_vm(&all, &["try_sub"], 7)
            .unwrap_err()
            .to_string()
            .contains("unreviewed VM site"));
        all.pop();
        all.last_mut().unwrap()["mode"] = json!("raw");
        all.last_mut().unwrap()["caller"] = json!("stage/src/natives/event.rs:1:1");
        assert!(verify_vm(&all, &["try_sub"], 7)
            .unwrap_err()
            .to_string()
            .contains("unreviewed typed sink"));
    }
}
