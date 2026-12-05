// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic nested state inventory, not a VM-parity or authority reachability proof.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_resource_viewer::{AnnotatedMoveValue, AptosValueAnnotator, MoveTableInfo};
use aptos_types::{
    account_config::ObjectGroupResource,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
};
use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig};
use move_core_types::{account_address::AccountAddress, language_storage::TypeTag};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
struct View(StateSnapshot);
impl TStateView for View {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.0.get(key).cloned().map(|v| (0, v)),
        ))
    }
}
fn walk(
    value: &AnnotatedMoveValue,
    path: &str,
    pending: &mut VecDeque<(String, TypeTag, Vec<u8>)>,
) -> Result<()> {
    match value {
        AnnotatedMoveValue::Struct(s) => {
            println!("STRUCT {path} type={}", s.ty_tag.to_canonical_string());
            if s.ty_tag.address == AccountAddress::ONE
                && s.ty_tag.name.as_str() == "Any"
                && matches!(s.ty_tag.module.as_str(), "any" | "copyable_any")
            {
                let field = |name: &str| {
                    s.value
                        .iter()
                        .find(|(n, _)| n.as_str() == name)
                        .map(|(_, v)| v)
                        .with_context(|| format!("missing Any.{name} at {path}"))
                };
                let AnnotatedMoveValue::Struct(type_name) = field("type_name")? else {
                    bail!("bad Any.type_name at {path}")
                };
                let name_bytes = match type_name.value.as_slice() {
                    [(_, AnnotatedMoveValue::Bytes(bytes))] => bytes,
                    _ => bail!("bad Any type name string at {path}"),
                };
                let AnnotatedMoveValue::Bytes(data) = field("data")? else {
                    bail!("bad Any data at {path}")
                };
                let ty: TypeTag = std::str::from_utf8(name_bytes)?
                    .parse()
                    .with_context(|| format!("bad Any type name at {path}"))?;
                pending.push_back((format!("{path}.decoded_any"), ty, data.clone()));
            }
            for (name, value) in &s.value {
                walk(value, &format!("{path}.{name}"), pending)?;
            }
        }
        AnnotatedMoveValue::Vector(_, values) => {
            for (i, value) in values.iter().enumerate() {
                walk(value, &format!("{path}[{i}]"), pending)?;
            }
        }
        AnnotatedMoveValue::Closure(_) | AnnotatedMoveValue::RawStruct(_) => {
            bail!("opaque closure or raw struct at {path}")
        }
        AnnotatedMoveValue::U8(_)
        | AnnotatedMoveValue::U16(_)
        | AnnotatedMoveValue::U32(_)
        | AnnotatedMoveValue::U64(_)
        | AnnotatedMoveValue::U128(_)
        | AnnotatedMoveValue::U256(_)
        | AnnotatedMoveValue::I8(_)
        | AnnotatedMoveValue::I16(_)
        | AnnotatedMoveValue::I32(_)
        | AnnotatedMoveValue::I64(_)
        | AnnotatedMoveValue::I128(_)
        | AnnotatedMoveValue::I256(_)
        | AnnotatedMoveValue::Bool(_)
        | AnnotatedMoveValue::Address(_)
        | AnnotatedMoveValue::Bytes(_) => {
            if path.contains("::account::Account.")
                || path.contains("PairedFungibleAssetRefs.mint_ref_opt")
                || path.contains("DerivableDispatchableAuthenticator.auth_functions.root.children.entries")
            {
                println!("VALUE {path} {value:?}");
            }
        }
    }
    Ok(())
}
fn register_handle(
    handles: &mut BTreeMap<AccountAddress, (TypeTag, TypeTag)>,
    handle: AccountAddress,
    types: (TypeTag, TypeTag),
) -> Result<()> {
    if let Some(existing) = handles.get(&handle) {
        ensure!(*existing == types, "conflicting types for handle {handle}");
    } else {
        handles.insert(handle, types);
    }
    Ok(())
}
fn ensure_claimed(
    rows: &BTreeMap<AccountAddress, Vec<(Vec<u8>, Vec<u8>)>>,
    handles: &BTreeMap<AccountAddress, (TypeTag, TypeTag)>,
) -> Result<()> {
    let unclaimed: Vec<_> = rows.keys().filter(|h| !handles.contains_key(h)).collect();
    ensure!(
        unclaimed.is_empty(),
        "unclaimed table handles: {unclaimed:?}"
    );
    Ok(())
}
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: chain184_authority_inventory PARENT")?;
    let bytes = fs::read(path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
        "unexpected parent bytes"
    );
    let snapshot: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        snapshot.tag == *b"RVAPAR01" && snapshot.version == 0 && bcs::to_bytes(&snapshot)? == bytes,
        "invalid genesis parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&snapshot.values)?)
            == "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
        "unexpected genesis root"
    );
    let view = View(snapshot.values);
    ensure!(
        ChainId::fetch_config(&view)
            .context("missing chain ID")?
            .id()
            == 184,
        "wrong chain ID"
    );
    let annotator = AptosValueAnnotator::new(&view);
    let mut pending = VecDeque::<(String, TypeTag, Vec<u8>)>::new();
    let mut rows = BTreeMap::<AccountAddress, Vec<(Vec<u8>, Vec<u8>)>>::new();
    let mut modules = 0;
    for (key, value) in &view.0 {
        match key.inner() {
            StateKeyInner::AccessPath(p) if p.try_get_module_id().is_some() => modules += 1,
            StateKeyInner::AccessPath(p) if p.is_resource_group() => {
                let group: ObjectGroupResource =
                    bcs::from_bytes(value.bytes()).context("invalid resource group")?;
                for (tag, data) in group.group {
                    pending.push_back((
                        format!(
                            "holder={} group={:?} member={}",
                            p.address,
                            p.get_struct_tag(),
                            tag.to_canonical_string()
                        ),
                        TypeTag::Struct(Box::new(tag)),
                        data,
                    ));
                }
            }
            StateKeyInner::AccessPath(p) => {
                let tag = p.get_struct_tag().context("unknown access path")?;
                pending.push_back((
                    format!(
                        "holder={} resource={}",
                        p.address,
                        tag.to_canonical_string()
                    ),
                    TypeTag::Struct(Box::new(tag)),
                    value.bytes().to_vec(),
                ));
            }
            StateKeyInner::TableItem { handle, key } => rows
                .entry(handle.0)
                .or_default()
                .push((key.to_vec(), value.bytes().to_vec())),
            _ => bail!("unsupported state key {:?}", key.inner()),
        }
    }
    let mut handles = BTreeMap::<AccountAddress, (TypeTag, TypeTag)>::new();
    let mut processed = BTreeSet::new();
    let mut values = 0usize;
    while let Some((path, ty, bytes)) = pending.pop_front() {
        values += 1;
        ensure!(values <= 100_000, "nested value limit exceeded");
        let value = annotator
            .view_value(&ty, &bytes)
            .with_context(|| format!("decode {path} type {ty:?}"))?;
        walk(&value, &path, &mut pending)?;
        let mut infos: Vec<MoveTableInfo> = Vec::new();
        annotator
            .collect_table_info(&ty, &bytes, &mut infos)
            .with_context(|| format!("tables in {path}"))?;
        for info in infos {
            let types = (info.key_type, info.value_type);
            register_handle(&mut handles, info.handle, types.clone())?;
            if processed.insert(info.handle) {
                if let Some(items) = rows.get(&info.handle) {
                    for (key, value) in items {
                        let id = format!(
                            "table={} key_sha3={:x}",
                            info.handle,
                            HashValue::sha3_256_of(key)
                        );
                        pending.push_back((format!("{id}.key"), types.0.clone(), key.clone()));
                        pending.push_back((format!("{id}.value"), types.1.clone(), value.clone()));
                    }
                }
            }
        }
    }
    ensure_claimed(&rows, &handles)?;
    println!(
        "STATIC_DECODE modules={modules} typed_values={values} handles={} table_rows={}",
        handles.len(),
        rows.values().map(Vec::len).sum::<usize>()
    );
    println!("NOT A PRODUCTION AUDIT: static decoder VM parity, bytecode reachability, authority semantics, native behavior and upgrades remain unverified.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_resource_viewer::AnnotatedMoveStruct;
    use move_core_types::{ability::AbilitySet, identifier::Identifier};

    fn annotated_struct(tag: &str, fields: Vec<(&str, AnnotatedMoveValue)>) -> AnnotatedMoveValue {
        AnnotatedMoveValue::Struct(AnnotatedMoveStruct {
            abilities: AbilitySet::EMPTY,
            ty_tag: tag.parse().unwrap(),
            variant_info: None,
            value: fields
                .into_iter()
                .map(|(n, v)| (Identifier::new(n).unwrap(), v))
                .collect(),
        })
    }
    fn any(name: &str, bytes: Vec<u8>) -> AnnotatedMoveValue {
        annotated_struct(
            "0x1::copyable_any::Any",
            vec![
                (
                    "type_name",
                    annotated_struct(
                        "0x1::string::String",
                        vec![("bytes", AnnotatedMoveValue::Bytes(name.as_bytes().to_vec()))],
                    ),
                ),
                ("data", AnnotatedMoveValue::Bytes(bytes)),
            ],
        )
    }
    #[test]
    fn any_type_and_payload_fail_closed() -> Result<()> {
        let view = View(StateSnapshot::new());
        let annotator = AptosValueAnnotator::new(&view);
        let mut pending = VecDeque::new();
        walk(&any("u64", bcs::to_bytes(&42u64)?), "any", &mut pending)?;
        let (_, ty, bytes) = pending.pop_front().unwrap();
        assert!(matches!(
            annotator.view_value(&ty, &bytes)?,
            AnnotatedMoveValue::U64(42)
        ));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(annotator.view_value(&ty, &trailing).is_err());
        assert!(annotator.view_value(&ty, &bytes[..7]).is_err());
        assert!(walk(&any("not a type", bytes), "bad", &mut pending).is_err());
        Ok(())
    }
    #[test]
    fn detects_unclaimed_and_conflicting_handles() -> Result<()> {
        let mut rows = BTreeMap::new();
        rows.insert(AccountAddress::ONE, vec![(vec![1], vec![2])]);
        let mut handles = BTreeMap::new();
        assert!(ensure_claimed(&rows, &handles).is_err());
        register_handle(
            &mut handles,
            AccountAddress::ONE,
            (TypeTag::U8, TypeTag::U64),
        )?;
        assert!(ensure_claimed(&rows, &handles).is_ok());
        assert!(register_handle(
            &mut handles,
            AccountAddress::ONE,
            (TypeTag::U64, TypeTag::U8)
        )
        .is_err());
        Ok(())
    }
}
