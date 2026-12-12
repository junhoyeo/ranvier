// SPDX-License-Identifier: AGPL-3.0-or-later
//! Typed genesis state inventory (ported from #210) and the holder/bundle
//! comparisons used by `audit-genesis`. Local readback; not a capability-closure proof.
use anyhow::{bail, ensure, Context, Result};
use aptos_resource_viewer::{AnnotatedMoveValue, AptosValueAnnotator, MoveTableInfo};
use aptos_types::{
    account_address::create_object_address,
    account_config::ObjectGroupResource,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_slot::StateSlot,
        state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::StateSnapshot;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const HOLDER_SEED: &[u8] = b"ranvier v3 fee escrow secondary";
pub const BUNDLE_COMPARED_MODULES: [&str; 2] = ["transaction_fee", "transaction_validation"];
const PUBLISHER_PACKAGE: &[u8] = b"RanvierV3ExitRecipient";

pub struct View(pub StateSnapshot);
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
pub fn walk(
    value: &AnnotatedMoveValue,
    path: &str,
    pending: &mut VecDeque<(String, TypeTag, Vec<u8>)>,
) -> Result<()> {
    match value {
        AnnotatedMoveValue::Struct(s) => {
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
fn field<'a>(value: &'a AnnotatedMoveValue, name: &str) -> Result<&'a AnnotatedMoveValue> {
    let AnnotatedMoveValue::Struct(s) = value else {
        bail!("expected struct for {name}")
    };
    s.value
        .iter()
        .find(|(n, _)| n.as_str() == name)
        .map(|(_, v)| v)
        .with_context(|| format!("missing field {name}"))
}
fn none(value: &AnnotatedMoveValue) -> bool {
    matches!(value, AnnotatedMoveValue::Struct(s) if s.variant_info.as_ref().map(|(_, n)| n.as_str()) == Some("None") && s.value.is_empty())
}
fn v3_empty_aa(value: &AnnotatedMoveValue) -> Result<()> {
    let map = field(value, "auth_functions")?;
    let root = field(map, "root")?;
    ensure!(
        matches!(field(root, "is_leaf")?, AnnotatedMoveValue::Bool(true)),
        "AA root not leaf"
    );
    ensure!(
        matches!(field(field(root, "children")?, "entries")?, AnnotatedMoveValue::Vector(_, v) if v.is_empty()),
        "AA registrations not empty"
    );
    ensure!(
        none(field(field(map, "nodes")?, "slots")?),
        "AA node storage not empty"
    );
    Ok(())
}
fn v3_package_policy(value: &AnnotatedMoveValue) -> Result<()> {
    let AnnotatedMoveValue::Vector(_, packages) = field(value, "packages")? else {
        bail!("bad package vector")
    };
    ensure!(packages.len() == 1, "unexpected publisher package count");
    for package in packages {
        ensure!(
            matches!(field(field(package, "name")?, "bytes")?, AnnotatedMoveValue::Bytes(b) if b.as_slice() == PUBLISHER_PACKAGE),
            "unexpected publisher package name"
        );
        ensure!(
            matches!(
                field(field(package, "upgrade_policy")?, "policy")?,
                AnnotatedMoveValue::U8(2)
            ),
            "publisher package not immutable"
        );
    }
    Ok(())
}
fn v3_account(value: &AnnotatedMoveValue) -> Result<()> {
    ensure!(
        matches!(field(value, "authentication_key")?, AnnotatedMoveValue::Bytes(b) if b.as_slice() == [0; 32]),
        "publisher auth key not zero"
    );
    for name in ["rotation_capability_offer", "signer_capability_offer"] {
        ensure!(
            none(field(field(value, name)?, "for")?),
            "publisher {name} not empty"
        );
    }
    Ok(())
}

fn resource_index(path: &str) -> Option<usize> {
    match path {
        "holder=0x1 resource=0x1::account_abstraction::DerivableDispatchableAuthenticator" => Some(0),
        "holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x1::code::PackageRegistry" => Some(1),
        "holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x1::account::Account" => Some(2),
        _ => None,
    }
}

#[derive(Debug, serde::Serialize)]
pub struct Inventory {
    pub modules: usize,
    pub typed_values: usize,
    pub table_handles: usize,
    pub table_rows: usize,
}

/// Decodes every resource, resource-group member, table row and `Any` payload
/// with the framework annotator. Unknown state keys, undecodable values,
/// unclaimed or conflicting table handles, and any change to the empty
/// derivable-AA registry or the 0xa11ce account/package policy fail.
pub fn inventory(snapshot: StateSnapshot) -> Result<Inventory> {
    let view = View(snapshot);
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
                    format!("holder={} resource={}", p.address, tag.to_canonical_string()),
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
    let mut checks = [false; 3];
    while let Some((path, ty, bytes)) = pending.pop_front() {
        values += 1;
        ensure!(values <= 100_000, "nested value limit exceeded");
        let value = annotator
            .view_value(&ty, &bytes)
            .with_context(|| format!("decode {path} type {ty:?}"))?;
        match resource_index(&path) {
            Some(0) => {
                v3_empty_aa(&value)?;
                checks[0] = true;
            }
            Some(1) => {
                v3_package_policy(&value)?;
                checks[1] = true;
            }
            Some(2) => {
                v3_account(&value)?;
                checks[2] = true;
            }
            _ => (),
        }
        walk(&value, &path, &mut pending)?;
        let mut infos: Vec<MoveTableInfo> = Vec::new();
        annotator
            .collect_table_info(&ty, &bytes, &mut infos)
            .with_context(|| format!("tables in {path}"))?;
        for info in infos {
            let types = (info.key_type, info.value_type);
            register_handle(&mut handles, info.handle, types.clone())?;
            if processed.insert(info.handle) {
                for (key, value) in rows.get(&info.handle).into_iter().flatten() {
                    let id = format!("table={} key_len={}", info.handle, key.len());
                    pending.push_back((format!("{id}.key"), types.0.clone(), key.clone()));
                    pending.push_back((format!("{id}.value"), types.1.clone(), value.clone()));
                }
            }
        }
    }
    ensure_claimed(&rows, &handles)?;
    ensure!(checks == [true; 3], "missing derivable-AA registry, publisher package, or publisher account");
    Ok(Inventory {
        modules,
        typed_values: values,
        table_handles: handles.len(),
        table_rows: rows.values().map(Vec::len).sum(),
    })
}

pub fn expected_holder() -> AccountAddress {
    create_object_address(AccountAddress::ONE, HOLDER_SEED)
}

pub fn check_holder_address(holder: AccountAddress) -> Result<()> {
    ensure!(
        holder == expected_holder(),
        "holder {} is not the object address derived from 0x1 and the canonical seed {}",
        holder.to_hex_literal(),
        expected_holder().to_hex_literal()
    );
    Ok(())
}

/// Each named module must appear exactly once in the bundle and the installed
/// bytes must equal the bundle bytes.
pub fn check_installed_modules(
    bundle: &[(ModuleId, Vec<u8>)],
    installed: impl Fn(&ModuleId) -> Option<Vec<u8>>,
) -> Result<Vec<(ModuleId, Vec<u8>)>> {
    let mut found = Vec::new();
    for name in BUNDLE_COMPARED_MODULES {
        let id = ModuleId::new(AccountAddress::ONE, Identifier::new(name)?);
        let matches: Vec<_> = bundle.iter().filter(|(m, _)| *m == id).collect();
        ensure!(matches.len() == 1, "{id} appears {} times in the bundle", matches.len());
        let state = installed(&id).with_context(|| format!("{id} not installed"))?;
        ensure!(state == matches[0].1, "installed {id} differs from the release bundle");
        found.push((id, state));
    }
    Ok(found)
}

pub fn installed_module_bytes(state: &StateSnapshot, id: &ModuleId) -> Option<Vec<u8>> {
    state.get(&StateKey::module_id(id)).map(|v| v.bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_core_types::language_storage::ModuleId;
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
    fn option_none() -> AnnotatedMoveValue {
        let mut v = annotated_struct("0x1::option::Option<address>", vec![]);
        if let AnnotatedMoveValue::Struct(s) = &mut v {
            s.variant_info = Some((0, Identifier::new("None").unwrap()));
        }
        v
    }
    fn aa(entries: Vec<AnnotatedMoveValue>) -> AnnotatedMoveValue {
        let children = annotated_struct(
            "0x1::ordered_map::OrderedMap",
            vec![("entries", AnnotatedMoveValue::Vector(TypeTag::U8, entries))],
        );
        let root = annotated_struct(
            "0x1::big_ordered_map::Node",
            vec![
                ("is_leaf", AnnotatedMoveValue::Bool(true)),
                ("children", children),
            ],
        );
        let nodes = annotated_struct(
            "0x1::storage_slots_allocator::StorageSlotsAllocator",
            vec![("slots", option_none())],
        );
        let map = annotated_struct(
            "0x1::big_ordered_map::BigOrderedMap",
            vec![("root", root), ("nodes", nodes)],
        );
        annotated_struct(
            "0x1::account_abstraction::DerivableDispatchableAuthenticator",
            vec![("auth_functions", map)],
        )
    }
    fn publisher_account(key: Vec<u8>, offer: AnnotatedMoveValue) -> AnnotatedMoveValue {
        let rotation = annotated_struct(
            "0x1::account::CapabilityOffer",
            vec![("for", option_none())],
        );
        let signer = annotated_struct("0x1::account::CapabilityOffer", vec![("for", offer)]);
        annotated_struct(
            "0x1::account::Account",
            vec![
                ("authentication_key", AnnotatedMoveValue::Bytes(key)),
                ("rotation_capability_offer", rotation),
                ("signer_capability_offer", signer),
            ],
        )
    }
    fn package(policy: u8) -> AnnotatedMoveValue {
        let policy = annotated_struct(
            "0x1::code::UpgradePolicy",
            vec![("policy", AnnotatedMoveValue::U8(policy))],
        );
        let name = annotated_struct(
            "0x1::string::String",
            vec![(
                "bytes",
                AnnotatedMoveValue::Bytes(b"RanvierV3ExitRecipient".to_vec()),
            )],
        );
        let package = annotated_struct(
            "0x1::code::PackageMetadata",
            vec![("upgrade_policy", policy), ("name", name)],
        );
        annotated_struct(
            "0x1::code::PackageRegistry",
            vec![(
                "packages",
                AnnotatedMoveValue::Vector(TypeTag::U8, vec![package]),
            )],
        )
    }
    #[test]
    fn v3_rejects_changed_aa_account_and_policy() -> Result<()> {
        assert!(v3_empty_aa(&aa(vec![])).is_ok());
        assert!(v3_empty_aa(&aa(vec![AnnotatedMoveValue::U8(1)])).is_err());
        assert!(v3_account(&publisher_account(vec![0; 32], option_none())).is_ok());
        assert!(v3_account(&publisher_account(vec![1; 32], option_none())).is_err());
        assert!(v3_account(&publisher_account(vec![0; 32], AnnotatedMoveValue::U8(1))).is_err());
        assert!(v3_package_policy(&package(2)).is_ok());
        assert!(v3_package_policy(&package(1)).is_err());
        assert_eq!(resource_index("holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x2::account::Account"), None);
        assert_eq!(resource_index("holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x2::code::PackageRegistry"), None);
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

    #[test]
    fn holder_must_be_seed_derived() {
        assert!(check_holder_address(expected_holder()).is_ok());
        assert!(check_holder_address(AccountAddress::TEN).is_err());
        assert!(check_holder_address(create_object_address(AccountAddress::ONE, b"other")).is_err());
    }
    fn id(name: &str) -> ModuleId {
        ModuleId::new(AccountAddress::ONE, Identifier::new(name).unwrap())
    }
    #[test]
    fn installed_modules_must_equal_bundle() {
        let bundle = vec![(id("transaction_fee"), vec![1]), (id("transaction_validation"), vec![2])];
        let ok = |m: &ModuleId| Some(if *m == id("transaction_fee") { vec![1] } else { vec![2] });
        assert_eq!(check_installed_modules(&bundle, ok).unwrap().len(), 2);
        let changed = |m: &ModuleId| Some(if *m == id("transaction_fee") { vec![1] } else { vec![9] });
        assert!(check_installed_modules(&bundle, changed).is_err());
        assert!(check_installed_modules(&bundle, |_| None).is_err());
        assert!(check_installed_modules(&bundle[1..], ok).is_err());
        let mut dup = bundle.clone();
        dup.push((id("transaction_fee"), vec![1]));
        assert!(check_installed_modules(&dup, ok).is_err());
    }
    #[test]
    fn inventory_requires_the_checked_resources() {
        assert!(inventory(StateSnapshot::new()).is_err());
    }
}
