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
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
};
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
                || path.contains("resource=0x1::transaction_fee::StorageEscrow.")
                || path.contains(
                    "DerivableDispatchableAuthenticator.auth_functions.root.children.entries",
                )
                || path.contains("::coin::PairedCoinType")
                || (path.contains("resource=0x1::code::PackageRegistry.packages[")
                    && (path.ends_with(".name.bytes") || path.ends_with(".upgrade_policy.policy")))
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
            matches!(field(field(package, "name")?, "bytes")?, AnnotatedMoveValue::Bytes(b) if b == b"RanvierExitRecipient"),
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
fn check_feature_off(features: &Features) -> Result<()> {
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        ensure!(
            !features.is_enabled(flag),
            "required disabled feature {flag:?} is enabled"
        );
    }
    Ok(())
}
fn v3_resource_index(path: &str) -> Option<usize> {
    match path {
        "holder=0x1 resource=0x1::account_abstraction::DerivableDispatchableAuthenticator" => Some(0),
        "holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x1::code::PackageRegistry" => Some(1),
        "holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x1::account::Account" => Some(2),
        _ => None,
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (path, expected_hash, expected_root, profile_name) = match args.as_slice() {
        [path] => (
            path,
            "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
            "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
            "historical",
        ),
        [profile, path] if profile == "--v3" => (
            path,
            "de4f2915aaaf62d2a2212745c5048afc50aa6816fd1caadce2cec81335c124de",
            "11bdb3999021f0c2194d9ca8a0935bce46ce3f74295320589ce60dccff8dbac1",
            "v3",
        ),
        [profile, path] if profile == "--v3-secondary" => (
            path,
            "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c",
            "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae",
            "v3-secondary",
        ),
        [profile, path] if profile == "--v3-feature-off" => (
            path,
            "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e",
            "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5",
            "v3-feature-off",
        ),
        [profile, path] if profile == "--test-setup" => (
            path,
            "0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647",
            "ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7",
            "test-setup",
        ),
        _ => {
            bail!("usage: chain184_authority_inventory [--v3|--v3-feature-off|--v3-secondary|--test-setup] PARENT")
        }
    };
    let v3 = matches!(profile_name, "v3" | "v3-feature-off" | "v3-secondary");
    let bytes = fs::read(path)?;
    let parent_hash = HashValue::sha3_256_of(&bytes);
    ensure!(
        format!("{parent_hash:x}") == expected_hash,
        "unexpected parent bytes"
    );
    let snapshot: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        snapshot.tag == *b"RVAPAR01" && snapshot.version == 0 && bcs::to_bytes(&snapshot)? == bytes,
        "invalid genesis parent"
    );
    let root = state_commitment(&snapshot.values)?;
    ensure!(
        format!("{root:x}") == expected_root,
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
    if profile_name == "v3-feature-off" {
        let key = StateKey::on_chain_config::<Features>()?;
        let value = view.0.get(&key).context("missing Features state")?;
        let digest = HashValue::sha3_256_of(value.bytes());
        ensure!(
            format!("{digest:x}")
                == "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0",
            "unexpected Features digest"
        );
        let features: Features = bcs::from_bytes(value.bytes())?;
        check_feature_off(&features)?;
        println!("FEATURES_CHECK sha3={digest:x} disabled=36,50,67,68");
    }
    let environment = aptos_vm_environment::environment::AptosEnvironment::new(&view);
    let verifier_hash = HashValue::sha3_256_of(environment.verifier_config_bytes());
    let vm_config_hash = HashValue::sha3_256_of(&bcs::to_bytes(environment.vm_config())?);
    let features_key = StateKey::on_chain_config::<Features>()?;
    let features_value = view
        .0
        .get(&features_key)
        .context("missing Features state")?;
    let features_hash = HashValue::sha3_256_of(features_value.bytes());
    let measured_features: Features = bcs::from_bytes(features_value.bytes())?;
    let enabled_bits: Vec<usize> = measured_features
        .features
        .iter()
        .enumerate()
        .flat_map(|(i, byte)| {
            (0..8).filter_map(move |bit| {
                if byte & (1 << bit) != 0 {
                    Some(i * 8 + bit)
                } else {
                    None
                }
            })
        })
        .collect();
    println!("FEATURE_BITS enabled={enabled_bits:?}");
    println!("STATIC_ENV gas_feature_version={} verifier_config_sha3={verifier_hash:x} vm_config_sha3={vm_config_hash:x} features_sha3={features_hash:x}", environment.gas_feature_version());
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
    let mut v3_checks = [false; 3];
    while let Some((path, ty, bytes)) = pending.pop_front() {
        values += 1;
        ensure!(values <= 100_000, "nested value limit exceeded");
        let value = annotator
            .view_value(&ty, &bytes)
            .with_context(|| format!("decode {path} type {ty:?}"))?;
        if v3 {
            match v3_resource_index(&path) {
                Some(0) => {
                    v3_empty_aa(&value)?;
                    v3_checks[0] = true;
                }
                Some(1) => {
                    v3_package_policy(&value)?;
                    v3_checks[1] = true;
                }
                Some(2) => {
                    v3_account(&value)?;
                    v3_checks[2] = true;
                }
                _ => (),
            }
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
    if v3 {
        ensure!(
            v3_checks == [true; 3],
            "missing v3 account, package, or AA registry"
        );
        println!(
            "V3_STATIC_CHECKS empty_global_derivable_aa_registry publisher_zero_auth_key publisher_empty_offers publisher_immutable_package"
        );
    }
    println!(
        "VERIFIED_INPUT profile={} parent_sha3={parent_hash:x} root={root:x}",
        profile_name
    );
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
                AnnotatedMoveValue::Bytes(b"RanvierExitRecipient".to_vec()),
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
        assert_eq!(v3_resource_index("holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x2::account::Account"), None);
        assert_eq!(v3_resource_index("holder=0x00000000000000000000000000000000000000000000000000000000000a11ce resource=0x2::code::PackageRegistry"), None);
        Ok(())
    }
    #[test]
    fn feature_off_rejects_each_enabled_flag() -> Result<()> {
        let flags = [
            FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
            FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
            FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
            FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
        ];
        let mut features = Features::default();
        for flag in flags {
            features.disable(flag);
        }
        check_feature_off(&features)?;
        for flag in flags {
            let mut altered = features.clone();
            altered.enable(flag);
            assert!(check_feature_off(&altered).is_err());
        }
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
