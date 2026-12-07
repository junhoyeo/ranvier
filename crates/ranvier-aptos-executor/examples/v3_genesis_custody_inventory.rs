// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local, read-only typed custody inventory. Not an authority or reachability proof.
//! Unknown layouts, closure captures and table types are reported; they cannot
//! be treated as evidence that a capability is absent.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    access_path::Path as AccessPathKind,
    account_config::{AccountResource, ObjectGroupResource},
    chain_id::ChainId,
    state_store::state_key::{inner::StateKeyInner, StateKey},
};
use move_binary_format::CompiledModule;
use move_bytecode_utils::compiled_module_viewer::CompiledModuleView;
use move_core_types::{
    account_address::AccountAddress,
    language_storage::{ModuleId, TypeTag},
    move_resource::MoveStructType,
};
use move_resource_viewer::{AnnotatedMoveValue, MoveTableInfo, MoveValueAnnotator};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    sync::Arc,
};

const PARENT_SHA3: &str = "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e";
const ROOT: &str = "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5";
#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}
struct Modules(BTreeMap<ModuleId, Arc<CompiledModule>>);
impl CompiledModuleView for Modules {
    type Item = Arc<CompiledModule>;
    fn view_compiled_module(&self, id: &ModuleId) -> Result<Option<Self::Item>> {
        Ok(self.0.get(id).cloned())
    }
}

fn walk(
    value: &AnnotatedMoveValue,
    owner: &str,
    path: &str,
    unknown: &mut usize,
    found: &mut usize,
) {
    match value {
        AnnotatedMoveValue::Struct(s) => {
            let t = &s.ty_tag;
            let target = t.address == AccountAddress::ONE
                && match t.module.as_str() {
                    "account" => matches!(
                        t.name.as_str(),
                        "SignerCapability" | "RotationCapability" | "CapabilityOffer"
                    ),
                    "coin" => matches!(
                        t.name.as_str(),
                        "MintCapability" | "BurnCapability" | "FreezeCapability"
                    ),
                    "version" => t.name.as_str() == "SetVersionCapability",
                    "fungible_asset" => {
                        matches!(
                            t.name.as_str(),
                            "MintRef"
                                | "BurnRef"
                                | "TransferRef"
                                | "MutateMetadataRef"
                                | "RawBalanceRef"
                                | "RawSupplyRef"
                        )
                    }
                    "object" => {
                        matches!(
                            t.name.as_str(),
                            "ExtendRef" | "TransferRef" | "DeleteRef" | "DeriveRef"
                        )
                    }
                    _ => false,
                };
            if target {
                *found += 1;
                println!(
                    "candidate storage_location={} path={} type={}",
                    owner,
                    path,
                    t.to_canonical_string()
                );
            }
            if t.address == AccountAddress::ONE
                && t.module.as_str() == "account"
                && t.name.as_str() == "CapabilityOffer"
            {
                let active = match s.value.as_slice() {
                    [(field, AnnotatedMoveValue::Struct(option))]
                        if field.as_str() == "for"
                            && option.ty_tag.address == AccountAddress::ONE
                            && option.ty_tag.module.as_str() == "option"
                            && option.ty_tag.name.as_str() == "Option" =>
                    {
                        match (
                            option.variant_info.as_ref().map(|(_, name)| name.as_str()),
                            option.value.as_slice(),
                        ) {
                            (Some("None"), []) => Some(false),
                            (Some("Some"), [(name, AnnotatedMoveValue::Address(_))])
                                if name.as_str() == "e" =>
                            {
                                Some(true)
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                match active {
                    Some(active) => println!(
                        "offer storage_location={} path={} active={}",
                        owner, path, active
                    ),
                    None => {
                        *unknown += 1;
                        println!(
                            "unknown storage_location={} path={} reason=offer_shape",
                            owner, path
                        );
                    }
                }
            }
            // Name-based detection is an additional warning, not an exhaustive
            // classifier of authority-bearing types.
            if !target
                && (t.name.as_str().contains("Capability") || t.name.as_str().ends_with("Ref"))
            {
                *unknown += 1;
                println!("unknown storage_location={} path={} reason=unclassified_candidate_type type={}", owner, path, t.to_canonical_string());
            }
            for (field, child) in &s.value {
                walk(child, owner, &format!("{path}.{field}"), unknown, found);
            }
        }
        AnnotatedMoveValue::Vector(_, values) => {
            for (i, child) in values.iter().enumerate() {
                walk(child, owner, &format!("{path}[{i}]"), unknown, found);
            }
        }
        AnnotatedMoveValue::RawStruct(_) | AnnotatedMoveValue::Closure(_) => {
            *unknown += 1;
            println!(
                "unknown storage_location={} path={} reason=untyped_closure_or_raw",
                owner, path
            );
        }
        _ => (),
    }
}

fn classify(
    annotator: &MoveValueAnnotator<Modules>,
    ty: &TypeTag,
    bytes: &[u8],
    owner: &str,
    types: &mut BTreeMap<AccountAddress, (TypeTag, TypeTag)>,
    unknown: &mut usize,
    found: &mut usize,
) {
    match annotator.view_value(ty, bytes) {
        Ok(value) => walk(&value, owner, "$", unknown, found),
        Err(_) => {
            *unknown += 1;
            println!("unknown storage_location={} reason=layout_or_value", owner);
            return;
        }
    }
    let mut tables: Vec<MoveTableInfo> = Vec::new();
    if annotator
        .collect_table_info(ty, bytes, &mut tables)
        .is_err()
    {
        *unknown += 1;
        println!("unknown storage_location={} reason=table_discovery", owner);
        return;
    }
    for t in tables {
        let pair = (t.key_type, t.value_type);
        if let Some(previous) = types.get(&t.handle) {
            if previous != &pair {
                *unknown += 1;
                println!("unknown reason=conflicting_table_types handle={}", t.handle);
            }
        } else {
            types.insert(t.handle, pair);
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() == 2,
        "usage: v3_genesis_custody_inventory <parent.bcs>"
    );
    let bytes = fs::read(&args[1])?;
    ensure!(hash(&bytes) == PARENT_SHA3, "wrong parent SHA3");
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == bytes,
        "bad parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?) == ROOT,
        "wrong root"
    );
    let chain: ChainId = bcs::from_bytes(
        parent
            .values
            .get(&StateKey::on_chain_config::<ChainId>()?)
            .context("missing chain")?
            .bytes(),
    )?;
    ensure!(chain.id() == 184, "wrong chain");
    let mut modules = BTreeMap::new();
    for (key, val) in &parent.values {
        if let StateKeyInner::AccessPath(ap) = key.inner() {
            if let AccessPathKind::Code(id) = bcs::from_bytes::<AccessPathKind>(&ap.path)? {
                let m = CompiledModule::deserialize(val.bytes())?;
                ensure!(
                    m.self_id() == id && id.address() == &ap.address,
                    "module identity mismatch"
                );
                ensure!(
                    modules.insert(id, Arc::new(m)).is_none(),
                    "duplicate module"
                );
            }
        }
    }
    println!(
        "parent_sha3={} root={} rows={} modules={}",
        PARENT_SHA3,
        ROOT,
        parent.values.len(),
        modules.len()
    );
    // Addresses in this report are private evidence. This independent typed
    // AccountResource read reports addresses, never authentication key bytes.
    let mut active_offers = 0usize;
    for (key, val) in &parent.values {
        if let StateKeyInner::AccessPath(ap) = key.inner() {
            if let AccessPathKind::Resource(tag) = bcs::from_bytes::<AccessPathKind>(&ap.path)? {
                if tag == AccountResource::struct_tag() {
                    let account: AccountResource = bcs::from_bytes(val.bytes())?;
                    if let Some(recipient) = account.signer_capability_offer() {
                        active_offers += 1;
                        println!("active_signer_offer offerer={} recipient={} self_offer={} offerer_framework_reserved={} recipient_framework_reserved={} offerer_auth_key_all_zero={}",
                            ap.address, recipient, ap.address == recipient, ap.address.is_special(), recipient.is_special(),
                            account.authentication_key().iter().all(|v| *v == 0));
                    }
                }
            }
        }
    }
    println!("active_signer_offers={active_offers}");
    let annotator = MoveValueAnnotator::new(Modules(modules));
    let mut types = BTreeMap::new();
    let mut unknown = 0;
    let mut found = 0;
    let mut tables = Vec::new();
    for (key, val) in &parent.values {
        match key.inner() {
            StateKeyInner::AccessPath(ap) => match bcs::from_bytes::<AccessPathKind>(&ap.path)? {
                AccessPathKind::Code(_) => (),
                AccessPathKind::Resource(tag) => {
                    let owner = format!("resource@{}:{}", ap.address, tag.to_canonical_string());
                    classify(
                        &annotator,
                        &TypeTag::Struct(Box::new(tag)),
                        val.bytes(),
                        &owner,
                        &mut types,
                        &mut unknown,
                        &mut found,
                    );
                }
                AccessPathKind::ResourceGroup(tag) => {
                    let group: ObjectGroupResource = match bcs::from_bytes(val.bytes()) {
                        Ok(v) => v,
                        Err(_) => {
                            unknown += 1;
                            println!(
                                "unknown group@{}:{} reason=decode",
                                ap.address,
                                tag.to_canonical_string()
                            );
                            continue;
                        }
                    };
                    for (member, data) in group.group {
                        let owner = format!(
                            "group@{}:{}::{}",
                            ap.address,
                            tag.to_canonical_string(),
                            member.to_canonical_string()
                        );
                        classify(
                            &annotator,
                            &TypeTag::Struct(Box::new(member)),
                            &data,
                            &owner,
                            &mut types,
                            &mut unknown,
                            &mut found,
                        );
                    }
                }
            },
            StateKeyInner::TableItem { handle, key: k } => {
                tables.push((handle.0, k.as_slice(), val.bytes().as_ref()))
            }
            StateKeyInner::Raw(_) => {
                unknown += 1;
                println!(
                    "unknown reason=raw_state_key key_sha3={}",
                    hash(&bcs::to_bytes(key)?)
                );
            }
        }
    }
    let mut handled = BTreeSet::new();
    loop {
        let mut changed = false;
        for (i, (handle, key, value)) in tables.iter().enumerate() {
            if handled.contains(&i) {
                continue;
            }
            let Some((key_ty, value_ty)) = types.get(handle).cloned() else {
                continue;
            };
            handled.insert(i);
            changed = true;
            let owner = format!("table@{}:key_sha3={}", handle, hash(key));
            classify(
                &annotator,
                &key_ty,
                key,
                &format!("{owner}:key"),
                &mut types,
                &mut unknown,
                &mut found,
            );
            classify(
                &annotator,
                &value_ty,
                value,
                &format!("{owner}:value"),
                &mut types,
                &mut unknown,
                &mut found,
            );
        }
        if !changed {
            break;
        }
    }
    for (i, (handle, key, _)) in tables.iter().enumerate() {
        if !handled.contains(&i) {
            unknown += 1;
            println!(
                "unknown reason=untyped_table handle={} key_sha3={}",
                handle,
                hash(key)
            );
        }
    }
    println!(
        "summary candidate_values={} unknown={} table_rows={} attempted_table_rows={}",
        found,
        unknown,
        tables.len(),
        handled.len()
    );
    println!("SCOPE: selected and name-matched types only, not exhaustive authority detection; byte vectors and access reachability need separate review; storage location is not effective authority");
    ensure!(unknown == 0, "incomplete custody inventory");
    Ok(())
}
