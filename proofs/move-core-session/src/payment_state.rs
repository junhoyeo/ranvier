//! Read-only storage for this payment module. Unknown/group/delayed resource support is not assumed.
use crate::authenticated_link::VerifiedCatalog;
use bytes::Bytes;
use move_binary_format::{
    access::ModuleAccess,
    errors::{PartialVMError, PartialVMResult},
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress,
    language_storage::{ModuleId, StructTag},
    metadata::Metadata,
    value::MoveTypeLayout,
    vm_status::StatusCode,
};
use move_table_extension::{TableHandle, TableResolver};
use move_vm_types::resolver::{resource_size, ResourceResolver};
use ranvier_authenticated_module_read::VerifiedResourceGroup;
use ranvier_authenticated_module_read::{verify_state_read, ReadKey, StateReadWitness};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::{
    cell::{Cell, RefCell},
    collections::{btree_map::Entry, BTreeMap},
};

/// Proof directory, not a second state provider. Every selected entry is verified at the code catalog's root.
#[derive(Default, Deserialize, Serialize)]
pub struct Witnesses {
    pub resources: BTreeMap<(AccountAddress, StructTag), StateReadWitness>,
    pub tables: BTreeMap<(AccountAddress, Vec<u8>), StateReadWitness>,
}

fn error(msg: &str) -> PartialVMError {
    PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(msg.to_owned())
}

// At the Aptos pin V0 has only an error map. V1 appends struct/function attributes.
// Only plain structs and an unambiguous resource_group_member attribute are supported.
type ErrorMap = BTreeMap<u64, move_core_types::errmap::ErrorDescription>;
type Attributes = BTreeMap<String, Vec<(u8, Vec<String>)>>;
#[derive(Deserialize)]
struct MetadataV1 {
    _errors: ErrorMap,
    structs: Attributes,
    _functions: Attributes,
}

struct ModuleInfo {
    metadata: Vec<Metadata>,
    resources: BTreeMap<String, (usize, Option<StructTag>)>,
}
impl ModuleInfo {
    fn from_module(module: CompiledModule) -> PartialVMResult<Self> {
        let mut attributes = None;
        for entry in &module.metadata {
            let value = match entry.key.as_slice() {
                b"aptos::metadata_v0" => {
                    let _: ErrorMap =
                        bcs::from_bytes(&entry.value).map_err(|_| error("invalid V0 metadata"))?;
                    Attributes::new()
                }
                b"aptos::metadata_v1" => {
                    bcs::from_bytes::<MetadataV1>(&entry.value)
                        .map_err(|_| error("invalid V1 metadata"))?
                        .structs
                }
                b"compilation_metadata" => continue,
                _ => return Err(error("unsupported module metadata")),
            };
            if attributes.replace(value).is_some() {
                return Err(error("duplicate Aptos metadata"));
            }
        }
        let attributes = attributes.unwrap_or_default();
        let mut resources = BTreeMap::new();
        for def in module.struct_defs() {
            let h = module.struct_handle_at(def.struct_handle);
            if !h.abilities.has_key() {
                continue;
            }
            let name = module.identifier_at(h.name).as_str();
            let group = match attributes.get(name).map(Vec::as_slice).unwrap_or(&[]) {
                [] => None,
                [(3, args)] if args.len() == 1 => Some(
                    args[0]
                        .parse::<StructTag>()
                        .map_err(|_| error("malformed resource group tag"))?,
                ),
                _ => continue,
            };
            resources.insert(name.to_owned(), (h.type_parameters.len(), group));
        }
        Ok(Self {
            metadata: module.metadata,
            resources,
        })
    }
}

pub struct PaymentResolver<'a> {
    catalog: &'a VerifiedCatalog<'a>,
    witnesses: Witnesses,
    modules: BTreeMap<ModuleId, ModuleInfo>,
    // One immutable parent and one fresh resolver per VM session.
    groups: RefCell<BTreeMap<(AccountAddress, StructTag), VerifiedResourceGroup>>,
    group_gas_qualified: Cell<bool>,
}
impl<'a> PaymentResolver<'a> {
    pub fn new(catalog: &'a VerifiedCatalog<'a>, witnesses: Witnesses) -> PartialVMResult<Self> {
        let mut modules = BTreeMap::new();
        for (id, bytes) in &catalog.modules {
            let module = CompiledModule::deserialize(bytes)
                .map_err(|_| error("invalid catalog bytecode"))?;
            if module.self_id() != *id {
                return Err(error("code StateKey does not match module id"));
            }
            modules.insert(id.clone(), ModuleInfo::from_module(module)?);
        }
        Ok(Self {
            catalog,
            witnesses,
            modules,
            groups: RefCell::default(),
            group_gas_qualified: Cell::new(false),
        })
    }
}
impl PaymentResolver<'_> {
    // For version >=9 the full-StateView StorageAdapter charges the canonical blob
    // on first access. A nonempty canonical map also has exactly the upstream AsSum size.
    fn qualify_group_gas(&self) -> PartialVMResult<()> {
        if self.group_gas_qualified.get() {
            return Ok(());
        }
        let address = AccountAddress::ONE;
        let tag: StructTag = "0x1::gas_schedule::GasScheduleV2".parse().unwrap();
        let w = self.witnesses.resources.get(&(address, tag.clone()));
        let bytes = verify_state_read(&self.catalog.root, ReadKey::Resource(&address, &tag), w)
            .map_err(error)?
            .ok_or_else(|| error("missing GasScheduleV2 for group read size"))?;
        let (version, _entries): (u64, Vec<(&str, u64)>) =
            bcs::from_bytes(bytes).map_err(|_| error("invalid GasScheduleV2"))?;
        if version < 9 {
            return Err(error("unsupported legacy group-size rule"));
        }
        self.group_gas_qualified.set(true);
        Ok(())
    }

    fn grouped(
        &self,
        owner: &AccountAddress,
        group: &StructTag,
        member: &StructTag,
    ) -> PartialVMResult<(Option<Bytes>, usize)> {
        self.qualify_group_gas()?;
        let mut cache = self.groups.borrow_mut();
        let (verified, first_size) = match cache.entry((*owner, group.clone())) {
            Entry::Occupied(entry) => (entry.into_mut(), 0),
            Entry::Vacant(entry) => {
                let w = self.witnesses.resources.get(entry.key());
                let verified = VerifiedResourceGroup::read(&self.catalog.root, owner, group, w)
                    .map_err(|e| {
                        error(&format!("{owner} / group {group:?} for {member:?}: {e}"))
                    })?;
                let size = verified.blob_len();
                if size != 0 && verified.is_empty() {
                    return Err(error("unsupported stored empty group"));
                }
                (entry.insert(verified), size)
            }
        };
        let bytes = verified.member(member).map(Bytes::copy_from_slice);
        let size = resource_size(&bytes) + first_size;
        Ok((bytes, size))
    }
}

impl ResourceResolver for PaymentResolver<'_> {
    fn get_resource_bytes_with_metadata_and_layout(
        &self,
        address: &AccountAddress,
        tag: &StructTag,
        metadata: &[Metadata],
        layout: Option<&MoveTypeLayout>,
    ) -> PartialVMResult<(Option<Bytes>, usize)> {
        let module = self
            .modules
            .get(&tag.module_id())
            .ok_or_else(|| error("unverified resource module"))?;
        let (arity, group) = module
            .resources
            .get(tag.name.as_str())
            .ok_or_else(|| error("unsupported resource definition"))?;
        if *arity != tag.type_args.len() || metadata != module.metadata {
            return Err(error(
                "unsupported resource type, metadata or delayed fields",
            ));
        }
        if let Some(layout) = layout {
            if let Some(group) = group {
                // Authenticate the persisted member, but never give it back to the VM as an ID.
                // A rejected read must not mark this group as loaded for later gas accounting.
                let proof = self.witnesses.resources.get(&(*address, group.clone()));
                let verified =
                    VerifiedResourceGroup::read(&self.catalog.root, address, group, proof)
                        .map_err(error)?;
                let digest = verified
                    .member(tag)
                    .map(|b| format!("{:x}", Sha3_256::digest(b)));
                return Err(error(&format!("unqualified delayed-field exchange: {address} / {tag:?}, concrete_member_sha3={digest:?}, requested_layout={layout:?}")));
            }
            return Err(error(&format!(
                "unsupported delayed resource {address} / {tag:?}"
            )));
        }
        if let Some(group) = group {
            return self.grouped(address, group, tag);
        }
        let witness = self.witnesses.resources.get(&(*address, tag.clone()));
        let data = verify_state_read(&self.catalog.root, ReadKey::Resource(address, tag), witness)
            .map_err(|e| error(&format!("{address} / {tag:?}: {e}")))?
            .map(Bytes::copy_from_slice);
        let size = resource_size(&data);
        Ok((data, size))
    }
}
impl TableResolver for PaymentResolver<'_> {
    fn resolve_table_entry_bytes_with_layout(
        &self,
        handle: &TableHandle,
        key: &[u8],
        layout: Option<&MoveTypeLayout>,
    ) -> PartialVMResult<Option<Bytes>> {
        if layout.is_some() {
            return Err(error("unsupported table delayed fields"));
        }
        let witness = self.witnesses.tables.get(&(handle.0, key.to_vec()));
        Ok(verify_state_read(
            &self.catalog.root,
            ReadKey::TableItem(&handle.0, key),
            witness,
        )
        .map_err(|e| error(&format!("table {} key {key:02x?}: {e}", handle.0)))?
        .map(Bytes::copy_from_slice))
    }
}

#[derive(Serialize)]
pub struct PaymentReads {
    pub vault: Vec<u8>,
    pub vault_bytes_loaded: u64,
    pub capability: Vec<u8>,
    pub used_nonce: Option<Vec<u8>>,
}

// Complete BCS layouts for the version-checked module; no payment policy is executed here.
#[derive(Deserialize)]
struct Vault {
    _owner: AccountAddress,
    _custody: u64,
    capabilities: AccountAddress,
    _next_id: u64,
    _receipts: u64,
}
#[derive(Deserialize)]
struct SpendCapability {
    _id: u64,
    _owner: AccountAddress,
    _agent: AccountAddress,
    _total: u64,
    _spent: u64,
    _expiry: u64,
    _min: u64,
    _max: u64,
    _recipients: Vec<AccountAddress>,
    _revoked: bool,
    used_nonces: AccountAddress,
}

impl PaymentResolver<'_> {
    /// Read in the same order as agent_pay's vault/capability/nonce lookups. No signer or writes.
    pub fn read_payment(
        &self,
        owner: &AccountAddress,
        sender: &AccountAddress,
        nonce: u64,
    ) -> PartialVMResult<PaymentReads> {
        let vault_tag: StructTag = "0xa11ce::payment_vault::Vault<0x1::aptos_coin::AptosCoin>"
            .parse()
            .unwrap();
        let id = vault_tag.module_id();
        let module = self
            .catalog
            .modules
            .get(&id)
            .ok_or_else(|| error("missing payment module"))?;
        // The field layout used below is qualified only for this exact published module.
        const QUALIFIED_VAULT: [u8; 32] = [
            0xa8, 0x6f, 0xa4, 0xce, 0x20, 0x70, 0x70, 0xba, 0x11, 0x41, 0x00, 0xec, 0x55, 0x2e,
            0xcf, 0xa5, 0xd0, 0x67, 0x6e, 0x82, 0xdd, 0x53, 0xdc, 0x16, 0xd6, 0xd6, 0xab, 0xa2,
            0xe0, 0x4d, 0x20, 0xea,
        ];
        if Sha3_256::digest(module).as_slice() != QUALIFIED_VAULT {
            return Err(error("unsupported payment module version"));
        }
        let metadata = &self.modules[&id].metadata;
        let (vault, size) =
            self.get_resource_bytes_with_metadata_and_layout(owner, &vault_tag, metadata, None)?;
        let vault = vault.ok_or_else(|| error("vault proven absent"))?;
        let v: Vault = bcs::from_bytes(&vault).map_err(|_| error("invalid Vault payload"))?;
        let capability = self
            .resolve_table_entry_bytes_with_layout(
                &TableHandle(v.capabilities),
                sender.as_ref(),
                None,
            )?
            .ok_or_else(|| error("capability proven absent"))?;
        let c: SpendCapability =
            bcs::from_bytes(&capability).map_err(|_| error("invalid SpendCapability payload"))?;
        let used_nonce = self.resolve_table_entry_bytes_with_layout(
            &TableHandle(c.used_nonces),
            &nonce.to_le_bytes(),
            None,
        )?;
        Ok(PaymentReads {
            vault: vault.to_vec(),
            vault_bytes_loaded: size as u64,
            capability: capability.to_vec(),
            used_nonce: used_nonce.map(|bytes| bytes.to_vec()),
        })
    }
}

#[cfg(test)]
#[path = "payment_state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "payment_supply_tests.rs"]
mod supply_tests;
