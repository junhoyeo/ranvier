//! Authenticate direct code dependencies at one root before calling the core loader.
use crate::module_link::{link, LoadReport};
use move_binary_format::{access::ScriptAccess, file_format::CompiledScript};
use move_core_types::language_storage::ModuleId;
use ranvier_authenticated_module_read::verify_module_read;
use std::collections::BTreeMap;

type Witness<'a> = (&'a [u8], Vec<[u8; 32]>);

/// All module bytes in this catalog were authenticated against its single root.
pub struct VerifiedCatalog<'a> {
    pub(crate) root: [u8; 32],
    pub(crate) modules: BTreeMap<ModuleId, &'a [u8]>,
}
impl<'a> VerifiedCatalog<'a> {
    pub fn from_module_witnesses(root: [u8; 32], encoded: &'a [u8]) -> Result<Self, &'static str> {
        let modules = ranvier_authenticated_module_catalog::verify_module_catalog(&root, encoded)?;
        Ok(Self { root, modules })
    }
    pub fn new(root: [u8; 32]) -> Self {
        Self {
            root,
            modules: BTreeMap::new(),
        }
    }
    pub fn insert(
        &mut self,
        id: ModuleId,
        value: &'a [u8],
        siblings: &[[u8; 32]],
    ) -> Result<(), &'static str> {
        let module = verify_module_read(&self.root, &id, value, siblings)?;
        if self.modules.contains_key(&id) {
            return Err("duplicate module");
        }
        self.modules.insert(id, module);
        Ok(())
    }

    pub fn modules(&self) -> &BTreeMap<ModuleId, &'a [u8]> {
        &self.modules
    }

    pub fn link(&self, script: &[u8]) -> LoadReport {
        link(&bcs::to_bytes(&self.modules).unwrap(), script)
    }
}

pub fn verify(root: [u8; 32], script: &[u8], witness_bcs: &[u8]) -> LoadReport {
    catalog(root, script, witness_bcs).link(script)
}

pub fn catalog<'a>(root: [u8; 32], script: &[u8], witness_bcs: &'a [u8]) -> VerifiedCatalog<'a> {
    let ids = CompiledScript::deserialize(script)
        .expect("invalid script")
        .immediate_dependencies();
    let witnesses: Vec<Witness> = bcs::from_bytes(witness_bcs).expect("invalid witness bundle");
    assert_eq!(ids.len(), witnesses.len(), "one inclusion per dependency");
    let mut catalog = VerifiedCatalog::new(root);
    for (id, (value, siblings)) in ids.into_iter().zip(witnesses) {
        catalog
            .insert(id, value, &siblings)
            .expect("invalid module inclusion");
    }
    catalog
}
