//! Authenticate direct code dependencies at one root before calling the core loader.
use crate::module_link::{link, LoadReport};
use move_binary_format::{access::ScriptAccess, file_format::CompiledScript};
use ranvier_authenticated_module_read::verify_module_read;
use std::collections::BTreeMap;

type Witness<'a> = (&'a [u8], Vec<[u8; 32]>);

pub fn verify(root: [u8; 32], script: &[u8], witness_bcs: &[u8]) -> LoadReport {
    let ids = CompiledScript::deserialize(script)
        .expect("invalid script")
        .immediate_dependencies();
    let witnesses: Vec<Witness> = bcs::from_bytes(witness_bcs).expect("invalid witness bundle");
    assert_eq!(ids.len(), witnesses.len(), "one inclusion per dependency");
    let mut catalog = BTreeMap::new();
    for (id, (value, siblings)) in ids.into_iter().zip(witnesses) {
        let module =
            verify_module_read(&root, &id, value, &siblings).expect("invalid module inclusion");
        assert!(catalog.insert(id, module).is_none(), "duplicate dependency");
    }
    link(&bcs::to_bytes(&catalog).unwrap(), script)
}
