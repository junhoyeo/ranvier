//! Verify module inclusion witnesses against one caller-supplied Aptos state root.
use move_core_types::language_storage::ModuleId;
use ranvier_authenticated_module_read::verify_module_read;
use std::collections::BTreeMap;

type Entry<'a> = (ModuleId, (&'a [u8], Vec<[u8; 32]>));

/// Return borrowed module payloads only after every opening has verified. An omitted
/// module has unknown state: the caller must reject missing required reads, not infer absence.
pub fn verify_module_catalog<'a>(
    root: &[u8; 32],
    bcs_catalog: &'a [u8],
) -> Result<BTreeMap<ModuleId, &'a [u8]>, &'static str> {
    let entries: Vec<Entry<'_>> =
        bcs::from_bytes(bcs_catalog).map_err(|_| "invalid module catalog BCS")?;
    let mut modules = BTreeMap::new();
    for (id, (value, siblings)) in entries {
        if modules
            .last_key_value()
            .is_some_and(|(previous, _)| previous >= &id)
        {
            return Err("module ids must be strictly increasing");
        }
        let bytes = verify_module_read(root, &id, value, &siblings)?;
        modules.insert(id, bytes);
    }
    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::*;
    mod fixture {
        include!("../../authenticated-module-read/fixture/root.rs");
    }
    const WITNESS: &[u8] =
        include_bytes!("../../authenticated-module-read/fixture/payment-vault-read.bcs");

    fn vault() -> Entry<'static> {
        (
            "0xa11ce::payment_vault".parse().unwrap(),
            bcs::from_bytes(WITNESS).unwrap(),
        )
    }

    #[test]
    fn inclusion_binds_entire_value_to_root_and_key() {
        let entry = vault();
        let catalog = bcs::to_bytes(&vec![entry.clone()]).unwrap();
        let modules = verify_module_catalog(&fixture::ROOT, &catalog).unwrap();
        assert_eq!(modules[&entry.0].len(), 4370);
        assert!(verify_module_catalog(&[0; 32], &catalog).is_err());
        let (id, (value, siblings)) = entry;
        let wrong = ModuleId::new(*id.address(), "different".parse().unwrap());
        let wrong_id = bcs::to_bytes(&vec![(wrong, (value, &siblings))]).unwrap();
        assert!(verify_module_catalog(&fixture::ROOT, &wrong_id).is_err());
        let mut tampered = value.to_vec();
        *tampered.last_mut().unwrap() ^= 1; // Stored metadata, not bytecode.
        let wrong_metadata = bcs::to_bytes(&vec![(id, (tampered, siblings))]).unwrap();
        assert!(verify_module_catalog(&fixture::ROOT, &wrong_metadata).is_err());
    }

    #[test]
    fn no_duplicates_or_trailing_bytes() {
        let duplicate = bcs::to_bytes(&vec![vault(), vault()]).unwrap();
        assert_eq!(
            verify_module_catalog(&fixture::ROOT, &duplicate).unwrap_err(),
            "module ids must be strictly increasing"
        );
        let mut trailing = bcs::to_bytes(&vec![vault()]).unwrap();
        trailing.push(0);
        assert!(verify_module_catalog(&fixture::ROOT, &trailing).is_err());
    }
}
