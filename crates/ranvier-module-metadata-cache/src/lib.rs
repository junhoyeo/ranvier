// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bounded exact-owner memoization for immutable Move module metadata.
use aptos_types::vm::module_metadata::{get_metadata, RuntimeModuleMetadataV1};
use move_binary_format::CompiledModule;
use std::{
    cell::RefCell,
    sync::{Arc, Weak},
};

const SLOTS: usize = 32;

struct Entry {
    owner: Weak<CompiledModule>,
    metadata: Option<Arc<RuntimeModuleMetadataV1>>,
}

/// A per-adapter cache. Slot collisions only cause misses; ownership identity
/// is checked before reuse and no cache iteration affects guest outputs.
pub struct ModuleMetadataCache {
    entries: RefCell<[Option<Entry>; SLOTS]>,
}

impl Default for ModuleMetadataCache {
    fn default() -> Self {
        Self {
            entries: RefCell::new(std::array::from_fn(|_| None)),
        }
    }
}

impl ModuleMetadataCache {
    fn slot(module: &Arc<CompiledModule>) -> usize {
        ((Arc::as_ptr(module) as usize) >> 3) % SLOTS
    }

    /// Match the existing content-keyed metadata lookup, including V1 priority
    /// and cached negative results. A module held through Arc cannot be mutated
    /// in place while the cached Weak exists.
    pub fn get(&self, module: &Arc<CompiledModule>) -> Option<Arc<RuntimeModuleMetadataV1>> {
        let slot = Self::slot(module);
        {
            let entries = self.entries.borrow();
            if let Some(entry) = &entries[slot] {
                if let Some(owner) = entry.owner.upgrade() {
                    if Arc::ptr_eq(&owner, module) {
                        return entry.metadata.clone();
                    }
                }
            }
        }
        // This function depends only on metadata bytes: it picks V1 before V0,
        // BCS-decodes and, for V0, upgrades with default fields. Its own LRU
        // stores exactly that result, including None; it reads no gas/features.
        let metadata = get_metadata(&module.metadata);
        self.entries.borrow_mut()[slot] = Some(Entry {
            owner: Arc::downgrade(module),
            metadata: metadata.clone(),
        });
        metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::vm::module_metadata::{
        KnownAttribute, RuntimeModuleMetadata, APTOS_METADATA_KEY, APTOS_METADATA_KEY_V1,
    };
    use move_core_types::metadata::Metadata;
    use std::collections::BTreeMap;

    fn module(entries: Vec<Metadata>) -> Arc<CompiledModule> {
        let mut module = CompiledModule::default();
        module.metadata = entries;
        Arc::new(module)
    }
    fn v1(label: &str) -> Metadata {
        let mut value = RuntimeModuleMetadataV1::default();
        value
            .struct_attributes
            .insert(label.to_string(), vec![KnownAttribute::view_function()]);
        Metadata {
            key: APTOS_METADATA_KEY_V1.to_vec(),
            value: bcs::to_bytes(&value).unwrap(),
        }
    }
    fn v0() -> Metadata {
        let value = RuntimeModuleMetadata {
            error_map: BTreeMap::new(),
        };
        Metadata {
            key: APTOS_METADATA_KEY.to_vec(),
            value: bcs::to_bytes(&value).unwrap(),
        }
    }
    fn bytes(x: Option<Arc<RuntimeModuleMetadataV1>>) -> Option<Vec<u8>> {
        x.map(|v| bcs::to_bytes(&*v).unwrap())
    }
    fn assert_matches(cache: &ModuleMetadataCache, module: &Arc<CompiledModule>) {
        assert_eq!(
            bytes(cache.get(module)),
            bytes(get_metadata(&module.metadata))
        );
    }

    #[test]
    fn same_owner_independent_owners_and_v1_priority() {
        let cache = ModuleMetadataCache::default();
        let one = module(vec![v0(), v1("same")]);
        let equal = module(vec![v0(), v1("same")]);
        assert!(!Arc::ptr_eq(&one, &equal));
        assert_matches(&cache, &one);
        assert_matches(&cache, &one.clone());
        assert_matches(&cache, &equal);
        let result = cache.get(&one).unwrap();
        assert!(result.struct_attributes.contains_key("same"));
        let invalid = module(vec![
            v0(),
            Metadata {
                key: APTOS_METADATA_KEY_V1.to_vec(),
                value: vec![0xff],
            },
        ]);
        assert!(cache.get(&invalid).is_none());
        assert_matches(&cache, &invalid);
        assert_matches(&cache, &module(vec![v0()]));
        assert_matches(&cache, &module(vec![]));
    }

    #[test]
    fn metadata_result_is_independent_of_upstream_lru_churn() {
        let cache = ModuleMetadataCache::default();
        let target = module(vec![v1("stable")]);
        let first = cache.get(&target).expect("valid V1 metadata");
        let expected = bytes(Some(first.clone()));
        // Evict the original entry from the upstream 1,024-entry LRU. Neither
        // the decoder nor V0 upgrade takes a feature or gas parameter; changing
        // other metadata entries must not change the cached result.
        for i in 0..1100 {
            let other = module(vec![v1(&format!("churn-{i}"))]);
            let _ = get_metadata(&other.metadata);
        }
        let hit = cache.get(&target).expect("same-owner cache hit");
        assert!(
            Arc::ptr_eq(&first, &hit),
            "same-owner hit must reuse the cached parse"
        );
        let reloaded = get_metadata(&target.metadata).expect("reparse after LRU eviction");
        assert!(
            !Arc::ptr_eq(&first, &reloaded),
            "upstream entry must have been evicted"
        );
        assert_eq!(bytes(Some(hit)), expected);
        assert_eq!(bytes(Some(reloaded)), expected);
    }

    #[test]
    fn collisions_eviction_and_mutation_preserve_results() {
        let cache = ModuleMetadataCache::default();
        let modules: Vec<_> = (0..=SLOTS)
            .map(|i| module(vec![v1(&format!("tag-{i}"))]))
            .collect();
        let (a, b) = (0..modules.len())
            .flat_map(|i| (i + 1..modules.len()).map(move |j| (i, j)))
            .find(|(i, j)| {
                ModuleMetadataCache::slot(&modules[*i]) == ModuleMetadataCache::slot(&modules[*j])
            })
            .unwrap();
        assert_ne!(
            bytes(get_metadata(&modules[a].metadata)),
            bytes(get_metadata(&modules[b].metadata))
        );
        for m in [&modules[a], &modules[b], &modules[a], &modules[b]] {
            assert_matches(&cache, m);
        }
        for m in &modules {
            assert_matches(&cache, m);
        }
        for m in &modules {
            assert_matches(&cache, m);
        }
        let mut changed = module(vec![v1("old")]);
        assert_matches(&cache, &changed);
        Arc::make_mut(&mut changed).metadata = vec![v1("new")];
        assert_matches(&cache, &changed);
        assert!(cache
            .get(&changed)
            .unwrap()
            .struct_attributes
            .contains_key("new"));
        let old = module(vec![v1("dropped")]);
        assert_matches(&cache, &old);
        drop(old);
        for _ in 0..128 {
            assert_matches(&cache, &module(vec![v1("replacement")]));
        }
    }
}
