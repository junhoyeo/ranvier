// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

use cfg_if::cfg_if;
use lazy_static::lazy_static;
use move_bytecode_verifier::VerifierConfig;
use parking_lot::Mutex;
use std::{num::NonZeroUsize, sync::LazyLock};

/// The ordinary verifier cache is keyed by both verifier configuration and
/// module hash. A config change clears the LRU instead of sharing its entries.
pub(crate) struct VerifiedModuleCache(Mutex<CacheState>);

struct CacheState {
    config: Option<VerifierConfig>,
    entries: lru::LruCache<[u8; 32], ()>,
    // None permanently disables scoped hits after the counter is exhausted.
    generation: Option<u64>,
}

impl CacheState {
    fn invalidate(&mut self) {
        self.entries.clear();
        self.generation = self.generation.and_then(|generation| generation.checked_add(1));
    }

    fn activate_config(&mut self, config: &VerifierConfig) {
        if self.config.as_ref() != Some(config) {
            self.invalidate();
            self.config = Some(config.clone());
        }
    }
}

impl VerifiedModuleCache {
    const VERIFIED_CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(100_000).unwrap();

    pub(crate) fn empty() -> Self {
        Self(Mutex::new(CacheState {
            config: None,
            entries: lru::LruCache::new(Self::VERIFIED_CACHE_SIZE),
            generation: Some(0),
        }))
    }

    /// Activating a different configuration invalidates all previously
    /// installed scopes and all ordinary LRU entries.
    pub(crate) fn activate_config(&self, config: &VerifierConfig) -> Option<u64> {
        if !verifier_cache_enabled() { return None; }
        let mut cache = self.0.lock();
        cache.activate_config(config);
        cache.generation
    }

    pub(crate) fn generation(&self) -> Option<u64> {
        self.0.lock().generation
    }

    pub(crate) fn contains(&self, config: &VerifierConfig, module_hash: &[u8; 32]) -> bool {
        if !verifier_cache_enabled() { return false; }
        let mut cache = self.0.lock();
        cache.activate_config(config);
        cache.entries.get(module_hash).is_some()
    }

    pub(crate) fn put(&self, config: &VerifierConfig, module_hash: [u8; 32]) {
        if verifier_cache_enabled() {
            let mut cache = self.0.lock();
            cache.activate_config(config);
            cache.entries.put(module_hash, ());
        }
    }

    pub(crate) fn flush(&self) {
        self.0.lock().invalidate();
    }

    pub(crate) fn size(&self) -> usize {
        self.0.lock().entries.len()
    }
}

lazy_static! {
    pub(crate) static ref VERIFIED_MODULES_CACHE: VerifiedModuleCache = VerifiedModuleCache::empty();
}

#[cfg(test)]
pub(crate) static VERIFIER_TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Debug instrumentation: a bounded sample of module hashes passed to the
/// local verifier. This is not an exact invocation counter beyond the cap.
const MAX_RECORDED_MISSES: usize = 4096;
static MISSES: LazyLock<Mutex<Vec<[u8; 32]>>> = LazyLock::new(|| Mutex::new(Vec::new()));

#[doc(hidden)]
pub fn record_cache_miss(hash: [u8; 32]) {
    let mut misses = MISSES.lock();
    if misses.len() < MAX_RECORDED_MISSES {
        misses.push(hash);
    }
}

#[doc(hidden)]
pub fn take_verified_module_cache_misses() -> Vec<[u8; 32]> {
    std::mem::take(&mut *MISSES.lock())
}

#[cfg_attr(feature = "force-inline", inline(always))]
fn verifier_cache_enabled() -> bool {
    cfg_if! {
        if #[cfg(feature = "disable_verifier_cache")] { false } else { true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "disable_verifier_cache"))]
    #[test]
    fn verifier_config_change_and_flush_invalidate_entries_and_scopes() {
        let cache = VerifiedModuleCache::empty();
        let first = VerifierConfig::default();
        let mut second = first.clone();
        second.max_type_nodes = Some(first.max_type_nodes.unwrap_or(128).saturating_add(1));
        let hash = [7u8; 32];
        let generation = cache.activate_config(&first).unwrap();
        cache.put(&first, hash);
        assert!(cache.contains(&first, &hash));
        assert!(!cache.contains(&second, &hash));
        assert_ne!(cache.generation(), Some(generation));
        cache.put(&second, hash);
        let generation = cache.generation();
        cache.flush();
        assert!(!cache.contains(&second, &hash));
        assert_ne!(cache.generation(), generation);
    }

    #[cfg(feature = "disable_verifier_cache")]
    #[test]
    fn disabled_cache_never_activates_or_hits() {
        let cache = VerifiedModuleCache::empty();
        let config = VerifierConfig::default();
        let hash = [7u8; 32];
        assert_eq!(cache.activate_config(&config), None);
        cache.put(&config, hash);
        assert!(!cache.contains(&config, &hash));
    }
}
