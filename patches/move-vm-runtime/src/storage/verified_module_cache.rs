// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

use cfg_if::cfg_if;
use hashbrown::HashSet;
use lazy_static::lazy_static;
use parking_lot::Mutex;
use std::num::NonZeroUsize;
use std::sync::LazyLock;

/// Cache for already verified modules. Since loader V1 uses such a cache to not perform repeated
/// verifications, possibly even across blocks, for comparative performance we need to have it as
/// well. For now, we keep it as a separate cache to make sure there is no interference between V1
/// and V2 implementations.
pub(crate) struct VerifiedModuleCache(Mutex<lru::LruCache<[u8; 32], ()>>);

impl VerifiedModuleCache {
    /// Maximum size of the cache. When modules are cached, they can skip re-verification.
    const VERIFIED_CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(100_000).unwrap();

    /// Returns new empty verified module cache.
    pub(crate) fn empty() -> Self {
        Self(Mutex::new(lru::LruCache::new(Self::VERIFIED_CACHE_SIZE)))
    }

    /// Returns true if the module hash is contained in the cache. For tests, the cache is treated
    /// as empty at all times.
    pub(crate) fn contains(&self, module_hash: &[u8; 32]) -> bool {
        // Note: need to use get to update LRU queue.
        verifier_cache_enabled()
            && (self.0.lock().get(module_hash).is_some()
                || PINNED_VERIFIED_HASHES.lock().contains(module_hash))
    }

    /// Inserts the hash into the cache, marking the corresponding as locally verified. For tests,
    /// entries are not added to the cache.
    pub(crate) fn put(&self, module_hash: [u8; 32]) {
        if verifier_cache_enabled() {
            let mut cache = self.0.lock();
            cache.put(module_hash, ());
        }
    }

    /// Flushes the verified modules cache.
    pub(crate) fn flush(&self) {
        self.0.lock().clear();
    }

    /// Returns the number of verified modules in the cache.
    pub(crate) fn size(&self) -> usize {
        self.0.lock().len()
    }
}

lazy_static! {
    pub(crate) static ref VERIFIED_MODULES_CACHE: VerifiedModuleCache =
        VerifiedModuleCache::empty();
}

/// Module content hashes asserted as already locally verified by the embedder.
/// Unlike the LRU cache, these entries survive `flush()`: the block executor
/// flushes the verified-module cache whenever a fresh cache manager sees a new
/// runtime environment, which would otherwise erase an embedder's warm-up
/// before the first module load.
///
/// The embedder asserts that the bytes behind each hash already passed the
/// bytecode verifier under the runtime environment used for this execution
/// (e.g. because an accepted state root authenticates module bytes that the
/// publication protocol only stores after full verification). Modules whose
/// bytes are not pinned still verify normally, including modules published
/// inside the current execution.
static PINNED_VERIFIED_HASHES: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Marks module content hashes as already locally verified, so later loads of
/// the exact same bytes skip the bytecode verifier. See
/// [`PINNED_VERIFIED_HASHES`] for the trust statement an embedder makes.
pub fn mark_module_hashes_verified<I: IntoIterator<Item = [u8; 32]>>(hashes: I) {
    let mut pinned = PINNED_VERIFIED_HASHES.lock();
    for hash in hashes {
        pinned.insert(hash);
        VERIFIED_MODULES_CACHE.put(hash);
    }
}

/// Debug instrumentation: returns module hashes whose bytes were actually
/// re-verified after a verified-module-cache miss.
static MISSES: LazyLock<Mutex<Vec<[u8; 32]>>> = LazyLock::new(|| Mutex::new(Vec::new()));

#[doc(hidden)]
pub fn record_cache_miss(hash: [u8; 32]) {
    MISSES.lock().push(hash);
}

#[doc(hidden)]
pub fn take_verified_module_cache_misses() -> Vec<[u8; 32]> {
    std::mem::take(&mut *MISSES.lock())
}

#[cfg_attr(feature = "force-inline", inline(always))]
fn verifier_cache_enabled() -> bool {
    cfg_if! {
        if #[cfg(feature = "disable_verifier_cache")] {
            false
        } else {
            // Cache is enabled in non-test environments only.
            true
        }
    }
}
