//! Diagnostic only: no VM transition or settlement statement.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    use rayon::prelude::*;
    use std::sync::{Arc, OnceLock};
    static POOL: OnceLock<Result<Arc<rayon::ThreadPool>, String>> = OnceLock::new();
    let get_pool = || {
        POOL.get_or_init(|| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .use_current_thread()
                .spawn_handler(|_| panic!("unexpected worker thread spawn"))
                .build()
                .map(Arc::new)
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .unwrap()
        .clone()
    };
    let pool = get_pool();
    assert!(Arc::ptr_eq(&pool, &get_pool()));
    assert_eq!(pool.current_num_threads(), 1);
    assert_eq!(num_cpus::get(), 1);
    let sum: u64 = pool.install(|| (0u64..1_000).into_par_iter().sum());
    assert_eq!(sum, 499_500);
    let (a, b) = pool.install(|| rayon::join(|| 17u64, || 25u64));
    assert_eq!(a + b, 42);
    sp1_zkvm::io::commit(&sum);
}
