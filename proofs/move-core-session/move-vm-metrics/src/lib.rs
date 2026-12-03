//! The host retains the pinned Aptos instrumentation. The guest records no metrics.

#[cfg(not(target_os = "zkvm"))]
mod host;
#[cfg(not(target_os = "zkvm"))]
pub use host::*;

#[cfg(target_os = "zkvm")]
mod guest {
    pub struct Sink;
    pub static VM_TIMER: Sink = Sink;
    pub static VERIFIED_MODULE_CACHE_SIZE: Sink = Sink;

    pub trait Timer {
        fn timer_with_label(&self, label: &str);
    }
    impl Timer for Sink {
        fn timer_with_label(&self, _: &str) {}
    }
    impl Sink {
        pub fn set(&self, _: i64) {}
    }
}
#[cfg(target_os = "zkvm")]
pub use guest::*;
