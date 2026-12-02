#[path = "upstream/chain_id.rs"]
pub mod chain_id;
#[path = "upstream/aptos_features.rs"]
mod features;
#[path = "upstream/timed_features.rs"]
mod timed_features;
pub mod on_chain_config {
    pub use super::features::*;
    pub use super::timed_features::*;
}
