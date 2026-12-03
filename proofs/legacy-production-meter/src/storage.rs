#[path = "upstream/change_set_configs.rs"]
#[allow(dead_code)]
pub mod change_set_configs;
#[path = "upstream/io_pricing.rs"]
#[allow(unused_imports, unused_variables)]
pub mod io_pricing;
#[path = "upstream/space_pricing.rs"]
pub mod space_pricing;

#[derive(Debug, Clone)]
pub struct StorageGasParameters {
    pub io_pricing: io_pricing::IoPricing,
    pub space_pricing: space_pricing::DiskSpacePricing,
    pub change_set_configs: change_set_configs::ChangeSetConfigs,
}
