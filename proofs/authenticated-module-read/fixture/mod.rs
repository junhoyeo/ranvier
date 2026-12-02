use move_core_types::language_storage::ModuleId;

mod root;
pub use root::ROOT;

pub fn module_id() -> ModuleId {
    "0xa11ce::payment_vault".parse().unwrap()
}
