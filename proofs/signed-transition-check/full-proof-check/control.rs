#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_scratchpad::{ProofRead, SparseMerkleTree};
use aptos_storage_interface::{DbReader, Result, state_store::state_summary::{StateSummary, ProvableStateSummary}};
use aptos_types::{proof::SparseMerkleProofExt, state_store::state_value::StateValue, transaction::Version};
struct Db(u8);
impl DbReader for Db {
    fn get_state_value_with_proof_by_version_ext(&self, _key: &HashValue, _version: Version, depth: usize) -> Result<(Option<StateValue>, SparseMerkleProofExt)> {
        assert_eq!(depth, 0);
        Ok(((self.0 == 1).then(|| StateValue::new_legacy(vec![1].into())), if self.0 == 2 { SparseMerkleProofExt::new(None, vec![HashValue::zero().into()]) } else { SparseMerkleProofExt::new_empty() }))
    }
    fn get_state_proof_by_version_ext(&self, _key: &HashValue, _version: Version, _depth: usize) -> Result<SparseMerkleProofExt> {
        panic!("unchecked proof path reached")
    }
}
pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    let db = Db(input[0]);
    let summary = StateSummary::new_at_version(Some(0), SparseMerkleTree::new_empty(), SparseMerkleTree::new_empty());
    let provable = ProvableStateSummary::new(summary, &db);
    assert!(ProofRead::get_proof(&provable, &HashValue::zero(), 3).is_some());
    sp1_zkvm::io::commit(&1u64);
}
