#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let anchor_bcs = sp1_zkvm::io::read_vec();
    let anchor: ranvier_signed_account_precheck::tao_batch::BatchAnchor =
        bcs::from_bytes(&anchor_bcs).expect("anchor BCS");
    let batch = sp1_zkvm::io::read_vec();
    let sender = sp1_zkvm::io::read_vec();
    let payer = sp1_zkvm::io::read_vec();
    let chain = sp1_zkvm::io::read_vec();
    let features = sp1_zkvm::io::read_vec();
    let verified = ranvier_signed_account_precheck::tao_batch::verify_envelope(&batch, &anchor)
        .expect("batch envelope");
    assert_eq!(verified.chain_id(), 79, "unexpected test chain ID");
    let first = verified
        .precheck_first(&sender, &payer, &chain, &features)
        .expect("first transaction");
    sp1_zkvm::io::commit_slice(b"ranvier/test-taocoin/batch-first-auth/v1");
    sp1_zkvm::io::commit_slice(verified.parent_root());
    sp1_zkvm::io::commit_slice(&verified.parent_version().to_le_bytes());
    sp1_zkvm::io::commit_slice(verified.digest());
    sp1_zkvm::io::commit_slice(&(verified.transactions().len() as u64).to_le_bytes());
    sp1_zkvm::io::commit_slice(&first.signed_bcs_sha3);
}
