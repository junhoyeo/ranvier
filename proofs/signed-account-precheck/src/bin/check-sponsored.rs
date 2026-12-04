#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let root: [u8; 32] = sp1_zkvm::io::read_vec().try_into().expect("root");
    let signed = sp1_zkvm::io::read_vec();
    let sender = sp1_zkvm::io::read_vec();
    let payer = sp1_zkvm::io::read_vec();
    let chain = sp1_zkvm::io::read_vec();
    let features = sp1_zkvm::io::read_vec();
    let fields = ranvier_signed_account_precheck::sponsored::precheck(
        &root, &signed, &sender, &payer, &chain, &features,
    )
    .expect("sponsored authentication");
    assert_eq!(fields.chain_id, 79, "unexpected test chain ID");
    sp1_zkvm::io::commit_slice(b"ranvier/test-taocoin/v1/0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec/sponsored-auth-precheck/v1");
    sp1_zkvm::io::commit_slice(&fields.parent_root);
    sp1_zkvm::io::commit_slice(&fields.signed_bcs_sha3);
    sp1_zkvm::io::commit_slice(fields.sender.as_ref());
    sp1_zkvm::io::commit_slice(fields.fee_payer.as_ref());
}
