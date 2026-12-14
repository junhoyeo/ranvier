//! Canonical ordered inputs for the *one* measured chain-184 v7 local payment.
//! This is not an accepted head, a general signed-user ledger or a proof key.
use super::*;

const TAG: [u8; 8] = *b"RVLBAT01";
pub const EXECUTION_SPEC: &str = "97859ba1b9dae51c4f91dd8e63da729aae320256aeb4439b7a584b6d94f57962";
pub const FEE_POLICY: &str = "ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495";
// Distinct measured v7 parent states; neither is an accepted head by itself.
const LEGACY_PARENT_ROOT: &str = "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917";
const SPARSE_PARENT_ROOT: &str = "d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0";
const SIGNED_SHA3: &str = "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872";
const CHAIN_ID: u8 = 184;
const VERSION: u64 = 7;

/// Encode the independently measured legacy full-snapshot payment vector.
/// Do not infer any authorization from an encoding.
pub fn encode_payment(signed: &[u8]) -> Result<Vec<u8>> {
    encode_payment_for_parent(signed, LEGACY_PARENT_ROOT)
}

/// Encode the fresh-root sparse payment vector for the fixed settlement guest.
pub fn encode_payment_sparse(signed: &[u8]) -> Result<Vec<u8>> {
    encode_payment_for_parent(signed, SPARSE_PARENT_ROOT)
}

fn encode_payment_for_parent(signed: &[u8], parent_root: &str) -> Result<Vec<u8>> {
    ensure!(
        signed.len() == 871 && HashValue::sha3_256_of(signed) == HashValue::from_hex(SIGNED_SHA3)?,
        "not the qualified signed payment"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(signed)?;
    ensure!(
        txs.len() == 2
            && txs.iter().all(|t| t.chain_id().id() == CHAIN_ID)
            && bcs::to_bytes(&txs)? == signed,
        "invalid canonical signed vector"
    );
    encode(
        TAG,
        EXECUTION_SPEC,
        VERSION,
        HashValue::from_hex(parent_root)?,
        CHAIN_ID,
        &txs,
    )
}

/// Open the same canonical envelope against the authenticated sparse parent.
/// The caller must compare the resulting digest to the publication separately.
pub fn open_payment_sparse(
    witness: &crate::authenticated_state::WitnessState,
    envelope: &[u8],
    expected: HashValue,
) -> Result<Vec<u8>> {
    ensure!(envelope.len() == 989, "wrong fixture length");
    ensure!(
        HashValue::sha3_256_of(envelope) == expected,
        "ordered input commitment mismatch"
    );
    let frame: Batch = bcs::from_bytes(envelope)?;
    ensure!(
        frame.tag == TAG
            && frame.build_identity == EXECUTION_SPEC
            && frame.chain_id == CHAIN_ID
            && frame.parent_version == VERSION
            && frame.parent_root == HashValue::from_hex(SPARSE_PARENT_ROOT)?
            && frame.parent_version == witness.version()
            && frame.parent_root == witness.root()
            && frame.transactions.len() == 2,
        "wrong sparse envelope context"
    );
    let txs = frame
        .transactions
        .iter()
        .map(|tx| bcs::from_bytes::<SignedTransaction>(tx))
        .collect::<Result<Vec<_>, _>>()?;
    let signed = bcs::to_bytes(&txs)?;
    ensure!(
        encode_payment_sparse(&signed)? == envelope,
        "unexpected ordered payment"
    );
    Ok(signed)
}

/// Authenticate the snapshot against the independently measured local root and
/// the entire envelope against an external ordered-input commitment. Checks
/// before VM execution; signatures and output semantics still require execution.
/// Never take the expected commitment from the envelope being checked.
pub fn open_payment(parent: &[u8], envelope: &[u8], expected: HashValue) -> Result<Vec<u8>> {
    ensure!(
        parent.len() == 590_752 && envelope.len() == 989,
        "wrong fixture length"
    );
    ensure!(
        HashValue::sha3_256_of(envelope) == expected,
        "ordered input commitment mismatch"
    );
    let frame: Batch = bcs::from_bytes(envelope)?;
    ensure!(
        frame.tag == TAG
            && frame.build_identity == EXECUTION_SPEC
            && frame.chain_id == CHAIN_ID
            && frame.parent_version == VERSION
            && frame.parent_root == HashValue::from_hex(LEGACY_PARENT_ROOT)?
            && frame.transactions.len() == 2,
        "wrong envelope context"
    );
    let txs = frame
        .transactions
        .iter()
        .map(|tx| bcs::from_bytes::<SignedTransaction>(tx))
        .collect::<Result<Vec<_>, _>>()?;
    let signed = bcs::to_bytes(&txs)?;
    ensure!(
        encode_payment(&signed)? == envelope,
        "unexpected ordered payment"
    );
    let input: Parent = bcs::from_bytes(parent)?;
    ensure!(
        input.tag == PARENT_V1
            && input.version == VERSION
            && bcs::to_bytes(&input)? == parent
            && state_commitment(&input.values)? == frame.parent_root,
        "wrong qualification parent"
    );
    Ok(signed)
}
