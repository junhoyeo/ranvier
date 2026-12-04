//! Restricted authenticated transaction prechecks; none is a transition proof.
pub mod apt_fee;
pub mod sponsored;
pub mod tao_batch;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{PublicKey, Signature};
use move_core_types::{
    account_address::AccountAddress, language_storage::TypeTag,
    transaction_argument::TransactionArgument,
};
use ranvier_authenticated_module_read::{verify_account_read, AccountAuthorization};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

// Restricted BCS layout at Aptos e33e3c1. Both enum variants below are index 0.
// Other payloads and authenticators must not be accepted as legacy transactions.
#[derive(Deserialize, Serialize)]
struct SignedTransaction {
    raw: RawTransaction,
    authenticator: Authenticator,
}
#[derive(Deserialize, Serialize)]
struct RawTransaction {
    sender: AccountAddress,
    sequence_number: u64,
    payload: Payload,
    max_gas_amount: u64,
    gas_unit_price: u64,
    expiration_timestamp_secs: u64,
    chain_id: u8,
}
#[derive(Deserialize, Serialize)]
enum Payload {
    Script(Script),
}
#[derive(Deserialize, Serialize)]
pub struct Script {
    pub code: Vec<u8>,
    pub ty_args: Vec<TypeTag>,
    pub args: Vec<TransactionArgument>,
}
#[derive(Deserialize, Serialize)]
enum Authenticator {
    Ed25519 {
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
}

/// Signed fields only. This is not a Move signer or a VM-validated transaction.
pub struct PrecheckedScript(SignedScriptFields);

// Read-only fields keep gas, size, script, and authenticated root bound together
// when this object is passed between checks. There is deliberately no DerefMut.
impl std::ops::Deref for PrecheckedScript {
    type Target = SignedScriptFields;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct SignedScriptFields {
    pub parent_root: [u8; 32],
    pub signed_bcs_sha3: [u8; 32],
    pub authentication_key: [u8; 32],
    pub raw_transaction_size: u64,
    pub sender: AccountAddress,
    pub sequence_number: u64,
    pub script: Script,
    pub max_gas_amount: u64,
    pub gas_unit_price: u64,
    pub expiration_timestamp_secs: u64,
    pub chain_id: u8,
}

fn match_account(
    account: AccountAuthorization,
    key: &PublicKey,
    sequence: u64,
) -> Result<[u8; 32], &'static str> {
    // Scheme byte 0 is legacy Ed25519. A rotated key need not hash to the sender's address.
    let derived: [u8; 32] = Sha3_256::new()
        .chain(key.as_bytes())
        .chain([0])
        .finalize()
        .into();
    if account.authentication_key != derived {
        return Err("stored authentication key mismatch");
    }
    if sequence >= (1u64 << 63) {
        return Err("transaction sequence too large");
    }
    if account.sequence_number != sequence {
        return Err("stored sequence mismatch");
    }
    Ok(derived)
}

pub fn precheck_signed_script(
    parent_root: &[u8; 32],
    signed_bcs: &[u8],
    account_witness_bcs: &[u8],
) -> Result<PrecheckedScript, &'static str> {
    let signed: SignedTransaction =
        bcs::from_bytes(signed_bcs).map_err(|_| "invalid legacy signed script BCS")?;
    if bcs::to_bytes(&signed).map_err(|_| "invalid signed encoding")? != signed_bcs {
        return Err("noncanonical signed transaction BCS");
    }
    let raw = signed.raw;
    let Authenticator::Ed25519 {
        public_key,
        signature,
    } = signed.authenticator;
    let key = PublicKey::from_bytes(&public_key).map_err(|_| "invalid Ed25519 key")?;
    let sig =
        Signature::from_bytes(&signature).map_err(|_| "invalid Ed25519 signature encoding")?;
    let s = signature[32..]
        .try_into()
        .map_err(|_| "invalid scalar length")?;
    if Scalar::from_canonical_bytes(s).is_none() {
        return Err("noncanonical signature scalar");
    }
    let mut message = Sha3_256::digest(b"APTOS::RawTransaction").to_vec();
    bcs::serialize_into(&mut message, &raw).map_err(|_| "invalid raw transaction encoding")?;
    key.verify_strict(&message, &sig)
        .map_err(|_| "invalid Ed25519 signature")?;

    let (value, siblings): (&[u8], Vec<[u8; 32]>) =
        bcs::from_bytes(account_witness_bcs).map_err(|_| "invalid account witness BCS")?;
    let account = verify_account_read(parent_root, &raw.sender, value, &siblings)?;
    let authentication_key = match_account(account, &key, raw.sequence_number)?;
    let Payload::Script(script) = raw.payload;
    Ok(PrecheckedScript(SignedScriptFields {
        parent_root: *parent_root,
        authentication_key,
        signed_bcs_sha3: Sha3_256::digest(signed_bcs).into(),
        // The signing message is the 32-byte domain digest followed by raw transaction BCS.
        raw_transaction_size: (message.len() - 32) as u64,
        sender: raw.sender,
        sequence_number: raw.sequence_number,
        script,
        max_gas_amount: raw.max_gas_amount,
        gas_unit_price: raw.gas_unit_price,
        expiration_timestamp_secs: raw.expiration_timestamp_secs,
        chain_id: raw.chain_id,
    }))
}

mod context;
pub use context::precheck_script_context;

#[cfg(test)]
mod tests;
