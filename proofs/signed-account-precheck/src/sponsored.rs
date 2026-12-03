//! Restricted fee-payer entry-function authentication; not a transition proof.
use super::{context::config, match_account, Script};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{PublicKey, Signature};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_authenticated_module_read::{
    verify_account_read, verify_state_read, AccountAuthorization, ReadKey, StateReadWitness,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

#[derive(Serialize, Deserialize)]
struct Signed {
    raw: Raw,
    authenticator: Authenticator,
}
#[derive(Serialize, Deserialize)]
struct Raw {
    sender: AccountAddress,
    sequence_number: u64,
    payload: Payload,
    max_gas_amount: u64,
    gas_unit_price: u64,
    expiration_timestamp_secs: u64,
    chain_id: u8,
}
#[derive(Serialize, Deserialize)]
enum Payload {
    Script(Script),
    Deprecated(u64),
    EntryFunction(EntryFunction),
}
#[derive(Serialize, Deserialize)]
pub struct EntryFunction {
    pub module: ModuleId,
    pub function: Identifier,
    pub ty_args: Vec<TypeTag>,
    pub args: Vec<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
enum Authenticator {
    Legacy,
    MultiEd25519,
    MultiAgent,
    FeePayer {
        sender: AccountAuth,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuth>,
        fee_payer_address: AccountAddress,
        fee_payer_signer: AccountAuth,
    },
}
#[derive(Serialize, Deserialize)]
enum AccountAuth {
    Ed25519 {
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
}

pub struct PrecheckedSponsored(SponsoredFields);
impl std::ops::Deref for PrecheckedSponsored {
    type Target = SponsoredFields;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
pub struct SponsoredFields {
    pub parent_root: [u8; 32],
    pub signed_bcs_sha3: [u8; 32],
    pub sender: AccountAddress,
    pub fee_payer: AccountAddress,
    pub sequence_number: u64,
    pub payload: EntryFunction,
    pub chain_id: u8,
    pub max_gas_amount: u64,
    pub gas_unit_price: u64,
    pub expiration_timestamp_secs: u64,
}
fn verify(auth: &AccountAuth, message: &[u8]) -> Result<PublicKey, &'static str> {
    let AccountAuth::Ed25519 {
        public_key,
        signature,
    } = auth;
    let key = PublicKey::from_bytes(public_key).map_err(|_| "invalid key")?;
    let sig = Signature::from_bytes(signature).map_err(|_| "invalid signature")?;
    let s = signature[32..].try_into().map_err(|_| "invalid scalar")?;
    if Scalar::from_canonical_bytes(s).is_none() {
        return Err("noncanonical scalar");
    }
    key.verify_strict(message, &sig)
        .map_err(|_| "invalid signature")?;
    Ok(key)
}
fn account(
    root: &[u8; 32],
    address: &AccountAddress,
    witness: &[u8],
    default_enabled: bool,
) -> Result<AccountAuthorization, &'static str> {
    let proof: StateReadWitness =
        bcs::from_bytes(witness).map_err(|_| "invalid account witness")?;
    let tag = "0x1::account::Account".parse().expect("static account tag");
    match &proof {
        StateReadWitness::Present(value, siblings) => {
            verify_account_read(root, address, value, siblings)
        }
        StateReadWitness::Absent(..) => {
            if verify_state_read(root, ReadKey::Resource(address, &tag), Some(&proof))?.is_some() {
                return Err("expected absent account");
            }
            if !default_enabled {
                return Err("default accounts disabled");
            }
            Ok(AccountAuthorization {
                authentication_key: address.as_ref().try_into().expect("address length"),
                sequence_number: 0,
            })
        }
    }
}
/// Authenticate sender/payer Ed25519 accounts, including feature-gated defaults; no secondary signers.
/// Caller independently authenticates parent and execution domain, and must enforce all remaining VM rules.
pub fn precheck(
    root: &[u8; 32],
    signed: &[u8],
    sender_witness: &[u8],
    payer_witness: &[u8],
    chain_witness: &[u8],
    feature_witness: &[u8],
) -> Result<PrecheckedSponsored, &'static str> {
    let tx: Signed =
        bcs::from_bytes(signed).map_err(|_| "invalid supported sponsored transaction")?;
    if bcs::to_bytes(&tx).map_err(|_| "invalid encoding")? != signed {
        return Err("noncanonical transaction");
    }
    let Authenticator::FeePayer {
        sender,
        secondary_signer_addresses,
        secondary_signers,
        fee_payer_address,
        fee_payer_signer,
    } = tx.authenticator
    else {
        return Err("not fee payer");
    };
    if !secondary_signer_addresses.is_empty() || !secondary_signers.is_empty() {
        return Err("secondary signers unsupported");
    }
    let raw = tx.raw;
    let features_tag = "0x1::features::Features"
        .parse()
        .expect("static feature tag");
    let bits: Vec<u8> = config(root, &features_tag, feature_witness)?;
    const DEFAULT_ACCOUNT_RESOURCE: usize = 91;
    let default_enabled = bits
        .get(DEFAULT_ACCOUNT_RESOURCE / 8)
        .is_some_and(|b| b & (1 << (DEFAULT_ACCOUNT_RESOURCE % 8)) != 0);
    let tag = "0x1::chain_id::ChainId".parse().expect("static chain tag");
    let chain: u8 = config(root, &tag, chain_witness)?;
    if chain != raw.chain_id {
        return Err("chain mismatch");
    }
    let raw_bytes = bcs::to_bytes(&raw).map_err(|_| "invalid raw encoding")?;
    let mut message = Sha3_256::digest(b"APTOS::RawTransactionWithData").to_vec();
    message.push(1);
    message.extend_from_slice(&raw_bytes);
    message.push(0); // no secondary addresses
    let mut zero = message.clone();
    zero.extend_from_slice(AccountAddress::ZERO.as_ref());
    message.extend_from_slice(fee_payer_address.as_ref());
    let sender_key = verify(&sender, &zero).or_else(|_| verify(&sender, &message))?;
    let payer_key = verify(&fee_payer_signer, &message)?;
    match_account(
        account(root, &raw.sender, sender_witness, default_enabled)?,
        &sender_key,
        raw.sequence_number,
    )?;
    let payer = account(root, &fee_payer_address, payer_witness, default_enabled)?;
    let derived: [u8; 32] = Sha3_256::new()
        .chain(payer_key.as_bytes())
        .chain([0])
        .finalize()
        .into();
    if payer.authentication_key != derived {
        return Err("payer authentication key mismatch");
    }
    let Payload::EntryFunction(payload) = raw.payload else {
        return Err("not an entry function");
    };
    Ok(PrecheckedSponsored(SponsoredFields {
        parent_root: *root,
        signed_bcs_sha3: Sha3_256::digest(signed).into(),
        sender: raw.sender,
        fee_payer: fee_payer_address,
        sequence_number: raw.sequence_number,
        payload,
        chain_id: raw.chain_id,
        max_gas_amount: raw.max_gas_amount,
        gas_unit_price: raw.gas_unit_price,
        expiration_timestamp_secs: raw.expiration_timestamp_secs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(
        kind: &str,
        signed: &[u8],
        sender: &[u8],
        payer: &[u8],
        chain: &[u8],
        features: &[u8],
    ) -> Result<PrecheckedSponsored, &'static str> {
        let root: [u8; 32] = match kind {
            "success" => *include_bytes!("../fixtures/sponsored/success.root"),
            _ => *include_bytes!("../fixtures/sponsored/abort.root"),
        };
        precheck(&root, signed, sender, payer, chain, features)
    }
    #[test]
    fn actual_inputs_and_mismatch_controls() {
        let ss = include_bytes!("../fixtures/sponsored/success.signed");
        let sa = include_bytes!("../fixtures/sponsored/abort.signed");
        let asender = include_bytes!("../fixtures/sponsored/success.sender.state");
        let apayer = include_bytes!("../fixtures/sponsored/success.payer.state");
        let achain = include_bytes!("../fixtures/sponsored/success.chain");
        let afeatures = include_bytes!("../fixtures/sponsored/success.features.state");
        let bsender = include_bytes!("../fixtures/sponsored/abort.sender.state");
        let bpayer = include_bytes!("../fixtures/sponsored/abort.payer.state");
        let bchain = include_bytes!("../fixtures/sponsored/abort.chain");
        let bfeatures = include_bytes!("../fixtures/sponsored/abort.features.state");
        assert!(check("success", ss, asender, apayer, achain, afeatures).is_ok());
        assert!(check("abort", sa, bsender, bpayer, bchain, bfeatures).is_ok());
        assert!(check("success", sa, asender, apayer, achain, afeatures).is_err());
        assert!(check("success", ss, apayer, apayer, achain, afeatures).is_err());
        assert!(check("success", ss, asender, apayer, achain, bfeatures).is_err());
        assert!(check("abort", ss, asender, apayer, achain, afeatures).is_err());
        let mut bad = ss.to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert!(check("success", &bad, asender, apayer, achain, afeatures).is_err());
    }
}
