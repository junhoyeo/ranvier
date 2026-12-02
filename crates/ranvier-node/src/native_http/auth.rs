//! Authentication for native role messages. The HTTP body is the exact signed
//! binary input. The verifier chooses the purpose and peer key from local
//! configuration; neither is selected by the sender.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ranvier_core::sha256::sha256;

use ranvier_node::{Error, Result};

#[derive(Copy, Clone)]
pub(super) enum Purpose {
    Submit,
    Mine,
    Validate,
    MinerReceipt,
    ValidatorReceipt,
    Committed,
}

impl Purpose {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Submit => b"submit",
            Self::Mine => b"mine",
            Self::Validate => b"validate",
            Self::MinerReceipt => b"miner-receipt",
            Self::ValidatorReceipt => b"validator-receipt",
            Self::Committed => b"committed",
        }
    }
}

fn statement(
    purpose: Purpose,
    domain: &[u8; 32],
    recipient: &VerifyingKey,
    body: &[u8],
) -> Vec<u8> {
    let mut bytes = b"ranvier/native-http/v1\0".to_vec();
    bytes.extend_from_slice(purpose.label());
    bytes.push(0);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(recipient.as_bytes());
    bytes.extend_from_slice(&sha256(body));
    bytes
}

pub(super) fn sign(
    key: &SigningKey,
    purpose: Purpose,
    domain: &[u8; 32],
    recipient: &VerifyingKey,
    body: &[u8],
) -> [u8; 64] {
    key.sign(&statement(purpose, domain, recipient, body))
        .to_bytes()
}

pub(super) fn verify(
    key: &VerifyingKey,
    purpose: Purpose,
    domain: &[u8; 32],
    recipient: &VerifyingKey,
    body: &[u8],
    signature: &[u8],
) -> Result<()> {
    let signature = Signature::from_slice(signature)
        .map_err(|_| Error::key("invalid native service signature length"))?;
    key.verify_strict(&statement(purpose, domain, recipient, body), &signature)
        .map_err(|_| {
            Error::key("native service signature does not match pinned identity and message")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn attestation_binds_deployment_recipient_body_and_role() {
        let signer = SigningKey::generate(&mut OsRng);
        let peer = SigningKey::generate(&mut OsRng).verifying_key();
        let domain = sha256(b"test deployment");
        let body = b"native receipt";
        let sig = sign(&signer, Purpose::MinerReceipt, &domain, &peer, body);
        let key = signer.verifying_key();
        verify(&key, Purpose::MinerReceipt, &domain, &peer, body, &sig).unwrap();
        assert!(verify(&key, Purpose::ValidatorReceipt, &domain, &peer, body, &sig).is_err());
        assert!(verify(&key, Purpose::MinerReceipt, &[0; 32], &peer, body, &sig).is_err());
        assert!(verify(&key, Purpose::MinerReceipt, &domain, &key, body, &sig).is_err());
        assert!(verify(&key, Purpose::MinerReceipt, &domain, &peer, b"other", &sig).is_err());
    }
}
