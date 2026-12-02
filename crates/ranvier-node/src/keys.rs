//! Hotkey identities for the node.
//!
//! Every receipt that leaves a miner is bound to the miner hotkey, and every
//! extrinsic that reaches the chain is signed by the same key material. The node
//! supports the two schemes the network uses:
//!
//! * Ed25519, the local development and test backend, and the scheme the Python
//!   reference miner uses for offline runs.
//! * Sr25519, the Bittensor hotkey scheme, signed with the `substrate` signing
//!   context so the signature verifies on chain and in the Python SDK.
//!
//! Both schemes sign the same attestation message:
//!
//! ```text
//! "ranvier/v1/hotkey-attestation" || input_digest_bytes || output_digest_bytes
//! ```
//!
//! Binding both digests in one signature is what prevents a receipt from being
//! recombined with a different batch or a different result. A validator that
//! receives a receipt and a signature for another receipt detects the mismatch
//! before it spends replay work.

use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ranvier_core::sha256::hex_decode;
use schnorrkel::{ExpansionMode, MiniSecretKey, PublicKey, Signature as Sr25519Signature};
use std::fmt;

/// Domain separator for a signed receipt.
pub const ATTESTATION_DOMAIN: &[u8] = b"ranvier/v1/hotkey-attestation";

/// Domain separator for a signed execute request.
pub const REQUEST_DOMAIN: &[u8] = b"ranvier/v1/execute-request";

/// SS58 network prefix used by Bittensor accounts.
pub const SS58_PREFIX: u16 = 42;

#[derive(Debug, Clone)]
pub struct KeyError {
    pub message: String,
}

impl KeyError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for KeyError {}

pub type KeyResult<T> = Result<T, KeyError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Ed25519,
    Sr25519,
}

impl Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Ed25519 => "ed25519",
            Scheme::Sr25519 => "sr25519",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ed25519" => Some(Scheme::Ed25519),
            "sr25519" => Some(Scheme::Sr25519),
            _ => None,
        }
    }

    /// The signature version Bittensor reports for this scheme.
    pub fn signature_version(&self) -> u8 {
        match self {
            Scheme::Ed25519 => 0,
            Scheme::Sr25519 => 1,
        }
    }

    /// The SCALE tag of `MultiSignature` for this scheme.
    pub fn multi_signature_tag(&self) -> u8 {
        self.signature_version()
    }
}

/// A hotkey that can sign. The secret seed stays inside the process and is never
/// serialized into a receipt or a log line.
#[derive(Clone)]
pub struct Hotkey {
    scheme: Scheme,
    seed: [u8; 32],
    public: [u8; 32],
}

impl fmt::Debug for Hotkey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hotkey")
            .field("scheme", &self.scheme)
            .field("public", &self.public_key_hex())
            .finish()
    }
}

impl Hotkey {
    pub fn from_seed(scheme: Scheme, seed: [u8; 32]) -> KeyResult<Self> {
        let public = match scheme {
            Scheme::Ed25519 => SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
            Scheme::Sr25519 => MiniSecretKey::from_bytes(&seed)
                .map_err(|error| KeyError::new(format!("sr25519 seed: {}", error)))?
                .expand_to_keypair(ExpansionMode::Ed25519)
                .public
                .to_bytes(),
        };
        Ok(Self {
            scheme,
            seed,
            public,
        })
    }

    pub fn from_seed_hex(scheme: Scheme, seed_hex: &str) -> KeyResult<Self> {
        let bytes = hex_decode(seed_hex)
            .map_err(|error| KeyError::new(format!("seed: {}", error)))?;
        if bytes.len() != 32 {
            return Err(KeyError::new(format!(
                "seed: expected 32 bytes, received {}",
                bytes.len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Self::from_seed(scheme, seed)
    }

    /// Generate a fresh key. Test fixtures should use [`Hotkey::from_seed`] so the
    /// run is reproducible.
    pub fn generate(scheme: Scheme) -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(scheme, seed).expect("a 32 byte seed is always valid")
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn scheme_name(&self) -> &'static str {
        self.scheme.as_str()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_key_hex(&self) -> String {
        ranvier_core::sha256::hex(&self.public)
    }

    /// The SS58 address Bittensor shows for this account.
    pub fn ss58_address(&self) -> String {
        ss58_encode(&self.public, SS58_PREFIX)
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self.scheme {
            Scheme::Ed25519 => {
                let key = SigningKey::from_bytes(&self.seed);
                key.sign(message).to_bytes().to_vec()
            }
            Scheme::Sr25519 => {
                let mini = MiniSecretKey::from_bytes(&self.seed)
                    .expect("the seed was validated when the hotkey was built");
                let keypair = mini.expand_to_keypair(ExpansionMode::Ed25519);
                let context = schnorrkel::signing_context(b"substrate");
                keypair.sign(context.bytes(message)).to_bytes().to_vec()
            }
        }
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        ranvier_core::sha256::hex(&self.sign(message))
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify(self.scheme, &self.public, message, signature)
    }
}

/// Verify a signature against a raw public key.
pub fn verify(scheme: Scheme, public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    match scheme {
        Scheme::Ed25519 => {
            let Ok(key) = VerifyingKey::from_bytes(public) else {
                return false;
            };
            let Ok(bytes) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            key.verify(message, &Ed25519Signature::from_bytes(&bytes))
                .is_ok()
        }
        Scheme::Sr25519 => {
            let Ok(key) = PublicKey::from_bytes(public) else {
                return false;
            };
            let Ok(bytes) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            let Ok(signature) = Sr25519Signature::from_bytes(&bytes) else {
                return false;
            };
            let context = schnorrkel::signing_context(b"substrate");
            key.verify(context.bytes(message), &signature).is_ok()
        }
    }
}

/// Verify as validators do: the advertised hotkey, the advertised scheme, and the
/// message both digests produce.
pub fn verify_hotkey_signature(
    scheme_name: &str,
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> bool {
    let Some(scheme) = Scheme::parse(scheme_name) else {
        return false;
    };
    let Ok(public_bytes) = hex_decode(public_key_hex) else {
        return false;
    };
    let Ok(public) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
        return false;
    };
    let Ok(signature) = hex_decode(signature_hex) else {
        return false;
    };
    verify(scheme, &public, message, &signature)
}

/// Build the attestation message for a receipt.
pub fn attestation_message(input_digest: &str, output_digest: &str) -> KeyResult<Vec<u8>> {
    let input = hex_decode(input_digest)
        .map_err(|error| KeyError::new(format!("input digest: {}", error)))?;
    let output = hex_decode(output_digest)
        .map_err(|error| KeyError::new(format!("output digest: {}", error)))?;
    if input.len() != 32 || output.len() != 32 {
        return Err(KeyError::new(
            "attestation: both digests must be 32 bytes".to_string(),
        ));
    }
    let mut message = Vec::with_capacity(ATTESTATION_DOMAIN.len() + 64);
    message.extend_from_slice(ATTESTATION_DOMAIN);
    message.extend_from_slice(&input);
    message.extend_from_slice(&output);
    Ok(message)
}

/// Build the message a caller signs when it submits a batch.
///
/// The message binds four things, and each one closes a different hole:
///
/// * the receiver public key, so a request captured for one miner cannot be
///   replayed against another;
/// * the request key and the input digest, so a captured request cannot be
///   re-pointed at a different batch or answered from a different record;
/// * a timestamp, so an old request is refused after the freshness window;
/// * a nonce, so a request replayed inside that window is refused as well.
pub fn request_message(
    receiver_public_hex: &str,
    request_key: &str,
    input_digest: &str,
    timestamp: i64,
    nonce: &str,
) -> KeyResult<Vec<u8>> {
    let receiver = hex_decode(receiver_public_hex)
        .map_err(|error| KeyError::new(format!("receiver: {}", error)))?;
    let key = hex_decode(request_key)
        .map_err(|error| KeyError::new(format!("request key: {}", error)))?;
    let input = hex_decode(input_digest)
        .map_err(|error| KeyError::new(format!("input digest: {}", error)))?;
    let nonce = hex_decode(nonce).map_err(|error| KeyError::new(format!("request nonce: {}", error)))?;
    if receiver.len() != 32 || key.len() != 32 || input.len() != 32 || nonce.len() < 16 {
        return Err(KeyError::new(
            "request attestation: expected a 32 byte receiver, a 32 byte key, a 32 byte input digest, and a nonce of at least 16 bytes".to_string(),
        ));
    }
    let mut message = Vec::with_capacity(REQUEST_DOMAIN.len() + 32 + 32 + 32 + 8 + nonce.len());
    message.extend_from_slice(REQUEST_DOMAIN);
    message.extend_from_slice(&receiver);
    message.extend_from_slice(&key);
    message.extend_from_slice(&input);
    message.extend_from_slice(&timestamp.to_le_bytes());
    message.extend_from_slice(&nonce);
    Ok(message)
}

/// A fresh request nonce. 32 random bytes, so a retry within the freshness window
/// uses a new nonce only when the client wants a new request; an idempotent retry
/// reuses the nonce of the request it is retrying.
pub fn fresh_nonce() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    ranvier_core::sha256::hex(&bytes)
}

// -- SS58 ------------------------------------------------------------------

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 encoding over the Bitcoin alphabet, the alphabet Substrate uses.
pub fn base58_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut leading_zeros = 0;
    for byte in input {
        if *byte == 0 {
            leading_zeros += 1;
        } else {
            break;
        }
    }
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 2);
    for byte in input {
        let mut carry = *byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for digit in digits.iter().rev() {
        out.push(BASE58_ALPHABET[*digit as usize] as char);
    }
    out
}

/// Base58 decoding. Returns an error on any character outside the alphabet.
pub fn base58_decode(input: &str) -> KeyResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len());
    for character in input.chars() {
        let position = BASE58_ALPHABET
            .iter()
            .position(|candidate| *candidate as char == character)
            .ok_or_else(|| KeyError::new(format!("base58: invalid character {}", character)))?;
        let mut carry = position as u32;
        for byte in bytes.iter_mut() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_ones = input.chars().take_while(|character| *character == '1').count();
    let mut out = vec![0u8; leading_ones];
    out.extend(bytes.iter().rev());
    Ok(out)
}

fn ss58_prefix_bytes(prefix: u16) -> Vec<u8> {
    if prefix < 64 {
        vec![prefix as u8]
    } else {
        vec![
            (((prefix & 0b0000_0000_1111_1100) >> 2) as u8) | 0b0100_0000,
            ((prefix >> 8) as u8) | (((prefix & 0b0000_0000_0000_0011) as u8) << 6),
        ]
    }
}

fn ss58_checksum(prefix: u16, public: &[u8; 32]) -> [u8; 2] {
    use blake2::digest::consts::U64;
    use blake2::{Blake2b, Digest};
    let mut hasher = Blake2b::<U64>::new();
    hasher.update(b"SS58PRE");
    hasher.update(ss58_prefix_bytes(prefix));
    hasher.update(public);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

/// Encode a public key as an SS58 address with the given network prefix.
pub fn ss58_encode(public: &[u8; 32], prefix: u16) -> String {
    let mut payload = ss58_prefix_bytes(prefix);
    payload.extend_from_slice(public);
    let checksum = ss58_checksum(prefix, public);
    payload.extend_from_slice(&checksum);
    base58_encode(&payload)
}

/// Decode an SS58 address into its network prefix and public key.
pub fn ss58_decode(address: &str) -> KeyResult<(u16, [u8; 32])> {
    let payload = base58_decode(address)?;
    if payload.len() < 35 {
        return Err(KeyError::new("ss58: address is too short"));
    }
    let (prefix, offset) = if payload[0] & 0b0100_0000 == 0 {
        (payload[0] as u16, 1)
    } else {
        let low = (payload[0] & 0b0011_1111) as u16;
        let high = (payload[1] & 0b0011_1111) as u16;
        let lowest = (payload[1] >> 6) as u16;
        ((high << 8) | (low << 2) | lowest, 2)
    };
    if payload.len() != offset + 34 {
        return Err(KeyError::new(format!(
            "ss58: expected {} bytes after the prefix, received {}",
            34,
            payload.len() - offset
        )));
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(&payload[offset..offset + 32]);
    let expected = ss58_checksum(prefix, &public);
    if payload[offset + 32..offset + 34] != expected {
        return Err(KeyError::new("ss58: checksum mismatch"));
    }
    Ok((prefix, public))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];

    #[test]
    fn ed25519_signatures_verify_and_reject_tampering() {
        let hotkey = Hotkey::from_seed(Scheme::Ed25519, SEED).unwrap();
        let message = attestation_message(&"aa".repeat(32), &"bb".repeat(32)).unwrap();
        let signature = hotkey.sign(&message);
        assert!(hotkey.verify(&message, &signature));
        let mut tampered = message.clone();
        tampered[0] ^= 0xff;
        assert!(!hotkey.verify(&tampered, &signature));
        let mut short = signature.clone();
        short.pop();
        assert!(!hotkey.verify(&message, &short));
    }

    #[test]
    fn sr25519_signatures_verify_with_the_substrate_context() {
        let hotkey = Hotkey::from_seed(Scheme::Sr25519, SEED).unwrap();
        let message = b"ranvier sr25519 test message".to_vec();
        let signature = hotkey.sign(&message);
        assert_eq!(signature.len(), 64);
        assert!(hotkey.verify(&message, &signature));
        assert!(verify(
            Scheme::Sr25519,
            &hotkey.public_key_bytes(),
            &message,
            &signature
        ));
        assert!(!hotkey.verify(b"another message", &signature));
    }

    #[test]
    fn signatures_bind_both_digests() {
        let hotkey = Hotkey::from_seed(Scheme::Ed25519, SEED).unwrap();
        let first = attestation_message(&"aa".repeat(32), &"bb".repeat(32)).unwrap();
        let second = attestation_message(&"aa".repeat(32), &"cc".repeat(32)).unwrap();
        assert_ne!(first, second);
        let signature = hotkey.sign(&first);
        assert!(hotkey.verify(&first, &signature));
        assert!(!hotkey.verify(&second, &signature));
    }

    #[test]
    fn ss58_round_trips_and_carries_a_checksum() {
        let hotkey = Hotkey::from_seed(Scheme::Sr25519, SEED).unwrap();
        let address = hotkey.ss58_address();
        assert!(address.starts_with('5'), "address {}", address);
        let (prefix, public) = ss58_decode(&address).unwrap();
        assert_eq!(prefix, SS58_PREFIX);
        assert_eq!(public, hotkey.public_key_bytes());
        let mut corrupted = address.clone().into_bytes();
        let last = corrupted.len() - 1;
        corrupted[last] = if corrupted[last] == b'1' { b'2' } else { b'1' };
        assert!(ss58_decode(&String::from_utf8(corrupted).unwrap()).is_err());
    }

    #[test]
    fn ss58_matches_a_known_vector() {
        // The all zero account with the generic Substrate prefix, cross checked
        // against a blake2b reference implementation.
        let address = ss58_encode(&[0u8; 32], 42);
        assert_eq!(
            address,
            "5C4hrfjw9DjXZTzV3MwzrrAr9P1MJhSrvWGWqi1eSuyUpnhM"
        );
        assert!(ss58_decode(&address).is_ok());
        assert_eq!(ss58_encode(&SEED, 42), ss58_encode(&SEED, 42));
    }

    #[test]
    fn ss58_two_byte_prefixes_round_trip() {
        let public = [3u8; 32];
        for prefix in [0u16, 42, 63, 64, 512, 1023, 16383] {
            let address = ss58_encode(&public, prefix);
            let (decoded_prefix, decoded) = ss58_decode(&address).unwrap();
            assert_eq!(decoded_prefix, prefix, "address {}", address);
            assert_eq!(decoded, public);
        }
    }

    #[test]
    fn base58_round_trips_leading_zeros() {
        for value in [
            vec![0u8],
            vec![0u8, 0, 1, 2, 3],
            vec![255u8; 40],
            vec![1u8, 0, 0, 7],
        ] {
            let encoded = base58_encode(&value);
            assert_eq!(base58_decode(&encoded).unwrap(), value);
        }
    }

    #[test]
    fn hex_helpers_reject_bad_input() {
        assert!(Hotkey::from_seed_hex(Scheme::Ed25519, "zz").is_err());
        assert!(Hotkey::from_seed_hex(Scheme::Ed25519, "00").is_err());
        assert!(attestation_message("aa", &"bb".repeat(32)).is_err());
    }

    #[test]
    fn scheme_parsing_is_strict() {
        assert_eq!(Scheme::parse("sr25519"), Some(Scheme::Sr25519));
        assert_eq!(Scheme::parse("ed25519"), Some(Scheme::Ed25519));
        assert_eq!(Scheme::parse("ecdsa"), None);
        assert_eq!(Scheme::Sr25519.signature_version(), 1);
    }
}
