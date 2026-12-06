// SPDX-License-Identifier: AGPL-3.0-or-later
//! Measurement guest, not a settlement program. It does what
//! `0x1::eip712_account::authenticate` asks of its two natives for one typed
//! action: the EIP-712 `keccak256` calls and one `secp256k1::ecdsa_recover`,
//! with the crates the pinned Aptos natives use. No Move VM runs here.
//!
//! Input record: `mode` byte (bit 0 hash, bit 1 recover), then
//! `signature65 || digest32 || chain_word32 || instance32 || module32`, then
//! length-prefixed (`u16` LE) domain name and type string, then the struct
//! fields in order as `0x00 || word32` or `0x01 || u16 LE length || bytes`.
//! Public output: the digest that was signed and the recovered 20-byte address.
#![no_main]
sp1_zkvm::entrypoint!(main);

use tiny_keccak::{Hasher, Keccak};

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        head
    }
    fn string(&mut self) -> &'a [u8] {
        let n = u16::from_le_bytes([self.0[0], self.0[1]]) as usize;
        self.take(2);
        self.take(n)
    }
}

/// The same 12 calls the Move module makes for a three-string action: five
/// for the domain, one type hash, one per string field, the struct hash, the
/// final digest; the twelfth is the address hash in `recover`.
fn typed_digest(input: &mut Reader, chain: &[u8], instance: &[u8], module: &[u8]) -> [u8; 32] {
    let name = input.string();
    let type_string = input.string();
    let mut salt = b"ranvier.eip712.domain.v1".to_vec();
    salt.extend_from_slice(instance);
    salt.extend_from_slice(module);
    let mut domain =
        keccak(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)").to_vec();
    domain.extend_from_slice(&keccak(name));
    domain.extend_from_slice(&keccak(b"1"));
    domain.extend_from_slice(chain);
    domain.extend_from_slice(&keccak(&salt));
    let mut data = keccak(type_string).to_vec();
    while !input.0.is_empty() {
        match input.take(1)[0] {
            0 => data.extend_from_slice(input.take(32)),
            1 => data.extend_from_slice(&keccak(input.string())),
            _ => panic!("unknown field tag"),
        }
    }
    let mut message = vec![0x19, 0x01];
    message.extend_from_slice(&keccak(&domain));
    message.extend_from_slice(&keccak(&data));
    keccak(&message)
}

/// `secp256k1::ecdsa_recover` as the pinned native calls it, then the
/// Ethereum address of the recovered key.
fn recover(digest: &[u8; 32], signature: &[u8]) -> [u8; 20] {
    let message = libsecp256k1::Message::parse(digest);
    let recovery = libsecp256k1::RecoveryId::parse(signature[64] - 27).expect("recovery id");
    let signature =
        libsecp256k1::Signature::parse_standard_slice(&signature[..64]).expect("signature");
    let public = libsecp256k1::recover(&message, &signature, &recovery).expect("recover");
    let mut address = [0u8; 20];
    address.copy_from_slice(&keccak(&public.serialize()[1..])[12..]);
    address
}

pub fn main() {
    let record = sp1_zkvm::io::read_vec();
    let mut input = Reader(&record);
    let mode = input.take(1)[0];
    let signature = input.take(65);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(input.take(32));
    let chain = input.take(32);
    let instance = input.take(32);
    let module = input.take(32);
    if mode & 1 != 0 {
        digest = typed_digest(&mut input, chain, instance, module);
    }
    let address = if mode & 2 != 0 {
        recover(&digest, signature)
    } else {
        [0u8; 20]
    };
    sp1_zkvm::io::commit_slice(&digest);
    sp1_zkvm::io::commit_slice(&address);
}
