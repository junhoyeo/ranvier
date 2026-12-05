// SPDX-License-Identifier: AGPL-3.0-or-later
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha512};

/// Matches the pinned Aptos strict verification path, including its treatment of
/// noncanonical point encodings. The original encodings are hashed unchanged.
pub fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(a), Ok(r), Ok(s)) = (
        <[u8; 32]>::try_from(public_key),
        <[u8; 32]>::try_from(signature.get(..32).unwrap_or(&[])),
        <[u8; 32]>::try_from(signature.get(32..).unwrap_or(&[])),
    ) else {
        return false;
    };
    let Some(a_point) = CompressedEdwardsY(a).decompress() else {
        return false;
    };
    let Some(r_point) = CompressedEdwardsY(r).decompress() else {
        return false;
    };
    let Some(scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s)) else {
        return false;
    };
    if a_point.is_small_order() || r_point.is_small_order() {
        return false;
    }
    let k = challenge(&a, &r, message);
    EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a_point), &scalar) == r_point
}

fn challenge(a: &[u8; 32], r: &[u8; 32], message: &[u8]) -> Scalar {
    let mut hash = Sha512::new();
    hash.update(r);
    hash.update(a);
    hash.update(message);
    Scalar::from_hash(hash)
}

/// Exposes the patched decompressor for differential testing.
pub fn diagnostic_decompress(encoded: &[u8; 32]) -> Option<[u8; 32]> {
    CompressedEdwardsY(*encoded).decompress().map(|point| point.compress().to_bytes())
}

/// Exposes the exact challenge calculation for differential testing.
pub fn diagnostic_challenge(a: &[u8; 32], r: &[u8; 32], message: &[u8]) -> [u8; 32] {
    challenge(a, r, message).to_bytes()
}
