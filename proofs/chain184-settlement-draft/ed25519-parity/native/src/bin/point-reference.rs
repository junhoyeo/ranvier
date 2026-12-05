// SPDX-License-Identifier: AGPL-3.0-or-later
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use sha2::{Digest, Sha512};

fn main() {
    let cases = include_bytes!("../../../fixtures/point-cases.bin");
    let mut output = Vec::new();
    let r = [0x42u8; 32];
    let msg = b"ranvier-ed25519-raw-hash-test";
    for chunk in cases.chunks_exact(32) {
        let a: [u8; 32] = chunk.try_into().unwrap();
        let native = CompressedEdwardsY(a).decompress().map(|p| p.compress().to_bytes());
        let candidate = ranvier_ed25519_core::diagnostic_decompress(&a);
        assert_eq!(native, candidate);
        output.push(u8::from(native.is_some()));
        output.extend_from_slice(&native.unwrap_or([0; 32]));
        let mut h = Sha512::new();
        h.update(r); h.update(a); h.update(msg);
        let wide: [u8; 64] = h.finalize().into();
        let k = Scalar::from_bytes_mod_order_wide(&wide).to_bytes();
        assert_eq!(k, ranvier_ed25519_core::diagnostic_challenge(&a, &r, msg));
        output.extend_from_slice(&k);
    }
    assert_eq!(cases.len() % 32, 0);
    if std::env::args().any(|x| x == "--emit") {
        std::fs::write("../fixtures/point-expected.bin", &output).unwrap();
    } else {
        assert_eq!(output, include_bytes!("../../../fixtures/point-expected.bin"));
    }
    println!("point decompression and raw-hash parity: {} cases", cases.len() / 32);
}
