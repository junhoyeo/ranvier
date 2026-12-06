#![no_main]
sp1_zkvm::entrypoint!(main);
use aptos_types::jwks::rsa::{SECURE_TEST_RSA_JWK, INSECURE_TEST_RSA_JWK};
pub fn main() {
    let jwt = String::from_utf8(sp1_zkvm::io::read_vec()).unwrap();
    let case = sp1_zkvm::io::read_vec();
    if case == [2] || case == [3] {
        let key = jsonwebtoken::DecodingKey::from_rsa_components(&SECURE_TEST_RSA_JWK.n, &SECURE_TEST_RSA_JWK.e).unwrap();
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        if case == [3] { validation.validate_exp = false; validation.validate_nbf = true; }
        let _ = jsonwebtoken::decode::<aptos_types::keyless::Claims>(&jwt, &key, &validation);
        panic!("enabled time validation did not halt");
    }
    let key = if case == [1] { &*INSECURE_TEST_RSA_JWK } else { &*SECURE_TEST_RSA_JWK };
    let claims = key.verify_signature_without_exp_check(&jwt).expect("JWT verification failed");
    assert_eq!(claims.claims.oidc_claims.iss, "test.oidc.provider");
    sp1_zkvm::io::commit(&1u64);
}
