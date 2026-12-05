// SPDX-License-Identifier: AGPL-3.0-or-later
module proving_work_bench::work {
    use std::hash;
    use std::vector;
    use aptos_std::ed25519;

    const E_RESULT: u64 = 1;
    const MODULUS: u64 = 1000000007;

    public entry fun arithmetic(iterations: u64, seed: u64, expected: u64) {
        let x = seed % MODULUS;
        let i = 0;
        while (i < iterations) {
            if (x % 2 == 0) {
                x = (x * 3 + 1) % MODULUS;
            } else {
                x = (x * 5 + 7) % MODULUS;
            };
            i = i + 1;
        };
        assert!(x == expected, E_RESULT);
    }

    public entry fun vector_grow(items: u64, seed: u64, expected: u64) {
        let values = vector::empty<u64>();
        let x = seed % MODULUS;
        let i = 0;
        while (i < items) {
            x = (x * 3 + 1) % MODULUS;
            vector::push_back(&mut values, x);
            i = i + 1;
        };
        let sum = 0;
        i = 0;
        while (i < items) {
            sum = (sum + *vector::borrow(&values, i)) % MODULUS;
            i = i + 1;
        };
        assert!(sum == expected, E_RESULT);
    }

    public entry fun ed25519_verify(
        iterations: u64,
        public_key: vector<u8>,
        signature: vector<u8>,
        message: vector<u8>,
        expected_valid: bool,
    ) {
        let key = ed25519::new_unvalidated_public_key_from_bytes(public_key);
        let sig = ed25519::new_signature_from_bytes(signature);
        let i = 0;
        while (i < iterations) {
            assert!(ed25519::signature_verify_strict(&sig, &key, copy message) == expected_valid, E_RESULT);
            i = i + 1;
        };
    }

    public entry fun sha3_chain(iterations: u64, input: vector<u8>, expected: vector<u8>) {
        let digest = input;
        let i = 0;
        while (i < iterations) {
            digest = hash::sha3_256(digest);
            i = i + 1;
        };
        assert!(digest == expected, E_RESULT);
    }
}
