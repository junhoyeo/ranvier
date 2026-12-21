// SPDX-License-Identifier: AGPL-3.0-or-later
#[test_only]
module strategy::mandate_tests {
    use strategy::mandate;

    const INSTANCE: vector<u8> = x"6f39b3f35e42d84e1b1f9d8b1a449449bfcfdb6e26a6fdc906d0ecbd907e5df8";
    const OWNER: vector<u8> = x"7e5f4552091a69125d5dfcb7b8c2659029395bdf";
    const SIGNATURE: vector<u8> = x"c81da5009974220d14adf0606502ff62c87399c385adf271adf9a307a1437cd2679f6c6bef62cfa31aab65f9ee1a44670080ee6e6691d537328eae0b1846648f1c";

    fun verify(
        instance: vector<u8>, owner: vector<u8>, agent: address, revoke: bool,
        budget: u64, cap: u64, slippage: u64, expiry: u64, nonce: u64,
        signature: vector<u8>,
    ) {
        mandate::verify(instance, owner, agent, revoke, budget, cap, slippage, expiry, nonce, signature);
    }

    #[test]
    fun accepts_the_ethers_grant_vector() {
        verify(INSTANCE, OWNER, @0xb0b, false, 1000, 100, 50, 1900000000, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_changed_nonce() {
        verify(INSTANCE, OWNER, @0xb0b, false, 1000, 100, 50, 1900000000, 8, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_changed_budget() {
        verify(INSTANCE, OWNER, @0xb0b, false, 999, 100, 50, 1900000000, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_changed_domain_salt() {
        verify(x"0000000000000000000000000000000000000000000000000000000000000001", OWNER, @0xb0b, false, 1000, 100, 50, 1900000000, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_changed_action() {
        verify(INSTANCE, OWNER, @0xb0b, true, 1000, 100, 50, 1900000000, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_changed_expiry() {
        verify(INSTANCE, OWNER, @0xb0b, false, 1000, 100, 50, 1900000001, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_wrong_owner() {
        verify(INSTANCE, x"0000000000000000000000000000000000000001", @0xb0b, false, 1000, 100, 50, 1900000000, 7, SIGNATURE);
    }

    #[test]
    #[expected_failure]
    fun rejects_mutated_signature() {
        verify(INSTANCE, OWNER, @0xb0b, false, 1000, 100, 50, 1900000000, 7, x"c81da5009974220d14adf0606502ff62c87399c385adf271adf9a307a1437cd2679f6c6bef62cfa31aab65f9ee1a44670080ee6e6691d537328eae0b1846648f1b");
    }
}
