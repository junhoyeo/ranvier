// SPDX-License-Identifier: AGPL-3.0-or-later
/// Ethereum EIP-712 mandate verification for an isolated Ranvier strategy
/// vault. The caller persists the verified policy; this module only verifies
/// the owner's scoped capability and deliberately has no mutable state.
module strategy::mandate {
    use std::bcs;
    use std::option;
    use std::vector;
    use aptos_std::aptos_hash;
    use aptos_std::secp256k1;

    const E_INPUT: u64 = 1;
    const E_SIGNATURE: u64 = 2;

    const CHAIN_ID: u256 = 1;
    const MARKET: vector<u8> = b"FlowX tUSDC/tBTC 0.05%";

    /// Verify a canonical Ethereum signature over the exact EIP-712 schema
    /// consumed by the web wallet. `instance` is a fresh, 32-byte runtime
    /// salt. `owner` is the raw 20-byte EVM address, not its hex text.
    public fun verify(
        instance: vector<u8>, owner: vector<u8>, agent: address, revoke: bool,
        budget: u64, cap: u64, slippage_bps: u64, expires_at: u64, nonce: u64,
        signature: vector<u8>,
    ) {
        assert!(vector::length(&instance) == 32 && vector::length(&owner) == 20, E_INPUT);
        let digest = mandate_digest(
            instance, owner, agent, revoke, budget, cap, slippage_bps, expires_at, nonce,
        );
        verify_signature(digest, signature, owner);
    }

    /// ABI big-endian uint256 word. Move BCS integer encoding is little-endian
    /// and therefore must never be used directly for EIP-712 uint fields.
    fun word(n: u256): vector<u8> {
        let encoded = bcs::to_bytes(&n);
        vector::reverse(&mut encoded);
        encoded
    }

    fun domain_hash(instance: vector<u8>): vector<u8> {
        let encoded = aptos_hash::keccak256(
            b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)",
        );
        vector::append(&mut encoded, aptos_hash::keccak256(b"Ranvier Autopilot"));
        vector::append(&mut encoded, aptos_hash::keccak256(b"1"));
        vector::append(&mut encoded, word(CHAIN_ID));
        vector::append(&mut encoded, instance);
        aptos_hash::keccak256(encoded)
    }

    fun mandate_digest(
        instance: vector<u8>, owner: vector<u8>, agent: address, revoke: bool,
        budget: u64, cap: u64, slippage_bps: u64, expires_at: u64, nonce: u64,
    ): vector<u8> {
        let encoded = aptos_hash::keccak256(
            b"Mandate(address owner,bytes32 agent,bytes32 vaultModule,string action,string market,uint64 budgetUSDC,uint64 perTradeUSDC,uint64 slippageBps,uint64 expiresAt,uint64 nonce)",
        );
        // An EVM address is left-padded to an ABI word.
        vector::append(&mut encoded, x"000000000000000000000000");
        vector::append(&mut encoded, owner);
        vector::append(&mut encoded, bcs::to_bytes(&agent));
        vector::append(&mut encoded, bcs::to_bytes(&@strategy));
        vector::append(&mut encoded, aptos_hash::keccak256(if (revoke) b"Revoke" else b"Grant"));
        vector::append(&mut encoded, aptos_hash::keccak256(MARKET));
        vector::append(&mut encoded, word((budget as u256)));
        vector::append(&mut encoded, word((cap as u256)));
        vector::append(&mut encoded, word((slippage_bps as u256)));
        vector::append(&mut encoded, word((expires_at as u256)));
        vector::append(&mut encoded, word((nonce as u256)));
        let struct_hash = aptos_hash::keccak256(encoded);
        let digest = x"1901";
        vector::append(&mut digest, domain_hash(instance));
        vector::append(&mut digest, struct_hash);
        aptos_hash::keccak256(digest)
    }

    /// Ethereum ECDSA requires v=27/28 and the low-s form (EIP-2); accepting
    /// alternatives permits signature malleability and breaks canonical proof
    /// receipts.
    fun verify_signature(message: vector<u8>, signature: vector<u8>, owner: vector<u8>) {
        assert!(vector::length(&signature) == 65, E_SIGNATURE);
        let v = *vector::borrow(&signature, 64);
        assert!(v == 27 || v == 28, E_SIGNATURE);
        let half_n = x"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
        let s = vector::slice(&signature, 32, 64);
        let i = 0;
        let less = false;
        let greater = false;
        let nonzero = false;
        while (i < 32) {
            let byte = *vector::borrow(&s, i);
            if (byte != 0) nonzero = true;
            if (!less && !greater) {
                if (byte < *vector::borrow(&half_n, i)) less = true;
                if (byte > *vector::borrow(&half_n, i)) greater = true;
            };
            i = i + 1;
        };
        assert!(nonzero && !greater, E_SIGNATURE);
        let sig = secp256k1::ecdsa_signature_from_bytes(vector::slice(&signature, 0, 64));
        let public_key = secp256k1::ecdsa_recover(message, v - 27, &sig);
        assert!(option::is_some(&public_key), E_SIGNATURE);
        let public_key_bytes = secp256k1::ecdsa_raw_public_key_to_bytes(option::borrow(&public_key));
        let address_hash = aptos_hash::keccak256(public_key_bytes);
        assert!(vector::slice(&address_hash, 12, 32) == owner, E_SIGNATURE);
    }
}
