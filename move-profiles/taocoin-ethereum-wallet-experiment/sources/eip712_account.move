// SPDX-License-Identifier: AGPL-3.0-or-later
/// LOCAL EXPERIMENT ONLY. Framework-hosted copy of the typed-action
/// authenticator from `move-profiles/ethereum-typed-actions`. It is published
/// with the framework bundle and registered by `account_abstraction::initialize`
/// at genesis. Not audited, not admitted by any settlement guest, and `supply`
/// still changes no state.
module aptos_framework::eip712_account {
    use std::bcs;
    use std::option;
    use std::signer;
    use std::string;
    use std::vector;
    use aptos_std::aptos_hash;
    use aptos_std::bcs_stream;
    use aptos_std::from_bcs;
    use aptos_std::secp256k1;
    use aptos_framework::auth_data::{Self, AbstractionAuthData};
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object;
    use aptos_framework::tao_deposit;
    use aptos_framework::timestamp;
    use aptos_framework::transaction_context;

    const E_INPUT: u64 = 1;
    const E_PROFILE: u64 = 2;
    const E_CONTEXT: u64 = 3;
    const E_SIGNATURE: u64 = 4;
    const E_EXPIRED: u64 = 5;

    // Local fixture policy. These constants are framework bytecode, so they are
    // covered by the framework digest instead of a publisher-initialized
    // resource. They are not a production allowlist or metadata registry.
    const EVM_CHAIN_ID: u256 = 1;
    const POOL: address = @0x100;
    const ASSET: address = @0x101;
    const ASSET_SYMBOL: vector<u8> = b"USDC";
    const ASSET_DECIMALS: u8 = 6;

    struct Action has copy, drop {
        instance_id: address,
        destination_chain_id: u64,
        account: address,
        wallet: vector<u8>,
        pool: address,
        asset: address,
        recipient: address,
        asset_symbol: vector<u8>,
        asset_decimals: u8,
        amount: u256,
        amount_display: vector<u8>,
        max_gas: u64,
        gas_price: u64,
        gas_token: address,
        gas_symbol: vector<u8>,
        gas_decimals: u8,
        max_fee_display: vector<u8>,
        expiration_ms: u64,
    }

    fun valid_symbol(s: &vector<u8>): bool {
        let n = vector::length(s);
        if (n == 0 || n > 12) return false;
        let i = 0;
        while (i < n) {
            let c = *vector::borrow(s, i);
            if (!((c >= 65 && c <= 90) || (c >= 48 && c <= 57))) return false;
            i = i + 1;
        };
        true
    }

    fun parse_action(bytes: vector<u8>): Action {
        let stream = bcs_stream::new(bytes);
        let a = Action {
            instance_id: bcs_stream::deserialize_address(&mut stream),
            destination_chain_id: bcs_stream::deserialize_u64(&mut stream),
            account: bcs_stream::deserialize_address(&mut stream),
            wallet: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            pool: bcs_stream::deserialize_address(&mut stream),
            asset: bcs_stream::deserialize_address(&mut stream),
            recipient: bcs_stream::deserialize_address(&mut stream),
            asset_symbol: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            asset_decimals: bcs_stream::deserialize_u8(&mut stream),
            amount: bcs_stream::deserialize_u256(&mut stream),
            amount_display: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            max_gas: bcs_stream::deserialize_u64(&mut stream),
            gas_price: bcs_stream::deserialize_u64(&mut stream),
            gas_token: bcs_stream::deserialize_address(&mut stream),
            gas_symbol: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            gas_decimals: bcs_stream::deserialize_u8(&mut stream),
            max_fee_display: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            expiration_ms: bcs_stream::deserialize_u64(&mut stream),
        };
        assert!(!bcs_stream::has_remaining(&mut stream), E_INPUT);
        a
    }

    /// Big endian 32-byte ABI word, distinct from little-endian BCS numbers.
    fun word(n: u256): vector<u8> {
        let le = bcs::to_bytes(&n);
        vector::reverse(&mut le);
        le
    }

    fun projection(value: u256, decimals: u8, symbol: &vector<u8>): vector<u8> {
        let digits = vector[];
        let v = value;
        loop {
            vector::push_back(&mut digits, ((v % 10) as u8) + 48);
            v = v / 10;
            if (v == 0) break;
        };
        while (vector::length(&digits) <= (decimals as u64)) vector::push_back(&mut digits, 48);
        vector::reverse(&mut digits);
        let fraction = decimals as u64;
        if (fraction > 0) {
            let end = vector::length(&digits);
            let start = end - fraction;
            while (end > start && *vector::borrow(&digits, end - 1) == 48) end = end - 1;
            let out = vector::slice(&digits, 0, start);
            if (end > start) {
                vector::push_back(&mut out, 46);
                vector::append(&mut out, vector::slice(&digits, start, end));
            };
            digits = out;
        };
        vector::push_back(&mut digits, 32);
        vector::append(&mut digits, *symbol);
        digits
    }

    fun digest(a: &Action, tx_digest: vector<u8>, evm_chain_id: u256): vector<u8> {
        assert!(vector::length(&a.wallet) == 20 && vector::length(&tx_digest) == 32, E_INPUT);
        let domain = aptos_hash::keccak256(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)");
        vector::append(&mut domain, aptos_hash::keccak256(b"Ranvier Supply"));
        vector::append(&mut domain, aptos_hash::keccak256(b"1"));
        vector::append(&mut domain, word(evm_chain_id));
        let salt = b"ranvier.eip712.domain.v1";
        vector::append(&mut salt, bcs::to_bytes(&a.instance_id));
        vector::append(&mut salt, bcs::to_bytes(&@aptos_framework));
        vector::append(&mut domain, aptos_hash::keccak256(salt));
        let domain_hash = aptos_hash::keccak256(domain);
        let data = aptos_hash::keccak256(b"Supply(bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 pool,bytes32 asset,bytes32 recipient,string assetSymbol,uint8 assetDecimals,uint256 amount,string amountDisplay,uint64 maxGas,uint64 gasPrice,bytes32 gasToken,string gasSymbol,uint8 gasDecimals,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest)");
        vector::append(&mut data, bcs::to_bytes(&a.instance_id));
        vector::append(&mut data, word((a.destination_chain_id as u256)));
        vector::append(&mut data, bcs::to_bytes(&a.account));
        vector::append(&mut data, x"000000000000000000000000");
        vector::append(&mut data, a.wallet);
        vector::append(&mut data, bcs::to_bytes(&a.pool));
        vector::append(&mut data, bcs::to_bytes(&a.asset));
        vector::append(&mut data, bcs::to_bytes(&a.recipient));
        vector::append(&mut data, aptos_hash::keccak256(a.asset_symbol));
        vector::append(&mut data, word((a.asset_decimals as u256)));
        vector::append(&mut data, word(a.amount));
        vector::append(&mut data, aptos_hash::keccak256(a.amount_display));
        vector::append(&mut data, word((a.max_gas as u256)));
        vector::append(&mut data, word((a.gas_price as u256)));
        vector::append(&mut data, bcs::to_bytes(&a.gas_token));
        vector::append(&mut data, aptos_hash::keccak256(a.gas_symbol));
        vector::append(&mut data, word((a.gas_decimals as u256)));
        vector::append(&mut data, aptos_hash::keccak256(a.max_fee_display));
        vector::append(&mut data, word((a.expiration_ms as u256)));
        vector::append(&mut data, tx_digest);
        let result = x"1901";
        vector::append(&mut result, domain_hash);
        vector::append(&mut result, aptos_hash::keccak256(data));
        aptos_hash::keccak256(result)
    }

    fun verify_signature(message: vector<u8>, sig: &vector<u8>, wallet: &vector<u8>) {
        assert!(vector::length(sig) == 65, E_SIGNATURE);
        let v = *vector::borrow(sig, 64);
        assert!(v == 27 || v == 28, E_SIGNATURE);
        let half_n = x"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
        let s = vector::slice(sig, 32, 64);
        let i = 0;
        let less = false;
        let greater = false;
        let nonzero = false;
        while (i < 32) {
            let b = *vector::borrow(&s, i);
            if (b != 0) nonzero = true;
            if (!less && !greater) {
                if (b < *vector::borrow(&half_n, i)) less = true;
                if (b > *vector::borrow(&half_n, i)) greater = true;
            };
            i = i + 1;
        };
        assert!(nonzero && !greater, E_SIGNATURE);
        let rs = vector::slice(sig, 0, 64);
        let signature = secp256k1::ecdsa_signature_from_bytes(rs);
        let pk = secp256k1::ecdsa_recover(message, v - 27, &signature);
        assert!(option::is_some(&pk), E_SIGNATURE);
        let raw = secp256k1::ecdsa_raw_public_key_to_bytes(option::borrow(&pk));
        let hashed = aptos_hash::keccak256(raw);
        assert!(vector::slice(&hashed, 12, 32) == *wallet, E_SIGNATURE);
    }

    public fun authenticate(account: signer, auth: AbstractionAuthData): signer {
        let stream = bcs_stream::new(*auth_data::derivable_abstract_signature(&auth));
        let action_bytes = bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s));
        let signature = bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s));
        assert!(!bcs_stream::has_remaining(&mut stream), E_INPUT);
        let a = parse_action(action_bytes);
        let sender = signer::address_of(&account);
        assert!(sender == a.account && transaction_context::sender() == sender, E_CONTEXT);
        assert!(transaction_context::gas_payer() == sender && transaction_context::secondary_signers() == vector[], E_CONTEXT);
        assert!((transaction_context::chain_id() as u64) == a.destination_chain_id, E_CONTEXT);
        assert!(transaction_context::max_gas_amount() == a.max_gas && transaction_context::gas_unit_price() == a.gas_price, E_CONTEXT);
        let entry = transaction_context::entry_function_payload();
        assert!(option::is_some(&entry), E_CONTEXT);
        let p = option::destroy_some(entry);
        assert!(transaction_context::account_address(&p) == @aptos_framework, E_CONTEXT);
        assert!(transaction_context::module_name(&p) == string::utf8(b"eip712_account"), E_CONTEXT);
        assert!(transaction_context::function_name(&p) == string::utf8(b"supply"), E_CONTEXT);
        assert!(transaction_context::type_arg_names(&p) == vector[], E_CONTEXT);
        assert!(transaction_context::args(&p) == vector[bcs::to_bytes(&action_bytes)], E_CONTEXT);
        assert!(timestamp::now_microseconds() / 1000 < a.expiration_ms, E_EXPIRED);
        // Single source of truth: the instance stored by genesis in the deposit
        // cursor resource, which the settlement guest pins and never lets a
        // user transaction rewrite.
        assert!(from_bcs::to_address(tao_deposit::instance()) == a.instance_id, E_PROFILE);
        assert!(a.pool == POOL && a.asset == ASSET, E_PROFILE);
        assert!(a.asset_symbol == ASSET_SYMBOL && a.asset_decimals == ASSET_DECIMALS, E_PROFILE);
        // 0xa is the paired TaoCoin metadata in this profile; symbol and
        // decimals are read from chain state, not from the signer.
        let gas_metadata = object::address_to_object<Metadata>(@0xa);
        assert!(a.gas_token == @0xa, E_PROFILE);
        assert!(*string::bytes(&fungible_asset::symbol(gas_metadata)) == a.gas_symbol, E_PROFILE);
        assert!(fungible_asset::decimals(gas_metadata) == a.gas_decimals && a.gas_decimals <= 38 && valid_symbol(&a.gas_symbol), E_PROFILE);
        assert!(a.amount_display == projection(a.amount, a.asset_decimals, &a.asset_symbol), E_PROFILE);
        assert!(a.max_fee_display == projection((a.max_gas as u256) * (a.gas_price as u256), a.gas_decimals, &a.gas_symbol), E_PROFILE);
        let identity = b"ranvier.ethereum.eoa.v1";
        vector::append(&mut identity, a.wallet);
        assert!(*auth_data::derivable_abstract_public_key(&auth) == bcs::to_bytes(&identity), E_SIGNATURE);
        verify_signature(digest(&a, *auth_data::digest(&auth), EVM_CHAIN_ID), &signature, &a.wallet);
        account
    }

    /// Placeholder only: intentionally makes no state change. Any signer type
    /// can call it, so it must stay effect-free.
    public entry fun supply(_sender: &signer, _action: vector<u8>) {}

    #[test_only]
    const GOLDEN_ACTION: vector<u8> = x"888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdbb8000000000000002ff45e7e3905ef804109e0a0f76a634ddc89a54012767525966fe897f567c8e5147e5f4552091a69125d5dfcb7b8c2659029395bdf000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001012ff45e7e3905ef804109e0a0f76a634ddc89a54012767525966fe897f567c8e504555344430687d61200000000000000000000000000000000000000000000000000000000000d312e323334353637205553444310270000000000006400000000000000000000000000000000000000000000000000000000000000000000000000000a0354414f0909302e3030312054414f0038d360ba010000";
    #[test_only]
    const GOLDEN_APTOS_DIGEST: vector<u8> = x"ea6002881f18b9a56cbc9b6bdf7373b7fb58b89a03671cf9257ea856f5ed3f77";
    #[test_only]
    const GOLDEN_DIGEST: vector<u8> = x"497c269300be3bd0daf52c3664ef6fed0ef1e7f01110a3704f7b0493a2df068c";
    #[test_only]
    const GOLDEN_SIGNATURE: vector<u8> = x"a26a7214ae23227e027011b340d876b5ef0150d4f4d54f677529a4e16d3803de2c0ace02135424fd01a6ec5ee9fbf3d590c70d63156f060ffb5e0c92fe334b751b";
    #[test_only]
    const GOLDEN_HIGH_S: vector<u8> = x"a26a7214ae23227e027011b340d876b5ef0150d4f4d54f677529a4e16d3803ded3f531fdecabdb02fe5913a116040c2929e7cf8399d99a2bc47451f9d202f5cc1c";

    #[test]
    fun golden_vector() {
        let a = parse_action(GOLDEN_ACTION);
        assert!(a.destination_chain_id == 184 && a.gas_symbol == b"TAO" && a.gas_decimals == 9, 99);
        assert!(digest(&a, GOLDEN_APTOS_DIGEST, EVM_CHAIN_ID) == GOLDEN_DIGEST, 100);
        assert!(a.amount_display == projection(a.amount, a.asset_decimals, &a.asset_symbol), 101);
        assert!(a.max_fee_display == projection((a.max_gas as u256) * (a.gas_price as u256), a.gas_decimals, &a.gas_symbol), 102);
        assert!(a.pool == POOL && a.asset == ASSET && a.asset_symbol == ASSET_SYMBOL && a.asset_decimals == ASSET_DECIMALS, 103);
        verify_signature(GOLDEN_DIGEST, &GOLDEN_SIGNATURE, &a.wallet);
    }

    #[test]
    #[expected_failure(abort_code = 4, location = Self)]
    fun rejects_high_s() {
        let a = parse_action(GOLDEN_ACTION);
        verify_signature(GOLDEN_DIGEST, &GOLDEN_HIGH_S, &a.wallet);
    }

    #[test]
    #[expected_failure(abort_code = 4, location = Self)]
    fun rejects_other_wallet() {
        verify_signature(GOLDEN_DIGEST, &GOLDEN_SIGNATURE, &x"0000000000000000000000000000000000000001");
    }

    #[test]
    #[expected_failure(abort_code = 1, location = Self)]
    fun rejects_trailing_action_bytes() {
        let bytes = GOLDEN_ACTION;
        vector::push_back(&mut bytes, 0);
        parse_action(bytes);
    }

    #[test]
    fun every_field_is_bound() {
        let a = parse_action(GOLDEN_ACTION);
        let tx = GOLDEN_APTOS_DIGEST;
        let original = digest(&a, tx, 1);
        let changed = a;
        changed.instance_id = @0x2;
        assert!(digest(&changed, tx, 1) != original, 1);
        let changed = a;
        changed.destination_chain_id = 5;
        assert!(digest(&changed, tx, 1) != original, 2);
        let changed = a;
        changed.account = @0x3;
        assert!(digest(&changed, tx, 1) != original, 3);
        let changed = a;
        changed.wallet = x"0000000000000000000000000000000000000001";
        assert!(digest(&changed, tx, 1) != original, 4);
        let changed = a;
        changed.pool = @0x4;
        assert!(digest(&changed, tx, 1) != original, 5);
        let changed = a;
        changed.asset = @0x5;
        assert!(digest(&changed, tx, 1) != original, 6);
        let changed = a;
        changed.recipient = @0x6;
        assert!(digest(&changed, tx, 1) != original, 7);
        let changed = a;
        changed.asset_symbol = b"TEST";
        assert!(digest(&changed, tx, 1) != original, 8);
        let changed = a;
        changed.asset_decimals = 7;
        assert!(digest(&changed, tx, 1) != original, 9);
        let changed = a;
        changed.amount = 1234568;
        assert!(digest(&changed, tx, 1) != original, 10);
        let changed = a;
        changed.amount_display = b"changed";
        assert!(digest(&changed, tx, 1) != original, 11);
        let changed = a;
        changed.max_gas = 10001;
        assert!(digest(&changed, tx, 1) != original, 12);
        let changed = a;
        changed.gas_price = 101;
        assert!(digest(&changed, tx, 1) != original, 13);
        let changed = a;
        changed.gas_token = @0x7;
        assert!(digest(&changed, tx, 1) != original, 14);
        let changed = a;
        changed.gas_symbol = b"GAS";
        assert!(digest(&changed, tx, 1) != original, 15);
        let changed = a;
        changed.gas_decimals = 7;
        assert!(digest(&changed, tx, 1) != original, 16);
        let changed = a;
        changed.max_fee_display = b"changed";
        assert!(digest(&changed, tx, 1) != original, 17);
        let changed = a;
        changed.expiration_ms = 1900000000001;
        assert!(digest(&changed, tx, 1) != original, 18);
        assert!(digest(&a, x"0000000000000000000000000000000000000000000000000000000000000000", 1) != original, 19);
        assert!(digest(&a, tx, 2) != original, 20);
    }

    #[test]
    fun projection_boundaries() {
        assert!(projection(0, 9, &b"TAO") == b"0 TAO", 1);
        assert!(projection(1, 9, &b"TAO") == b"0.000000001 TAO", 2);
        assert!(projection(1200000000, 9, &b"TAO") == b"1.2 TAO", 3);
        assert!(projection(1000000, 9, &b"TAO") == b"0.001 TAO", 4);
        assert!(projection(123, 0, &b"TAO") == b"123 TAO", 5);
    }
}
