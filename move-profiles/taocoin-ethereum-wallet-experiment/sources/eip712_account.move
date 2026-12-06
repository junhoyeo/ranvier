// SPDX-License-Identifier: AGPL-3.0-or-later
/// LOCAL EXPERIMENT ONLY. Framework-hosted copy of the typed-action
/// authenticator from `move-profiles/ethereum-typed-actions`. It is published
/// with the framework bundle and registered by `account_abstraction::initialize`
/// at genesis. Not audited and not admitted by any settlement guest. `supply`
/// changes no state; `transfer` moves the signer's own TaoCoin.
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
    use aptos_framework::aptos_account;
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

    /// A TaoCoin payment out of the signing account. `asset` is also the gas
    /// token, so one symbol and one decimals value cover both displays.
    struct Transfer has copy, drop {
        instance_id: address,
        destination_chain_id: u64,
        account: address,
        wallet: vector<u8>,
        recipient: address,
        asset: address,
        asset_symbol: vector<u8>,
        asset_decimals: u8,
        amount: u64,
        amount_display: vector<u8>,
        max_gas: u64,
        gas_price: u64,
        max_fee_display: vector<u8>,
        expiration_ms: u64,
    }

    fun parse_transfer(bytes: vector<u8>): Transfer {
        let stream = bcs_stream::new(bytes);
        let t = Transfer {
            instance_id: bcs_stream::deserialize_address(&mut stream),
            destination_chain_id: bcs_stream::deserialize_u64(&mut stream),
            account: bcs_stream::deserialize_address(&mut stream),
            wallet: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            recipient: bcs_stream::deserialize_address(&mut stream),
            asset: bcs_stream::deserialize_address(&mut stream),
            asset_symbol: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            asset_decimals: bcs_stream::deserialize_u8(&mut stream),
            amount: bcs_stream::deserialize_u64(&mut stream),
            amount_display: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            max_gas: bcs_stream::deserialize_u64(&mut stream),
            gas_price: bcs_stream::deserialize_u64(&mut stream),
            max_fee_display: bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s)),
            expiration_ms: bcs_stream::deserialize_u64(&mut stream),
        };
        assert!(!bcs_stream::has_remaining(&mut stream), E_INPUT);
        t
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

    /// The domain name differs per action type; the salt binds the settlement
    /// instance and this module's address.
    fun domain_hash(name: vector<u8>, instance_id: address, evm_chain_id: u256): vector<u8> {
        let domain = aptos_hash::keccak256(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)");
        vector::append(&mut domain, aptos_hash::keccak256(name));
        vector::append(&mut domain, aptos_hash::keccak256(b"1"));
        vector::append(&mut domain, word(evm_chain_id));
        let salt = b"ranvier.eip712.domain.v1";
        vector::append(&mut salt, bcs::to_bytes(&instance_id));
        vector::append(&mut salt, bcs::to_bytes(&@aptos_framework));
        vector::append(&mut domain, aptos_hash::keccak256(salt));
        aptos_hash::keccak256(domain)
    }

    fun typed_digest(domain_hash: vector<u8>, struct_hash: vector<u8>): vector<u8> {
        let result = x"1901";
        vector::append(&mut result, domain_hash);
        vector::append(&mut result, struct_hash);
        aptos_hash::keccak256(result)
    }

    fun transfer_digest(t: &Transfer, tx_digest: vector<u8>, evm_chain_id: u256): vector<u8> {
        assert!(vector::length(&t.wallet) == 20 && vector::length(&tx_digest) == 32, E_INPUT);
        let data = aptos_hash::keccak256(b"Transfer(bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 recipient,bytes32 asset,string assetSymbol,uint8 assetDecimals,uint64 amount,string amountDisplay,uint64 maxGas,uint64 gasPrice,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest)");
        vector::append(&mut data, bcs::to_bytes(&t.instance_id));
        vector::append(&mut data, word((t.destination_chain_id as u256)));
        vector::append(&mut data, bcs::to_bytes(&t.account));
        vector::append(&mut data, x"000000000000000000000000");
        vector::append(&mut data, t.wallet);
        vector::append(&mut data, bcs::to_bytes(&t.recipient));
        vector::append(&mut data, bcs::to_bytes(&t.asset));
        vector::append(&mut data, aptos_hash::keccak256(t.asset_symbol));
        vector::append(&mut data, word((t.asset_decimals as u256)));
        vector::append(&mut data, word((t.amount as u256)));
        vector::append(&mut data, aptos_hash::keccak256(t.amount_display));
        vector::append(&mut data, word((t.max_gas as u256)));
        vector::append(&mut data, word((t.gas_price as u256)));
        vector::append(&mut data, aptos_hash::keccak256(t.max_fee_display));
        vector::append(&mut data, word((t.expiration_ms as u256)));
        vector::append(&mut data, tx_digest);
        typed_digest(domain_hash(b"Ranvier Transfer", t.instance_id, evm_chain_id), aptos_hash::keccak256(data))
    }

    fun digest(a: &Action, tx_digest: vector<u8>, evm_chain_id: u256): vector<u8> {
        assert!(vector::length(&a.wallet) == 20 && vector::length(&tx_digest) == 32, E_INPUT);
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
        typed_digest(domain_hash(b"Ranvier Supply", a.instance_id, evm_chain_id), aptos_hash::keccak256(data))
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

    /// Checks shared by every action: the signed account, destination chain,
    /// gas terms, deadline and settlement instance against the transaction
    /// context and chain state.
    fun check_envelope(
        sender: address, account: address, destination_chain_id: u64,
        max_gas: u64, gas_price: u64, expiration_ms: u64, instance_id: address,
    ) {
        assert!(sender == account, E_CONTEXT);
        assert!((transaction_context::chain_id() as u64) == destination_chain_id, E_CONTEXT);
        assert!(transaction_context::max_gas_amount() == max_gas && transaction_context::gas_unit_price() == gas_price, E_CONTEXT);
        assert!(timestamp::now_microseconds() / 1000 < expiration_ms, E_EXPIRED);
        // Single source of truth: the instance stored by genesis in the deposit
        // cursor resource, which the settlement guest pins and never lets a
        // user transaction rewrite.
        assert!(from_bcs::to_address(tao_deposit::instance()) == instance_id, E_PROFILE);
    }

    /// 0xa is the paired TaoCoin metadata in this profile; symbol and decimals
    /// are read from chain state, not from the signer.
    fun check_gas_denomination(token: address, symbol: &vector<u8>, decimals: u8) {
        let gas_metadata = object::address_to_object<Metadata>(@0xa);
        assert!(token == @0xa, E_PROFILE);
        assert!(*string::bytes(&fungible_asset::symbol(gas_metadata)) == *symbol, E_PROFILE);
        assert!(fungible_asset::decimals(gas_metadata) == decimals && decimals <= 38 && valid_symbol(symbol), E_PROFILE);
    }

    public fun authenticate(account: signer, auth: AbstractionAuthData): signer {
        let stream = bcs_stream::new(*auth_data::derivable_abstract_signature(&auth));
        let action_bytes = bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s));
        let signature = bcs_stream::deserialize_vector<u8>(&mut stream, |s| bcs_stream::deserialize_u8(s));
        assert!(!bcs_stream::has_remaining(&mut stream), E_INPUT);
        let sender = signer::address_of(&account);
        assert!(transaction_context::sender() == sender, E_CONTEXT);
        assert!(transaction_context::gas_payer() == sender && transaction_context::secondary_signers() == vector[], E_CONTEXT);
        let entry = transaction_context::entry_function_payload();
        assert!(option::is_some(&entry), E_CONTEXT);
        let p = option::destroy_some(entry);
        assert!(transaction_context::account_address(&p) == @aptos_framework, E_CONTEXT);
        assert!(transaction_context::module_name(&p) == string::utf8(b"eip712_account"), E_CONTEXT);
        assert!(transaction_context::type_arg_names(&p) == vector[], E_CONTEXT);
        assert!(transaction_context::args(&p) == vector[bcs::to_bytes(&action_bytes)], E_CONTEXT);
        let function = transaction_context::function_name(&p);
        let tx_digest = *auth_data::digest(&auth);
        // The entry function selects the typed message; each message type has
        // its own EIP-712 type hash and domain name.
        let (wallet, message) = if (function == string::utf8(b"transfer")) {
            let t = parse_transfer(action_bytes);
            check_envelope(sender, t.account, t.destination_chain_id, t.max_gas, t.gas_price, t.expiration_ms, t.instance_id);
            check_gas_denomination(t.asset, &t.asset_symbol, t.asset_decimals);
            assert!(t.amount_display == projection((t.amount as u256), t.asset_decimals, &t.asset_symbol), E_PROFILE);
            assert!(t.max_fee_display == projection((t.max_gas as u256) * (t.gas_price as u256), t.asset_decimals, &t.asset_symbol), E_PROFILE);
            (t.wallet, transfer_digest(&t, tx_digest, EVM_CHAIN_ID))
        } else {
            assert!(function == string::utf8(b"supply"), E_CONTEXT);
            let a = parse_action(action_bytes);
            check_envelope(sender, a.account, a.destination_chain_id, a.max_gas, a.gas_price, a.expiration_ms, a.instance_id);
            assert!(a.pool == POOL && a.asset == ASSET, E_PROFILE);
            assert!(a.asset_symbol == ASSET_SYMBOL && a.asset_decimals == ASSET_DECIMALS, E_PROFILE);
            check_gas_denomination(a.gas_token, &a.gas_symbol, a.gas_decimals);
            assert!(a.amount_display == projection(a.amount, a.asset_decimals, &a.asset_symbol), E_PROFILE);
            assert!(a.max_fee_display == projection((a.max_gas as u256) * (a.gas_price as u256), a.gas_decimals, &a.gas_symbol), E_PROFILE);
            (a.wallet, digest(&a, tx_digest, EVM_CHAIN_ID))
        };
        let identity = b"ranvier.ethereum.eoa.v1";
        vector::append(&mut identity, wallet);
        assert!(*auth_data::derivable_abstract_public_key(&auth) == bcs::to_bytes(&identity), E_SIGNATURE);
        verify_signature(message, &signature, &wallet);
        account
    }

    /// Placeholder only: intentionally makes no state change. Any signer type
    /// can call it, so it must stay effect-free.
    public entry fun supply(_sender: &signer, _action: vector<u8>) {}

    /// Pays `amount` TaoCoin from the signer to `recipient`. Every signer
    /// type can call this, so it never relies on `authenticate` having run:
    /// it moves only the signer's own balance and only when the action names
    /// that signer. The typed-message checks (instance, chain, displays,
    /// deadline) apply to wallet-signed calls through `authenticate`.
    public entry fun transfer(sender: &signer, action: vector<u8>) {
        let t = parse_transfer(action);
        assert!(signer::address_of(sender) == t.account, E_CONTEXT);
        assert!(t.asset == @0xa, E_PROFILE);
        aptos_account::transfer(sender, t.recipient, t.amount);
    }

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

    #[test_only]
    const TRANSFER_ACTION: vector<u8> = x"888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdbb8000000000000002ff45e7e3905ef804109e0a0f76a634ddc89a54012767525966fe897f567c8e5147e5f4552091a69125d5dfcb7b8c2659029395bdf0000000000000000000000000000000000000000000000000000000000000b0b000000000000000000000000000000000000000000000000000000000000000a0354414f0980b2e60e0000000008302e32352054414f204e000000000000640000000000000009302e3030322054414f0038d360ba010000";
    #[test_only]
    const TRANSFER_APTOS_DIGEST: vector<u8> = x"f4a72a0d03d5e12364b86ab3f7799a2b474957b52fe16a1197408e0472bebd7c";
    #[test_only]
    const TRANSFER_DIGEST: vector<u8> = x"51cda1c7e18a0ba5bfb249e9046f1d006513383a4815b8720b142659ea27f63c";
    #[test_only]
    const TRANSFER_SIGNATURE: vector<u8> = x"a80a6cf66a29687846dcbcab38834eb3b8919e483b35a7f24e118030d2a157821e068a6362816776cb818518b434523642a48a563ce4260ff6e7c34438df23911b";

    #[test]
    fun transfer_golden_vector() {
        let t = parse_transfer(TRANSFER_ACTION);
        assert!(t.destination_chain_id == 184 && t.asset == @0xa && t.amount == 250000000, 99);
        assert!(transfer_digest(&t, TRANSFER_APTOS_DIGEST, EVM_CHAIN_ID) == TRANSFER_DIGEST, 100);
        assert!(t.amount_display == projection((t.amount as u256), t.asset_decimals, &t.asset_symbol), 101);
        assert!(t.max_fee_display == projection((t.max_gas as u256) * (t.gas_price as u256), t.asset_decimals, &t.asset_symbol), 102);
        verify_signature(TRANSFER_DIGEST, &TRANSFER_SIGNATURE, &t.wallet);
    }

    #[test]
    fun every_transfer_field_is_bound() {
        let t = parse_transfer(TRANSFER_ACTION);
        let tx = TRANSFER_APTOS_DIGEST;
        let original = transfer_digest(&t, tx, 1);
        let c = t; c.instance_id = @0x2;
        assert!(transfer_digest(&c, tx, 1) != original, 1);
        let c = t; c.destination_chain_id = 83;
        assert!(transfer_digest(&c, tx, 1) != original, 2);
        let c = t; c.account = @0x3;
        assert!(transfer_digest(&c, tx, 1) != original, 3);
        let c = t; c.wallet = x"0000000000000000000000000000000000000001";
        assert!(transfer_digest(&c, tx, 1) != original, 4);
        let c = t; c.recipient = @0x6;
        assert!(transfer_digest(&c, tx, 1) != original, 5);
        let c = t; c.asset = @0x5;
        assert!(transfer_digest(&c, tx, 1) != original, 6);
        let c = t; c.asset_symbol = b"TEST";
        assert!(transfer_digest(&c, tx, 1) != original, 7);
        let c = t; c.asset_decimals = 8;
        assert!(transfer_digest(&c, tx, 1) != original, 8);
        let c = t; c.amount = 250000001;
        assert!(transfer_digest(&c, tx, 1) != original, 9);
        let c = t; c.amount_display = b"changed";
        assert!(transfer_digest(&c, tx, 1) != original, 10);
        let c = t; c.max_gas = 20001;
        assert!(transfer_digest(&c, tx, 1) != original, 11);
        let c = t; c.gas_price = 101;
        assert!(transfer_digest(&c, tx, 1) != original, 12);
        let c = t; c.max_fee_display = b"changed";
        assert!(transfer_digest(&c, tx, 1) != original, 13);
        let c = t; c.expiration_ms = 1900000000001;
        assert!(transfer_digest(&c, tx, 1) != original, 14);
        assert!(transfer_digest(&t, x"0000000000000000000000000000000000000000000000000000000000000000", 1) != original, 15);
        assert!(transfer_digest(&t, tx, 2) != original, 16);
    }

    #[test]
    #[expected_failure(abort_code = 1, location = Self)]
    fun rejects_trailing_transfer_bytes() {
        let bytes = TRANSFER_ACTION;
        vector::push_back(&mut bytes, 0);
        parse_transfer(bytes);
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
