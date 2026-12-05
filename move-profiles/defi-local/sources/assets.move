// SPDX-License-Identifier: AGPL-3.0-or-later
module defi_local::assets {
    use std::option;
    use std::signer;
    use std::string;
    use aptos_framework::fungible_asset::{Self, Metadata, MintRef};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;

    const E_NOT_ADMIN: u64 = 1;
    const E_UNKNOWN_ASSET: u64 = 2;
    struct Assets has key { usdc: Object<Metadata>, btc: Object<Metadata>, usdc_mint: MintRef, btc_mint: MintRef }

    fun init_module(admin: &signer) {
        let usdc_ref = object::create_named_object(admin, b"tUSDC");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&usdc_ref, option::none(), string::utf8(b"Test USD Coin"), string::utf8(b"tUSDC"), 6, string::utf8(b""), string::utf8(b""));
        let btc_ref = object::create_named_object(admin, b"tBTC");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(&btc_ref, option::none(), string::utf8(b"Test Bitcoin"), string::utf8(b"tBTC"), 8, string::utf8(b""), string::utf8(b""));
        move_to(admin, Assets {
            usdc: object::object_from_constructor_ref(&usdc_ref), btc: object::object_from_constructor_ref(&btc_ref),
            usdc_mint: fungible_asset::generate_mint_ref(&usdc_ref), btc_mint: fungible_asset::generate_mint_ref(&btc_ref),
        });
    }

    #[test_only]
    public fun initialize_for_test(admin: &signer) {
        assert!(signer::address_of(admin) == @defi_local, E_NOT_ADMIN);
        init_module(admin);
    }

    public fun usdc(): Object<Metadata> acquires Assets { borrow_global<Assets>(@defi_local).usdc }
    public fun btc(): Object<Metadata> acquires Assets { borrow_global<Assets>(@defi_local).btc }

    public entry fun mint(admin: &signer, asset: address, recipient: address, amount: u64) acquires Assets {
        assert!(signer::address_of(admin) == @defi_local, E_NOT_ADMIN);
        let assets = borrow_global<Assets>(@defi_local);
        let mint_ref = if (asset == object::object_address(&assets.usdc)) &assets.usdc_mint else {
            assert!(asset == object::object_address(&assets.btc), E_UNKNOWN_ASSET);
            &assets.btc_mint
        };
        primary_fungible_store::deposit(recipient, fungible_asset::mint(mint_ref, amount));
    }

    #[test(admin = @defi_local, user = @0x42)]
    fun mint_and_metadata(admin: signer, user: signer) acquires Assets {
        initialize_for_test(&admin);
        assert!(fungible_asset::decimals(usdc()) == 6, 10);
        assert!(fungible_asset::decimals(btc()) == 8, 11);
        mint(&admin, object::object_address(&usdc()), signer::address_of(&user), 123);
        assert!(primary_fungible_store::balance(signer::address_of(&user), usdc()) == 123, 12);
    }
    #[test(admin = @defi_local, user = @0x42)]
    #[expected_failure(abort_code = E_NOT_ADMIN)]
    fun unauthorized_mint(admin: signer, user: signer) acquires Assets {
        init_module(&admin);
        mint(&user, object::object_address(&btc()), signer::address_of(&user), 1);
    }
}
