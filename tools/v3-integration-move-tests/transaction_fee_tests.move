    // Secondary-holder custody controls carried from the #276 escrow review.
    // They are test-only and do not change genesis.
    #[test(core = @0x1, payer = @0xabc)]
    #[expected_failure(abort_code = 0x50003, location = aptos_framework::fungible_asset)]
    fun public_transfer_to_secondary_holder_aborts(core: &signer, payer: &signer) acquires StorageEscrow {
        use aptos_framework::tao_coin;
        let (burn_cap, freeze_cap, mint_cap) = tao_coin::initialize_for_test_with_fee_freeze_cap(core);
        initialize_storage_escrow(core, freeze_cap);
        let payer_address = signer::address_of(payer);
        primary_fungible_store::deposit(payer_address,
            coin::coin_to_fungible_asset(coin::mint<TaoCoin>(2, &mint_cap)));
        let metadata = coin::ensure_paired_metadata<TaoCoin>();
        let payer_store = primary_fungible_store::primary_store(payer_address, metadata);
        let holder = borrow_global<StorageEscrow>(@aptos_framework).holder;
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
        fungible_asset::transfer(payer, payer_store, holder, 1);
    }

    #[test(core = @0x1)]
    #[expected_failure(abort_code = 0x50003, location = aptos_framework::fungible_asset)]
    fun public_withdraw_from_secondary_holder_aborts(core: &signer) acquires StorageEscrow {
        use aptos_framework::tao_coin;
        let (burn_cap, freeze_cap, mint_cap) = tao_coin::initialize_for_test_with_fee_freeze_cap(core);
        initialize_storage_escrow(core, freeze_cap);
        let holder = borrow_global<StorageEscrow>(@aptos_framework).holder;
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
        let asset = fungible_asset::withdraw(core, holder, 0);
        fungible_asset::destroy_zero(asset);
    }

    #[test(core = @0x1)]
    #[expected_failure(abort_code = 0x50003, location = aptos_framework::object)]
    fun public_secondary_object_transfer_aborts(core: &signer) acquires StorageEscrow {
        use aptos_framework::tao_coin;
        let (burn_cap, freeze_cap, mint_cap) = tao_coin::initialize_for_test_with_fee_freeze_cap(core);
        initialize_storage_escrow(core, freeze_cap);
        let holder = borrow_global<StorageEscrow>(@aptos_framework).holder;
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
        object::transfer(core, holder, @0xabc);
    }

    #[test(core = @0x1, payer = @0xabc)]
    fun transfer_to_holder_address_credits_distinct_primary(core: &signer, payer: &signer) acquires StorageEscrow {
        use aptos_framework::aptos_account;
        use aptos_framework::tao_coin;
        let (burn_cap, freeze_cap, mint_cap) = tao_coin::initialize_for_test_with_fee_freeze_cap(core);
        initialize_storage_escrow(core, freeze_cap);
        let payer_address = signer::address_of(payer);
        primary_fungible_store::deposit(payer_address,
            coin::coin_to_fungible_asset(coin::mint<TaoCoin>(2, &mint_cap)));
        let metadata = coin::ensure_paired_metadata<TaoCoin>();
        let holder = borrow_global<StorageEscrow>(@aptos_framework).holder;
        let holder_address = object::object_address(&holder);
        features::change_feature_flags_for_testing(core,
            vector[features::get_operations_default_to_fa_apt_store_feature()], vector[]);
        assert!(features::operations_default_to_fa_apt_store_enabled(), 4);
        aptos_account::transfer(payer, holder_address, 1);
        let escrow = borrow_global<StorageEscrow>(@aptos_framework);
        assert!(fungible_asset::balance(holder) == 0 && fungible_asset::is_frozen(holder), 1);
        assert!(escrow.reserved == 0 && escrow.earned == 0, 2);
        assert!(primary_fungible_store::balance(holder_address, metadata) == 1, 3);
        coin::destroy_burn_cap(burn_cap);
        coin::destroy_mint_cap(mint_cap);
    }
