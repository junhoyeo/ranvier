/// Isolated prototype. This module is not present in any qualified genesis.
module 0x1::tao_withdraw {
    use std::signer;
    use std::vector;
    use aptos_framework::coin::{Self, BurnCapability};
    use aptos_framework::event;
    use aptos_framework::tao_coin::TaoCoin;

    const E_NOT_FRAMEWORK: u64 = 1;
    const E_AMOUNT: u64 = 2;
    const E_BENEFICIARY: u64 = 3;
    const E_NONCE: u64 = 4;

    struct Authority has key { burn: BurnCapability<TaoCoin> }
    struct Requests has key { next_nonce: u64 }

    // SHA256("ranvier/tao-withdrawal/request/v1" || 0x00 || sender32 ||
    // nonce_u64_be || amount_u64_be || beneficiary32), using these decoded
    // fields, not BCS event bytes. The guest applies the instance intent domain.
    #[event]
    struct WithdrawalRequested has drop, store {
        sender: address,
        nonce: u64,
        amount: u64,
        beneficiary: vector<u8>,
    }

    /// Genesis must install the capability; never expose this through a user entry.
    public fun initialize(framework: &signer, burn: BurnCapability<TaoCoin>) {
        assert!(signer::address_of(framework) == @0x1, E_NOT_FRAMEWORK);
        move_to(framework, Authority { burn });
    }

    public entry fun withdraw(user: &signer, nonce: u64, amount: u64, beneficiary: vector<u8>) acquires Authority, Requests {
        assert!(amount > 0, E_AMOUNT);
        assert!(vector::length(&beneficiary) == 32, E_BENEFICIARY);
        let sender = signer::address_of(user);
        if (!exists<Requests>(sender)) move_to(user, Requests { next_nonce: 0 });
        let requests = borrow_global_mut<Requests>(sender);
        assert!(requests.next_nonce == nonce, E_NONCE);
        requests.next_nonce = nonce + 1;
        let value = coin::withdraw<TaoCoin>(user, amount);
        coin::burn(value, &borrow_global<Authority>(@0x1).burn);
        event::emit(WithdrawalRequested { sender, nonce, amount, beneficiary });
    }

    #[test_only] use std::option;
    #[test_only] use aptos_framework::tao_coin;
    #[test_only] use aptos_framework::fungible_asset;

    #[test(user = @0x123)]
    #[expected_failure(abort_code = 2)]
    fun rejects_zero(user: signer) {
        withdraw(&user, 0, 0, vector[]);
    }

    #[test(user = @0x123)]
    #[expected_failure(abort_code = 3)]
    fun rejects_non_account_id(user: signer) {
        withdraw(&user, 0, 1, vector[]);
    }

    #[test(user = @0x123)]
    #[expected_failure(abort_code = 4)]
    fun rejects_nonce_gap(user: signer) {
        withdraw(&user, 1, 1, vector[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test(framework = @0x1, user = @0x123)]
    #[expected_failure(abort_code = 4)]
    fun rejects_replay(framework: signer, user: signer) {
        let (burn, mint) = tao_coin::initialize_for_test(&framework);
        initialize(&framework, burn);
        coin::deposit(signer::address_of(&user), coin::mint<TaoCoin>(100, &mint));
        let beneficiary = vector[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        withdraw(&user, 0, 40, copy beneficiary);
        withdraw(&user, 0, 40, beneficiary);
        coin::destroy_mint_cap(mint);
    }

    #[test(framework = @0x1, user = @0x123)]
    fun destroys_paired_supply(framework: signer, user: signer) {
        let (burn, mint) = tao_coin::initialize_for_test(&framework);
        initialize(&framework, burn);
        coin::deposit(signer::address_of(&user), coin::mint<TaoCoin>(100, &mint));
        let before = *option::borrow(&coin::supply<TaoCoin>());
        let metadata = option::destroy_some(coin::paired_metadata<TaoCoin>());
        assert!(before == 100, 102);
        assert!(*option::borrow(&coin::coin_supply<TaoCoin>()) == 0, 103);
        assert!(*option::borrow(&fungible_asset::supply(metadata)) == 100, 104);
        withdraw(&user, 0, 40, vector[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(*option::borrow(&coin::supply<TaoCoin>()) == before - 40, 100);
        assert!(*option::borrow(&coin::coin_supply<TaoCoin>()) == 0, 105);
        assert!(*option::borrow(&fungible_asset::supply(metadata)) == 60, 106);
        assert!(coin::balance<TaoCoin>(signer::address_of(&user)) == 60, 101);
        coin::destroy_mint_cap(mint);
    }
}
