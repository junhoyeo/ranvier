// Local qualification fixture only. Mint once at publication; retain no mint authority.
module ranvier::fixture_alpha {
    use std::signer;
    use std::string;
    use aptos_framework::coin;
    use ranvier::payment_vault;

    struct Alpha {}

    fun init_module(owner: &signer) {
        let (burn, freeze, mint) = coin::initialize<Alpha>(owner,
            string::utf8(b"Ranvier fixture Alpha"), string::utf8(b"TESTALPHA"), 9, false);
        coin::register<Alpha>(owner);
        coin::deposit(signer::address_of(owner), coin::mint(100, &mint));
        coin::destroy_burn_cap(burn);
        coin::destroy_freeze_cap(freeze);
        coin::destroy_mint_cap(mint);
    }

    public entry fun pay(agent: &signer, owner: address, nonce: u64, provider: address, amount: u64) {
        payment_vault::execute_payment<Alpha>(agent, owner, 1, nonce, provider, amount, b"service");
    }

    #[view]
    public fun gas_identity(): (address, u8, u8) {
        let metadata = std::option::destroy_some(coin::paired_metadata<aptos_framework::tao_coin::TaoCoin>());
        (aptos_framework::object::object_address(&metadata), aptos_framework::fungible_asset::decimals(metadata), coin::decimals<Alpha>())
    }

    #[view]
    public fun payment_state(owner: address, agent: address, provider: address): (u64, u64, u64, bool, bool, u64) {
        (payment_vault::vault_balance<Alpha>(owner),
         payment_vault::capability_budget_remaining<Alpha>(owner, agent),
         payment_vault::receipts_issued<Alpha>(owner),
         payment_vault::is_nonce_used<Alpha>(owner, agent, 0),
         payment_vault::is_nonce_used<Alpha>(owner, agent, 1),
         coin::balance<Alpha>(provider))
    }
}
