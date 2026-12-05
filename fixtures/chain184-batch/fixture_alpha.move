// SPDX-License-Identifier: AGPL-3.0-or-later
// Local batch fixture only: the retained chain184 fixture_alpha minted 100
// Alpha, which bounds a two-payment window. This variant mints 1,000,000 so
// one batched range can carry up to ~58,000 unit payments. The payment path,
// the payment_state view and every abort code are unchanged from the retained
// module; only the mint constant differs. Not the pinned module of any
// qualified statement.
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
        coin::deposit(signer::address_of(owner), coin::mint(1_000_000, &mint));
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
